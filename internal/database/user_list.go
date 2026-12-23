package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	sqlite "modernc.org/sqlite"
)

// The admin user list must keep the exact Go substring/case semantics it had
// when filtering happened in memory. SQLite's built-in LIKE and LOWER only
// fold ASCII case and LIKE treats % and _ as wildcards, so the match is
// evaluated by a deterministic SQL function that calls the same Go string
// operations the previous implementation used (strings.ToLower and
// strings.Contains). No LIKE pattern escaping or collation is involved.
func init() {
	if err := sqlite.RegisterDeterministicScalarFunction("nexus_lower", 1, nexusLower); err != nil {
		panic(fmt.Sprintf("register nexus_lower: %v", err))
	}
	if err := sqlite.RegisterDeterministicScalarFunction("nexus_contains_lower", 2, nexusContainsLower); err != nil {
		panic(fmt.Sprintf("register nexus_contains_lower: %v", err))
	}
}

func nexusLower(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
	if len(args) != 1 || args[0] == nil {
		return nil, nil
	}
	s, ok := sqlFunctionText(args[0])
	if !ok {
		return nil, nil
	}
	return strings.ToLower(s), nil
}

func nexusContainsLower(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
	if len(args) != 2 || args[0] == nil || args[1] == nil {
		return int64(0), nil
	}
	haystack, ok := sqlFunctionText(args[0])
	if !ok {
		return int64(0), nil
	}
	needle, ok := sqlFunctionText(args[1])
	if !ok {
		return int64(0), nil
	}
	if strings.Contains(strings.ToLower(haystack), strings.ToLower(needle)) {
		return int64(1), nil
	}
	return int64(0), nil
}

func sqlFunctionText(v driver.Value) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case []byte:
		return string(t), true
	default:
		return "", false
	}
}

// ListUsersQuery describes one SQLite-side admin user list page.
type ListUsersQuery struct {
	Search string
	Role   string
	Limit  int
	Offset int
}

// UserListRow is the subset of a user record the admin user list endpoint
// renders, plus the connection count grouped for returned page users.
type UserListRow struct {
	ID                     string
	Username               string
	Email                  *string
	TelegramID             *string
	Description            *string
	Role                   models.UserRole
	Enabled                bool
	CreatedAt              time.Time
	TrafficUsed            int64
	TrafficTotal           int64
	TrafficLimit           int64
	TrafficResetStrategy   models.TrafficResetStrategy
	LastResetAt            *string
	ExpirationDate         *time.Time
	ExpiresAt              *time.Time
	AWGMimicry             models.AWGMimicryProfile
	ShareEnabled           bool
	ShareToken             *string
	HasSharePassword       bool
	ShareProtectionPending bool
	ConnectionsCount       int
}

// The WHERE clause is shared by the filtered total and the page query so both
// count exactly the same population. ScanUser normalizes an empty legacy role
// to "user"; COALESCE(NULLIF(role, ”), 'user') reproduces that for filtering.
// Role is normalized to lowercase before it is bound, so roleFilter values are
// matched the way strings.ToLower(string(u.Role)) == roleFilter did.
const listUsersWhereClause = `WHERE (? = '' OR nexus_lower(COALESCE(NULLIF(role, ''), 'user')) = ?)
	AND (? = ''
		OR nexus_contains_lower(username, ?)
		OR nexus_contains_lower(email, ?)
		OR nexus_contains_lower(telegramId, ?)
		OR nexus_contains_lower(COALESCE(NULLIF(role, ''), 'user'), ?))`

const listUsersCountQuery = `SELECT COUNT(*) FROM users ` + listUsersWhereClause

// listUsersPageQuery selects only the fields ListUsersHandler renders. It never
// reads password_hash, limits, session_version, monthly counters or per-connection
// rows. ORDER BY created_at DESC keeps the default sort; id DESC makes the total
// order deterministic so LIMIT/OFFSET pages cannot repeat or skip a tied row.
const listUsersPageQuery = `SELECT id, username, email, telegramId, description, role, enabled,
		traffic_limit, traffic_used, traffic_total, traffic_reset_strategy,
		created_at, last_reset_at, expiration_date, expires_at, awg_mimicry,
		share_enabled, share_token,
		CASE WHEN share_password_hash IS NOT NULL AND share_password_hash <> '' THEN 1 ELSE 0 END,
		share_protection_pending
	FROM users ` + listUsersWhereClause + `
	ORDER BY created_at DESC, id DESC
	LIMIT ? OFFSET ?`

func normalizeUserListFilter(v string) string {
	return strings.ToLower(strings.TrimSpace(v))
}

func normalizeUserListRole(v string) string {
	role := normalizeUserListFilter(v)
	if role == "all" {
		return ""
	}
	return role
}

// listUsersFilterArgs binds the shared WHERE clause: role twice (guard, value),
// then search once for the emptiness guard and once per searched field.
func listUsersFilterArgs(search, role string) []any {
	search = normalizeUserListFilter(search)
	role = normalizeUserListRole(role)
	return []any{role, role, search, search, search, search, search}
}

// userListQuerier is the read surface ListUsers needs from its snapshot owner.
// Both *sql.DB and *sql.Tx satisfy it, so the page and connection-count helpers
// run on whichever single read view ListUsers opened.
type userListQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// ListUsers returns one page of the filtered admin user list plus the filtered
// total. Filtering, ordering, paging and the connection-count grouping all run
// in SQLite; only the returned page rows (and one grouped row per returned user
// with connections) are transferred to Go.
//
// The filtered total, selected page rows and grouped connection counts are read
// inside one bounded read-only transaction so a concurrent write cannot produce
// a total that disagrees with the returned page. The transaction holds no write
// and performs only these reads; its deferred rollback releases the pooled
// connection before ListUsers returns (and therefore before response
// serialization or any later query). A queued writer simply waits on the
// shared pool until that release rather than interleaving between statements.
func (d *DB) ListUsers(ctx context.Context, q ListUsersQuery) ([]UserListRow, int, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	tx, err := d.sqlDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, 0, fmt.Errorf("failed to begin user list read snapshot: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	filterArgs := listUsersFilterArgs(q.Search, q.Role)
	var total int
	if err := tx.QueryRowContext(ctx, listUsersCountQuery, filterArgs...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("failed to count users: %w", err)
	}
	offset := max(q.Offset, 0)
	if total == 0 || q.Limit <= 0 || offset >= total {
		return []UserListRow{}, total, nil
	}

	users, err := queryUserListPage(ctx, tx, filterArgs, q.Limit, offset)
	if err != nil {
		return nil, 0, err
	}
	if err := attachConnectionCounts(ctx, tx, users); err != nil {
		return nil, 0, err
	}
	return users, total, nil
}

func queryUserListPage(ctx context.Context, q userListQuerier, filterArgs []any, limit, offset int) ([]UserListRow, error) {
	pageArgs := make([]any, 0, len(filterArgs)+2)
	pageArgs = append(pageArgs, filterArgs...)
	pageArgs = append(pageArgs, limit, offset)
	rows, err := q.QueryContext(ctx, listUsersPageQuery, pageArgs...)
	if err != nil {
		return nil, fmt.Errorf("failed to query users: %w", err)
	}
	defer rows.Close()

	users := make([]UserListRow, 0, limit)
	for rows.Next() {
		u, err := scanUserListRow(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read users: %w", err)
	}
	return users, nil
}

func attachConnectionCounts(ctx context.Context, q userListQuerier, users []UserListRow) error {
	if len(users) == 0 {
		return nil
	}
	ids := make([]string, len(users))
	for i := range users {
		ids[i] = users[i].ID
	}
	counts, err := connectionCountsByUserIDs(ctx, q, ids)
	if err != nil {
		return err
	}
	for i := range users {
		users[i].ConnectionsCount = counts[users[i].ID]
	}
	return nil
}

func connectionCountsByUserIDs(ctx context.Context, q userListQuerier, userIDs []string) (map[string]int, error) {
	query := userConnectionCountsQuery(len(userIDs))
	args := make([]any, len(userIDs))
	for i, id := range userIDs {
		args[i] = id
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to count user connections: %w", err)
	}
	defer rows.Close()

	counts := make(map[string]int, len(userIDs))
	for rows.Next() {
		var userID string
		var count int
		if err := rows.Scan(&userID, &count); err != nil {
			return nil, fmt.Errorf("failed to scan user connection count: %w", err)
		}
		counts[userID] = count
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to read user connection counts: %w", err)
	}
	return counts, nil
}

// userConnectionCountsQuery builds the grouped count for the returned page IDs
// only. Values are bound as placeholders; only the placeholder separators are
// assembled here. idx_user_connections_user_id serves each IN lookup.
func userConnectionCountsQuery(n int) string {
	var b strings.Builder
	b.WriteString("SELECT user_id, COUNT(*) FROM user_connections WHERE user_id IN (")
	for i := range n {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('?')
	}
	b.WriteString(") GROUP BY user_id")
	return b.String()
}

func scanUserListRow(s scannable) (UserListRow, error) {
	var u UserListRow
	var email, telID, desc, role, strategy, createdAt, lastReset, expDate, expiresAt, mimicry, shareToken sql.NullString
	var enabled, shareEnabled, hasSharePassword, sharePending int

	err := s.Scan(
		&u.ID,
		&u.Username,
		&email,
		&telID,
		&desc,
		&role,
		&enabled,
		&u.TrafficLimit,
		&u.TrafficUsed,
		&u.TrafficTotal,
		&strategy,
		&createdAt,
		&lastReset,
		&expDate,
		&expiresAt,
		&mimicry,
		&shareEnabled,
		&shareToken,
		&hasSharePassword,
		&sharePending,
	)
	if err != nil {
		return u, fmt.Errorf("failed to scan user list row: %w", err)
	}

	u.Email = nullStringToPtr(email)
	u.TelegramID = nullStringToPtr(telID)
	u.Description = nullStringToPtr(desc)
	u.LastResetAt = nullStringToPtr(lastReset)
	u.ShareToken = nullStringToPtr(shareToken)
	u.Role, u.TrafficResetStrategy, u.AWGMimicry = userListRowDefaults(role.String, strategy.String, mimicry.String)
	u.Enabled = enabled != 0
	u.ShareEnabled = shareEnabled != 0
	u.HasSharePassword = hasSharePassword != 0
	u.ShareProtectionPending = sharePending != 0

	if createdAt.Valid && createdAt.String != "" {
		u.CreatedAt = parseTime(createdAt.String)
	}
	u.ExpirationDate, u.ExpiresAt = sharedUserListExpiry(optionalTimePtr(expDate), optionalTimePtr(expiresAt))
	return u, nil
}

// userListRowDefaults mirrors scanUser's normalization for the columns the list
// endpoint reads: an empty legacy value renders with the same default the full
// user row would.
func userListRowDefaults(role, strategy, mimicry string) (models.UserRole, models.TrafficResetStrategy, models.AWGMimicryProfile) {
	r := models.UserRole(role)
	if r == "" {
		r = models.RoleUser
	}
	s := models.TrafficResetStrategy(strategy)
	if s == "" {
		s = models.ResetStrategyNever
	}
	m := models.AWGMimicryProfile(mimicry)
	if m == "" {
		m = models.AWGMimicryAuto
	}
	return r, s, m
}

func optionalTimePtr(ns sql.NullString) *time.Time {
	if !ns.Valid || ns.String == "" {
		return nil
	}
	t := parseTime(ns.String)
	if t.IsZero() {
		return nil
	}
	return &t
}

// sharedUserListExpiry keeps scanUser's legacy behavior of filling a missing
// expiration_date or expires_at from the other column.
func sharedUserListExpiry(expDate, expiresAt *time.Time) (*time.Time, *time.Time) {
	if expDate == nil {
		return expiresAt, expiresAt
	}
	if expiresAt == nil {
		return expDate, expDate
	}
	return expDate, expiresAt
}
