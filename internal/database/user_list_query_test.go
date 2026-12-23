package database

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	sqlite "modernc.org/sqlite"
)

type recordedQuery struct {
	query string
	args  []driver.NamedValue
	rows  int
}

type queryLog struct {
	mu      sync.Mutex
	queries []*recordedQuery
}

func (l *queryLog) add(q *recordedQuery) {
	l.mu.Lock()
	l.queries = append(l.queries, q)
	l.mu.Unlock()
}

func (l *queryLog) addRow(q *recordedQuery) {
	l.mu.Lock()
	q.rows++
	l.mu.Unlock()
}

func (l *queryLog) snapshot() []recordedQuery {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]recordedQuery, 0, len(l.queries))
	for _, q := range l.queries {
		out = append(out, recordedQuery{query: q.query, args: append([]driver.NamedValue(nil), q.args...), rows: q.rows})
	}
	return out
}

func (l *queryLog) reset() {
	l.mu.Lock()
	l.queries = nil
	l.mu.Unlock()
}

type countingConnector struct {
	base driver.Connector
	log  *queryLog
}

func (c *countingConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.base.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &countingConn{Conn: conn, log: c.log}, nil
}

func (c *countingConnector) Driver() driver.Driver { return c.base.Driver() }

type countingConn struct {
	driver.Conn
	log *queryLog
}

func (c *countingConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	q, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, fmt.Errorf("underlying sqlite connection does not implement QueryerContext")
	}
	rows, err := q.QueryContext(ctx, query, args)
	if err != nil {
		return nil, err
	}
	entry := &recordedQuery{query: query, args: append([]driver.NamedValue(nil), args...)}
	c.log.add(entry)
	return &countingRows{Rows: rows, entry: entry, log: c.log}, nil
}

func (c *countingConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	e, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, fmt.Errorf("underlying sqlite connection does not implement ExecerContext")
	}
	return e.ExecContext(ctx, query, args)
}

func (c *countingConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	b, ok := c.Conn.(driver.ConnBeginTx)
	if !ok {
		return nil, fmt.Errorf("underlying sqlite connection does not implement ConnBeginTx")
	}
	return b.BeginTx(ctx, opts)
}

type countingRows struct {
	driver.Rows
	entry *recordedQuery
	log   *queryLog
}

func (r *countingRows) Next(dest []driver.Value) error {
	err := r.Rows.Next(dest)
	if err == nil {
		r.log.addRow(r.entry)
	}
	if err == io.EOF {
		return io.EOF
	}
	return err
}

func openCountingDB(t *testing.T) (*DB, *queryLog) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "user_list_counting.db")
	seed, err := Open(path, testSecretKey)
	if err != nil {
		t.Fatalf("Open schema database: %v", err)
	}
	if err := seed.Close(); err != nil {
		t.Fatalf("close schema database: %v", err)
	}

	dsn := fmt.Sprintf("%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)&_pragma=synchronous(NORMAL)", path)
	base, err := sqlite.NewConnector(dsn)
	if err != nil {
		t.Fatalf("NewConnector: %v", err)
	}
	log := &queryLog{}
	sqlDB := sql.OpenDB(&countingConnector{base: base, log: log})
	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	db := &DB{
		dbPath:            path,
		secretKey:         testSecretKey,
		sqlDB:             sqlDB,
		reachabilityCache: make(map[int64]models.ReachabilityStatus),
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, log
}

func seedManyUsers(t *testing.T, db *DB, users, connsPerUser int) {
	t.Helper()
	ctx := context.Background()
	ts := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	for i := 1; i <= users; i++ {
		id := fmt.Sprintf("page-user-%02d", i)
		created := ts.Add(time.Duration(i) * time.Minute).Format(time.RFC3339)
		if _, err := db.SQLDB().ExecContext(ctx,
			`INSERT INTO users (id, username, email, password_hash, role, enabled, created_at, share_token)
			 VALUES (?, ?, ?, ?, ?, 1, ?, ?)`,
			id, id, id+"@example.com", "secret-hash-"+id, "user", created, "token-"+id); err != nil {
			t.Fatalf("insert user %d: %v", i, err)
		}
		for j := 0; j < connsPerUser; j++ {
			if _, err := db.SQLDB().ExecContext(ctx,
				`INSERT INTO user_connections (id, user_id, server_id, protocol, client_id, name, client_params)
				 VALUES (?, ?, ?, 'awg', ?, ?, ?)`,
				fmt.Sprintf("conn-%02d-%02d", i, j), id, int64(j%3), fmt.Sprintf("client-%02d-%02d", i, j), "conn", `{"disabled":false}`); err != nil {
				t.Fatalf("insert connection %d/%d: %v", i, j, err)
			}
		}
	}
}

func argValues(args []driver.NamedValue) []string {
	out := make([]string, len(args))
	for i, a := range args {
		out[i] = fmt.Sprint(a.Value)
	}
	return out
}

func TestListUsersQueryBudgetAndRowsReturned(t *testing.T) {
	db, log := openCountingDB(t)
	ctx := context.Background()
	const users, connsPerUser = 30, 4
	seedManyUsers(t, db, users, connsPerUser)

	log.reset()
	rows, total, err := db.ListUsers(ctx, ListUsersQuery{Limit: 5, Offset: 5})
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if total != users || len(rows) != 5 {
		t.Fatalf("total=%d rows=%d, want %d/5", total, len(rows), users)
	}

	qs := log.snapshot()
	if len(qs) != 3 {
		t.Fatalf("statements = %d, want 3 (count, page, connection counts): %+v", len(qs), qs)
	}
	countQ, pageQ, connQ := qs[0], qs[1], qs[2]

	if !strings.HasPrefix(countQ.query, "SELECT COUNT(*) FROM users") || countQ.rows != 1 {
		t.Errorf("count statement = %q rows=%d, want SELECT COUNT(*) returning 1 row", countQ.query, countQ.rows)
	}
	if !strings.HasPrefix(pageQ.query, "SELECT id, username") {
		t.Errorf("page statement = %q", pageQ.query)
	}
	if !strings.Contains(pageQ.query, "ORDER BY created_at DESC, id DESC") ||
		!strings.Contains(pageQ.query, "LIMIT ? OFFSET ?") {
		t.Errorf("page query must order and page in SQL: %q", pageQ.query)
	}
	if pageQ.rows != 5 {
		t.Errorf("page rows returned = %d, want 5", pageQ.rows)
	}
	if got := argValues(pageQ.args); got[len(got)-2] != "5" || got[len(got)-1] != "5" {
		t.Errorf("page LIMIT/OFFSET args = %v, want trailing 5, 5", got)
	}

	if len(connQ.args) != 5 {
		t.Errorf("connection count IN args = %d, want only 5 returned user IDs: %v", len(connQ.args), argValues(connQ.args))
	}
	if connQ.rows != 5 {
		t.Errorf("connection group rows = %d, want 5", connQ.rows)
	}
	if !strings.HasPrefix(connQ.query, "SELECT user_id, COUNT(*) FROM user_connections WHERE user_id IN (") ||
		!strings.Contains(connQ.query, "GROUP BY user_id") {
		t.Errorf("connection query = %q", connQ.query)
	}
	gotConnArgs := strings.Join(argValues(connQ.args), ",")
	for _, r := range rows {
		if !strings.Contains(gotConnArgs, r.ID) {
			t.Errorf("connection query args %q missing returned user %s", gotConnArgs, r.ID)
		}
	}

	forbidden := []string{"password_hash", "limits", "session_version", "monthly_rx", "monthly_tx", "traffic_total_rx", "traffic_total_tx", "client_params", "last_rx", "last_tx"}
	for _, q := range qs {
		for _, col := range forbidden {
			if regexp.MustCompile(`\b` + col + `\b`).MatchString(q.query) {
				t.Errorf("statement reads unneeded column %q: %q", col, q.query)
			}
		}
	}

	transferred := 0
	for _, q := range qs {
		transferred += q.rows
	}
	if transferred > 5+5+1 {
		t.Errorf("rows transferred to Go = %d, want <= 11 (one page + grouped counts + count)", transferred)
	}
}

func TestListUsersSearchQueryBudget(t *testing.T) {
	db, log := openCountingDB(t)
	ctx := context.Background()
	seedManyUsers(t, db, 30, 4)

	log.reset()
	rows, total, err := db.ListUsers(ctx, ListUsersQuery{Search: "USER-1", Role: " all ", Limit: 5})
	if err != nil {
		t.Fatalf("ListUsers search: %v", err)
	}
	if total != 10 || len(rows) != 5 {
		t.Fatalf("search total=%d rows=%d, want 10/5 (page-user-10..19)", total, len(rows))
	}
	qs := log.snapshot()
	if len(qs) != 3 {
		t.Fatalf("statements = %d, want 3", len(qs))
	}
	if qs[1].rows != 5 || qs[2].rows > 5 || len(qs[2].args) != len(rows) {
		t.Errorf("page rows=%d conn rows=%d conn args=%d, want page 5, conn rows <=5, args == returned rows", qs[1].rows, qs[2].rows, len(qs[2].args))
	}
}

func TestListUsersOutOfRangeSkipsPageAndConnectionQueries(t *testing.T) {
	db, log := openCountingDB(t)
	ctx := context.Background()
	seedManyUsers(t, db, 30, 4)

	log.reset()
	rows, total, err := db.ListUsers(ctx, ListUsersQuery{Limit: 10, Offset: 30})
	if err != nil {
		t.Fatalf("ListUsers out of range: %v", err)
	}
	if total != 30 || len(rows) != 0 {
		t.Fatalf("out of range total=%d rows=%d, want 30/0", total, len(rows))
	}
	qs := log.snapshot()
	if len(qs) != 1 || qs[0].rows != 1 {
		t.Fatalf("out of range statements = %d, want only the count query: %+v", len(qs), qs)
	}
}

func explainQueryPlan(t *testing.T, db *DB, query string, args ...any) string {
	t.Helper()
	rows, err := db.SQLDB().QueryContext(context.Background(), "EXPLAIN QUERY PLAN "+query, args...)
	if err != nil {
		t.Fatalf("EXPLAIN QUERY PLAN: %v", err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var id, parent, notused int
		var detail string
		if err := rows.Scan(&id, &parent, &notused, &detail); err != nil {
			t.Fatalf("scan plan: %v", err)
		}
		lines = append(lines, detail)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("plan rows: %v", err)
	}
	return strings.Join(lines, "\n")
}

func TestListUsersQueryPlansUseIndexes(t *testing.T) {
	db, _ := setupTestDB(t)

	pageArgs := append(listUsersFilterArgs("", ""), 12, 99)
	pagePlan := explainQueryPlan(t, db, listUsersPageQuery, pageArgs...)
	if !strings.Contains(pagePlan, "idx_users_created_at") {
		t.Errorf("page plan = %q, want idx_users_created_at", pagePlan)
	}
	if strings.Contains(pagePlan, "TEMP B-TREE") {
		t.Errorf("page plan = %q, want index-provided order without temp b-tree", pagePlan)
	}

	connQuery := userConnectionCountsQuery(3)
	connPlan := explainQueryPlan(t, db, connQuery, "a", "b", "c")
	if !strings.Contains(connPlan, "idx_user_connections_user_id") || !strings.Contains(connPlan, "SEARCH user_connections") {
		t.Errorf("connection count plan = %q, want index search on idx_user_connections_user_id", connPlan)
	}

	countPlan := explainQueryPlan(t, db, listUsersCountQuery, listUsersFilterArgs("abc", "user")...)
	t.Logf("count plan:\n%s", countPlan)
	t.Logf("page plan:\n%s", pagePlan)
	t.Logf("connection plan:\n%s", connPlan)
}

func TestListUsersCreatedAtIndexSurvivesUpgradeOpen(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()

	if _, err := db.ExecContext(ctx, "DROP INDEX idx_users_created_at"); err != nil {
		t.Fatalf("drop index: %v", err)
	}
	path := db.dbPath
	if err := db.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	reopened, err := Open(path, testSecretKey)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	var count int
	if err := reopened.SQLDB().QueryRowContext(ctx,
		"SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_users_created_at'").Scan(&count); err != nil {
		t.Fatalf("index lookup: %v", err)
	}
	if count != 1 {
		t.Fatalf("idx_users_created_at present = %d, want 1 after reopening an older database", count)
	}
}
