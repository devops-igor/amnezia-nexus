package database

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func strPtr(s string) *string { return &s }

func createListUser(t *testing.T, db *DB, u *models.User) {
	t.Helper()
	if u.Role == "" {
		u.Role = models.RoleUser
	}
	u.Enabled = true
	if _, err := db.CreateUser(context.Background(), u); err != nil {
		t.Fatalf("create user %s: %v", u.ID, err)
	}
}

func createListConn(t *testing.T, db *DB, id, userID string, serverID int64, protocol, name string) {
	t.Helper()
	conn := &models.UserConnection{
		ID:       id,
		UserID:   userID,
		ServerID: serverID,
		Protocol: protocol,
		ClientID: "client-" + id,
		Name:     name,
	}
	if _, err := db.CreateConnection(context.Background(), conn); err != nil {
		t.Fatalf("create connection %s: %v", id, err)
	}
}

type userListFixture struct {
	admins   []string
	ordered  []string // expected created_at DESC order
	connsFor map[string]int
}

func seedUserListFixture(t *testing.T, db *DB) userListFixture {
	t.Helper()
	base := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	at := func(mins int) time.Time { return base.Add(time.Duration(mins) * time.Minute) }

	createListUser(t, db, &models.User{
		ID: "ul-admin", Username: "ul-admin", Email: strPtr("Admin@Example.com"),
		Role: models.RoleAdmin, CreatedAt: at(10), ShareEnabled: true,
		ShareToken: strPtr("admin-share-token"), SharePasswordHash: strPtr("admin-share-hash"),
		Description: strPtr("panel administrator"), TrafficLimit: 600, TrafficUsed: 12, TrafficTotal: 20,
		TrafficResetStrategy: models.ResetStrategyMonthly, AWGMimicry: models.AWGMimicryTLS,
	})
	createListUser(t, db, &models.User{
		ID: "ul-support", Username: "ul-support", TelegramID: strPtr("TG-777"),
		Role: models.RoleSupport, CreatedAt: at(9), ShareEnabled: true,
		ShareToken: strPtr("support-share-token"),
	})
	createListUser(t, db, &models.User{
		ID: "ul-unicode", Username: "ul-istanbul", Email: strPtr("İSTANBUL@Example.COM"),
		Role: models.RoleUser, Enabled: false, CreatedAt: at(8),
	})
	createListUser(t, db, &models.User{
		ID: "ul-strasse", Username: "ul-sharp", Email: strPtr("Straße@Example.COM"),
		Role: models.RoleUser, CreatedAt: at(7), ShareEnabled: true,
		ShareToken: strPtr("strasse-share-token"), SharePasswordHash: strPtr(""),
		ShareProtectionPending: true, ExpirationDate: func() *time.Time { t := at(7).Add(48 * time.Hour); return &t }(),
	})
	createListUser(t, db, &models.User{
		ID: "ul-percent", Username: "100%real", Email: strPtr("pct_under@example.com"),
		TelegramID: strPtr(`back\slash`), Role: models.RoleUser, CreatedAt: at(6),
	})
	createListUser(t, db, &models.User{
		ID: "ul-plain", Username: "100xreal", Role: models.RoleUser, CreatedAt: at(5),
	})
	createListUser(t, db, &models.User{
		ID: "ul-quote", Username: `quote'user`, Email: strPtr(`quote"user@example.com`),
		Role: models.RoleUser, CreatedAt: at(4), LastResetAt: strPtr(at(4).Format(time.RFC3339)),
	})
	createListUser(t, db, &models.User{
		ID: "ul-delconn", Username: "ul-delconn", Role: models.RoleUser, CreatedAt: at(3),
	})
	createListUser(t, db, &models.User{
		ID: "ul-noemail", Username: "ul-noemail", Role: models.RoleUser, CreatedAt: at(2),
	})

	// A legacy row written before the application normalized role/username.
	if _, err := db.SQLDB().ExecContext(context.Background(),
		`INSERT INTO users (id, username, email, password_hash, role, enabled, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		"ul-legacy", "LEGACYCASE", "", "", "", 0, formatTime(at(1))); err != nil {
		t.Fatalf("insert legacy user: %v", err)
	}
	// Legacy write had email as an empty string, not NULL.
	if _, err := db.SQLDB().ExecContext(context.Background(),
		`UPDATE users SET email = '' WHERE id = ?`, "ul-legacy"); err != nil {
		t.Fatalf("set legacy email: %v", err)
	}

	// Connections: admin 2, unicode 3 (one marked disabled in client_params),
	// strasse 1, delconn 2 minus one deleted, plain 4.
	createListConn(t, db, "ul-c1", "ul-admin", 1, "awg", "admin-1")
	createListConn(t, db, "ul-c2", "ul-admin", 2, "awg", "admin-2")
	createListConn(t, db, "ul-c3", "ul-unicode", 1, "awg", "uni-1")
	createListConn(t, db, "ul-c4", "ul-unicode", 1, "awg", "uni-2")
	createListConn(t, db, "ul-c5", "ul-unicode", 0, "awg", "uni-3")
	createListConn(t, db, "ul-c6", "ul-strasse", 1, "awg", "str-1")
	createListConn(t, db, "ul-c7", "ul-delconn", 1, "awg", "del-1")
	createListConn(t, db, "ul-c8", "ul-delconn", 1, "awg", "del-2")
	createListConn(t, db, "ul-c9", "ul-plain", 1, "awg", "plain-1")
	createListConn(t, db, "ul-c10", "ul-plain", 1, "awg", "plain-2")
	createListConn(t, db, "ul-c11", "ul-plain", 1, "awg", "plain-3")
	createListConn(t, db, "ul-c12", "ul-plain", 1, "awg", "plain-4")
	if _, err := db.DeleteConnection(context.Background(), "ul-c8"); err != nil {
		t.Fatalf("delete connection: %v", err)
	}
	if _, err := db.UpdateConnection(context.Background(), "ul-c3", map[string]any{
		"client_params": map[string]any{"disabled": true},
	}); err != nil {
		t.Fatalf("mark connection disabled: %v", err)
	}

	return userListFixture{
		admins:  []string{"ul-admin", "ul-support"},
		ordered: []string{"ul-admin", "ul-support", "ul-unicode", "ul-strasse", "ul-percent", "ul-plain", "ul-quote", "ul-delconn", "ul-noemail", "ul-legacy"},
		connsFor: map[string]int{
			"ul-admin":   2,
			"ul-unicode": 3,
			"ul-strasse": 1,
			"ul-delconn": 1,
			"ul-plain":   4,
		},
	}
}

func TestListUsersFirstDeepAndOutOfRangePages(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	fixture := seedUserListFixture(t, db)

	cases := []struct {
		name      string
		limit     int
		offset    int
		wantIDs   []string
		wantTotal int
	}{
		{"first page", 3, 0, fixture.ordered[:3], 10},
		{"second page", 3, 3, fixture.ordered[3:6], 10},
		{"deep page", 2, 8, fixture.ordered[8:], 10},
		{"past last row", 3, 10, nil, 10},
		{"far past last row", 12, 1000, nil, 10},
		{"zero limit", 0, 0, nil, 10},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rows, total, err := db.ListUsers(ctx, ListUsersQuery{Limit: tc.limit, Offset: tc.offset})
			if err != nil {
				t.Fatalf("ListUsers: %v", err)
			}
			if total != tc.wantTotal {
				t.Errorf("total = %d, want %d", total, tc.wantTotal)
			}
			got := make([]string, len(rows))
			for i, r := range rows {
				got[i] = r.ID
				want := fixture.connsFor[r.ID]
				if r.ConnectionsCount != want {
					t.Errorf("%s connections = %d, want %d", r.ID, r.ConnectionsCount, want)
				}
			}
			if strings.Join(got, ",") != strings.Join(tc.wantIDs, ",") {
				t.Errorf("ids = %v, want %v", got, tc.wantIDs)
			}
			if rows == nil {
				t.Error("rows must be a non-nil empty slice for JSON shape")
			}
		})
	}
}

func TestListUsersDeterministicTieOrder(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	ts := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	for _, id := range []string{"tie-a", "tie-b", "tie-c"} {
		createListUser(t, db, &models.User{ID: id, Username: id, CreatedAt: ts})
	}
	rows, total, err := db.ListUsers(ctx, ListUsersQuery{Limit: 2, Offset: 0})
	if err != nil || total != 3 {
		t.Fatalf("ListUsers = total %d, err %v", total, err)
	}
	if len(rows) != 2 || rows[0].ID != "tie-c" || rows[1].ID != "tie-b" {
		t.Fatalf("page 1 tie order = %v", []string{rows[0].ID, rows[1].ID})
	}
	rows, _, err = db.ListUsers(ctx, ListUsersQuery{Limit: 2, Offset: 2})
	if err != nil {
		t.Fatalf("ListUsers page 2: %v", err)
	}
	if len(rows) != 1 || rows[0].ID != "tie-a" {
		t.Fatalf("page 2 tie order = %v", rows)
	}
}

func TestListUsersConnectionsGroupedOnlyForReturnedUsers(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	fixture := seedUserListFixture(t, db)

	// An orphan connection row (no users row) must not error or be attached.
	if _, err := db.SQLDB().ExecContext(ctx, "PRAGMA foreign_keys=OFF"); err != nil {
		t.Fatalf("disable foreign keys: %v", err)
	}
	if _, err := db.SQLDB().ExecContext(ctx,
		`INSERT INTO user_connections (id, user_id, server_id, protocol, client_id, name) VALUES (?, ?, ?, ?, ?, ?)`,
		"ul-orphan", "ul-ghost", 1, "awg", "ghost-client", "ghost"); err != nil {
		t.Fatalf("insert orphan connection: %v", err)
	}
	if _, err := db.SQLDB().ExecContext(ctx, "PRAGMA foreign_keys=ON"); err != nil {
		t.Fatalf("enable foreign keys: %v", err)
	}

	rows, total, err := db.ListUsers(ctx, ListUsersQuery{Limit: 100})
	if err != nil || total != 10 || len(rows) != 10 {
		t.Fatalf("ListUsers = %d rows, total %d, err %v", len(rows), total, err)
	}
	seen := map[string]int{}
	for _, r := range rows {
		seen[r.ID] = r.ConnectionsCount
	}
	for id, want := range fixture.connsFor {
		if seen[id] != want {
			t.Errorf("%s connections = %d, want %d", id, seen[id], want)
		}
	}
	for _, id := range fixture.ordered {
		if _, ok := fixture.connsFor[id]; !ok && seen[id] != 0 {
			t.Errorf("%s has zero connections but row reports %d", id, seen[id])
		}
	}
	if _, ok := seen["ul-ghost"]; ok {
		t.Error("orphan connection must not create a user row")
	}
}

func TestListUsersRowFieldsPreserveNormalization(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	seedUserListFixture(t, db)

	rows, _, err := db.ListUsers(ctx, ListUsersQuery{Search: "legacycase", Limit: 10})
	if err != nil || len(rows) != 1 {
		t.Fatalf("legacy lookup = %d rows, err %v", len(rows), err)
	}
	legacy := rows[0]
	if legacy.Role != models.RoleUser {
		t.Errorf("legacy empty role normalized to %q, want user", legacy.Role)
	}
	if legacy.TrafficResetStrategy != models.ResetStrategyNever {
		t.Errorf("legacy strategy = %q, want never", legacy.TrafficResetStrategy)
	}
	if legacy.AWGMimicry != models.AWGMimicryAuto {
		t.Errorf("legacy mimicry = %q, want auto", legacy.AWGMimicry)
	}
	if legacy.Email == nil || *legacy.Email != "" {
		t.Errorf("legacy empty email = %v, want pointer to empty string", legacy.Email)
	}
	if legacy.HasSharePassword {
		t.Error("legacy empty share_password_hash must not report a password")
	}

	rows, _, err = db.ListUsers(ctx, ListUsersQuery{Search: "ul-sharp", Limit: 10})
	if err != nil || len(rows) != 1 {
		t.Fatalf("strasse lookup = %d rows, err %v", len(rows), err)
	}
	strasse := rows[0]
	if strasse.HasSharePassword {
		t.Error("empty share_password_hash must not report a password")
	}
	if strasse.ExpirationDate == nil || strasse.ExpiresAt == nil || !strasse.ExpirationDate.Equal(*strasse.ExpiresAt) {
		t.Errorf("expiration fallback = %v / %v, want equal non-nil", strasse.ExpirationDate, strasse.ExpiresAt)
	}
	if strasse.ShareToken == nil || *strasse.ShareToken != "strasse-share-token" {
		t.Errorf("share token = %v", strasse.ShareToken)
	}
}

func TestListUsersDifferentialAgainstLegacyFiltering(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	seedUserListFixture(t, db)

	allUsers, err := db.GetAllUsers(ctx)
	if err != nil {
		t.Fatalf("GetAllUsers: %v", err)
	}
	allConns, err := db.GetAllConnections(ctx)
	if err != nil {
		t.Fatalf("GetAllConnections: %v", err)
	}

	searches := []string{
		"", " ", "admin", "ADMIN", "support", "user", "istanbul", "İSTANBUL", "ıstanbul",
		"straße", "STRAẞE", "strasse", "%", "_", "\\", "100%", "100_", "100x",
		"quote'", `quote"`, "tg-777", "TG-777", "no-such", "ul-", "real", "LEGACYCASE", "example.com",
	}
	roles := []string{"", "all", "ALL", "admin", "ADMIN", "support", " user ", "user", "no-such-role"}
	type page struct{ limit, offset int }
	pages := []page{{100, 0}, {3, 0}, {3, 3}, {2, 8}, {3, 100}}

	counts := map[string]int{}
	for _, c := range allConns {
		counts[c.UserID]++
	}

	check := func(search, role string, pg page) {
		t.Helper()
		want := legacyListUsers(allUsers, search, role, pg.limit, pg.offset)
		got, total, err := db.ListUsers(ctx, ListUsersQuery{Search: search, Role: role, Limit: pg.limit, Offset: pg.offset})
		if err != nil {
			t.Fatalf("ListUsers(%q,%q,%+v): %v", search, role, pg, err)
		}
		if total != len(want) {
			t.Errorf("search=%q role=%q page=%+v total = %d, want %d", search, role, pg, total, len(want))
		}
		start := min(pg.offset, len(want))
		end := min(start+pg.limit, len(want))
		expectedIDs := make([]string, 0, end-start)
		for _, u := range want[start:end] {
			expectedIDs = append(expectedIDs, u.ID)
		}
		gotIDs := make([]string, len(got))
		for i, r := range got {
			gotIDs[i] = r.ID
			if r.ConnectionsCount != counts[r.ID] {
				t.Errorf("search=%q role=%q %s connections = %d, want %d", search, role, r.ID, r.ConnectionsCount, counts[r.ID])
			}
		}
		if strings.Join(gotIDs, ",") != strings.Join(expectedIDs, ",") {
			t.Errorf("search=%q role=%q page=%+v ids = %v, want %v", search, role, pg, gotIDs, expectedIDs)
		}
	}

	for _, search := range searches {
		for _, role := range roles {
			check(search, role, page{100, 0})
		}
	}
	for _, pg := range pages[1:] {
		for _, search := range []string{"", "user", "İSTANBUL", "100%"} {
			check(search, "all", pg)
		}
	}
}

func TestListUsersSearchMatchesLiteralWildcardsAndUnicode(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	seedUserListFixture(t, db)

	cases := []struct {
		search string
		want   []string
	}{
		{"100%", []string{"ul-percent"}},
		{"%", []string{"ul-percent"}},
		{"pct_under", []string{"ul-percent"}},
		{"_", []string{"ul-percent"}},
		{"\\", []string{"ul-percent"}},
		{`quote'`, []string{"ul-quote"}},
		{`quote"`, []string{"ul-quote"}},
		{"istanbul", []string{"ul-unicode"}},
		{"İSTANBUL", []string{"ul-unicode"}},
		{"ıstanbul", nil},
		{"straße", []string{"ul-strasse"}},
		{"STRAẞE", []string{"ul-strasse"}},
		{"strasse", nil},
		{"legacycase", []string{"ul-legacy"}},
		{" ", []string{}}, // whitespace trims to empty query: role filter below selects all
	}
	for _, tc := range cases {
		rows, _, err := db.ListUsers(ctx, ListUsersQuery{Search: tc.search, Role: "user", Limit: 100})
		if err != nil {
			t.Fatalf("search %q: %v", tc.search, err)
		}
		got := make([]string, len(rows))
		for i, r := range rows {
			got[i] = r.ID
		}
		if tc.search == " " {
			if len(got) == 0 {
				t.Errorf("whitespace search should behave as empty search and match role=user rows")
			}
			continue
		}
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("search %q = %v, want %v", tc.search, got, tc.want)
		}
	}
}

func legacyListUsers(allUsers []models.User, search, role string, limit, offset int) []models.User {
	search = strings.ToLower(strings.TrimSpace(search))
	role = strings.ToLower(strings.TrimSpace(role))
	filtered := make([]models.User, 0)
	for _, u := range allUsers {
		if role != "" && role != "all" && strings.ToLower(string(u.Role)) != role {
			continue
		}
		if search != "" &&
			!strings.Contains(strings.ToLower(u.Username), search) &&
			!(u.Email != nil && strings.Contains(strings.ToLower(*u.Email), search)) &&
			!(u.TelegramID != nil && strings.Contains(strings.ToLower(*u.TelegramID), search)) &&
			!strings.Contains(strings.ToLower(string(u.Role)), search) {
			continue
		}
		filtered = append(filtered, u)
	}
	return filtered
}
