package handlers

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	sqlite "modernc.org/sqlite"
)

// authorizerRecorder captures columns read and SELECT statement count from the
// physical SQLite connection the handler runs on.
type authorizerRecorder struct {
	mu      sync.Mutex
	reads   map[string]map[string]bool
	selects int
}

func (a *authorizerRecorder) fn(action sqlite.AuthorizerActionCode, arg1, arg2, databaseName, triggerOrView string) sqlite.AuthorizerReturnCode {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch action {
	case sqlite.AuthSelect:
		a.selects++
	case sqlite.AuthRead:
		if a.reads[arg1] == nil {
			a.reads[arg1] = make(map[string]bool)
		}
		a.reads[arg1][arg2] = true
	}
	return sqlite.AuthorizerOK
}

func TestListUsersHTTPQueryBudgetDoesNotReadUnneededColumns(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()
	// Seed enough rows that an all-user/all-connection read would be visible in
	// the columns the handler's statements touch.
	for i := 0; i < 20; i++ {
		u := &models.User{
			ID: fmt.Sprintf("auth-u-%02d", i), Username: fmt.Sprintf("auth-u-%02d", i),
			PasswordHash: "hash", Role: models.RoleUser, Enabled: true,
			CreatedAt: time.Now().Add(time.Duration(i) * time.Second).UTC(),
			Limits:    map[string]any{"max": 1},
		}
		if _, err := db.CreateUser(ctx, u); err != nil {
			t.Fatalf("create user: %v", err)
		}
		if _, err := db.CreateConnection(ctx, &models.UserConnection{
			ID: fmt.Sprintf("auth-c-%02d", i), UserID: u.ID, ServerID: 1, Protocol: "awg", ClientID: fmt.Sprintf("auth-client-%02d", i), Name: "c",
		}); err != nil {
			t.Fatalf("create connection: %v", err)
		}
	}

	rec := &authorizerRecorder{reads: map[string]map[string]bool{}}
	conn, err := db.SQLDB().Conn(ctx)
	if err != nil {
		t.Fatalf("conn: %v", err)
	}
	if err := conn.Raw(func(driverConn any) error {
		reg, ok := driverConn.(sqlite.AuthorizerRegisterer)
		if !ok {
			return fmt.Errorf("driver connection does not support authorizer")
		}
		return reg.RegisterAuthorizer(rec.fn)
	}); err != nil {
		_ = conn.Close()
		t.Fatalf("register authorizer: %v", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatalf("close conn: %v", err)
	}

	resp := decodeUsersList(t, serveUsersList(h, "?page=2&size=5", userListSession(models.RoleAdmin, "h-admin")))
	if resp.Total != 20 || len(resp.Users) != 5 {
		t.Fatalf("query budget response = total:%d users:%d", resp.Total, len(resp.Users))
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	// SQLite may re-prepare a statement, so this asserts at least the three
	// distinct statements rather than an exact prepare count; the database-level
	// counting test pins the exact three statements and their bound arguments.
	if rec.selects < 3 {
		t.Errorf("handler prepared %d SELECT statements, want at least 3 (count, page, connection counts)", rec.selects)
	}
	for _, col := range []string{"password_hash", "limits", "session_version", "monthly_rx", "monthly_tx", "traffic_total_rx", "traffic_total_tx"} {
		if rec.reads["users"][col] {
			t.Errorf("users statement read unneeded column %q: %v", col, sortedColumns(rec.reads["users"]))
		}
	}
	for _, col := range []string{"client_params", "last_rx", "last_tx", "traffic_delta_rx", "traffic_delta_tx", "traffic_total_rx", "traffic_total_tx"} {
		if rec.reads["user_connections"][col] {
			t.Errorf("user_connections statement read unneeded column %q: %v", col, sortedColumns(rec.reads["user_connections"]))
		}
	}
	if len(rec.reads["user_connections"]) != 1 || !rec.reads["user_connections"]["user_id"] {
		t.Errorf("user_connections reads = %v, want only user_id", sortedColumns(rec.reads["user_connections"]))
	}
	for _, col := range []string{"id", "username", "email", "telegramId", "role", "enabled", "created_at", "share_token", "share_password_hash"} {
		if !rec.reads["users"][col] {
			t.Errorf("users statement did not read needed column %q", col)
		}
	}
}

func sortedColumns(cols map[string]bool) []string {
	out := make([]string, 0, len(cols))
	for c := range cols {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}
