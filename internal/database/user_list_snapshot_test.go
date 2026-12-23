package database

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	sqlite "modernc.org/sqlite"
)

type expectedUserListSnapshot struct {
	total  int
	ids    []string
	counts map[string]int
}

func makeExpectedUserListSnapshot(total int, ids []string, countOf func(string) int) expectedUserListSnapshot {
	counts := make(map[string]int, len(ids))
	for _, id := range ids {
		counts[id] = countOf(id)
	}
	return expectedUserListSnapshot{total: total, ids: append([]string(nil), ids...), counts: counts}
}

func assertCoherentUserListSnapshot(t *testing.T, label string, rows []UserListRow, total int, old, new expectedUserListSnapshot) string {
	t.Helper()
	gotIDs := make([]string, len(rows))
	gotCounts := make(map[string]int, len(rows))
	for i, r := range rows {
		gotIDs[i] = r.ID
		gotCounts[r.ID] = r.ConnectionsCount
	}
	matches := func(want expectedUserListSnapshot) bool {
		if total != want.total || strings.Join(gotIDs, ",") != strings.Join(want.ids, ",") {
			return false
		}
		for id, count := range want.counts {
			if gotCounts[id] != count {
				return false
			}
		}
		return true
	}
	oldOK, newOK := matches(old), matches(new)
	if !oldOK && !newOK {
		t.Errorf("%s mixed or unexpected population: total=%d ids=%v counts=%v; want old(total=%d ids=%v counts=%v) or new(total=%d ids=%v counts=%v)",
			label, total, gotIDs, gotCounts, old.total, old.ids, old.counts, new.total, new.ids, new.counts)
		return "mixed"
	}
	if oldOK {
		return "old"
	}
	return "new"
}

// installUserListReadHook installs a SQLite authorizer on the pooled connection
// that ListUsers uses. The hook observes actual statements; it does not replace
// or reimplement the production SQL.
func installUserListReadHook(t *testing.T, db *DB, hook func(action sqlite.AuthorizerActionCode, table, column string) sqlite.AuthorizerReturnCode) {
	t.Helper()
	conn, err := db.SQLDB().Conn(context.Background())
	if err != nil {
		t.Fatalf("checkout connection for hook: %v", err)
	}
	rawErr := conn.Raw(func(raw any) error {
		reg, ok := raw.(sqlite.AuthorizerRegisterer)
		if !ok {
			return fmt.Errorf("real connection lacks SQLite authorizer")
		}
		return reg.RegisterAuthorizer(func(action sqlite.AuthorizerActionCode, table, column, _, _ string) sqlite.AuthorizerReturnCode {
			return hook(action, table, column)
		})
	})
	closeErr := conn.Close()
	if rawErr != nil {
		t.Fatalf("install read hook: %v", rawErr)
	}
	if closeErr != nil {
		t.Fatalf("release hooked connection: %v", closeErr)
	}
}

func snapshotIDs(prefix string) (oldIDs, newIDs []string) {
	for i := 12; i >= 1; i-- {
		oldIDs = append(oldIDs, fmt.Sprintf("%s-%02d", prefix, i))
	}
	for i := 13; i >= 2; i-- {
		newIDs = append(newIDs, fmt.Sprintf("%s-%02d", prefix, i))
	}
	return oldIDs, newIDs
}

// A normal writer on a second WAL handle commits between the filtered count and
// the page read. Both total and rows must still describe one snapshot.
func TestListUsersSnapshotSeparateHandleCommitBetweenCountAndPage(t *testing.T) {
	db, secret := setupTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	writer, err := Open(db.dbPath, secret)
	if err != nil {
		t.Fatalf("open writer handle: %v", err)
	}
	t.Cleanup(func() { _ = writer.Close() })

	base := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	for i := 1; i <= 12; i++ {
		id := fmt.Sprintf("snap-%02d", i)
		createListUser(t, db, &models.User{ID: id, Username: id, Role: models.RoleUser, CreatedAt: base.Add(time.Duration(i) * time.Minute)})
		createListConn(t, db, "c-"+id, id, 1, "awg", "conn")
	}

	var committed bool
	var writeErr error
	installUserListReadHook(t, db, func(action sqlite.AuthorizerActionCode, table, column string) sqlite.AuthorizerReturnCode {
		// description is projected only by the page statement, so this hook
		// fires after the filtered count has already run.
		if !committed && writeErr == nil && action == sqlite.AuthRead && table == "users" && column == "description" {
			_, writeErr = writer.CreateUser(ctx, &models.User{
				ID: "snap-13", Username: "snap-13", Role: models.RoleUser, Enabled: true,
				CreatedAt: base.Add(13 * time.Minute),
			})
			committed = writeErr == nil
		}
		return sqlite.AuthorizerOK
	})

	q := ListUsersQuery{Search: "snap-", Role: "user", Limit: 12}
	rows, total, err := db.ListUsers(ctx, q)
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if writeErr != nil || !committed {
		t.Fatalf("writer commit in hook: committed=%v err=%v", committed, writeErr)
	}

	oldIDs, newIDs := snapshotIDs("snap")
	oldSnap := makeExpectedUserListSnapshot(12, oldIDs, func(string) int { return 1 })
	newSnap := makeExpectedUserListSnapshot(13, newIDs, func(id string) int {
		if id == "snap-13" {
			return 0
		}
		return 1
	})
	state := assertCoherentUserListSnapshot(t, "separate-handle commit", rows, total, oldSnap, newSnap)
	t.Logf("separate-handle commit observed %s snapshot (total=%d)", state, total)

	follow, followTotal, err := db.ListUsers(ctx, q)
	if err != nil {
		t.Fatalf("follow-up ListUsers: %v", err)
	}
	if followTotal != 13 || len(follow) != 12 || follow[0].ID != "snap-13" || follow[11].ID != "snap-02" {
		t.Fatalf("follow-up = total %d ids %v, want 13 and snap-13..snap-02", followTotal, func() []string {
			ids := make([]string, len(follow))
			for i, r := range follow {
				ids[i] = r.ID
			}
			return ids
		}())
	}
	last, lastTotal, err := db.ListUsers(ctx, ListUsersQuery{Search: "snap-", Role: "user", Limit: 12, Offset: 12})
	if err != nil || lastTotal != 13 || len(last) != 1 || last[0].ID != "snap-01" || last[0].ConnectionsCount != 1 {
		t.Fatalf("post-commit last page = total %d rows %+v err %v, want snap-01 with 1 connection", lastTotal, last, err)
	}
}

// A writer queued on the production single-connection pool must wait until the
// bounded read snapshot releases, then commit. The response stays one coherent
// population and the queued writer completes without deadlock.
func TestListUsersSnapshotSamePoolQueuedWriter(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	base := time.Date(2026, 8, 2, 0, 0, 0, 0, time.UTC)
	for i := 1; i <= 12; i++ {
		id := fmt.Sprintf("queued-%02d", i)
		createListUser(t, db, &models.User{ID: id, Username: id, Role: models.RoleUser, CreatedAt: base.Add(time.Duration(i) * time.Minute)})
		createListConn(t, db, "cq-"+id, id, 1, "awg", "conn")
	}

	writerDone := make(chan error, 1)
	var started, queued bool
	installUserListReadHook(t, db, func(action sqlite.AuthorizerActionCode, table, column string) sqlite.AuthorizerReturnCode {
		if started || action != sqlite.AuthRead || table != "users" || column != "email" {
			return sqlite.AuthorizerOK
		}
		started = true
		prior := db.SQLDB().Stats().WaitCount
		go func() {
			_, err := db.CreateUser(ctx, &models.User{
				ID: "queued-13", Username: "queued-13", Role: models.RoleUser, Enabled: true,
				CreatedAt: base.Add(13 * time.Minute),
			})
			writerDone <- err
		}()
		ticker := time.NewTicker(time.Millisecond)
		defer ticker.Stop()
		for db.SQLDB().Stats().WaitCount == prior {
			select {
			case <-ctx.Done():
				return sqlite.AuthorizerOK
			case <-ticker.C:
			}
		}
		queued = true
		return sqlite.AuthorizerOK
	})

	q := ListUsersQuery{Search: "queued-", Role: "user", Limit: 12}
	rows, total, err := db.ListUsers(ctx, q)
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	if !started || !queued {
		t.Fatalf("same-pool writer probe setup failed: started=%v queued=%v", started, queued)
	}
	select {
	case writeErr := <-writerDone:
		if writeErr != nil {
			t.Fatalf("queued CreateUser failed: %v", writeErr)
		}
	case <-ctx.Done():
		t.Fatalf("queued CreateUser did not complete after ListUsers returned: %v", ctx.Err())
	}

	oldIDs, newIDs := snapshotIDs("queued")
	oldSnap := makeExpectedUserListSnapshot(12, oldIDs, func(string) int { return 1 })
	newSnap := makeExpectedUserListSnapshot(13, newIDs, func(id string) int {
		if id == "queued-13" {
			return 0
		}
		return 1
	})
	state := assertCoherentUserListSnapshot(t, "same-pool queued writer", rows, total, oldSnap, newSnap)
	t.Logf("same-pool queued writer observed %s snapshot (total=%d)", state, total)

	follow, followTotal, err := db.ListUsers(ctx, q)
	if err != nil {
		t.Fatalf("follow-up ListUsers: %v", err)
	}
	if followTotal != 13 || len(follow) != 12 || follow[0].ID != "queued-13" || follow[11].ID != "queued-02" {
		t.Fatalf("follow-up = total %d, want 13 with queued-13 first", followTotal)
	}
	last, lastTotal, err := db.ListUsers(ctx, ListUsersQuery{Search: "queued-", Role: "user", Limit: 12, Offset: 12})
	if err != nil || lastTotal != 13 || len(last) != 1 || last[0].ID != "queued-01" || last[0].ConnectionsCount != 1 {
		t.Fatalf("last page = total %d rows %+v err %v, want queued-01 with 1 connection", lastTotal, last, err)
	}
}

// A writer commits from a second handle at each of the three read phases. The
// total, page and connection counts must all agree on one snapshot.
func TestListUsersSnapshotWriterAcrossReadPhases(t *testing.T) {
	phases := []struct {
		name  string
		match func(action sqlite.AuthorizerActionCode, table, column string) bool
	}{
		{
			name: "count",
			match: func(action sqlite.AuthorizerActionCode, table, column string) bool {
				return action == sqlite.AuthRead && table == "users" && column == "email"
			},
		},
		{
			name: "page",
			match: func(action sqlite.AuthorizerActionCode, table, column string) bool {
				return action == sqlite.AuthRead && table == "users" && column == "description"
			},
		},
		{
			name: "connection counts",
			match: func(action sqlite.AuthorizerActionCode, table, column string) bool {
				return action == sqlite.AuthRead && table == "user_connections" && column == "user_id"
			},
		},
	}

	for _, phase := range phases {
		t.Run(phase.name, func(t *testing.T) {
			db, secret := setupTestDB(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			writer, err := Open(db.dbPath, secret)
			if err != nil {
				t.Fatalf("open writer handle: %v", err)
			}
			t.Cleanup(func() { _ = writer.Close() })

			base := time.Date(2026, 8, 3, 0, 0, 0, 0, time.UTC)
			for i := 1; i <= 12; i++ {
				id := fmt.Sprintf("phase-%02d", i)
				createListUser(t, db, &models.User{ID: id, Username: id, Role: models.RoleUser, CreatedAt: base.Add(time.Duration(i) * time.Minute)})
				createListConn(t, db, "c-"+id, id, 1, "awg", "conn")
			}

			var triggered bool
			var writeErr error
			installUserListReadHook(t, db, func(action sqlite.AuthorizerActionCode, table, column string) sqlite.AuthorizerReturnCode {
				if triggered || !phase.match(action, table, column) {
					return sqlite.AuthorizerOK
				}
				triggered = true
				if _, err := writer.CreateUser(ctx, &models.User{
					ID: "phase-13", Username: "phase-13", Role: models.RoleUser, Enabled: true,
					CreatedAt: base.Add(13 * time.Minute),
				}); err != nil {
					writeErr = err
					return sqlite.AuthorizerOK
				}
				if _, err := writer.CreateConnection(ctx, &models.UserConnection{
					ID: "c-phase-extra", UserID: "phase-01", ServerID: 1, Protocol: "awg",
					ClientID: "client-extra", Name: "extra",
				}); err != nil {
					writeErr = err
				}
				return sqlite.AuthorizerOK
			})

			q := ListUsersQuery{Search: "phase-", Role: "user", Limit: 12}
			rows, total, err := db.ListUsers(ctx, q)
			if err != nil {
				t.Fatalf("ListUsers: %v", err)
			}
			if !triggered || writeErr != nil {
				t.Fatalf("phase hook: triggered=%v err=%v", triggered, writeErr)
			}

			oldIDs, newIDs := snapshotIDs("phase")
			oldSnap := makeExpectedUserListSnapshot(12, oldIDs, func(string) int { return 1 })
			newSnap := makeExpectedUserListSnapshot(13, newIDs, func(id string) int {
				if id == "phase-13" {
					return 0
				}
				return 1
			})
			state := assertCoherentUserListSnapshot(t, "phase "+phase.name, rows, total, oldSnap, newSnap)
			t.Logf("phase %s observed %s snapshot (total=%d)", phase.name, state, total)

			follow, followTotal, err := db.ListUsers(ctx, ListUsersQuery{Search: "phase-", Role: "user", Limit: 12, Offset: 12})
			if err != nil {
				t.Fatalf("follow-up ListUsers: %v", err)
			}
			if followTotal != 13 || len(follow) != 1 || follow[0].ID != "phase-01" || follow[0].ConnectionsCount != 2 {
				t.Fatalf("follow-up = total %d rows %+v, want 13 and phase-01 with 2 connections", followTotal, follow)
			}
		})
	}
}
