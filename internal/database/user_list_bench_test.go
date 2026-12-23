package database

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

var benchListSink int

func seedBenchUserListDB(b *testing.B, users, connsPerUser int) *DB {
	b.Helper()
	path := filepath.Join(b.TempDir(), "user_list_bench.db")
	db, err := Open(path, testSecretKey)
	if err != nil {
		b.Fatalf("Open benchmark db: %v", err)
	}
	b.Cleanup(func() { _ = db.Close() })

	tx, err := db.SQLDB().Begin()
	if err != nil {
		b.Fatalf("begin seed tx: %v", err)
	}
	userStmt, err := tx.Prepare(`INSERT INTO users (id, username, email, password_hash, role, enabled, created_at, share_token)
		VALUES (?, ?, ?, ?, 'user', 1, ?, ?)`)
	if err != nil {
		b.Fatalf("prepare user insert: %v", err)
	}
	connStmt, err := tx.Prepare(`INSERT INTO user_connections (id, user_id, server_id, protocol, client_id, name, client_params)
		VALUES (?, ?, ?, 'awg', ?, ?, '{}')`)
	if err != nil {
		b.Fatalf("prepare connection insert: %v", err)
	}
	ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 1; i <= users; i++ {
		id := fmt.Sprintf("page-user-%05d", i)
		if _, err := userStmt.Exec(id, id, id+"@example.com", "hash-"+id, ts.Add(time.Duration(i)*time.Second).Format(time.RFC3339), "token-"+id); err != nil {
			b.Fatalf("seed user %d: %v", i, err)
		}
		for j := 0; j < connsPerUser; j++ {
			idc := fmt.Sprintf("bench-conn-%05d-%d", i, j)
			if _, err := connStmt.Exec(idc, id, int64(j%3), "client-"+idc, "bench"); err != nil {
				b.Fatalf("seed connection %d/%d: %v", i, j, err)
			}
		}
	}
	if err := userStmt.Close(); err != nil {
		b.Fatalf("close user stmt: %v", err)
	}
	if err := connStmt.Close(); err != nil {
		b.Fatalf("close connection stmt: %v", err)
	}
	if err := tx.Commit(); err != nil {
		b.Fatalf("commit seed: %v", err)
	}
	return db
}

// legacyBenchListUsers runs the pre-pagination handler's database and filtering
// work: load every user row, load every connection row, count connections per
// user, filter in memory, then slice the requested page.
func legacyBenchListUsers(db *DB, search, role string, limit, offset int) (int, error) {
	ctx := context.Background()
	allUsers, err := db.GetAllUsers(ctx)
	if err != nil {
		return 0, err
	}
	allConns, _ := db.GetAllConnections(ctx)
	counts := make(map[string]int, len(allConns))
	for _, c := range allConns {
		counts[c.UserID]++
	}
	filtered := make([]models.User, 0, len(allUsers))
	for _, u := range allUsers {
		if role != "" && role != "all" {
			if string(u.Role) != role {
				continue
			}
		}
		if search != "" {
			found := false
			for _, field := range []string{u.Username, optString(u.Email), optString(u.TelegramID), string(u.Role)} {
				if strings.Contains(strings.ToLower(field), strings.ToLower(search)) {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		filtered = append(filtered, u)
	}
	total := len(filtered)
	start := min(offset, total)
	end := min(start+limit, total)
	rows := filtered[start:end]
	sum := total
	for _, u := range rows {
		sum += counts[u.ID]
	}
	return sum, nil
}

func optString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func BenchmarkListUsersPage12(b *testing.B) {
	for _, tc := range []struct {
		name  string
		users int
	}{
		{"200_users", 200},
		{"1k_users", 1000},
		{"5k_users", 5000},
		{"20k_users", 20000},
	} {
		b.Run(tc.name, func(b *testing.B) {
			db := seedBenchUserListDB(b, tc.users, 3)
			ctx := context.Background()

			b.Run("sql_page12", func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					rows, total, err := db.ListUsers(ctx, ListUsersQuery{Limit: 12, Offset: 132})
					if err != nil {
						b.Fatalf("ListUsers: %v", err)
					}
					benchListSink = total + len(rows)
				}
			})

			b.Run("legacy_all_users_and_conns", func(b *testing.B) {
				b.ReportAllocs()
				for i := 0; i < b.N; i++ {
					sum, err := legacyBenchListUsers(db, "", "all", 12, 132)
					if err != nil {
						b.Fatalf("legacy path: %v", err)
					}
					benchListSink = sum
				}
			})

			if tc.users == 20000 {
				b.Run("sql_search_page12", func(b *testing.B) {
					b.ReportAllocs()
					for i := 0; i < b.N; i++ {
						rows, total, err := db.ListUsers(ctx, ListUsersQuery{Search: "page-user-12", Role: "all", Limit: 12})
						if err != nil {
							b.Fatalf("ListUsers search: %v", err)
						}
						benchListSink = total + len(rows)
					}
				})
				b.Run("legacy_search_page12", func(b *testing.B) {
					b.ReportAllocs()
					for i := 0; i < b.N; i++ {
						sum, err := legacyBenchListUsers(db, "page-user-12", "all", 12, 0)
						if err != nil {
							b.Fatalf("legacy search: %v", err)
						}
						benchListSink = sum
					}
				})
			}
		})
	}
}
