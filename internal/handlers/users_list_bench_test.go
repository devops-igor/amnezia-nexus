package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

type benchDiscardWriter struct {
	header http.Header
}

func newBenchDiscardWriter() *benchDiscardWriter {
	return &benchDiscardWriter{header: make(http.Header)}
}

func (w *benchDiscardWriter) Header() http.Header         { return w.header }
func (w *benchDiscardWriter) Write(p []byte) (int, error) { return len(p), nil }
func (w *benchDiscardWriter) WriteHeader(int)             {}

func benchHandlersUserListDB(tb testing.TB, users, connsPerUser int) *Handlers {
	tb.Helper()
	path := filepath.Join(tb.TempDir(), "handlers_user_list_bench.db")
	db, err := database.Open(path, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
	if err != nil {
		tb.Fatalf("Open benchmark db: %v", err)
	}
	tb.Cleanup(func() { _ = db.Close() })

	tx, err := db.SQLDB().Begin()
	if err != nil {
		tb.Fatalf("begin seed tx: %v", err)
	}
	userStmt, err := tx.Prepare(`INSERT INTO users (id, username, email, password_hash, role, enabled, created_at, share_token)
		VALUES (?, ?, ?, ?, 'user', 1, ?, ?)`)
	if err != nil {
		tb.Fatalf("prepare user insert: %v", err)
	}
	connStmt, err := tx.Prepare(`INSERT INTO user_connections (id, user_id, server_id, protocol, client_id, name, client_params)
		VALUES (?, ?, ?, 'awg', ?, ?, '{}')`)
	if err != nil {
		tb.Fatalf("prepare connection insert: %v", err)
	}
	ts := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 1; i <= users; i++ {
		id := fmt.Sprintf("page-user-%05d", i)
		if _, err := userStmt.Exec(id, id, id+"@example.com", "hash-"+id, ts.Add(time.Duration(i)*time.Second).Format(time.RFC3339), "token-"+id); err != nil {
			tb.Fatalf("seed user %d: %v", i, err)
		}
		for j := 0; j < connsPerUser; j++ {
			idc := fmt.Sprintf("bench-conn-%05d-%d", i, j)
			if _, err := connStmt.Exec(idc, id, int64(j%3), "client-"+idc, "bench"); err != nil {
				tb.Fatalf("seed connection %d/%d: %v", i, j, err)
			}
		}
	}
	if err := userStmt.Close(); err != nil {
		tb.Fatalf("close user stmt: %v", err)
	}
	if err := connStmt.Close(); err != nil {
		tb.Fatalf("close connection stmt: %v", err)
	}
	if err := tx.Commit(); err != nil {
		tb.Fatalf("commit seed: %v", err)
	}
	return &Handlers{db: db}
}

func legacyListUsersHandlerBench(tb testing.TB, h *Handlers) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		allUsers, err := h.db.GetAllUsers(r.Context())
		if err != nil {
			http.Error(w, "users failed", http.StatusInternalServerError)
			return
		}
		allConns, _ := h.db.GetAllConnections(r.Context())
		resp := legacyUsersResponse(tb, h, allUsers, allConns, "?"+r.URL.RawQuery, h.GetSession(r))
		h.JSON(w, http.StatusOK, resp)
	}
}

func runHandlerP95Bench(b *testing.B, handler http.HandlerFunc, req *http.Request) {
	b.Helper()
	w := newBenchDiscardWriter()
	rec := httptest.NewRecorder()
	handler(rec, req)
	if rec.Code != http.StatusOK {
		b.Fatalf("handler status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}

	b.ReportAllocs()
	durations := make([]int64, b.N)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		start := time.Now()
		handler(w, req)
		durations[i] = time.Since(start).Nanoseconds()
	}
	b.StopTimer()

	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	b.ReportMetric(float64(percentile(durations, 0.50)), "p50-ns/op")
	b.ReportMetric(float64(percentile(durations, 0.95)), "p95-ns/op")
}

func percentile(sorted []int64, p float64) int64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	return sorted[idx]
}

func BenchmarkListUsersHandlerP95(b *testing.B) {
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
			h := benchHandlersUserListDB(b, tc.users, 3)
			sess := &models.SessionData{UserID: "bench-admin", Role: models.RoleAdmin}
			newReq := httptest.NewRequest(http.MethodGet, "/api/users?page=12&size=12", nil)
			newReq = newReq.WithContext(middleware.WithSession(newReq.Context(), sess))
			legacy := legacyListUsersHandlerBench(b, h)

			b.Run("sql", func(b *testing.B) {
				runHandlerP95Bench(b, h.ListUsersHandler, newReq)
			})
			b.Run("legacy", func(b *testing.B) {
				runHandlerP95Bench(b, legacy, newReq)
			})
		})
	}
}
