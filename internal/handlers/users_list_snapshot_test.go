package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	sqlite "modernc.org/sqlite"
)

// blockingResponseRecorder holds the first response body write until released,
// so the test can prove the list transaction was already released before JSON
// serialization completes.
type blockingResponseRecorder struct {
	*httptest.ResponseRecorder
	wrote   chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingResponseRecorder) Write(p []byte) (int, error) {
	b.once.Do(func() {
		close(b.wrote)
		<-b.release
	})
	return b.ResponseRecorder.Write(p)
}

func installHandlerUsersListReadHook(t *testing.T, db *database.DB, hook func(sqlite.AuthorizerActionCode, string, string) sqlite.AuthorizerReturnCode) {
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

// A writer queued on the production single-connection pool during the list
// count must wait for the read snapshot to be released, then commit. The HTTP
// response is one coherent population and serialization only happens after the
// connection is released; a follow-up request sees the committed user.
func TestListUsersHTTPSingleSnapshotQueuedWriterAndRelease(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	base := time.Date(2026, 8, 4, 0, 0, 0, 0, time.UTC)
	for i := 1; i <= 12; i++ {
		u := &models.User{
			ID:        fmt.Sprintf("hs-%02d", i),
			Username:  fmt.Sprintf("hs-%02d", i),
			Role:      models.RoleUser,
			Enabled:   true,
			CreatedAt: base.Add(time.Duration(i) * time.Minute),
		}
		if _, err := db.CreateUser(ctx, u); err != nil {
			t.Fatalf("create user %s: %v", u.ID, err)
		}
	}

	writerDone := make(chan error, 1)
	var started, queued bool
	installHandlerUsersListReadHook(t, db, func(action sqlite.AuthorizerActionCode, table, column string) sqlite.AuthorizerReturnCode {
		if started || action != sqlite.AuthRead || table != "users" || column != "email" {
			return sqlite.AuthorizerOK
		}
		started = true
		prior := db.SQLDB().Stats().WaitCount
		go func() {
			_, err := db.CreateUser(ctx, &models.User{
				ID:        "hs-13",
				Username:  "hs-13",
				Role:      models.RoleUser,
				Enabled:   true,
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

	router := setupFullUsersRouter(h)
	req := httptest.NewRequest(http.MethodGet, "/api/users?search=hs-&role=user&size=12", nil)
	req = req.WithContext(middleware.WithSession(req.Context(), userListSession(models.RoleAdmin, "hs-admin")))
	rw := &blockingResponseRecorder{
		ResponseRecorder: httptest.NewRecorder(),
		wrote:            make(chan struct{}),
		release:          make(chan struct{}),
	}
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(rw.release) }) }
	defer release()
	handlerDone := make(chan struct{})
	go func() {
		router.ServeHTTP(rw, req)
		close(handlerDone)
	}()

	select {
	case <-rw.wrote:
	case <-ctx.Done():
		t.Fatalf("handler never reached response serialization: %v", ctx.Err())
	}

	// The read transaction must be gone before response serialization can finish:
	// while Write is blocked, the queued writer must be able to commit.
	select {
	case err := <-writerDone:
		if err != nil {
			release()
			<-handlerDone
			t.Fatalf("queued CreateUser failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		release()
		<-handlerDone
		t.Fatalf("queued writer did not complete while response serialization was blocked")
	}
	if !started || !queued {
		release()
		<-handlerDone
		t.Fatalf("handler writer probe setup failed: started=%v queued=%v", started, queued)
	}
	release()
	select {
	case <-handlerDone:
	case <-ctx.Done():
		t.Fatalf("handler did not finish after releasing serialization: %v", ctx.Err())
	}

	resp := decodeUsersList(t, rw.ResponseRecorder)
	oldIDs := make([]string, 0, 12)
	for i := 12; i >= 1; i-- {
		oldIDs = append(oldIDs, fmt.Sprintf("hs-%02d", i))
	}
	newIDs := make([]string, 0, 12)
	for i := 13; i >= 2; i-- {
		newIDs = append(newIDs, fmt.Sprintf("hs-%02d", i))
	}
	gotIDs := ulhItemIDs(resp.Users)
	oldOK := resp.Total == 12 && resp.Pages == 1 && len(resp.Users) == 12 && strings.Join(gotIDs, ",") == strings.Join(oldIDs, ",")
	newOK := resp.Total == 13 && resp.Pages == 2 && len(resp.Users) == 12 && strings.Join(gotIDs, ",") == strings.Join(newIDs, ",")
	if !oldOK && !newOK {
		t.Errorf("HTTP response mixed populations: total=%d pages=%d ids=%v; want old 12/1 or new 13/2", resp.Total, resp.Pages, gotIDs)
	}
	if resp.Page != 1 || resp.Size != 12 {
		t.Errorf("HTTP response page/size = %d/%d, want 1/12", resp.Page, resp.Size)
	}

	follow := decodeUsersList(t, serveUsersList(h, "?search=hs-&role=user&size=12", userListSession(models.RoleAdmin, "hs-admin")))
	if follow.Total != 13 || follow.Pages != 2 || len(follow.Users) != 12 || follow.Users[0].ID != "hs-13" || follow.Users[11].ID != "hs-02" {
		t.Fatalf("follow-up response = total%d pages%d first=%s, want 13/2/hs-13", follow.Total, follow.Pages, func() string {
			if len(follow.Users) == 0 {
				return "<empty>"
			}
			return follow.Users[0].ID
		}())
	}
	last := decodeUsersList(t, serveUsersList(h, "?search=hs-&role=user&size=12&page=2", userListSession(models.RoleAdmin, "hs-admin")))
	if last.Total != 13 || last.Pages != 2 || len(last.Users) != 1 || last.Users[0].ID != "hs-01" {
		t.Fatalf("follow-up page 2 = total%d pages%d users%d, want total13 pages2 with hs-01", last.Total, last.Pages, len(last.Users))
	}
}
