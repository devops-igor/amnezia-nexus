package handlers

// Regression coverage for issue #391 round 4b, finding 4: a caller must be able
// to learn that the runtime enforcement of its durable change FAILED.
//
// The post-commit notification is deliberately asynchronous, so the durable
// call cannot report the runtime outcome itself. These tests pin that the
// handler still answers runtime_sync_failed when the enforcement of its own
// change genuinely fails, and success when it genuinely succeeds. The oracle is
// the operation's own receipt (issue #408): there is no management-wide wait to
// borrow an answer from.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// convergingPeerSyncListener records notifications the way the production
// listener does: the notification is a non-blocking enqueue that runs no device
// I/O on the committing goroutine. A fixture that only needs a subscribed
// listener (a required store with no observer) uses it.
type convergingPeerSyncListener struct {
	mu         sync.Mutex
	enqueued   int
	enqueuedCh chan struct{}
}

// ReconcilePeers is the notification entry point: it records the request and
// returns immediately. It never reconciles inline and never blocks, which is
// what lets a commit run under Service.mu without deadlocking.
func (l *convergingPeerSyncListener) ReconcilePeers(context.Context) error {
	l.mu.Lock()
	l.enqueued++
	l.mu.Unlock()
	select {
	case l.enqueuedCh <- struct{}{}:
	default:
	}
	return nil
}

func (l *convergingPeerSyncListener) ValidatePortalConfig(*models.VPNConfig) error { return nil }

func (l *convergingPeerSyncListener) enqueueCount() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.enqueued
}

// deleteConnection runs the user-facing connection delete, which is one of the
// call sites that must report a failed enforcement to its caller.
func deleteConnection(t *testing.T, h *Handlers, sess *models.SessionData, connID string) *httptest.ResponseRecorder {
	t.Helper()
	router := chi.NewRouter()
	router.Post("/api/connections/{connection_id}/delete", h.UserDeleteConnectionHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/connections/"+connID+"/delete", nil)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req.WithContext(middleware.WithSession(req.Context(), sess)))
	return w
}

// TestConnectionDeleteReportsRuntimeEnforcementFailure is the finding-4
// regression in its receipt form: the durable delete commits, its own runtime
// enforcement cannot be proved, and the caller is told so instead of being handed
// a bare success.
func TestConnectionDeleteReportsRuntimeEnforcementFailure(t *testing.T) {
	h, db, engine := toggleReceiptEngine(t)
	ctx := t.Context()
	user := toggleReceiptUser(t, db, "u-sync-converge", true)
	conn := toggleReceiptPeer(t, db, user, "192.0.2.51")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	assertToggleReceiptPeer(t, engine, conn, true)

	// The worker cannot prove the withdrawal: its credential-principal read
	// fails. The delete's own durable write is unaffected.
	receiptStoreFault(t, db, true)
	w := deleteConnection(t, h, &models.SessionData{UserID: user, Role: models.RoleUser}, conn.ID)
	receiptStoreFault(t, db, false)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("failed enforcement reported as %d, want 500: %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "runtime_sync_failed") {
		t.Fatalf("response does not report runtime_sync_failed: %s", w.Body.String())
	}
	assertErrorCode(t, w, "runtime_sync_failed")
	// The durable change itself is still committed: the caller is told the
	// runtime did not confirm, not that the save failed.
	if stored, err := db.GetConnection(ctx, conn.ID); err != nil || stored != nil {
		t.Fatalf("durable delete was rolled back: %+v err=%v", stored, err)
	}
	// And the enforcement really was attempted: the pass that could not prove
	// the withdrawal is visible in the peer sync status.
	if status := engine.PeerSyncStatus(); status.SyncFailures == 0 {
		t.Fatalf("enforcement failure missing from peer sync status: %+v", status)
	}
}

// TestConnectionDeleteReportsRuntimeEnforcementSuccess is the other half of the
// same contract: a genuinely successful enforcement must still answer success.
// A fix that simply always failed would pass the test above and break real
// operation, so both directions are pinned.
func TestConnectionDeleteReportsRuntimeEnforcementSuccess(t *testing.T) {
	h, db, engine := toggleReceiptEngine(t)
	ctx := t.Context()
	user := toggleReceiptUser(t, db, "u-sync-converge-ok", true)
	conn := toggleReceiptPeer(t, db, user, "192.0.2.52")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	assertToggleReceiptPeer(t, engine, conn, true)

	w := deleteConnection(t, h, &models.SessionData{UserID: user, Role: models.RoleUser}, conn.ID)

	if w.Code != http.StatusOK {
		t.Fatalf("successful enforcement reported as %d, want 200: %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "runtime_sync_failed") {
		t.Fatalf("successful enforcement produced a runtime_sync_failed envelope: %s", w.Body.String())
	}
	if stored, err := db.GetConnection(ctx, conn.ID); err != nil || stored != nil {
		t.Fatalf("durable delete did not commit: %+v err=%v", stored, err)
	}
	assertToggleReceiptPeer(t, engine, conn, false)
}

// TestConnectionDeleteWithoutListenerReportsSuccess pins that the caller-visible
// confirmation is additive: with no peer synchronizer installed there is no
// asynchronous enforcement outstanding, so the handler must not invent a
// failure or block waiting for one.
func TestConnectionDeleteWithoutListenerReportsSuccess(t *testing.T) {
	h, db, _ := setupTestHandlersWithMockSSH(t, &testMockSSHClient{})
	ctx := t.Context()
	user := &models.User{ID: "u-no-listener", Username: "nolistener", Role: models.RoleUser, Enabled: true}
	if _, err := db.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	conn := &models.UserConnection{
		ID: "conn-no-listener", UserID: user.ID, ServerID: 0, Protocol: "awg",
		ClientID: "no-listener-peer", Name: "To delete",
	}
	if _, err := db.CreateConnection(ctx, conn); err != nil {
		t.Fatal(err)
	}
	sess := &models.SessionData{UserID: user.ID, Role: models.RoleUser}

	w := deleteConnection(t, h, sess, conn.ID)

	if w.Code != http.StatusOK {
		t.Fatalf("delete without a peer synchronizer reported %d, want 200: %s", w.Code, w.Body.String())
	}
	if stored, err := db.GetConnection(ctx, conn.ID); err != nil || stored != nil {
		t.Fatalf("durable delete did not commit: %+v err=%v", stored, err)
	}
}

// TestToggleUserReportsRuntimeEnforcementFailure covers a second call site with
// a different durable shape (a user-level access change rather than a single
// connection), because the confirmation is added per handler and each one has
// to be covered. The store requires live confirmation and has no observer, so
// the member this commit bound resolves unavailable and the caller is told.
func TestToggleUserReportsRuntimeEnforcementFailure(t *testing.T) {
	h, db, _ := setupTestHandlersWithMockSSH(t, &testMockSSHClient{})
	db.RequirePeerRuntimeSync()
	ctx := t.Context()
	user := &models.User{ID: "u-toggle-converge", Username: "toggleconverge", Role: models.RoleAdmin, Enabled: true}
	if _, err := db.CreateUser(ctx, user); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateConnection(ctx, &models.UserConnection{
		ID: "conn-toggle-converge", UserID: user.ID, ServerID: 0, Protocol: "awg",
		ClientID: "toggle-converge-peer", Name: "Portal peer",
	}); err != nil {
		t.Fatal(err)
	}
	listener := &convergingPeerSyncListener{enqueuedCh: make(chan struct{}, 64)}
	unsubscribe, err := db.SubscribePeerChanges(listener)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(unsubscribe)

	router := chi.NewRouter()
	router.Post("/api/users/{user_id}/toggle", h.ToggleUserHandler)
	req := httptest.NewRequest(http.MethodPost, "/api/users/"+user.ID+"/toggle",
		strings.NewReader(`{"enabled":false}`))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	sess := &models.SessionData{UserID: "admin", Role: models.RoleAdmin}
	router.ServeHTTP(w, req.WithContext(middleware.WithSession(req.Context(), sess)))

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("failed user-access enforcement reported as %d, want 500: %s", w.Code, w.Body.String())
	}
	assertErrorCode(t, w, "runtime_sync_failed")
	if listener.enqueueCount() == 0 {
		t.Fatal("no enforcement was requested for the durable toggle")
	}
	// The access change is durable even though its enforcement failed: the
	// operator sees a committed revocation that the runtime has not applied.
	stored, err := db.GetUser(ctx, user.ID)
	if err != nil || stored == nil {
		t.Fatalf("user row missing: %v", err)
	}
	if stored.Enabled {
		t.Fatal("durable disable did not commit")
	}
}

func assertErrorCode(t *testing.T, w *httptest.ResponseRecorder, want string) {
	t.Helper()
	var payload struct {
		Error  string `json:"error"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode error response: %v (body %s)", err, w.Body.String())
	}
	if payload.Error != want {
		t.Fatalf("error code %q, want %q (body %s)", payload.Error, want, w.Body.String())
	}
}
