package handlers

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

// The fixture uses the production serialized worker and in-memory AWG device.
// A synchronous reconcile is a setup barrier, never the HTTP operation's answer.
func toggleReceiptEngine(t *testing.T) (*Handlers, *database.DB, *vpn.IngressEngine) {
	t.Helper()
	h, db, _ := setupTestHandlers(t)
	cfg, err := h.vpnSvc.GetConfig(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	cfg.ListenPort = socket.LocalAddr().(*net.UDPAddr).Port
	if err := socket.Close(); err != nil {
		t.Fatal(err)
	}
	cfg.SubnetCIDR = "192.0.2.0/24"
	if err := h.vpnSvc.UpdateConfig(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	engine, err := h.vpnSvc.NewIngressEngine(t.Context(), "toggle-receipt", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := engine.Stop(); err != nil {
			t.Errorf("stop ingress engine: %v", err)
		}
	})
	return h, db, engine
}

func toggleReceiptUser(t *testing.T, db *database.DB, name string, enabled bool) string {
	t.Helper()
	id, err := db.CreateUser(t.Context(), &models.User{Username: name, Role: models.RoleUser, Enabled: enabled})
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func toggleReceiptPeer(t *testing.T, db *database.DB, userID, ip string) *models.UserConnection {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	conn := &models.UserConnection{
		UserID: userID, ServerID: 0, Protocol: models.ProtocolAWG,
		ClientID:     base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
		ClientParams: map[string]any{"assigned_ip": ip},
	}
	conn.ID, err = db.CreateConnection(t.Context(), conn)
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

func toggleReceiptHTTP(t *testing.T, h *Handlers, parent context.Context, userID string, enabled bool) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(models.ToggleUserRequest{Enabled: enabled})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	req := httptest.NewRequest(http.MethodPost, "/api/users/"+userID+"/toggle", strings.NewReader(string(body)))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(middleware.WithSession(ctx, &models.SessionData{UserID: "receipt-admin", Role: models.RoleAdmin}))
	router := chi.NewRouter()
	router.Post("/api/users/{user_id}/toggle", h.ToggleUserHandler)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func assertToggleReceiptPeer(t *testing.T, engine *vpn.IngressEngine, conn *models.UserConnection, present bool) {
	t.Helper()
	owner, found := engine.Resolver().PeekOwnership(conn.ClientID)
	if found != present {
		t.Fatalf("resolver presence=%v, want %v", found, present)
	}
	ip := conn.ClientParams["assigned_ip"].(string)
	if found && (owner.UserID != conn.UserID || owner.ConnectionID != conn.ID || owner.IP.String() != ip) {
		t.Fatalf("wrong resolver owner: %+v", owner)
	}
	status, err := engine.Portal().Status()
	if err != nil {
		t.Fatal(err)
	}
	upstream := false
	for _, peer := range status.Peers {
		if peer.PublicKey == conn.ClientID {
			upstream = true
		}
	}
	if upstream != present {
		t.Fatalf("upstream presence=%v, want %v", upstream, present)
	}
}

func assertToggleReceiptSaved(t *testing.T, db *database.DB, userID string, enabled bool) {
	t.Helper()
	user, err := db.GetUser(t.Context(), userID)
	if err != nil || user == nil || user.Enabled != enabled {
		t.Fatalf("durable toggle: user=%+v err=%v, want enabled=%v", user, err, enabled)
	}
}

func assertToggleReceiptFailure(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("refused saved enable answered HTTP %d, want 500: %s", w.Code, w.Body.String())
	}
	assertErrorCode(t, w, "runtime_sync_failed")
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload["detail"] != "Change was saved, but VPN access could not be confirmed; runtime reconciliation will retry" {
		t.Fatalf("saved-but-unconfirmed message changed: %s", w.Body.String())
	}
}

// A recorded-principal refusal is still this caller's failure when it is
// already standing. An independent operation under the same parent context
// must get its own successful publication, not inherit that refusal.
func TestToggleUserReceiptStandingRefusalAndIndependentSuccess(t *testing.T) {
	h, db, engine := toggleReceiptEngine(t)
	ctx := t.Context()
	original := toggleReceiptUser(t, db, "receipt-original", true)
	conn := toggleReceiptPeer(t, db, original, "192.0.2.2")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatal(err)
	}
	assertToggleReceiptPeer(t, engine, conn, true)
	target := toggleReceiptUser(t, db, "receipt-target", false)
	if _, err := db.UpdateConnection(ctx, conn.ID, map[string]any{"user_id": target}); err != nil {
		t.Fatal(err)
	}
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatal(err)
	}
	conn.UserID = target
	assertToggleReceiptPeer(t, engine, conn, false)
	// First grant establishes the refusal; repeated grants must not consume it.
	first := toggleReceiptHTTP(t, h, ctx, target, true)
	assertToggleReceiptSaved(t, db, target, true)
	assertToggleReceiptPeer(t, engine, conn, false)
	assertToggleReceiptFailure(t, first)

	independent := toggleReceiptUser(t, db, "receipt-independent", false)
	valid := toggleReceiptPeer(t, db, independent, "192.0.2.3")
	ok := toggleReceiptHTTP(t, h, ctx, independent, true)
	if ok.Code != http.StatusOK {
		t.Fatalf("independent enable inherited another operation's refusal: HTTP %d: %s", ok.Code, ok.Body.String())
	}
	assertToggleReceiptSaved(t, db, independent, true)
	assertToggleReceiptPeer(t, engine, valid, true)
	assertToggleReceiptPeer(t, engine, conn, false)

	repeated := toggleReceiptHTTP(t, h, ctx, target, true)
	assertToggleReceiptSaved(t, db, target, true)
	assertToggleReceiptPeer(t, engine, conn, false)
	assertToggleReceiptFailure(t, repeated)
}

func TestToggleUserReceiptNoPortalObligation(t *testing.T) {
	h, db, engine := toggleReceiptEngine(t)
	user := toggleReceiptUser(t, db, "receipt-no-portal", true)
	w := toggleReceiptHTTP(t, h, t.Context(), user, false)
	if w.Code != http.StatusOK {
		t.Fatalf("no-portal disable: HTTP %d: %s", w.Code, w.Body.String())
	}
	assertToggleReceiptSaved(t, db, user, false)
	if engine.Resolver().Len() != 0 {
		t.Fatal("no-portal toggle manufactured an owner")
	}
}

func TestToggleUserReceiptConfirmsGrantAndWithdrawal(t *testing.T) {
	h, db, engine := toggleReceiptEngine(t)
	user := toggleReceiptUser(t, db, "receipt-withdrawal", false)
	conn := toggleReceiptPeer(t, db, user, "192.0.2.4")
	for _, enabled := range []bool{true, false} {
		w := toggleReceiptHTTP(t, h, t.Context(), user, enabled)
		if w.Code != http.StatusOK {
			t.Fatalf("toggle enabled=%v: HTTP %d: %s", enabled, w.Code, w.Body.String())
		}
		var payload map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		if len(payload) != 2 || payload["status"] != "ok" || payload["enabled"] != enabled {
			t.Fatalf("success response changed: %s", w.Body.String())
		}
		assertToggleReceiptSaved(t, db, user, enabled)
		assertToggleReceiptPeer(t, engine, conn, enabled)
	}
}

func TestToggleUserReceiptStoreFaultAndRecovery(t *testing.T) {
	h, db, engine := toggleReceiptEngine(t)
	ctx := t.Context()
	user := toggleReceiptUser(t, db, "receipt-store-fault", false)
	conn := toggleReceiptPeer(t, db, user, "192.0.2.11")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatal(err)
	}
	assertToggleReceiptPeer(t, engine, conn, false)

	// Fault the live worker's principal read in this disposable store while
	// leaving the user write functional.
	if _, err := db.ExecContext(ctx, "ALTER TABLE peer_credential_principals RENAME TO saved_peer_credential_principals"); err != nil {
		t.Fatal(err)
	}
	w := toggleReceiptHTTP(t, h, ctx, user, true)
	assertToggleReceiptSaved(t, db, user, true)
	assertToggleReceiptPeer(t, engine, conn, false)
	assertToggleReceiptFailure(t, w)
	if _, err := db.ExecContext(ctx, "ALTER TABLE saved_peer_credential_principals RENAME TO peer_credential_principals"); err != nil {
		t.Fatal(err)
	}
	w = toggleReceiptHTTP(t, h, ctx, user, true)
	assertToggleReceiptSaved(t, db, user, true)
	assertToggleReceiptPeer(t, engine, conn, true)
	if w.Code != http.StatusOK {
		t.Fatalf("fresh operation did not recover enforcement: HTTP %d: %s", w.Code, w.Body.String())
	}
}
