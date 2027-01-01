package handlers

// Issue #408 Stage II: each migrated peer-runtime confirmation consumer owns one
// operation scope. These tests drive the real HTTP handler against the real
// serialized worker and in-memory AWG device, and assert that the operation's own
// receipt decides the answer: confirmed own effect, an enforcement that could not
// be proved, a path with no runtime effect, or a retrieval/compensation path that
// must not hand out a configuration before confirmation.

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

func receiptAdminSession() *models.SessionData {
	return &models.SessionData{UserID: "receipt-admin", Role: models.RoleAdmin}
}

// consumerEngine starts the production serialized worker and in-memory portal
// device over the fixture's own subnet, so the renderer's address allocation and
// the engine's portal scope agree on the same pool.
func consumerEngine(t *testing.T) (*Handlers, *database.DB, *vpn.IngressEngine) {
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
	// A literal documentation address keeps these unit runs independent of
	// public-IP discovery: the renderer only falls back to the network probe
	// when no endpoint is configured.
	cfg.PublicEndpoint = "192.0.2.200"
	if err := socket.Close(); err != nil {
		t.Fatal(err)
	}
	if err := h.vpnSvc.UpdateConfig(t.Context(), cfg); err != nil {
		t.Fatal(err)
	}
	engine, err := h.vpnSvc.NewIngressEngine(t.Context(), "consumer-receipt", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := engine.Stop(); err != nil && !errors.Is(err, vpn.ErrIngressEngineNotStarted) {
			t.Errorf("stop ingress engine: %v", err)
		}
	})
	return h, db, engine
}

// consumerPeer inserts one portal peer row inside the fixture's portal subnet.
func consumerPeer(t *testing.T, db *database.DB, userID, ip string) *models.UserConnection {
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

// receiptRequest drives one handler through the real router pattern with a real
// session, bounded so a wedged worker fails the test instead of hanging it.
func receiptRequest(t *testing.T, method, pattern, target, body string, handler http.HandlerFunc, sess *models.SessionData) *httptest.ResponseRecorder {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req = req.WithContext(middleware.WithSession(ctx, sess))
	router := chi.NewRouter()
	router.Method(method, pattern, handler)
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

// receiptStoreFault removes the credential-principal table the reconciliation
// worker reads, so a pass cannot prove any effect while the handler's own
// durable write still commits. It is the deterministic "enforcement could not be
// confirmed" injection for these consumers, and it is restored by the caller.
func receiptStoreFault(t *testing.T, db *database.DB, down bool) {
	t.Helper()
	query := "ALTER TABLE peer_credential_principals RENAME TO saved_peer_credential_principals"
	if !down {
		query = "ALTER TABLE saved_peer_credential_principals RENAME TO peer_credential_principals"
	}
	if _, err := db.ExecContext(t.Context(), query); err != nil {
		t.Fatalf("credential-principal store fault: %v", err)
	}
}

// assertReceiptFailure is the unchanged saved-but-unconfirmed envelope: HTTP 500
// runtime_sync_failed with the operator message, and no success payload.
func assertReceiptFailure(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("unconfirmed operation answered HTTP %d, want 500: %s", w.Code, w.Body.String())
	}
	assertToggleReceiptFailure(t, w)
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"config", "vpn_link", "connection", "status"} {
		if _, present := payload[key]; present {
			t.Fatalf("unconfirmed operation returned a success field %q: %s", key, w.Body.String())
		}
	}
}

func decodeReceiptBody(t *testing.T, w *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode response: %v (body %s)", err, w.Body.String())
	}
	return payload
}

// UserDeleteConnectionHandler (item 5): one scope per deletion, awaited after
// ReleaseClient returned.
func TestUserDeleteConnectionReceipt(t *testing.T) {
	h, db, engine := consumerEngine(t)
	ctx := t.Context()
	user := toggleReceiptUser(t, db, "consumer-del-user", true)
	sess := &models.SessionData{UserID: user, Role: models.RoleUser}

	conn := consumerPeer(t, db, user, "10.100.0.21")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	assertToggleReceiptPeer(t, engine, conn, true)
	w := deleteConnection(t, h, sess, conn.ID)
	if w.Code != http.StatusOK {
		t.Fatalf("confirmed delete: HTTP %d: %s", w.Code, w.Body.String())
	}
	if stored, err := db.GetConnection(ctx, conn.ID); err != nil || stored != nil {
		t.Fatalf("durable delete did not commit: %+v err=%v", stored, err)
	}
	assertToggleReceiptPeer(t, engine, conn, false)

	// Failure direction: the row goes, the withdrawal cannot be proved.
	unconfirmed := consumerPeer(t, db, user, "10.100.0.22")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("reconcile before failure case: %v", err)
	}
	assertToggleReceiptPeer(t, engine, unconfirmed, true)
	receiptStoreFault(t, db, true)
	w = deleteConnection(t, h, sess, unconfirmed.ID)
	receiptStoreFault(t, db, false)
	assertReceiptFailure(t, w)
	if stored, err := db.GetConnection(ctx, unconfirmed.ID); err != nil || stored != nil {
		t.Fatalf("unconfirmed delete must still commit its durable change: %+v err=%v", stored, err)
	}
}

// UserDeleteConnectionHandler, no portal effect: a non-portal connection is not a
// peer obligation, so its deletion confirms without any worker proof — proven by
// making the worker unable to prove anything at all.
func TestUserDeleteConnectionReceiptNoPortalEffect(t *testing.T) {
	h, db, _ := consumerEngine(t)
	ctx := t.Context()
	user := toggleReceiptUser(t, db, "consumer-del-vless", true)
	conn := &models.UserConnection{UserID: user, ServerID: 0, Protocol: models.ProtocolVLESS,
		ClientID: "vless-consumer-credential", Name: "vless-row"}
	var err error
	conn.ID, err = db.CreateConnection(ctx, conn)
	if err != nil {
		t.Fatal(err)
	}

	receiptStoreFault(t, db, true)
	w := deleteConnection(t, h, receiptAdminSession(), conn.ID)
	receiptStoreFault(t, db, false)

	if w.Code != http.StatusOK {
		t.Fatalf("delete with no portal obligation: HTTP %d: %s", w.Code, w.Body.String())
	}
	if stored, err := db.GetConnection(ctx, conn.ID); err != nil || stored != nil {
		t.Fatalf("durable delete did not commit: %+v err=%v", stored, err)
	}
}

// UpdateUserHandler (item 6): the access-policy update owns its scope; a
// password-only, metadata-only or empty update binds no device obligation.
func TestUpdateUserReceipt(t *testing.T) {
	h, db, engine := consumerEngine(t)
	ctx := t.Context()
	user := toggleReceiptUser(t, db, "consumer-update", true)
	conn := consumerPeer(t, db, user, "10.100.0.31")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	assertToggleReceiptPeer(t, engine, conn, true)

	path := "/api/users/" + user + "/update"
	// Cross the user's quota: the peer becomes ineligible and must be withdrawn.
	if _, err := db.ExecContext(ctx, "UPDATE users SET traffic_used = ? WHERE id = ?", int64(2<<30), user); err != nil {
		t.Fatal(err)
	}
	w := receiptRequest(t, http.MethodPost, "/api/users/{user_id}/update", path,
		`{"traffic_limit":1}`, h.UpdateUserHandler, receiptAdminSession())
	if w.Code != http.StatusOK {
		t.Fatalf("confirmed access-policy update: HTTP %d: %s", w.Code, w.Body.String())
	}
	stored, err := db.GetUser(ctx, user)
	if err != nil || stored == nil || stored.TrafficLimit != int64(1<<30) {
		t.Fatalf("durable quota change missing: %+v err=%v", stored, err)
	}
	assertToggleReceiptPeer(t, engine, conn, false)

	// Failure direction: another access-policy change cannot be confirmed.
	receiptStoreFault(t, db, true)
	w = receiptRequest(t, http.MethodPost, "/api/users/{user_id}/update", path,
		`{"traffic_limit":3}`, h.UpdateUserHandler, receiptAdminSession())
	assertReceiptFailure(t, w)
	// NoEffect direction, under the same faulted worker: a metadata-only and an
	// empty update bind no obligation and confirm without a worker proof.
	email := receiptRequest(t, http.MethodPost, "/api/users/{user_id}/update", path,
		`{"email":"consumer@example.com"}`, h.UpdateUserHandler, receiptAdminSession())
	empty := receiptRequest(t, http.MethodPost, "/api/users/{user_id}/update", path,
		`{}`, h.UpdateUserHandler, receiptAdminSession())
	receiptStoreFault(t, db, false)
	if email.Code != http.StatusOK {
		t.Fatalf("metadata-only update: HTTP %d: %s", email.Code, email.Body.String())
	}
	if empty.Code != http.StatusOK {
		t.Fatalf("empty update: HTTP %d: %s", empty.Code, empty.Body.String())
	}
	stored, err = db.GetUser(ctx, user)
	if err != nil || stored == nil || stored.Email == nil || *stored.Email != "consumer@example.com" {
		t.Fatalf("metadata update did not commit: %+v err=%v", stored, err)
	}
}

// DeleteUserHandler (item 3): one scope spans every withdrawal in the loop and
// the final user deletion.
func TestDeleteUserReceiptCompound(t *testing.T) {
	h, db, engine := consumerEngine(t)
	ctx := t.Context()

	// NoEffect: a user without portal rows owes no device obligation.
	bare := toggleReceiptUser(t, db, "consumer-del-bare", true)
	w := receiptRequest(t, http.MethodDelete, "/api/users/{user_id}", "/api/users/"+bare,
		"", h.DeleteUserHandler, receiptAdminSession())
	if w.Code != http.StatusOK {
		t.Fatalf("delete of a user without connections: HTTP %d: %s", w.Code, w.Body.String())
	}

	user := toggleReceiptUser(t, db, "consumer-del-compound", true)
	first := consumerPeer(t, db, user, "10.100.0.41")
	second := consumerPeer(t, db, user, "10.100.0.42")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	assertToggleReceiptPeer(t, engine, first, true)
	assertToggleReceiptPeer(t, engine, second, true)
	w = receiptRequest(t, http.MethodDelete, "/api/users/{user_id}", "/api/users/"+user,
		"", h.DeleteUserHandler, receiptAdminSession())
	if w.Code != http.StatusOK {
		t.Fatalf("confirmed compound delete: HTTP %d: %s", w.Code, w.Body.String())
	}
	if stored, err := db.GetUser(ctx, user); err != nil || stored != nil {
		t.Fatalf("durable user deletion did not commit: %+v err=%v", stored, err)
	}
	assertToggleReceiptPeer(t, engine, first, false)
	assertToggleReceiptPeer(t, engine, second, false)

	// Failure direction: two peers, unprovable withdrawal, no success reported.
	unconfirmed := toggleReceiptUser(t, db, "consumer-del-unconfirmed", true)
	left := consumerPeer(t, db, unconfirmed, "10.100.0.43")
	right := consumerPeer(t, db, unconfirmed, "10.100.0.44")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("reconcile before failure case: %v", err)
	}
	assertToggleReceiptPeer(t, engine, left, true)
	assertToggleReceiptPeer(t, engine, right, true)
	receiptStoreFault(t, db, true)
	w = receiptRequest(t, http.MethodDelete, "/api/users/{user_id}", "/api/users/"+unconfirmed,
		"", h.DeleteUserHandler, receiptAdminSession())
	receiptStoreFault(t, db, false)
	assertReceiptFailure(t, w)
	// The whole deletion is durable: nothing is half-deleted for the caller.
	if stored, err := db.GetUser(ctx, unconfirmed); err != nil || stored != nil {
		t.Fatalf("unconfirmed deletion must still commit the user row removal: %+v err=%v", stored, err)
	}
	if conns, err := db.GetConnectionsByUserID(ctx, unconfirmed); err != nil || len(conns) != 0 {
		t.Fatalf("unconfirmed deletion left durable connection rows: %d err=%v", len(conns), err)
	}
}

// RemoveServerConnectionHandler, server-zero branch (item 4): one scope covers
// the direct-ID delete, the canonical-key deletes and their misses; the
// nonzero-server branch is untouched.
func TestRemoveServerConnectionReceiptServerZero(t *testing.T) {
	h, db, engine := consumerEngine(t)
	ctx := t.Context()
	user := toggleReceiptUser(t, db, "consumer-remove", true)
	conn := consumerPeer(t, db, user, "10.100.0.61")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	assertToggleReceiptPeer(t, engine, conn, true)

	path := "/api/servers/0/connections/remove"
	body, err := json.Marshal(models.ConnectionActionRequest{ClientID: conn.ID, Protocol: models.ProtocolAWG})
	if err != nil {
		t.Fatal(err)
	}
	w := receiptRequest(t, http.MethodPost, "/api/servers/{server_id}/connections/remove", path,
		string(body), h.RemoveServerConnectionHandler, receiptAdminSession())
	if w.Code != http.StatusOK {
		t.Fatalf("confirmed removal: HTTP %d: %s", w.Code, w.Body.String())
	}
	if stored, err := db.GetConnection(ctx, conn.ID); err != nil || stored != nil {
		t.Fatalf("durable removal did not commit: %+v err=%v", stored, err)
	}
	assertToggleReceiptPeer(t, engine, conn, false)

	// A supplied ID that matches no row and no client key is a miss, not a
	// failure: it accepts no obligation and preserves the existing 200 answer.
	miss, err := json.Marshal(models.ConnectionActionRequest{ClientID: "no-such-portal-client", Protocol: models.ProtocolAWG})
	if err != nil {
		t.Fatal(err)
	}
	missed := receiptRequest(t, http.MethodPost, "/api/servers/{server_id}/connections/remove", path,
		string(miss), h.RemoveServerConnectionHandler, receiptAdminSession())
	if missed.Code != http.StatusOK {
		t.Fatalf("removal miss: HTTP %d: %s", missed.Code, missed.Body.String())
	}

	// Failure direction.
	unconfirmed := consumerPeer(t, db, user, "10.100.0.62")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("reconcile before failure case: %v", err)
	}
	assertToggleReceiptPeer(t, engine, unconfirmed, true)
	failing, err := json.Marshal(models.ConnectionActionRequest{ClientID: unconfirmed.ID, Protocol: models.ProtocolAWG})
	if err != nil {
		t.Fatal(err)
	}
	receiptStoreFault(t, db, true)
	w = receiptRequest(t, http.MethodPost, "/api/servers/{server_id}/connections/remove", path,
		string(failing), h.RemoveServerConnectionHandler, receiptAdminSession())
	receiptStoreFault(t, db, false)
	assertReceiptFailure(t, w)
	if stored, err := db.GetConnection(ctx, unconfirmed.ID); err != nil || stored != nil {
		t.Fatalf("unconfirmed removal must still commit its durable change: %+v err=%v", stored, err)
	}
}

// ToggleServerConnectionHandler, server-zero branch (item 7): one scope for the
// toggle; the nonzero-server remote toggle is unchanged and unscoped.
func TestToggleServerConnectionReceiptServerZero(t *testing.T) {
	h, db, engine := consumerEngine(t)
	ctx := t.Context()
	user := toggleReceiptUser(t, db, "consumer-toggle", true)
	conn := consumerPeer(t, db, user, "10.100.0.71")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	assertToggleReceiptPeer(t, engine, conn, true)
	path := "/api/servers/0/connections/toggle"

	disable := `{"client_id":"` + conn.ID + `","protocol":"awg","enable":false}`
	w := receiptRequest(t, http.MethodPost, "/api/servers/{server_id}/connections/toggle", path,
		disable, h.ToggleServerConnectionHandler, receiptAdminSession())
	if w.Code != http.StatusOK {
		t.Fatalf("confirmed disable: HTTP %d: %s", w.Code, w.Body.String())
	}
	if payload := decodeReceiptBody(t, w); payload["enabled"] != false || payload["status"] != "ok" {
		t.Fatalf("toggle response changed: %s", w.Body.String())
	}
	assertToggleReceiptPeer(t, engine, conn, false)

	enable := `{"client_id":"` + conn.ID + `","protocol":"awg","enable":true}`
	w = receiptRequest(t, http.MethodPost, "/api/servers/{server_id}/connections/toggle", path,
		enable, h.ToggleServerConnectionHandler, receiptAdminSession())
	if w.Code != http.StatusOK {
		t.Fatalf("confirmed enable: HTTP %d: %s", w.Code, w.Body.String())
	}
	assertToggleReceiptPeer(t, engine, conn, true)

	// NoEffect: a blank placeholder row has no portal identity at all.
	blank := &models.UserConnection{UserID: user, ServerID: 0, Protocol: models.ProtocolAWG, Name: "blank-placeholder"}
	var err error
	blank.ID, err = db.CreateConnection(ctx, blank)
	if err != nil {
		t.Fatal(err)
	}
	receiptStoreFault(t, db, true)
	w = receiptRequest(t, http.MethodPost, "/api/servers/{server_id}/connections/toggle", path,
		`{"client_id":"`+blank.ID+`","protocol":"awg","enable":true}`,
		h.ToggleServerConnectionHandler, receiptAdminSession())
	receiptStoreFault(t, db, false)
	if w.Code != http.StatusOK {
		t.Fatalf("toggle with no portal obligation: HTTP %d: %s", w.Code, w.Body.String())
	}

	// Failure direction on a real peer.
	unconfirmed := consumerPeer(t, db, user, "10.100.0.72")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("reconcile before failure case: %v", err)
	}
	assertToggleReceiptPeer(t, engine, unconfirmed, true)
	receiptStoreFault(t, db, true)
	w = receiptRequest(t, http.MethodPost, "/api/servers/{server_id}/connections/toggle", path,
		`{"client_id":"`+unconfirmed.ID+`","protocol":"awg","enable":false}`,
		h.ToggleServerConnectionHandler, receiptAdminSession())
	receiptStoreFault(t, db, false)
	assertReceiptFailure(t, w)
	stored, err := db.GetConnection(ctx, unconfirmed.ID)
	if err != nil || stored == nil || stored.ClientParams["disabled"] != true {
		t.Fatalf("unconfirmed toggle must still commit its durable change: %+v err=%v", stored, err)
	}

	// Nonzero-server remote toggle: unchanged and unscoped. A required store with
	// no observer would fail any scoped confirmation, so answering the AWG-manager
	// error instead proves no receipt was engaged on this branch.
	serverID, err := db.CreateServer(ctx, &models.Server{Name: "consumer-toggle-server", Host: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	db.RequirePeerRuntimeSync()
	w = receiptRequest(t, http.MethodPost, "/api/servers/{server_id}/connections/toggle",
		"/api/servers/"+strconv.FormatInt(serverID, 10)+"/connections/toggle",
		`{"client_id":"remote-client","protocol":"awg","enable":true}`,
		h.ToggleServerConnectionHandler, receiptAdminSession())
	if w.Code == http.StatusOK {
		t.Fatalf("nonzero toggle reported success without an AWG manager: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "runtime_sync_failed") {
		t.Fatalf("nonzero-server toggle engaged a receipt: %s", w.Body.String())
	}
}

// addLoadBalancedConnection (item 2): one scope spans the blank placeholder, the
// renderer's own durable update and the final restatement; the confirmation is
// awaited outside assignmentMu and no configuration or link is returned before it.
func TestAddLoadBalancedConnectionReceipt(t *testing.T) {
	h, db, engine := consumerEngine(t)
	ctx := t.Context()
	user := toggleReceiptUser(t, db, "consumer-add", true)
	sess := &models.SessionData{UserID: user, Role: models.RoleUser}
	pattern := "/api/connections/add"
	path := "/api/connections/add"

	// Confirmed own effect, and the portal really installed it.
	w := receiptRequest(t, http.MethodPost, pattern, path,
		`{"name":"lb-one","protocol":"awg","server_id":0,"load_balanced":true}`,
		h.UserAddConnectionHandler, sess)
	if w.Code != http.StatusOK {
		t.Fatalf("confirmed load-balanced add: HTTP %d: %s", w.Code, w.Body.String())
	}
	payload := decodeReceiptBody(t, w)
	if payload["config"] == "" || payload["vpn_link"] == "" || payload["client_id"] == "" {
		t.Fatalf("confirmed add withheld its own result fields: %s", w.Body.String())
	}
	conns, err := db.GetConnectionsByUserID(ctx, user)
	if err != nil || len(conns) != 1 {
		t.Fatalf("durable connection rows: %d err=%v", len(conns), err)
	}
	added := conns[0]
	ip, _ := added.ClientParams["assigned_ip"].(string)
	if added.ClientID == "" || ip == "" {
		t.Fatalf("durable row missing its portal identity: %+v", added)
	}
	assertToggleReceiptPeer(t, engine, &added, true)

	// Renderer failure: the placeholder row is compensated and no configuration is
	// returned. The credential-principal store fault makes the renderer's own
	// principal check fail, which is the compensation path.
	receiptStoreFault(t, db, true)
	failed := receiptRequest(t, http.MethodPost, pattern, path,
		`{"name":"lb-two","protocol":"awg","server_id":0,"load_balanced":true}`,
		h.UserAddConnectionHandler, sess)
	receiptStoreFault(t, db, false)
	if failed.Code == http.StatusOK {
		t.Fatalf("renderer failure answered success: %s", failed.Body.String())
	}
	assertErrorCode(t, failed, "vpn_config_error")
	failedPayload := decodeReceiptBody(t, failed)
	for _, key := range []string{"config", "vpn_link", "connection"} {
		if _, present := failedPayload[key]; present {
			t.Fatalf("renderer failure still handed out %q: %s", key, failed.Body.String())
		}
	}
	after, err := db.GetConnectionsByUserID(ctx, user)
	if err != nil || len(after) != 1 {
		t.Fatalf("compensating delete left %d connection rows (want 1), err=%v", len(after), err)
	}

	// Unconfirmed: the renderer and the final write succeed, but the operation's
	// own confirmation cannot be obtained (the worker fits no longer accepts work).
	// The caller gets the saved-but-unconfirmed envelope and no configuration.
	if err := engine.Stop(); err != nil {
		t.Fatalf("stop ingress engine: %v", err)
	}
	unconfirmed := receiptRequest(t, http.MethodPost, pattern, path,
		`{"name":"lb-three","protocol":"awg","server_id":0,"load_balanced":true}`,
		h.UserAddConnectionHandler, sess)
	assertReceiptFailure(t, unconfirmed)
	stored, err := db.GetConnectionsByUserID(ctx, user)
	if err != nil || len(stored) != 2 {
		t.Fatalf("unconfirmed add must still hold the rows it committed: %d err=%v", len(stored), err)
	}
}

// Attribution: a refused grant is reported to the operation that requested it,
// an independent operation gets its own success, and that later success cannot
// rewrite the earlier answer. A management-wide pass ticket would fail one of
// these three.
func TestUpdateUserReceiptRefusalIsOwnAnswer(t *testing.T) {
	h, db, engine := consumerEngine(t)
	ctx := t.Context()

	issuer := toggleReceiptUser(t, db, "consumer-attr-issuer", true)
	conn := consumerPeer(t, db, issuer, "10.100.0.81")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	assertToggleReceiptPeer(t, engine, conn, true)

	// The same credential moves to another principal while its recorded issuer
	// still holds it: every pass refuses to publish it for the new owner.
	transferee := toggleReceiptUser(t, db, "consumer-attr-transferee", true)
	if _, err := db.UpdateConnection(ctx, conn.ID, map[string]any{"user_id": transferee}); err != nil {
		t.Fatal(err)
	}
	refusalPass := func(label string) {
		t.Helper()
		if err := engine.ReconcilePeers(ctx); err == nil || !strings.Contains(err.Error(), "refusing to re-authorize") {
			t.Fatalf("%s: expected the standing refusal to be reported by the pass, got %v", label, err)
		}
	}
	refusalPass("after transfer")
	conn.UserID = transferee
	assertToggleReceiptPeer(t, engine, conn, false)

	refused := receiptRequest(t, http.MethodPost, "/api/users/{user_id}/update",
		"/api/users/"+transferee+"/update", `{"traffic_limit":5}`, h.UpdateUserHandler, receiptAdminSession())
	assertReceiptFailure(t, refused)

	// An independent operation, on another user with its own published peer,
	// must confirm its own withdrawal.
	independent := toggleReceiptUser(t, db, "consumer-attr-independent", true)
	other := consumerPeer(t, db, independent, "10.100.0.82")
	refusalPass("before independent operation")
	assertToggleReceiptPeer(t, engine, other, true)
	if _, err := db.ExecContext(ctx, "UPDATE users SET traffic_used = ? WHERE id = ?", int64(2<<30), independent); err != nil {
		t.Fatal(err)
	}
	ok := receiptRequest(t, http.MethodPost, "/api/users/{user_id}/update",
		"/api/users/"+independent+"/update", `{"traffic_limit":1}`, h.UpdateUserHandler, receiptAdminSession())
	if ok.Code != http.StatusOK {
		t.Fatalf("independent operation inherited another row's refusal: HTTP %d: %s", ok.Code, ok.Body.String())
	}
	assertToggleReceiptPeer(t, engine, other, false)

	// ... and the later success does not turn the earlier refusal into success.
	repeated := receiptRequest(t, http.MethodPost, "/api/users/{user_id}/update",
		"/api/users/"+transferee+"/update", `{"traffic_limit":6}`, h.UpdateUserHandler, receiptAdminSession())
	assertReceiptFailure(t, repeated)
}
