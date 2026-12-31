package handlers

// Issue #408 Stage II regressions: the blocking behaviours below are asserted
// through the real HTTP consumer, the real serialized worker and the in-memory
// portal device.

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

func receiptAddRequest(t *testing.T, h *Handlers, user, name string) (*httptest.ResponseRecorder, map[string]any) {
	t.Helper()
	body := `{"name":"` + name + `","protocol":"awg","server_id":0,"load_balanced":true}`
	w := receiptRequest(t, http.MethodPost, "/api/connections/add", "/api/connections/add", body,
		h.UserAddConnectionHandler, &models.SessionData{UserID: user, Role: models.RoleUser})
	return w, decodeReceiptBody(t, w)
}

func assertReceiptNoSuccessPayload(t *testing.T, payload map[string]any) {
	t.Helper()
	for _, key := range []string{"config", "vpn_link", "connection", "status"} {
		if _, present := payload[key]; present {
			t.Fatalf("unsuccessful add handed out success field %q: %v", key, payload)
		}
	}
}

func assertReceiptPeerKeyAbsent(t *testing.T, engine *vpn.IngressEngine, key string) {
	t.Helper()
	if key == "" {
		t.Fatal("peer key is empty")
	}
	if _, ok := engine.Resolver().PeekOwnership(key); ok {
		t.Fatalf("peer %s is still authorized by the resolver", key)
	}
	status, err := engine.Portal().Status()
	if err != nil {
		t.Fatal(err)
	}
	for _, peer := range status.Peers {
		if peer.PublicKey == key {
			t.Fatalf("peer %s is still installed upstream", key)
		}
	}
}

// receiptPeerAt inserts one portal peer row with an explicit creation time so
// collision-recovery ordering is deterministic.
func receiptPeerAt(t *testing.T, db *database.DB, userID, ip string, createdAt time.Time) *models.UserConnection {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	conn := &models.UserConnection{
		UserID: userID, ServerID: 0, Protocol: models.ProtocolAWG,
		ClientID:     base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()),
		ClientParams: map[string]any{"assigned_ip": ip},
		CreatedAt:    createdAt,
	}
	conn.ID, err = db.CreateConnection(t.Context(), conn)
	if err != nil {
		t.Fatal(err)
	}
	return conn
}

// receiptQuarantinePair seeds two persisted claims on one saved address and
// runs the real unscoped renderer, whose persisted-lease sweep quarantines the
// newer claimant and keeps its client key.
func receiptQuarantinePair(t *testing.T, h *Handlers, db *database.DB, triggerUser, olderUser, newerUser, ip string) (winner, loser *models.UserConnection) {
	t.Helper()
	ctx := t.Context()
	base := time.Now().Add(-2 * time.Hour)
	older := receiptPeerAt(t, db, olderUser, ip, base)
	newer := receiptPeerAt(t, db, newerUser, ip, base.Add(time.Minute))
	if _, _, err := h.vpnSvc.GenerateClientConfig(ctx, triggerUser); err != nil {
		t.Fatalf("recovery render: %v", err)
	}
	var err error
	if winner, err = db.GetConnection(ctx, older.ID); err != nil || winner == nil {
		t.Fatalf("reload winning claim: %v", err)
	}
	if loser, err = db.GetConnection(ctx, newer.ID); err != nil || loser == nil {
		t.Fatalf("reload losing claim: %v", err)
	}
	if winner.ClientID != older.ClientID || winner.ClientParams["assigned_ip"] != ip ||
		winner.ClientParams["config_regeneration_required"] != nil {
		t.Fatalf("winning claim changed unexpectedly: %+v", winner)
	}
	if loser.ClientID != newer.ClientID || loser.ClientID == "" ||
		loser.ClientParams["config_regeneration_required"] != true ||
		loser.ClientParams["quarantined_ip_collision"] != ip ||
		loser.ClientParams["assigned_ip"] != nil {
		t.Fatalf("losing claim was not quarantined with its retained key and recorded collision: %+v", loser.ClientParams)
	}
	return winner, loser
}

// TestAddLoadBalancedConnectionReceiptIndependentCollisionRecovery: a
// store-wide persisted-lease recovery write for another user's losing row must
// not decide (or fail) the requesting user's add.
func TestAddLoadBalancedConnectionReceiptIndependentCollisionRecovery(t *testing.T) {
	h, db, engine := consumerEngine(t)
	ctx := t.Context()
	requester := toggleReceiptUser(t, db, "stage2-r2-add-independent", true)
	claimA := toggleReceiptUser(t, db, "stage2-r2-collision-a", true)
	claimB := toggleReceiptUser(t, db, "stage2-r2-collision-b", true)
	base := time.Now().Add(-2 * time.Hour)
	a := receiptPeerAt(t, db, claimA, "10.100.0.94", base)
	b := receiptPeerAt(t, db, claimB, "10.100.0.94", base.Add(time.Minute))

	w, payload := receiptAddRequest(t, h, requester, "r2-independent-add")
	if w.Code != http.StatusOK {
		t.Fatalf("unrelated collision repair failed an independent add: HTTP %d: %s", w.Code, w.Body.String())
	}
	if cfg, _ := payload["config"].(string); cfg == "" {
		t.Fatalf("add returned no configuration: %s", w.Body.String())
	}
	if link, _ := payload["vpn_link"].(string); link == "" {
		t.Fatalf("add returned no VPN link: %s", w.Body.String())
	}

	var winner, loser *models.UserConnection
	for _, claim := range []*models.UserConnection{a, b} {
		row, err := db.GetConnection(ctx, claim.ID)
		if err != nil || row == nil {
			t.Fatalf("reload colliding row: %v", err)
		}
		if row.ClientParams["config_regeneration_required"] == true {
			if row.ClientID == "" || row.ClientParams["assigned_ip"] != nil ||
				row.ClientParams["quarantined_ip_collision"] != "10.100.0.94" {
				t.Fatalf("recovery did not quarantine the losing claim as expected: %+v", row.ClientParams)
			}
			loser = row
			continue
		}
		winner = row
	}
	if winner == nil || loser == nil {
		t.Fatal("expected one surviving claim and one quarantined claim")
	}
	rows, err := db.GetConnectionsByUserID(ctx, requester)
	if err != nil || len(rows) != 1 {
		t.Fatalf("requester rows: count=%d err=%v", len(rows), err)
	}
	if rows[0].ClientID == "" || rows[0].ClientParams["assigned_ip"] == nil {
		t.Fatalf("requester row lacks its issued identity: %+v", rows[0])
	}
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("follow-up reconcile: %v", err)
	}
	assertToggleReceiptPeer(t, engine, winner, true)
	assertToggleReceiptPeer(t, engine, &rows[0], true)
	assertReceiptPeerKeyAbsent(t, engine, loser.ClientID)

	// Genuine own renderer failure control: the placeholder is compensated and
	// no configuration or link is returned.
	receiptStoreFault(t, db, true)
	failed, failedPayload := receiptAddRequest(t, h, requester, "r2-own-renderer-failure")
	receiptStoreFault(t, db, false)
	if failed.Code == http.StatusOK {
		t.Fatalf("own renderer failure answered success: %s", failed.Body.String())
	}
	assertErrorCode(t, failed, "vpn_config_error")
	assertReceiptNoSuccessPayload(t, failedPayload)
	after, err := db.GetConnectionsByUserID(ctx, requester)
	if err != nil || len(after) != 1 {
		t.Fatalf("renderer failure left %d requester rows (want 1): %v", len(after), err)
	}

	// Genuine own unconfirmed grant control: with no live worker the add's own
	// grant cannot be proved, so no configuration is issued.
	if err := engine.Stop(); err != nil {
		t.Fatalf("stop ingress engine: %v", err)
	}
	unconfirmed, unconfirmedPayload := receiptAddRequest(t, h, requester, "r2-own-unconfirmed")
	if unconfirmed.Code == http.StatusOK {
		t.Fatalf("unconfirmed grant answered success: %s", unconfirmed.Body.String())
	}
	assertErrorCode(t, unconfirmed, "runtime_sync_failed")
	assertReceiptNoSuccessPayload(t, unconfirmedPayload)
}

// TestAddLoadBalancedConnectionReceiptPreGrantQuotaCrossing: a satisfied
// absence after eligibility changed is not the requested grant, so no
// configuration or link may be issued.
func TestAddLoadBalancedConnectionReceiptPreGrantQuotaCrossing(t *testing.T) {
	h, db, engine := consumerEngine(t)
	ctx := t.Context()

	// Below-limit control: with remaining quota the same add path publishes and
	// returns its configuration.
	under := toggleReceiptUser(t, db, "stage2-r2-under-quota", true)
	if ok, err := db.UpdateUser(ctx, under, map[string]any{"traffic_limit": int64(1000)}); !ok || err != nil {
		t.Fatalf("seed quota limit: ok=%v err=%v", ok, err)
	}
	if totals, err := db.AddUserTraffic(ctx, under, 100, 0); err != nil || totals.Used != 100 || totals.Limit != 1000 {
		t.Fatalf("seed below-limit usage: totals=%+v err=%v", totals, err)
	}
	okResp, okPayload := receiptAddRequest(t, h, under, "r2-below-limit")
	if okResp.Code != http.StatusOK {
		t.Fatalf("below-limit add: HTTP %d: %s", okResp.Code, okResp.Body.String())
	}
	if cfg, _ := okPayload["config"].(string); cfg == "" {
		t.Fatalf("below-limit add returned no configuration: %s", okResp.Body.String())
	}
	if link, _ := okPayload["vpn_link"].(string); link == "" {
		t.Fatalf("below-limit add returned no VPN link: %s", okResp.Body.String())
	}
	underRows, err := db.GetConnectionsByUserID(ctx, under)
	if err != nil || len(underRows) != 1 {
		t.Fatalf("below-limit rows: count=%d err=%v", len(underRows), err)
	}
	assertToggleReceiptPeer(t, engine, &underRows[0], true)

	// Crossing control: the account consumes its remaining quota after the
	// add's eligibility check and before the renderer's grant write.
	over := toggleReceiptUser(t, db, "stage2-r2-over-quota", true)
	if ok, err := db.UpdateUser(ctx, over, map[string]any{"traffic_limit": int64(1000)}); !ok || err != nil {
		t.Fatalf("seed quota limit: ok=%v err=%v", ok, err)
	}
	sibling := consumerPeer(t, db, over, "10.100.0.95")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("pre-crossing reconcile: %v", err)
	}
	assertToggleReceiptPeer(t, engine, sibling, true)

	stop := vpn.SetPreAssignmentLockHookForTest(func() {
		totals, err := db.AddUserTraffic(ctx, over, 1000, 0)
		if err != nil || totals.Used != totals.Limit {
			t.Fatalf("pre-grant quota crossing: totals=%+v err=%v", totals, err)
		}
	})
	defer stop()
	crossed, crossedPayload := receiptAddRequest(t, h, over, "r2-quota-crossed")
	stop()
	if crossed.Code == http.StatusOK {
		t.Fatalf("quota crossing before the grant answered success: %s", crossed.Body.String())
	}
	assertErrorCode(t, crossed, "runtime_sync_failed")
	assertReceiptNoSuccessPayload(t, crossedPayload)
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("post-add reconcile: %v", err)
	}
	stored, err := db.GetUser(ctx, over)
	if err != nil || stored == nil || stored.TrafficUsed < stored.TrafficLimit {
		t.Fatalf("quota crossing was not durable: %+v err=%v", stored, err)
	}
	rows, err := db.GetConnectionsByUserID(ctx, over)
	if err != nil || len(rows) == 0 {
		t.Fatalf("saved add row missing: count=%d err=%v", len(rows), err)
	}
	for i := range rows {
		assertReceiptPeerKeyAbsent(t, engine, rows[i].ClientID)
	}
}

// TestUserDeleteConnectionReceiptRecoveredQuarantine: an owner's delete of a
// peer produced by real collision recovery must succeed only when its retained
// evidence and actual cleanup are verified.
func TestUserDeleteConnectionReceiptRecoveredQuarantine(t *testing.T) {
	h, db, engine := consumerEngine(t)
	ctx := t.Context()
	trigger := toggleReceiptUser(t, db, "stage2-r2-q-trigger", true)
	olderUser := toggleReceiptUser(t, db, "stage2-r2-q-winner", true)
	newerUser := toggleReceiptUser(t, db, "stage2-r2-q-loser", true)
	winner, loser := receiptQuarantinePair(t, h, db, trigger, olderUser, newerUser, "10.100.0.94")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	assertToggleReceiptPeer(t, engine, winner, true)
	assertReceiptPeerKeyAbsent(t, engine, loser.ClientID)

	deleted := deleteConnection(t, h, &models.SessionData{UserID: loser.UserID, Role: models.RoleUser}, loser.ID)
	if deleted.Code != http.StatusOK {
		t.Fatalf("delete of recovered quarantined peer: HTTP %d: %s", deleted.Code, deleted.Body.String())
	}
	if row, err := db.GetConnection(ctx, loser.ID); err != nil || row != nil {
		t.Fatalf("durable delete did not commit: row=%v err=%v", row, err)
	}
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("post-delete reconcile: %v", err)
	}
	assertToggleReceiptPeer(t, engine, winner, true)
	assertReceiptPeerKeyAbsent(t, engine, loser.ClientID)

	// Active-peer delete positive control.
	active := deleteConnection(t, h, &models.SessionData{UserID: winner.UserID, Role: models.RoleUser}, winner.ID)
	if active.Code != http.StatusOK {
		t.Fatalf("active peer delete: HTTP %d: %s", active.Code, active.Body.String())
	}
	if row, err := db.GetConnection(ctx, winner.ID); err != nil || row != nil {
		t.Fatalf("active delete did not commit: row=%v err=%v", row, err)
	}
	assertToggleReceiptPeer(t, engine, winner, false)

	// Missing-proof negative: an arbitrary partial row (a key with neither a
	// saved address nor the recorded quarantine evidence) is not retireable.
	partialUser := toggleReceiptUser(t, db, "stage2-r2-q-partial", true)
	partial := &models.UserConnection{
		UserID: partialUser, ServerID: 0, Protocol: models.ProtocolAWG,
		ClientID: "stage2-r2-partial-key", Name: "partial-row",
	}
	var err error
	partial.ID, err = db.CreateConnection(ctx, partial)
	if err != nil {
		t.Fatal(err)
	}
	unproved := deleteConnection(t, h, &models.SessionData{UserID: partialUser, Role: models.RoleUser}, partial.ID)
	if unproved.Code == http.StatusOK {
		t.Fatalf("malformed partial delete reported success: %s", unproved.Body.String())
	}
	assertErrorCode(t, unproved, "runtime_sync_failed")
	if row, err := db.GetConnection(ctx, partial.ID); err != nil || row != nil {
		t.Fatalf("unproved partial delete did not commit: row=%v err=%v", row, err)
	}

	// Uncertainty negative: even a supported quarantine stays unconfirmed when
	// the healthy pass that proves its cleanup cannot complete.
	trigger2 := toggleReceiptUser(t, db, "stage2-r2-q-trigger2", true)
	winnerUser2 := toggleReceiptUser(t, db, "stage2-r2-q2-winner", true)
	loserUser2 := toggleReceiptUser(t, db, "stage2-r2-q2-loser", true)
	winner2, loser2 := receiptQuarantinePair(t, h, db, trigger2, winnerUser2, loserUser2, "10.100.0.93")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("second reconcile: %v", err)
	}
	assertToggleReceiptPeer(t, engine, winner2, true)
	receiptStoreFault(t, db, true)
	uncertain := deleteConnection(t, h, &models.SessionData{UserID: loser2.UserID, Role: models.RoleUser}, loser2.ID)
	receiptStoreFault(t, db, false)
	assertReceiptFailure(t, uncertain)
	if row, err := db.GetConnection(ctx, loser2.ID); err != nil || row != nil {
		t.Fatalf("unconfirmed delete did not commit: row=%v err=%v", row, err)
	}
}

// TestCompoundDeleteConsumersRequireProofForEachRecoveredIdentity covers the
// shared server-zero remove and account-delete compound callers: the supported
// quarantine identity is provably retired through the shared writer, while an
// unprovable removed identity still fails the compound.
func TestCompoundDeleteConsumersRequireProofForEachRecoveredIdentity(t *testing.T) {
	h, db, engine := consumerEngine(t)
	ctx := t.Context()

	// Server-zero remove of a recovered quarantined row through the supplied
	// client key path.
	trigger := toggleReceiptUser(t, db, "stage2-r2-rm-trigger", true)
	wUser := toggleReceiptUser(t, db, "stage2-r2-rm-winner", true)
	lUser := toggleReceiptUser(t, db, "stage2-r2-rm-loser", true)
	rmWinner, rmLoser := receiptQuarantinePair(t, h, db, trigger, wUser, lUser, "10.100.0.91")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}
	assertToggleReceiptPeer(t, engine, rmWinner, true)
	body, err := json.Marshal(models.ConnectionActionRequest{ClientID: rmLoser.ClientID, Protocol: models.ProtocolAWG})
	if err != nil {
		t.Fatal(err)
	}
	w := receiptRequest(t, http.MethodPost, "/api/servers/{server_id}/connections/remove", "/api/servers/0/connections/remove",
		string(body), h.RemoveServerConnectionHandler, receiptAdminSession())
	if w.Code != http.StatusOK {
		t.Fatalf("server-zero remove of quarantined peer: HTTP %d: %s", w.Code, w.Body.String())
	}
	if row, err := db.GetConnection(ctx, rmLoser.ID); err != nil || row != nil {
		t.Fatalf("server-zero remove did not commit: row=%v err=%v", row, err)
	}
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("post-remove reconcile: %v", err)
	}
	assertToggleReceiptPeer(t, engine, rmWinner, true)
	assertReceiptPeerKeyAbsent(t, engine, rmLoser.ClientID)

	// Account delete of a user whose only peer is an ordinary active one.
	goodUser := toggleReceiptUser(t, db, "stage2-r2-acct-good", true)
	active := consumerPeer(t, db, goodUser, "10.100.0.92")
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("account-delete reconcile: %v", err)
	}
	assertToggleReceiptPeer(t, engine, active, true)
	w = receiptRequest(t, http.MethodDelete, "/api/users/{user_id}", "/api/users/"+goodUser,
		"", h.DeleteUserHandler, receiptAdminSession())
	if w.Code != http.StatusOK {
		t.Fatalf("account delete: HTTP %d: %s", w.Code, w.Body.String())
	}
	assertToggleReceiptPeer(t, engine, active, false)
	if stored, err := db.GetUser(ctx, goodUser); err != nil || stored != nil {
		t.Fatalf("account delete did not commit: user=%v err=%v", stored, err)
	}

	// Compound account delete with one unprovable removed identity still fails
	// even though every durable removal commits.
	badUser := toggleReceiptUser(t, db, "stage2-r2-acct-bad", true)
	badActive := consumerPeer(t, db, badUser, "10.100.0.90")
	partial := &models.UserConnection{
		UserID: badUser, ServerID: 0, Protocol: models.ProtocolAWG,
		ClientID: "stage2-r2-acct-partial", Name: "partial-account-row",
	}
	var err2 error
	partial.ID, err2 = db.CreateConnection(ctx, partial)
	if err2 != nil {
		t.Fatal(err2)
	}
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("bad-account reconcile: %v", err)
	}
	assertToggleReceiptPeer(t, engine, badActive, true)
	failed := receiptRequest(t, http.MethodDelete, "/api/users/{user_id}", "/api/users/"+badUser,
		"", h.DeleteUserHandler, receiptAdminSession())
	assertReceiptFailure(t, failed)
	if stored, err := db.GetUser(ctx, badUser); err != nil || stored != nil {
		t.Fatalf("unconfirmed compound delete must still remove the user row: user=%v err=%v", stored, err)
	}
	if conns, err := db.GetConnectionsByUserID(ctx, badUser); err != nil || len(conns) != 0 {
		t.Fatalf("unconfirmed compound delete left %d rows: %v", len(conns), err)
	}
}
