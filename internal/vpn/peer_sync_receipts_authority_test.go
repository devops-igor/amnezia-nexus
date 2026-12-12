package vpn

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestPeerSyncReceiptOrdinaryEnableRetainsRefusal(t *testing.T) {
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "receipt-original-holder")
	good, _ := newEnginePeer(t, svc, db, "receipt-quota-control")
	ps, _, portal := newTestPeerSynchronizer(t, svc, db)
	if err := ps.reconcileNow(t.Context()); err != nil {
		t.Fatal(err)
	}
	conn := portalConnOf(t, db, peer.publicKey)
	independent := portalConnOf(t, db, good.publicKey)
	user, err := db.CreateUser(t.Context(), &models.User{Username: "receipt-disabled-successor", Role: "user", Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateConnection(t.Context(), conn.ID, map[string]any{"user_id": user}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateUser(t.Context(), independent.UserID, map[string]any{"traffic_limit": 10}); err != nil {
		t.Fatal(err)
	}
	ps.quiesceNotifyWorker()
	parent := t.Context()
	ctx, r := db.BeginPeerRuntimeChange(parent)
	defer r.Release()
	if _, err := db.UpdateUser(ctx, user, map[string]any{"enabled": true}); err != nil {
		t.Fatal(err)
	}
	if err := r.Seal(); err != nil {
		t.Fatal(err)
	}
	ps.quiesceNotifyWorker()
	result, terminal := r.Result()
	if !terminal || result.Kind != database.PeerSyncResultRefused {
		t.Fatalf("ordinary enable: %+v terminal=%v", result, terminal)
	}
	// Genuine independent quota-crossing background work finishes BEFORE Await.
	if _, err := db.AddUserTraffic(parent, independent.UserID, 11, 0); err != nil {
		t.Fatal(err)
	}
	ps.quiesceNotifyWorker()
	if syncHasPeerOn(t, portal, good.publicKey, good.assignedIP) {
		t.Fatal("independent crossing did not retire peer")
	}
	// Another MANAGEMENT operation with the exact same parent context succeeds.
	otherCtx, other := db.BeginPeerRuntimeChange(parent)
	defer other.Release()
	if _, err := db.UpdateUser(otherCtx, independent.UserID, map[string]any{"traffic_limit": 100}); err != nil {
		t.Fatal(err)
	}
	if err := other.Seal(); err != nil {
		t.Fatal(err)
	}
	ps.quiesceNotifyWorker()
	receiptResult(t, other, database.PeerSyncResultConfirmed)
	receiptResult(t, r, database.PeerSyncResultRefused)
	stored, err := db.GetUserByID(parent, user)
	if err != nil || !stored.Enabled {
		t.Fatalf("enable not saved: %v", err)
	}
	if syncHasPeerOn(t, portal, peer.publicKey, peer.assignedIP) {
		t.Fatal("refused enable installed peer")
	}
	if _, ok := ps.resolver.PeekOwnership(peer.publicKey); ok {
		t.Fatal("refused enable published peer")
	}
}

func TestPeerSyncReceiptFinalFenceAndLateConflict(t *testing.T) {
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "receipt-fence")
	ps, _, _ := newTestPeerSynchronizer(t, svc, db)
	conn := portalConnOf(t, db, peer.publicKey)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	ps.setPreSwapHookForTest(func() { once.Do(func() { close(entered); <-release }) })
	grant := receiptEnable(t, db, conn.ID)
	<-entered
	started, done := make(chan struct{}), make(chan error, 1)
	go func() { close(started); _, err := db.ToggleConnection(t.Context(), conn.ID, false); done <- err }()
	<-started
	select {
	case err := <-done:
		t.Fatalf("writer crossed final authority exclusion: %v", err)
	default:
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	ps.quiesceNotifyWorker()
	// Settle must occur before the competing writer can supersede this grant.
	receiptResult(t, grant, database.PeerSyncResultConfirmed)
}

func TestPeerSyncReceiptRestartCannotAdoptOldPass(t *testing.T) {
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "receipt-restart")
	ps, stopOld, _ := newTestPeerSynchronizer(t, svc, db)
	conn := portalConnOf(t, db, peer.publicKey)
	old := ps.receiptObserver()
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	ps.setPrePublishHookForTest(func() { once.Do(func() { close(entered); <-release }) })
	first := receiptEnable(t, db, conn.ID)
	<-entered
	old.Retire()
	// Exercise the actual bounded-drain stop, not a simulated lifecycle.
	previous := peerSyncDrainTimeout
	peerSyncDrainTimeout = time.Millisecond
	if err := stopOld(); err == nil {
		t.Fatal("parked pass unexpectedly drained")
	}
	peerSyncDrainTimeout = previous
	stopNew, err := ps.startNotifyWorker()
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := stopNew(); err != nil {
			t.Error(err)
		}
	}()
	second := receiptEnable(t, db, conn.ID)
	if old.Generation() == ps.receiptObserver().Generation() {
		t.Fatal("restart reused observer generation")
	}
	receiptResult(t, first, database.PeerSyncResultStopped)
	if result, terminal := second.Result(); terminal {
		t.Fatalf("new generation settled without proof: %+v", result)
	}
	close(release)
	ps.quiesceNotifyWorker()
	receiptResult(t, second, database.PeerSyncResultConfirmed)
	receiptResult(t, first, database.PeerSyncResultStopped)
	// An explicitly delayed old-generation enqueue cannot affect the new queue.
	before := ps.pending.Load()
	if ps.enqueueReceiptGeneration(1) {
		t.Fatal("retired enqueue accepted")
	}
	if ps.pending.Load() != before {
		t.Fatal("retired enqueue changed live queue accounting")
	}
}

// A required DB without an attached worker cannot certify an eligible grant.
func TestPeerSyncReceiptRequiredServiceWithoutObserver(t *testing.T) {
	db := setupTestDB(t)
	db.RequirePeerRuntimeSync()
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "receipt-unavailable")
	conn := portalConnOf(t, db, peer.publicKey)
	r := receiptEnable(t, db, conn.ID)
	receiptResult(t, r, database.PeerSyncResultUnavailable)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := r.Await(ctx); err == nil {
		t.Fatal("unavailable grant returned success")
	}
}
