package vpn

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
)

// The first real pass retires C1 and publishes same-key C2 while C1's
// registration is still unready. A later covering pass must consume THAT
// predecessor's barrier, not require another removal of the live successor.
func TestPeerSyncReceiptDelayedRemovalRetainsPredecessorBarrier(t *testing.T) {
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "receipt-delayed-retirement")
	ip := netip.MustParseAddr(peer.assignedIP)
	engine := startEngine(t, svc, "receipt-retirement-portal", []clientawg.Peer{
		{PublicKey: peer.publicKey, AllowedIP: netip.PrefixFrom(ip, 32)},
	})
	ps := engine.peerSync
	ps.quiesceNotifyWorker()
	old := portalConnOf(t, db, peer.publicKey)
	oldSession := admitThroughRouter(t, svc, engine, ip, 0x40818001)
	device := &countingDevice{real: engine.Portal()}
	ps.setPortalDeviceForTest(device)
	var passes atomic.Int64
	ps.setPrePublishHookForTest(func() { passes.Add(1) })

	entered, publish := make(chan struct{}), make(chan struct{})
	var once, resume sync.Once
	resumeWriter := func() { resume.Do(func() { close(publish) }) }
	// Finish the real routing revoke BEFORE parking, but withhold Publish.
	// The outstanding token must still block C2 confirmation, not C1 proof
	// retention. No delayed key-scoped revoke can hit C2 after this barrier.
	detach := db.SubscribePeerRevokes(revokeDispatcherRecorderFunc(func(ctx context.Context, event database.PeerRevokeEvent) {
		svc.RecordPeerRevoke(ctx, event)
		once.Do(func() { close(entered); <-publish })
	}))
	defer detach()
	defer resumeWriter()
	ctx, removal := db.BeginPeerRuntimeChange(t.Context())
	defer removal.Release()
	wrote := make(chan error, 1)
	go func() { _, err := db.DeleteConnection(ctx, old.ID); wrote <- err }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("delete did not reach committed pre-Publish boundary")
	}
	if row, err := db.GetConnection(t.Context(), old.ID); err != nil || row != nil {
		t.Fatalf("C1 deletion was not durable: %v", err)
	}
	if got := len(ps.receiptObserver().Snapshot(db.PeerAuthorityRevision())); got != 0 {
		t.Fatalf("Snapshot exposed %d unready members", got)
	}

	grantCtx, grant := db.BeginPeerRuntimeChange(t.Context())
	defer grant.Release()
	successor := old
	successor.ID = ""
	newID, err := db.CreateConnection(grantCtx, &successor)
	if err != nil {
		t.Fatal(err)
	}
	if err := grant.Seal(); err != nil {
		t.Fatal(err)
	}
	ps.enqueuePeerReconcile() // independent wake; C1 is still unready
	ps.quiesceNotifyWorker()
	if result, terminal := removal.Result(); terminal {
		t.Fatalf("unready C1 settled before Publish: %+v", result)
	}
	if result, terminal := grant.Result(); terminal {
		t.Fatalf("C2 confirmed across outstanding dispatch: %+v", result)
	}
	added, removed := device.churn()
	if len(added) != 1 || len(removed) != 1 || added[0] != peer.publicKey || removed[0] != peer.publicKey {
		t.Fatalf("handoff did not perform exactly one remove/join/re-add: adds=%d removes=%d", len(added), len(removed))
	}
	owner, ok := ps.resolver.PeekOwnership(peer.publicKey)
	if !ok || owner.ConnectionID != newID || owner.UserID != old.UserID || owner.IP != ip {
		t.Fatalf("C2 not independently published: owner=%+v", owner)
	}
	if !syncHasPeerOn(t, engine.Portal(), peer.publicKey, peer.assignedIP) {
		t.Fatal("C2 not verified upstream")
	}
	if current, exists := svc.sessionMgr.GetSessionSnapshotByPeer(peer.publicKey); exists && current.ID == oldSession.ID {
		t.Fatal("C1 session survived handoff")
	}
	if row, err := db.GetVPNSessionByID(t.Context(), oldSession.ID); err != nil || row != nil {
		t.Fatalf("C1 durable session close remains owed: %v", err)
	}
	assertTotalBackendCount(t, svc, 0)
	t.Logf("retirement barriers: committed-unready=1 passes-before-Publish=%d upstream-removes=%d upstream-adds=%d", passes.Load(), len(removed), len(added))

	resumeWriter()
	select {
	case err := <-wrote:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("delete did not finish Publish")
	}
	ps.quiesceNotifyWorker()
	receiptResult(t, grant, database.PeerSyncResultConfirmed)
	added, removed = device.churn()
	if len(added) != 1 || len(removed) != 1 {
		t.Fatalf("receipt proof revoked successor again: adds=%d removes=%d", len(added), len(removed))
	}
	if owner, ok := ps.resolver.PeekOwnership(peer.publicKey); !ok || owner.ConnectionID != newID {
		t.Fatal("delayed Publish withdrew the successor")
	}
	t.Logf("retirement barriers: writer-Publish-returned=1 passes-total=%d upstream-removes=%d upstream-adds=%d", passes.Load(), len(removed), len(added))
	// Assert before Await can manufacture a timeout: this is the actual
	// current implementation's Failed verdict after losing C1's evidence.
	if err := removal.Seal(); err != nil {
		t.Fatal(err)
	}
	result, terminal := removal.Result()
	if !terminal || result.Kind != database.PeerSyncResultConfirmed {
		t.Fatalf("retired C1 lost predecessor barrier after delayed Publish: terminal=%v kind=%v want=%v", terminal, result.Kind, database.PeerSyncResultConfirmed)
	}
	if got := len(ps.receiptObserver().Snapshot(db.PeerAuthorityRevision())); got != 0 {
		t.Fatalf("settled members retained: %d", got)
	}
}
