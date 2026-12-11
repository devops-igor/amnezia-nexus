package vpn

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
)

// F408-06D: an N pass can read N+1 but cannot settle it. The first final
// publication is parked to inspect the exact receipt before a covering pass.
func TestPeerSyncReceiptCaptureBeforeRead(t *testing.T) {
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "receipt-coverage")
	ps, _, _ := newTestPeerSynchronizer(t, svc, db)
	conn := portalConnOf(t, db, peer.publicKey)
	entered, read := make(chan struct{}), make(chan struct{})
	published, finish := make(chan struct{}), make(chan struct{})
	var onceRead, oncePublish sync.Once
	ps.setDesiredReaderForTest(func(ctx context.Context) (map[string]desiredPeer, int, error) {
		onceRead.Do(func() { close(entered); <-read })
		return ps.desired(ctx)
	})
	ps.setPrePublishHookForTest(func() { oncePublish.Do(func() { close(published); <-finish }) })
	ps.enqueuePeerReconcile()
	<-entered
	r := receiptEnable(t, db, conn.ID)
	close(read)
	<-published
	if result, terminal := r.Result(); terminal {
		t.Fatalf("uncovered operation settled: %+v", result)
	}
	close(finish)
	ps.quiesceNotifyWorker()
	receiptResult(t, r, database.PeerSyncResultConfirmed)
}

// Retire is a memory-only transition: receipt completion cannot wait for the
// pass's runtime lock/device drain. That old pass keeps its immutable observer.
func TestPeerSyncReceiptStoppedPendingLateFinisher(t *testing.T) {
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "receipt-stopped")
	ps, stop, _ := newTestPeerSynchronizer(t, svc, db)
	conn := portalConnOf(t, db, peer.publicKey)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	ps.setPrePublishHookForTest(func() { once.Do(func() { close(entered); <-release }) })
	r := receiptEnable(t, db, conn.ID)
	<-entered
	retired := make(chan struct{})
	go func() { ps.retireReceiptObserver(); close(retired) }()
	select {
	case <-retired:
	case <-time.After(time.Second):
		t.Fatal("Retire waited for runtime drain")
	}
	receiptResult(t, r, database.PeerSyncResultStopped)
	close(release)
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	receiptResult(t, r, database.PeerSyncResultStopped)
	if got := len(ps.receiptObserver().Snapshot(db.PeerAuthorityRevision())); got != 0 {
		t.Fatalf("old generation retained %d members", got)
	}
}

// Post-commit dispatch is an actual writer boundary, not a test identity. The
// receipt is abandoned before delayed Publish; the worker must still enforce.
func TestPeerSyncReceiptAbandonedBeforeDelayedPublish(t *testing.T) {
	for _, releaseReceipt := range []bool{false, true} {
		t.Run(map[bool]string{false: "cancel", true: "release"}[releaseReceipt], func(t *testing.T) {
			db := setupTestDB(t)
			svc := newIngressEngineService(t, db)
			peer, _ := newEnginePeer(t, svc, db, "receipt-abandoned")
			ps, _, portal := newTestPeerSynchronizer(t, svc, db)
			if err := ps.reconcileNow(t.Context()); err != nil {
				t.Fatal(err)
			}
			conn := portalConnOf(t, db, peer.publicKey)
			entered, dispatch := make(chan struct{}), make(chan struct{})
			var once sync.Once
			detach := db.SubscribePeerRevokes(revokeDispatcherRecorderFunc(func(context.Context, database.PeerRevokeEvent) { once.Do(func() { close(entered); <-dispatch }) }))
			defer detach()
			parent, cancel := context.WithCancel(t.Context())
			defer cancel()
			ctx, r := db.BeginPeerRuntimeChange(parent)
			defer r.Release()
			wrote := make(chan error, 1)
			go func() { _, err := db.ToggleConnection(ctx, conn.ID, false); wrote <- err }()
			<-entered
			row, err := db.GetConnection(t.Context(), conn.ID)
			if err != nil || row.ClientParams["disabled"] != true {
				t.Fatalf("write not durable before dispatch: %v", err)
			}
			ps.enqueuePeerReconcile()
			ps.quiesceNotifyWorker()
			if _, terminal := r.Result(); terminal {
				t.Fatal("unready registration settled")
			}
			want := database.PeerSyncResultCanceled
			if releaseReceipt {
				r.Release()
				want = database.PeerSyncResultReleased
			} else {
				cancel()
				_ = r.Await(parent)
			}
			close(dispatch)
			if err := <-wrote; err != nil {
				t.Fatal(err)
			}
			ps.quiesceNotifyWorker()
			receiptResult(t, r, want)
			if syncHasPeerOn(t, portal, peer.publicKey, peer.assignedIP) {
				t.Fatal("abandonment suppressed durable removal")
			}
			if _, ok := ps.resolver.PeekOwnership(peer.publicKey); ok {
				t.Fatal("abandonment left resolver authority")
			}
			if got := len(ps.receiptObserver().Snapshot(db.PeerAuthorityRevision())); got != 0 {
				t.Fatalf("abandoned members retained: %d", got)
			}
		})
	}
}

func TestPeerSyncReceiptDispatchBlockedRestoreRearmed(t *testing.T) {
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "receipt-dispatch")
	ps, _, portal := newTestPeerSynchronizer(t, svc, db)
	if err := ps.reconcileNow(t.Context()); err != nil {
		t.Fatal(err)
	}
	conn := portalConnOf(t, db, peer.publicKey)
	entered, dispatch := make(chan struct{}), make(chan struct{})
	var once sync.Once
	detach := db.SubscribePeerRevokes(revokeDispatcherRecorderFunc(func(context.Context, database.PeerRevokeEvent) { once.Do(func() { close(entered); <-dispatch }) }))
	defer detach()
	done := make(chan error, 1)
	go func() { _, err := db.ToggleConnection(t.Context(), conn.ID, false); done <- err }()
	<-entered
	restore := receiptEnable(t, db, conn.ID)
	ps.quiesceNotifyWorker()
	if result, terminal := restore.Result(); terminal {
		t.Fatalf("restore certified before older revoke dispatched: %+v", result)
	}
	close(dispatch)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	ps.quiesceNotifyWorker()
	receiptResult(t, restore, database.PeerSyncResultConfirmed)
	if !syncHasPeerOn(t, portal, peer.publicKey, peer.assignedIP) {
		t.Fatal("restore not enforced after dispatch completion")
	}
	if _, ok := ps.resolver.PeekOwnership(peer.publicKey); !ok {
		t.Fatal("restore not published")
	}
}

func TestPeerSyncReceiptRemovalFailureCannotConfirm(t *testing.T) {
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "receipt-remove-failure")
	ps, _, portal := newTestPeerSynchronizer(t, svc, db)
	if err := ps.reconcileNow(t.Context()); err != nil {
		t.Fatal(err)
	}
	conn := portalConnOf(t, db, peer.publicKey)
	device := newFaultyRemovalDevice(portal, peer.publicKey)
	close(device.gate)
	ps.setPortalDeviceForTest(device)
	ctx, r := db.BeginPeerRuntimeChange(t.Context())
	defer r.Release()
	if _, err := db.ToggleConnection(ctx, conn.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := r.Seal(); err != nil {
		t.Fatal(err)
	}
	ps.quiesceNotifyWorker()
	receiptResult(t, r, database.PeerSyncResultFailed)
	if !syncHasPeerOn(t, portal, peer.publicKey, peer.assignedIP) {
		t.Fatal("failure injection did not retain upstream peer")
	}
	ps.setPortalDeviceForTest(portal)
	ps.enqueuePeerReconcile()
	ps.quiesceNotifyWorker()
	if syncHasPeerOn(t, portal, peer.publicKey, peer.assignedIP) {
		t.Fatal("background repair did not recover")
	}
	receiptResult(t, r, database.PeerSyncResultFailed)
	if !errors.Is(func() error { v, _ := r.Result(); return v.Err }(), database.ErrPeerRuntimeSync) {
		t.Fatal("lost terminal failure")
	}
}
