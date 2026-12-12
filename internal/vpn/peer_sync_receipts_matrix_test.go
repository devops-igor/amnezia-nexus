package vpn

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func receiptResult(t *testing.T, r *database.PeerSyncReceipt, want database.PeerSyncResultKind) {
	t.Helper()
	if err := r.Seal(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	err := r.Await(ctx)
	result, ok := r.Result()
	if !ok || result.Kind != want {
		t.Fatalf("receipt: terminal=%v kind=%v want=%v err=%v", ok, result.Kind, want, err)
	}
	if want == database.PeerSyncResultConfirmed && err != nil {
		t.Fatal(err)
	}
	if want != database.PeerSyncResultConfirmed && !errors.Is(err, database.ErrPeerRuntimeSync) {
		t.Fatalf("missing sync error: %v", err)
	}
}

func receiptEnable(t *testing.T, db *database.DB, id string) *database.PeerSyncReceipt {
	t.Helper()
	ctx, r := db.BeginPeerRuntimeChange(t.Context())
	t.Cleanup(r.Release)
	if _, err := db.ToggleConnection(ctx, id, true); err != nil {
		t.Fatal(err)
	}
	if err := r.Seal(); err != nil {
		t.Fatal(err)
	}
	return r
}

// F408-06C/06E: a mixed covering pass and delayed consumption cannot copy
// another operation's refusal or overwrite the original with later success.
func TestPeerSyncReceiptMixedRefusalAndDelayedAwait(t *testing.T) {
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	denied, _ := newEnginePeer(t, svc, db, "receipt-denied")
	good, _ := newEnginePeer(t, svc, db, "receipt-independent")
	ps, _, portal := newTestPeerSynchronizer(t, svc, db)
	if err := ps.reconcileNow(t.Context()); err != nil {
		t.Fatal(err)
	}
	ps.quiesceNotifyWorker()
	a, b := portalConnOf(t, db, denied.publicKey), portalConnOf(t, db, good.publicKey)
	other, err := db.CreateUser(t.Context(), &models.User{Username: "receipt-new-principal", Role: "user", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	ps.setDesiredReaderForTest(func(ctx context.Context) (map[string]desiredPeer, int, error) {
		once.Do(func() { close(entered); <-release })
		return ps.desired(ctx)
	})
	ps.enqueuePeerReconcile()
	<-entered
	ctx, refused := db.BeginPeerRuntimeChange(t.Context())
	defer refused.Release()
	if _, err := db.UpdateConnection(ctx, a.ID, map[string]any{"user_id": other}); err != nil {
		t.Fatal(err)
	}
	if err := refused.Seal(); err != nil {
		t.Fatal(err)
	}
	ok := receiptEnable(t, db, b.ID)
	close(release)
	ps.quiesceNotifyWorker()
	receiptResult(t, ok, database.PeerSyncResultConfirmed)
	standing := receiptEnable(t, db, a.ID)
	second := receiptEnable(t, db, b.ID)
	ps.quiesceNotifyWorker()
	receiptResult(t, second, database.PeerSyncResultConfirmed)
	receiptResult(t, refused, database.PeerSyncResultRefused)
	receiptResult(t, standing, database.PeerSyncResultRefused)
	if syncHasPeerOn(t, portal, denied.publicKey, denied.assignedIP) {
		t.Fatal("refused credential installed")
	}
	if _, ok := ps.resolver.PeekOwnership(denied.publicKey); ok {
		t.Fatal("refused credential published")
	}
	if !syncHasPeerOn(t, portal, good.publicKey, good.assignedIP) {
		t.Fatal("independent peer not installed")
	}
	row, err := db.GetConnection(t.Context(), a.ID)
	if err != nil || row.UserID != other {
		t.Fatalf("durable transfer: %v", err)
	}
}

func TestPeerSyncReceiptQuietTrafficThenOwnAwait(t *testing.T) {
	for _, limit := range []int64{0, 1000} {
		t.Run(fmt.Sprint(limit), func(t *testing.T) {
			db := setupTestDB(t)
			svc := newIngressEngineService(t, db)
			peer, _ := newEnginePeer(t, svc, db, "receipt-quiet")
			conn := portalConnOf(t, db, peer.publicKey)
			if _, err := db.UpdateUser(t.Context(), conn.UserID, map[string]any{"traffic_limit": limit}); err != nil {
				t.Fatal(err)
			}
			ps, _, portal := newTestPeerSynchronizer(t, svc, db)
			entered, release := make(chan struct{}), make(chan struct{})
			var once sync.Once
			var calls atomic.Int64
			ps.setPrePublishHookForTest(func() { calls.Add(1); once.Do(func() { close(entered); <-release }) })
			r := receiptEnable(t, db, conn.ID)
			<-entered
			revision, pending := db.PeerAuthorityRevision(), ps.pending.Load()
			if _, err := db.AddUserTraffic(t.Context(), conn.UserID, 1, 2); err != nil {
				t.Fatal(err)
			}
			if db.PeerAuthorityRevision() != revision || ps.pending.Load() != pending {
				t.Fatal("quiet accounting created access work")
			}
			close(release)
			ps.quiesceNotifyWorker()
			passes := calls.Load()
			receiptResult(t, r, database.PeerSyncResultConfirmed)
			if calls.Load() != passes {
				t.Fatal("Await scheduled repair")
			}
			if !syncHasPeerOn(t, portal, peer.publicKey, peer.assignedIP) {
				t.Fatal("grant missing upstream")
			}
			owner, ok := ps.resolver.PeekOwnership(peer.publicKey)
			if !ok || owner.ConnectionID != conn.ID {
				t.Fatal("grant not selected by resolver")
			}
		})
	}
}

func TestPeerSyncReceiptRealReadFailureRecovery(t *testing.T) {
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "receipt-recover")
	ps, _, portal := newTestPeerSynchronizer(t, svc, db)
	conn := portalConnOf(t, db, peer.publicKey)
	ps.setDesiredReaderForTest(func(context.Context) (map[string]desiredPeer, int, error) {
		return nil, 0, errors.New("injected actual intent read failure")
	})
	failed := receiptEnable(t, db, conn.ID)
	ps.quiesceNotifyWorker()
	receiptResult(t, failed, database.PeerSyncResultFailed)
	ps.setDesiredReaderForTest(nil)
	recovered := receiptEnable(t, db, conn.ID)
	ps.quiesceNotifyWorker()
	receiptResult(t, recovered, database.PeerSyncResultConfirmed)
	receiptResult(t, failed, database.PeerSyncResultFailed)
	if !syncHasPeerOn(t, portal, peer.publicKey, peer.assignedIP) {
		t.Fatal("recovery missing upstream peer")
	}
}
