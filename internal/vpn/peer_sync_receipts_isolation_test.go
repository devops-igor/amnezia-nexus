package vpn

import (
	"context"
	"sync"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestPeerSyncReceiptCaptureBeforeReadRefusal(t *testing.T) {
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	denied, _ := newEnginePeer(t, svc, db, "receipt-overlap-denied")
	good, _ := newEnginePeer(t, svc, db, "receipt-overlap-good")
	ps, _, portal := newTestPeerSynchronizer(t, svc, db)
	if err := ps.reconcileNow(t.Context()); err != nil {
		t.Fatal(err)
	}
	a, b := portalConnOf(t, db, denied.publicKey), portalConnOf(t, db, good.publicKey)
	successor, err := db.CreateUser(t.Context(), &models.User{Username: "receipt-overlap-successor", Role: "user", Enabled: false})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateConnection(t.Context(), a.ID, map[string]any{"user_id": successor}); err != nil {
		t.Fatal(err)
	}
	ps.quiesceNotifyWorker()
	entered, read := make(chan struct{}), make(chan struct{})
	beforePublish, finish := make(chan struct{}), make(chan struct{})
	var onceRead, oncePublish sync.Once
	ps.setDesiredReaderForTest(func(ctx context.Context) (map[string]desiredPeer, int, error) {
		onceRead.Do(func() { close(entered); <-read })
		return ps.desired(ctx)
	})
	ps.setPrePublishHookForTest(func() { oncePublish.Do(func() { close(beforePublish); <-finish }) })
	ps.enqueuePeerReconcile()
	<-entered
	ctx, refusal := db.BeginPeerRuntimeChange(t.Context())
	defer refusal.Release()
	if _, err := db.UpdateUser(ctx, successor, map[string]any{"enabled": true}); err != nil {
		t.Fatal(err)
	}
	if err := refusal.Seal(); err != nil {
		t.Fatal(err)
	}
	grant := receiptEnable(t, db, b.ID)
	close(read)
	<-beforePublish
	if result, terminal := refusal.Result(); terminal {
		t.Fatalf("uncovered enable consumed: %+v", result)
	}
	if result, terminal := grant.Result(); terminal {
		t.Fatalf("uncovered independent grant consumed: %+v", result)
	}
	close(finish)
	ps.quiesceNotifyWorker()
	receiptResult(t, refusal, database.PeerSyncResultRefused)
	receiptResult(t, grant, database.PeerSyncResultConfirmed)
	if syncHasPeerOn(t, portal, denied.publicKey, denied.assignedIP) {
		t.Fatal("uncovered refusal installed credential")
	}
	if !syncHasPeerOn(t, portal, good.publicKey, good.assignedIP) {
		t.Fatal("covering pass withheld independent owner")
	}
}

func TestPeerSyncReceiptSameUserRefusalDoesNotPoisonDeletion(t *testing.T) {
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	a, _ := newEnginePeer(t, svc, db, "receipt-same-user-a")
	b, _ := newEnginePeer(t, svc, db, "receipt-same-user-b")
	ps, _, portal := newTestPeerSynchronizer(t, svc, db)
	if err := ps.reconcileNow(t.Context()); err != nil {
		t.Fatal(err)
	}
	first, second := portalConnOf(t, db, a.publicKey), portalConnOf(t, db, b.publicKey)
	ctx, refused := db.BeginPeerRuntimeChange(t.Context())
	defer refused.Release()
	if _, err := db.UpdateConnection(ctx, first.ID, map[string]any{"user_id": second.UserID}); err != nil {
		t.Fatal(err)
	}
	if err := refused.Seal(); err != nil {
		t.Fatal(err)
	}
	ps.quiesceNotifyWorker()
	deletion, removed := db.BeginPeerRuntimeChange(t.Context())
	defer removed.Release()
	if _, err := db.DeleteConnection(deletion, second.ID); err != nil {
		t.Fatal(err)
	}
	if err := removed.Seal(); err != nil {
		t.Fatal(err)
	}
	ps.quiesceNotifyWorker()
	receiptResult(t, removed, database.PeerSyncResultConfirmed)
	receiptResult(t, refused, database.PeerSyncResultRefused)
	if syncHasPeerOn(t, portal, b.publicKey, b.assignedIP) {
		t.Fatal("deleted sibling remains installed")
	}
	if syncHasPeerOn(t, portal, a.publicKey, a.assignedIP) {
		t.Fatal("sibling removal restored refused credential")
	}
	if _, ok := ps.resolver.PeekOwnership(b.publicKey); ok {
		t.Fatal("deleted sibling remains authorized")
	}
	row, err := db.GetConnection(t.Context(), second.ID)
	if err != nil || row != nil {
		t.Fatalf("sibling deletion not durable: %v", err)
	}
	if got := len(ps.receiptObserver().Snapshot(db.PeerAuthorityRevision())); got != 0 {
		t.Fatalf("terminal member interest retained: %d", got)
	}
}
