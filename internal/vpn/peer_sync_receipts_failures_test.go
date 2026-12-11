package vpn

import (
	"context"
	"errors"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
)

func TestPeerSyncReceiptStatusFailureAndRetirementRecovery(t *testing.T) {
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "receipt-status")
	ps, _, portal := newTestPeerSynchronizer(t, svc, db)
	if err := ps.reconcileNow(t.Context()); err != nil {
		t.Fatal(err)
	}
	conn := portalConnOf(t, db, peer.publicKey)
	ps.setPortalDeviceForTest(statusFailDevice{real: portal})
	failed := receiptEnable(t, db, conn.ID)
	ps.quiesceNotifyWorker()
	receiptResult(t, failed, database.PeerSyncResultFailed)
	ps.setPortalDeviceForTest(portal)
	ctx, removed := db.BeginPeerRuntimeChange(t.Context())
	defer removed.Release()
	if _, err := db.DeleteConnection(ctx, conn.ID); err != nil {
		t.Fatal(err)
	}
	if err := removed.Seal(); err != nil {
		t.Fatal(err)
	}
	ps.quiesceNotifyWorker()
	receiptResult(t, removed, database.PeerSyncResultConfirmed)
	receiptResult(t, failed, database.PeerSyncResultFailed)
	row, err := db.GetConnection(t.Context(), conn.ID)
	if err != nil || row != nil {
		t.Fatalf("delete not durable: %v", err)
	}
	if syncHasPeerOn(t, portal, peer.publicKey, peer.assignedIP) {
		t.Fatal("removed identity remains upstream")
	}
	if _, ok := ps.resolver.PeekOwnership(peer.publicKey); ok {
		t.Fatal("removed identity remains published")
	}
}

type receiptVerifyFailDevice struct {
	real  portalPeerDevice
	reads int
}

func (d *receiptVerifyFailDevice) Status() (clientawg.Status, error) {
	d.reads++
	if d.reads%2 == 0 {
		return clientawg.Status{}, errors.New("injected post-repair status failure")
	}
	return d.real.Status()
}
func (d *receiptVerifyFailDevice) AddPeer(p clientawg.Peer) error { return d.real.AddPeer(p) }
func (d *receiptVerifyFailDevice) RemovePeer(k string) error      { return d.real.RemovePeer(k) }

func TestPeerSyncReceiptStablePeerNeedsPostRepairVerification(t *testing.T) {
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "receipt-verify")
	ps, _, portal := newTestPeerSynchronizer(t, svc, db)
	if err := ps.reconcileNow(t.Context()); err != nil {
		t.Fatal(err)
	}
	conn := portalConnOf(t, db, peer.publicKey)
	ps.setPortalDeviceForTest(&receiptVerifyFailDevice{real: portal})
	r := receiptEnable(t, db, conn.ID)
	ps.quiesceNotifyWorker()
	receiptResult(t, r, database.PeerSyncResultFailed)
	ps.setPortalDeviceForTest(portal)
	recovery := receiptEnable(t, db, conn.ID)
	ps.quiesceNotifyWorker()
	receiptResult(t, recovery, database.PeerSyncResultConfirmed)
	receiptResult(t, r, database.PeerSyncResultFailed)
}

// A failure of the last durable projection cannot certify even a peer which
// was already installed/verified in the mutating half of this very pass.
func TestPeerSyncReceiptFinalReadFailure(t *testing.T) {
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "receipt-final-read")
	ps, _, _ := newTestPeerSynchronizer(t, svc, db)
	conn := portalConnOf(t, db, peer.publicKey)
	calls := 0
	ps.setDesiredReaderForTest(func(ctx context.Context) (map[string]desiredPeer, int, error) {
		calls++
		if calls%2 == 0 {
			return nil, 0, errors.New("injected final authority read failure")
		}
		return ps.desired(ctx)
	})
	r := receiptEnable(t, db, conn.ID)
	ps.quiesceNotifyWorker()
	receiptResult(t, r, database.PeerSyncResultFailed)
	if _, ok := ps.resolver.PeekOwnership(peer.publicKey); ok {
		t.Fatal("failed publication left owner")
	}
}
