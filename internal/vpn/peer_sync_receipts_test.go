package vpn

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
)

// This exercises real SQL, the serialized worker and the actual AWG device;
// observing idle is only a barrier, never the operation's answer.
func TestPeerSyncReceiptWorkerConfirmsOwnEffect(t *testing.T) {
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "receipt-worker")
	ps, _, portal := newTestPeerSynchronizer(t, svc, db)
	ctx, receipt := db.BeginPeerRuntimeChange(t.Context())
	defer receipt.Release()
	conn := portalConnOf(t, db, peer.publicKey)
	t.Logf("connection protocol=%q server=%d key-present=%v ip=%v", conn.Protocol, conn.ServerID, conn.ClientID != "", conn.ClientParams["assigned_ip"])
	if _, err := db.ToggleConnection(ctx, conn.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := receipt.Seal(); err != nil {
		t.Fatal(err)
	}
	ps.quiesceNotifyWorker()
	result, terminal := receipt.Result()
	if !terminal || result.Kind != database.PeerSyncResultConfirmed {
		t.Fatalf("own effect not confirmed: terminal=%v result=%+v", terminal, result)
	}
	if !syncHasPeerOn(t, portal, peer.publicKey, peer.assignedIP) {
		t.Fatal("confirmed without exact upstream assignment")
	}
	owner, ok := ps.resolver.PeekOwnership(peer.publicKey)
	if !ok || owner.ConnectionID != conn.ID || owner.UserID != conn.UserID || owner.IP.String() != peer.assignedIP {
		t.Fatalf("confirmed without exact resolver owner: %+v", owner)
	}
	wait, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := receipt.Await(wait); err != nil {
		t.Fatal(err)
	}
	if errors.Is(result.Err, database.ErrPeerRuntimeSync) {
		t.Fatal(result.Err)
	}
}
