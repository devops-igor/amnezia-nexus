package vpn

import (
	"context"
	"errors"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestPeerSyncConvergeTimeoutsIncludesReceiptWait(t *testing.T) {
	// Keep the real ten-second bound here: the receipt's channels and lifetime
	// timer originate outside a synthetic-time bubble alongside the SQL write.
	db := setupTestDB(t)
	observer, err := db.AttachPeerRuntimeSync(func() bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	defer observer.Retire()
	ctx, receipt := db.BeginPeerRuntimeChange(t.Context())
	defer receipt.Release()
	user := &models.User{Username: "timeout-telemetry", Enabled: true}
	userID, err := db.CreateUser(t.Context(), user)
	if err != nil {
		t.Fatal(err)
	}
	conn := &models.UserConnection{UserID: userID, Protocol: models.ProtocolAWG, ClientID: "pending-key",
		ClientParams: map[string]any{"assigned_ip": "192.0.2.1"}}
	if _, err := db.CreateConnection(ctx, conn); err != nil {
		t.Fatal(err)
	}
	ps := &peerSynchronizer{db: db}
	ps.timeouts.Store(2)
	if got := ps.ConvergeTimeouts(); got != 2 {
		t.Fatalf("legacy timeout count changed: %d", got)
	}
	if err := receipt.Await(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("receipt did not time out: %v", err)
	}
	if got := db.PeerSyncAwaitTimeouts(); got != 1 {
		t.Fatalf("DB wait timeout count = %d, want 1", got)
	}
	if got := ps.ConvergeTimeouts(); got != 3 {
		t.Fatalf("combined timeout count = %d, want 3", got)
	}
	if got := new(peerSynchronizer).ConvergeTimeouts(); got != 0 {
		t.Fatalf("DB-less timeout count = %d, want 0", got)
	}
}
