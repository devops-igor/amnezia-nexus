package vpn

import (
	"context"
	"errors"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// The caller-visible wait bound and its timeout telemetry belong to the
// receipt that owns the wait (database.PeerSyncAwaitTimeouts). The retired
// synchronizer-wide convergence wait kept its own counter; nothing counts on
// its behalf any more, and a receipt wait is counted exactly once, by its owner.
func TestPeerSyncAwaitTimeoutTelemetryCountsReceiptWait(t *testing.T) {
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
	if got := db.PeerSyncAwaitTimeouts(); got != 0 {
		t.Fatalf("fresh DB wait timeout count = %d, want 0", got)
	}
	if err := receipt.Await(t.Context()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("receipt did not time out: %v", err)
	} else if !errors.Is(err, database.ErrPeerRuntimeSync) {
		t.Fatalf("receipt timeout error is not a runtime sync failure: %v", err)
	}
	if got := db.PeerSyncAwaitTimeouts(); got != 1 {
		t.Fatalf("DB wait timeout count = %d, want 1", got)
	}
	result, terminal := receipt.Result()
	if !terminal || result.Kind != database.PeerSyncResultTimedOut {
		t.Fatalf("timed-out receipt must hold one terminal result: terminal=%v result=%+v", terminal, result)
	}
}
