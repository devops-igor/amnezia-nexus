package tunnel

// The pool's no-op branch is an order-scoped decision like any other write.
//
// SetTunnelEnabled answered nil for a request whose administrative state already matched,
// before it asked who owns the order. Its callers record the disable (or the enable) on
// the strength of that nil, so a superseded attempt's no-op was indistinguishable from an
// effect that happened. The decision is asked here, at the boundary that owns it, and the
// entitled caller's no-op must stay a no-op that persists nothing.

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// seedTunnelOwnershipOrder records an order carrying an approved setup job at generation
// 1, then hands the row to another attempt the way the saved installer's claim does.
func seedTunnelOwnershipOrder(t *testing.T, db *database.DB) (orderID string, generation int64) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	orderID = fmt.Sprintf("ord_tunnel_enabled_%d", now.UnixNano())
	if err := db.InsertGigahostOrder(ctx, &models.GigahostOrder{
		OrderID: orderID, Status: "deploying", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("seed order: %v", err)
	}
	if err := db.CreateGigahostSetupIntent(ctx, &models.GigahostSetupIntent{
		OrderID: orderID, State: models.SetupStateReadyForSetup, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("seed setup intent: %v", err)
	}
	if _, err := db.SQLDB().ExecContext(ctx,
		`UPDATE gigahost_setup_intents SET install_generation = ? WHERE order_id = ?`,
		int64(1), orderID); err != nil {
		t.Fatalf("seed the setup generation: %v", err)
	}
	return orderID, 1
}

func TestSetTunnelEnabledNoOpIsAnOrderScopedDecision(t *testing.T) {
	ctx := context.Background()
	db := setupTestDB(t)
	pool := NewPool(db)

	serverID, err := db.CreateServer(ctx, &models.Server{Name: "noop-ownership", Host: "192.0.2.121"})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	if _, err := pool.AddTunnel(ctx, serverID, "192.0.2.121:51820", "key-noop"); err != nil {
		t.Fatalf("add tunnel: %v", err)
	}
	if err := pool.SetTunnelEnabled(ctx, serverID, false, models.DisableReasonAdmin); err != nil {
		t.Fatalf("disable the fixture backend: %v", err)
	}
	disabled, err := pool.GetTunnel(serverID)
	if err != nil || disabled == nil || disabled.Enabled {
		t.Fatalf("fixture backend must be disabled: %+v (err %v)", disabled, err)
	}

	orderID, generation := seedTunnelOwnershipOrder(t, db)
	scope := func(saved bool) context.Context {
		return models.WithSetupAttemptScope(context.Background(), models.SetupAttemptScope{
			OrderID: orderID, Generation: generation, HasJob: true, Saved: saved,
		})
	}

	// Control: a caller that is not acting for an order's setup is unaffected.
	if err := pool.SetTunnelEnabled(ctx, serverID, false, models.DisableReasonAdmin); err != nil {
		t.Fatalf("a generic caller's no-op must stay a no-op: %v", err)
	}

	// The order changes hands: the immediate attempt's identity is now stale.
	claimed, ok, claimErr := db.ClaimGigahostSetupInstall(ctx, orderID)
	if claimErr != nil || !ok {
		t.Fatalf("claim the order: ok=%v err=%v", ok, claimErr)
	}
	if err := pool.SetTunnelEnabled(scope(false), serverID, false, models.DisableReasonAdmin); !errors.Is(err, database.ErrSetupAttemptSuperseded) {
		t.Fatalf("a superseded no-op must be refused by the ownership decision, got: %v", err)
	}

	// The installer that owns the order is entitled, and its no-op persists nothing.
	if err := pool.SetTunnelEnabled(models.WithSetupAttemptScope(context.Background(), models.SetupAttemptScope{
		OrderID: orderID, Generation: claimed.InstallGeneration, HasJob: true, Saved: true,
	}), serverID, false, models.DisableReasonAdmin); err != nil {
		t.Fatalf("an entitled no-op must stay a no-op: %v", err)
	}

	after, err := pool.GetTunnel(serverID)
	if err != nil || after == nil {
		t.Fatalf("read the backend after the no-ops: %v", err)
	}
	if after.Enabled || after.StateVersion != disabled.StateVersion {
		t.Fatalf("a no-op must change neither state nor version: before=%+v after=%+v", disabled, after)
	}
}
