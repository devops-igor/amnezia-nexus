package vpn

// What a REFUSED disable must leave behind: nothing.
//
// The two defects covered here were the same mistake in two places - a runtime effect
// taken before the store's own ownership decision had been asked.
//
//  1. disableBackendLocked moved the administrative-epoch counter first. A disable the
//     store then refused still invalidated an enable that was already in flight, so the
//     owner's installer aborted its own enablement ("backend was administratively
//     disabled") for a disable that never committed.
//  2. Pool.SetTunnelEnabled answered nil for any request whose administrative state
//     already matched, before it asked that decision at all. A superseded attempt's
//     no-op disable was reported as successful, and DisableBackend went on to record the
//     disable as observed and tear the backend down.
//
// The decision belongs to the write that commits it, which is the only place it can be
// asked for a call that persists nothing of its own. These cases make ownership change
// while DisableBackend is already running - the pool's seam runs inside the call, after
// the entry refusal has admitted the attempt - so the refusal lands where the mutation
// would have started, and both directions are asserted against the same fixture shape.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// seedDisableOwnershipOrder records one order carrying an approved setup job at
// generation 1. That is the state an immediate attempt is admitted from, and it is one
// claim away from the saved installer owning the order instead.
func seedDisableOwnershipOrder(t *testing.T, db *database.DB) (orderID string, generation int64) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	orderID = fmt.Sprintf("ord_disable_ownership_%d", now.UnixNano())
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
	// The generation is the fencing token a claim advances, so the fixture starts at 1
	// rather than at the column's zero default.
	if _, err := db.SQLDB().ExecContext(ctx,
		`UPDATE gigahost_setup_intents SET install_generation = ? WHERE order_id = ?`,
		generation, orderID); err != nil {
		t.Fatalf("seed the setup generation: %v", err)
	}
	return orderID, generation
}

// claimedGeneration reads the fencing token the installer now holds.
func claimedGeneration(t *testing.T, db *database.DB, orderID string) int64 {
	t.Helper()
	intent, found, err := db.GetGigahostSetupIntent(context.Background(), orderID)
	if err != nil || !found || intent == nil {
		t.Fatalf("read the claimed setup intent: found=%v err=%v", found, err)
	}
	return intent.InstallGeneration
}

// immediateDisableContext is the identity the administrator's request carries.
func immediateDisableContext(orderID string, generation int64) context.Context {
	return models.WithSetupAttemptScope(context.Background(), models.SetupAttemptScope{
		OrderID: orderID, Generation: generation, HasJob: true,
	})
}

// savedDisableContext is the identity the supervised installer carries once it has
// claimed the order at generation.
func savedDisableContext(orderID string, generation int64) context.Context {
	return models.WithSetupAttemptScope(context.Background(), models.SetupAttemptScope{
		OrderID: orderID, Generation: generation, HasJob: true, Saved: true,
	})
}

// claimInsideTheDisable installs the pool seam that models the order changing hands
// while DisableBackend is in progress, and returns the order id it claimed.
func claimInsideTheDisable(t *testing.T, svc *Service, db *database.DB, orderID string) {
	t.Helper()
	claimed := false
	svc.SetTunnelEnabledHookForTest(func(hookCtx context.Context, _ int64, _ bool, _ string) error {
		if claimed {
			return nil
		}
		claimed = true
		_, ok, err := db.ClaimGigahostSetupInstall(hookCtx, orderID)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("fixture: the ownership change did not take the order")
		}
		return nil
	})
	t.Cleanup(func() { svc.SetTunnelEnabledHookForTest(nil) })
}

// TestSupersededDisableLeavesAnInFlightEnablementAlone is the high finding.
//
// An enable is in flight: it captured the administrative epoch it must still find when
// it commits. A second attempt disables the same backend, passes its own entry refusal,
// and only then loses the order. The disable commits nothing, so the enablement must
// still complete - and the same fixture without the ownership change must still abort it.
func TestSupersededDisableLeavesAnInFlightEnablementAlone(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name             string
		orderChangesHand bool
		wantRefusal      bool
	}{
		{name: "the attempt that lost the order", orderChangesHand: true, wantRefusal: true},
		{name: "the attempt that still owns it", wantRefusal: false},
	} {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			db := setupTestDB(t)
			svc, s1ID, _, _, _ := setupTestVPNService(t, db)
			defer closeBackendDevices(svc)
			if err := svc.pool.SyncFromDB(ctx); err != nil {
				t.Fatalf("SyncFromDB: %v", err)
			}
			// The backend is serving, and its device is attached.
			if err := svc.pool.SetTunnelEnabled(ctx, s1ID, true, models.DisableReasonNone); err != nil {
				t.Fatalf("enable the fixture backend: %v", err)
			}
			serving, err := svc.pool.GetTunnel(s1ID)
			if err != nil || serving == nil {
				t.Fatalf("read the serving backend: %v", err)
			}
			// The enable in flight captured this when it started.
			startEpoch := svc.adminDisableEpoch[s1ID]

			orderID, generation := seedDisableOwnershipOrder(t, db)
			if tc.orderChangesHand {
				claimInsideTheDisable(t, svc, db, orderID)
			}

			disableErr := svc.DisableBackend(immediateDisableContext(orderID, generation), s1ID)

			after, readErr := svc.pool.GetTunnel(s1ID)
			if readErr != nil || after == nil {
				t.Fatalf("read the backend after the disable: %v", readErr)
			}
			stored, storeErr := db.GetBackendTunnel(ctx, serving.ID)
			if storeErr != nil || stored == nil {
				t.Fatalf("read the durable backend: %v", storeErr)
			}

			if !tc.wantRefusal {
				// Control: the entitled attempt's disable is a real disable, and it is the
				// administrative epoch moving that aborts the in-flight enable. Without
				// this direction a "bump moved nowhere" change would look correct.
				if disableErr != nil {
					t.Fatalf("the attempt that owns the order must complete its disable: %v", disableErr)
				}
				if after.Enabled || stored.Enabled {
					t.Fatalf("the owner's disable must be durable and runtime: %+v / %+v", after, stored)
				}
				if got := svc.adminDisableEpoch[s1ID]; got == startEpoch {
					t.Fatal("the owner's disable must move the administrative epoch")
				}
				abortErr := svc.finishEnableBackend(ctx, svc.pool, serving, nil, s1ID, startEpoch)
				if abortErr == nil || !strings.Contains(abortErr.Error(), "administratively disabled") {
					t.Fatalf("the committed disable must abort the in-flight enable, got: %v", abortErr)
				}
				return
			}

			if !errors.Is(disableErr, database.ErrSetupAttemptSuperseded) {
				t.Fatalf("a superseded disable must be refused by the ownership decision, got: %v", disableErr)
			}
			// Nothing durable moved: the backend is still enabled, still active, and its
			// state version proves the refused write never reached the row.
			if !after.Enabled || after.Status != models.TunnelStatusActive || after.StateVersion != serving.StateVersion {
				t.Fatalf("a refused disable must leave the runtime backend untouched: before=%+v after=%+v", serving, after)
			}
			if !stored.Enabled || stored.StateVersion != serving.StateVersion {
				t.Fatalf("a refused disable must leave the durable backend untouched: %+v", stored)
			}
			// The runtime mark the loser would have taken is untouched too: the device it
			// would have detached and closed is still there.
			if dev := svc.GetBackendDeviceForTest(serving.ID); dev != nil && dev.IsClosed() {
				t.Fatal("a refused disable must not close the backend device")
			}
			// And no epoch was spent on it, so the enable already in flight still commits.
			if got := svc.adminDisableEpoch[s1ID]; got != startEpoch {
				t.Fatalf("a refused disable moved the administrative epoch %d -> %d, which aborts the owner's enable", startEpoch, got)
			}
			if err := svc.finishEnableBackend(savedDisableContext(orderID, claimedGeneration(t, db, orderID)), svc.pool, serving, nil, s1ID, startEpoch); err != nil {
				t.Fatalf("the owner's enablement was aborted by a disable that never committed: %v", err)
			}
		})
	}
}

// TestSupersededDisableNoOpIsRefused is the second defect: a disable whose requested
// state already holds.
//
// The backend is already administratively disabled, so the request persists nothing -
// which is exactly why the early return used to answer nil without asking anything. A
// superseded attempt must still be refused, while an entitled attempt's no-op stays a
// no-op that changes no row.
func TestSupersededDisableNoOpIsRefused(t *testing.T) {
	ctx := context.Background()

	t.Run("a superseded no-op", func(t *testing.T) {
		db := setupTestDB(t)
		svc, s1ID, _, _, _ := setupTestVPNService(t, db)
		defer closeBackendDevices(svc)
		if err := svc.pool.SyncFromDB(ctx); err != nil {
			t.Fatalf("SyncFromDB: %v", err)
		}
		// The earlier attempt already disabled this backend: the same request now
		// changes no administrative state.
		if err := svc.DisableBackend(ctx, s1ID); err != nil {
			t.Fatalf("disable the fixture backend: %v", err)
		}
		disabled, err := svc.pool.GetTunnel(s1ID)
		if err != nil || disabled == nil || disabled.Enabled {
			t.Fatalf("fixture backend must be disabled, got %+v (err %v)", disabled, err)
		}
		epoch := svc.adminDisableEpoch[s1ID]

		orderID, generation := seedDisableOwnershipOrder(t, db)
		claimInsideTheDisable(t, svc, db, orderID)

		disableErr := svc.DisableBackend(immediateDisableContext(orderID, generation), s1ID)
		if !errors.Is(disableErr, database.ErrSetupAttemptSuperseded) {
			t.Fatalf("a superseded no-op disable must still be refused, got: %v", disableErr)
		}
		after, readErr := svc.pool.GetTunnel(s1ID)
		if readErr != nil || after == nil {
			t.Fatalf("read the backend after the refused no-op: %v", readErr)
		}
		if after.Enabled || after.StateVersion != disabled.StateVersion {
			t.Fatalf("a refused no-op must write nothing: before=%+v after=%+v", disabled, after)
		}
		if got := svc.adminDisableEpoch[s1ID]; got != epoch {
			t.Fatalf("a refused no-op moved the administrative epoch %d -> %d", epoch, got)
		}
	})

	t.Run("an entitled no-op", func(t *testing.T) {
		db := setupTestDB(t)
		svc, s1ID, _, _, _ := setupTestVPNService(t, db)
		defer closeBackendDevices(svc)
		if err := svc.pool.SyncFromDB(ctx); err != nil {
			t.Fatalf("SyncFromDB: %v", err)
		}
		if err := svc.DisableBackend(ctx, s1ID); err != nil {
			t.Fatalf("disable the fixture backend: %v", err)
		}
		disabled, err := svc.pool.GetTunnel(s1ID)
		if err != nil || disabled == nil || disabled.Enabled {
			t.Fatalf("fixture backend must be disabled, got %+v (err %v)", disabled, err)
		}
		epoch := svc.adminDisableEpoch[s1ID]

		orderID, _ := seedDisableOwnershipOrder(t, db)
		if _, claimed, claimErr := db.ClaimGigahostSetupInstall(ctx, orderID); claimErr != nil || !claimed {
			t.Fatalf("claim the order for the installer: claimed=%v err=%v", claimed, claimErr)
		}

		// The installer owns the order, so its identical no-op request is answered as the
		// no-op it is - and still counts as the disable it reports, which is what makes the
		// epoch move exactly once.
		if err := svc.DisableBackend(savedDisableContext(orderID, claimedGeneration(t, db, orderID)), s1ID); err != nil {
			t.Fatalf("an entitled no-op must stay a no-op: %v", err)
		}
		after, readErr := svc.pool.GetTunnel(s1ID)
		if readErr != nil || after == nil {
			t.Fatalf("read the backend after the entitled no-op: %v", readErr)
		}
		if after.StateVersion != disabled.StateVersion {
			t.Fatalf("an entitled no-op must persist nothing: before=%+v after=%+v", disabled, after)
		}
		if got := svc.adminDisableEpoch[s1ID]; got != epoch+1 {
			t.Fatalf("an entitled no-op is still an administrative disable: epoch %d -> %d, want %d", epoch, got, epoch+1)
		}
	})
}
