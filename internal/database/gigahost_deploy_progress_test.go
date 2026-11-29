package database

// The store-level half of the two fences that keep a recorded ending authoritative.
//
// Both cases here are about the COMMIT, not about a caller's read: a progress report and a
// protocol-installation record are written by the same store the retirement writers use, so
// the question and the write have to be one critical section. A test that only checked a
// caller's freshness read would pass while the row itself was still overwritable.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// The status vocabulary these cases use. They are the panel's own words for the same states
// the deploy path reports, declared here so the assertions do not depend on the handlers
// package compiling into this one.
const (
	statusCancelledFixture = "cancelled"
	statusDeployingFixture = "deploying"
	statusReadyFixture     = "ready"
	statusInstallFixture   = "installing_protocol"
)

// seedProgressOrder records one ledger row for a deployment in progress.
func seedProgressOrder(t *testing.T, db *DB, orderID, status string) {
	t.Helper()
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	if err := db.InsertGigahostOrder(context.Background(), &models.GigahostOrder{
		OrderID: orderID, Status: status, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("seed order %s: %v", orderID, err)
	}
}

// reloadProgressOrder reads the row back so every assertion is about durable state.
func reloadProgressOrder(t *testing.T, db *DB, orderID string) *models.GigahostOrder {
	t.Helper()
	order, found, err := db.GetGigahostOrder(context.Background(), orderID)
	if err != nil || !found {
		t.Fatalf("reload order %s: found=%v err=%v", orderID, found, err)
	}
	return order
}

// TestProgressReportCannotReplaceARecordedEnding is the F1007-04 store regression.
//
// A cancellation is recorded by the provider refresh while a deployment is in flight. The
// next progress report - the deployment narrating the step it reached - must not be allowed
// to write over it: the status column is the authority every later fence reads, so a report
// that replaced it would make those fences truthfully observe a live order.
//
// The negative direction is the ordinary case: a live row takes the same report, so what is
// refused is replacing an ending rather than reporting progress at all.
func TestProgressReportCannotReplaceARecordedEnding(t *testing.T) {
	ctx := context.Background()

	t.Run("recorded-cancellation-survives", func(t *testing.T) {
		db := openSetupIntentTestDB(t)
		const orderID = "ord_progress_ended"
		seedProgressOrder(t, db, orderID, statusCancelledFixture)

		err := db.RecordGigahostDeployProgress(ctx, GigahostDeployProgress{
			OrderID: orderID, Status: statusInstallFixture, Step: "installing_protocol",
			ProviderServerID: 7701, NexusServerID: 12, AssignedIP: "198.51.100.70",
		})
		if !errors.Is(err, ErrOrderEnded) {
			t.Fatalf("progress report error = %v, want ErrOrderEnded", err)
		}
		stored := reloadProgressOrder(t, db, orderID)
		if stored.Status != statusCancelledFixture {
			t.Errorf("status = %q, want the recorded %q", stored.Status, statusCancelledFixture)
		}
		if !stored.Retired() {
			t.Error("the recorded ending no longer reads as ended")
		}
		// The refused report changed nothing at all: not the provenance around the ending.
		if stored.Step != "" || stored.NexusServerID != 0 || stored.ServerID != 0 || stored.AssignedIP != "" {
			t.Errorf("a refused report still wrote provenance: %+v", stored)
		}
	})

	t.Run("recorded-absence-survives", func(t *testing.T) {
		db := openSetupIntentTestDB(t)
		const orderID = "ord_progress_absent"
		seedProgressOrder(t, db, orderID, statusReadyFixture)
		if err := db.SetGigahostOrderAbsence(ctx, orderID, time.Now().UTC(), "1111", true); err != nil {
			t.Fatalf("record the absence: %v", err)
		}

		err := db.RecordGigahostDeployProgress(ctx, GigahostDeployProgress{
			OrderID: orderID, Status: statusInstallFixture, Step: "installing_protocol",
		})
		if !errors.Is(err, ErrOrderEnded) {
			t.Fatalf("progress report error = %v, want ErrOrderEnded", err)
		}
		stored := reloadProgressOrder(t, db, orderID)
		if !stored.ProviderAbsent() || !stored.Retired() {
			t.Errorf("the existence observation was lost: %+v", stored)
		}
		if stored.Status != statusReadyFixture || stored.Step != "" {
			t.Errorf("a refused report still wrote over an absent row: %+v", stored)
		}

		// A report that repeats the recorded status replaces nothing, so it is admitted and
		// the observation still survives it. This is the direction that keeps the failure
		// reporting of an absent order writable.
		if err := db.RecordGigahostDeployProgress(ctx, GigahostDeployProgress{
			OrderID: orderID, Status: statusReadyFixture, Step: "order_ended",
		}); err != nil {
			t.Fatalf("same-status report on an absent order: %v", err)
		}
		stored = reloadProgressOrder(t, db, orderID)
		if !stored.ProviderAbsent() {
			t.Errorf("a same-status report erased the existence observation: %+v", stored)
		}
	})

	t.Run("live-order-takes-the-report", func(t *testing.T) {
		db := openSetupIntentTestDB(t)
		const orderID = "ord_progress_live"
		seedProgressOrder(t, db, orderID, statusDeployingFixture)

		if err := db.RecordGigahostDeployProgress(ctx, GigahostDeployProgress{
			OrderID: orderID, Status: statusInstallFixture, Step: "installing_protocol",
			ProviderServerID: 7702, NexusServerID: 13, AssignedIP: "198.51.100.71",
		}); err != nil {
			t.Fatalf("live progress report: %v", err)
		}
		stored := reloadProgressOrder(t, db, orderID)
		if stored.Status != statusInstallFixture || stored.Step != "installing_protocol" {
			t.Errorf("live progress was not recorded: %+v", stored)
		}
		if stored.NexusServerID != 13 || stored.ServerID != 7702 || stored.AssignedIP != "198.51.100.71" {
			t.Errorf("live progress lost its identity: %+v", stored)
		}
		if stored.Retired() {
			t.Error("a live deployment's row reads as ended")
		}
	})

	t.Run("provenance-beside-an-ending-is-admitted", func(t *testing.T) {
		// A report that repeats the ending's own status may still record the step: the
		// ending is never replaced, only described. Without this the guard would make every
		// failure path unwritable for an order that had already ended.
		db := openSetupIntentTestDB(t)
		const orderID = "ord_progress_ended_provenance"
		seedProgressOrder(t, db, orderID, statusCancelledFixture)

		if err := db.RecordGigahostDeployProgress(ctx, GigahostDeployProgress{
			OrderID: orderID, Status: statusCancelledFixture, Step: "order_ended",
			LastError: "the order has ended",
		}); err != nil {
			t.Fatalf("provenance report on an ended order: %v", err)
		}
		stored := reloadProgressOrder(t, db, orderID)
		if stored.Status != statusCancelledFixture {
			t.Errorf("status = %q, want the unchanged %q", stored.Status, statusCancelledFixture)
		}
		if stored.Step != "order_ended" {
			t.Errorf("the provenance beside the ending was not recorded: %+v", stored)
		}
	})
	t.Run("row-the-ledger-does-not-hold-is-created", func(t *testing.T) {
		// A first-time deployment may legitimately have no ledger row: absence of a record is
		// not an observation about an order. The report creates it, exactly as before.
		db := openSetupIntentTestDB(t)
		const orderID = "ord_progress_first_time"
		if err := db.RecordGigahostDeployProgress(ctx, GigahostDeployProgress{
			OrderID: orderID, Status: statusDeployingFixture, Step: statusDeployingFixture,
			ProviderServerID: 7703, AssignedIP: "198.51.100.73",
		}); err != nil {
			t.Fatalf("first progress report: %v", err)
		}
		stored := reloadProgressOrder(t, db, orderID)
		if stored.Status != statusDeployingFixture || stored.ServerID != 7703 {
			t.Errorf("the created row does not carry the report: %+v", stored)
		}
		if stored.Retired() {
			t.Errorf("a new deployment's row reads as ended: %+v", stored)
		}
	})
}

// TestGigahostOrderAdmitsEffectAnswersTheThreeOutcomes pins the admission question callers use
// before a remote effect: a live order admits it, a recorded ending refuses it with the same
// error the HTTP refusal maps, and a store that cannot be read returns the failure instead of
// consenting. The last case is the one that must never be collapsed: "could not ask whether
// this order exists" is not permission to issue the command.
func TestGigahostOrderAdmitsEffectAnswersTheThreeOutcomes(t *testing.T) {
	ctx := context.Background()

	t.Run("live-order-admits", func(t *testing.T) {
		db := openSetupIntentTestDB(t)
		seedProgressOrder(t, db, "ord_admits_live", statusDeployingFixture)
		if err := db.GigahostOrderAdmitsEffect(ctx, "ord_admits_live"); err != nil {
			t.Fatalf("a live order refused an effect: %v", err)
		}
	})

	t.Run("recorded-ending-refuses", func(t *testing.T) {
		db := openSetupIntentTestDB(t)
		seedProgressOrder(t, db, "ord_admits_ended", statusCancelledFixture)
		if err := db.GigahostOrderAdmitsEffect(ctx, "ord_admits_ended"); !errors.Is(err, ErrOrderEnded) {
			t.Fatalf("a recorded ending error = %v, want ErrOrderEnded", err)
		}
	})

	t.Run("unreadable-store-is-not-permission", func(t *testing.T) {
		db := openSetupIntentTestDB(t)
		seedProgressOrder(t, db, "ord_admits_unreadable", statusDeployingFixture)
		if err := db.Close(); err != nil {
			t.Fatalf("close the store: %v", err)
		}
		err := db.GigahostOrderAdmitsEffect(ctx, "ord_admits_unreadable")
		if err == nil {
			t.Fatal("an unreadable store authorized an effect")
		}
		if errors.Is(err, ErrOrderEnded) {
			t.Fatalf("a read failure was reported as a recorded ending: %v", err)
		}
	})

	t.Run("unnamed-order-asks-nothing", func(t *testing.T) {
		// The administrator's own install path names no order; it must keep the pre-existing
		// behaviour rather than be refused for lacking an identity it never had.
		db := openSetupIntentTestDB(t)
		if err := db.GigahostOrderAdmitsEffect(ctx, "  "); err != nil {
			t.Fatalf("an unnamed order was refused: %v", err)
		}
	})
}

// TestInstalledProtocolRecordRefusesAnEndedOrder is the F1007-03 store regression.
// The protocol record is the panel's evidence that a remote installation happened. Writing
// it for an order the panel has recorded as gone would make the deployment's own row the
// proof of a forbidden effect, so the write asks the order's ending inside its own critical
// section and changes nothing when it finds one.
func TestInstalledProtocolRecordRefusesAnEndedOrder(t *testing.T) {
	ctx := context.Background()
	db := openSetupIntentTestDB(t)
	const orderID = "ord_install_record_ended"
	seedProgressOrder(t, db, orderID, statusCancelledFixture)

	serverID, err := db.CreateServerWithFingerprint(ctx, &models.Server{
		Name: "progress-fixture", Host: "198.51.100.72", SSHPort: 22, SSHUser: "root",
		Protocols: map[string]any{"provider": "fixture"},
	}, "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
	if err != nil {
		t.Fatalf("create the server: %v", err)
	}

	err = db.UpdateServerProtocolsForOrder(ctx, serverID, map[string]any{
		models.ProtocolVLESS: map[string]any{"installed": true, "port": "443"},
	}, orderID)
	if !errors.Is(err, ErrOrderEnded) {
		t.Fatalf("installation record error = %v, want ErrOrderEnded", err)
	}
	stored, err := db.GetServer(ctx, serverID)
	if err != nil || stored == nil {
		t.Fatalf("reload the server: %v", err)
	}
	if _, installed := stored.Protocols[models.ProtocolVLESS]; installed {
		t.Error("a refused installation record still persisted the protocol metadata")
	}

	// The live control: the same write with a live order is the ordinary behaviour, so what
	// the refusal proves is about the order's life rather than about the writer existing.
	if err := db.UpdateServerProtocolsForOrder(ctx, serverID, map[string]any{
		models.ProtocolVLESS: map[string]any{"installed": true, "port": "443"},
	}, ""); err != nil {
		t.Fatalf("order-free installation record: %v", err)
	}
	stored, err = db.GetServer(ctx, serverID)
	if err != nil || stored == nil {
		t.Fatalf("reload the server again: %v", err)
	}
	meta, ok := stored.Protocols[models.ProtocolVLESS].(map[string]any)
	if !ok || meta["installed"] != true {
		t.Errorf("the order-free installation record was not written: %+v", stored.Protocols)
	}
}
