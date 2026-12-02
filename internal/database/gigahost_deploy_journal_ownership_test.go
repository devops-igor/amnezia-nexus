package database

// The deployment journal's own ownership decision.
//
// The journal is the one order-scoped sink that used to be writable by an attempt that had
// lost the order: the entry check in the deploy handler is a snapshot, and the supervised
// installer is not serialized with a foreground request, so a saved attempt could complete
// the onboarding while the foreground was still waiting on SSH. The foreground's next
// progress report then replaced the winner's completed row - same-status failures and
// retirements were protected, `ready` was not - and the later ownership refusal returned
// 409 over a ledger that already said `installing_protocol`.
//
// These cases drive the writer itself. They are the store-level half of the same boundary
// the handlers' overlap regression covers end to end: a refused attempt writes nothing -
// no new entry, no replacement of the winner's entry, no step advance - and the attempt
// that does own the order still writes. The completion exception is proven separately here
// because the winner's ready mirror IS the completion it recorded: refusing that write
// would make the saved installer's own success record unwritable while the backend it
// admitted stayed serving.

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// journalReport is one ordinary progress report for the seeded order.
func journalReport(orderID string) GigahostDeployProgress {
	return GigahostDeployProgress{
		OrderID:          orderID,
		Status:           "installing_protocol",
		Step:             "server_registration",
		ProviderServerID: 6412,
		NexusServerID:    21,
		AssignedIP:       "198.51.100.212",
	}
}

// journalLastError reads the diagnosis column, which the order model does not carry.
func journalLastError(t *testing.T, db *DB, orderID string) string {
	t.Helper()
	var lastError sql.NullString
	if err := db.SQLDB().QueryRowContext(context.Background(),
		`SELECT last_error FROM gigahost_orders WHERE order_id = ?`, orderID).Scan(&lastError); err != nil {
		t.Fatalf("read the journal diagnosis for %s: %v", orderID, err)
	}
	return lastError.String
}

// requireJournalUnchanged asserts that a refused report left every column it would have
// written exactly as it was: status, step, diagnosis and identity.
func requireJournalUnchanged(t *testing.T, db *DB, orderID, status, step, lastError string) {
	t.Helper()
	stored := reloadProgressOrder(t, db, orderID)
	if stored.Status != status || stored.Step != step || journalLastError(t, db, orderID) != lastError {
		t.Fatalf("a refused report still wrote the journal: status=%q step=%q last_error=%q, want %q/%q/%q",
			stored.Status, stored.Step, journalLastError(t, db, orderID), status, step, lastError)
	}
	if stored.ServerID != 0 || stored.NexusServerID != 0 || stored.AssignedIP != "" {
		t.Fatalf("a refused report still wrote identity: %+v", stored)
	}
}

// TestDeployJournalRefusesASupersededAttempt is the F1024-06 store regression.
func TestDeployJournalRefusesASupersededAttempt(t *testing.T) {
	ctx := context.Background()

	t.Run("a claimed order refuses the foreground report and writes nothing", func(t *testing.T) {
		db := openSetupIntentTestDB(t)
		const orderID = "ord_journal_claimed"
		// The state the page offers Setup/Retry from: a journal-backed failure with an
		// approved setup due.
		seedOwnershipOrder(t, db, orderID, "failed", "ssh_verifying",
			models.SetupStateReadyForSetup, "", 1)
		// The foreground captured generation 1 before this claim, which is the real
		// interleaving: the attempt is taken from it while it waits on SSH.
		foreground := scopeContext(immediateScope(orderID, 1, true))
		if _, claimed, err := db.ClaimGigahostSetupInstall(ctx, orderID); err != nil || !claimed {
			t.Fatalf("the saved attempt must claim the order: claimed=%v err=%v", claimed, err)
		}

		err := db.RecordGigahostDeployProgress(foreground, journalReport(orderID))
		if !errors.Is(err, ErrSetupAttemptSuperseded) {
			t.Fatalf("superseded journal write error = %v, want ErrSetupAttemptSuperseded", err)
		}
		requireJournalUnchanged(t, db, orderID, "failed", "ssh_verifying",
			"")
	})

	t.Run("the completed record is not overwritten at the generation it observed", func(t *testing.T) {
		db := openSetupIntentTestDB(t)
		const orderID = "ord_journal_completed"
		// The winner has finished: the job is ready, the enablement phase is proven, and
		// the ledger already mirrors the completion.
		seedOwnershipOrder(t, db, orderID, "ready", models.GigahostDeployStepReady,
			models.SetupStateReady, models.SetupPhaseEnabled, 3)
		// Even the generation it captured does not entitle the administrator's request to
		// the record: it did not perform the work the row states.
		foreground := scopeContext(immediateScope(orderID, 3, true))

		err := db.RecordGigahostDeployProgress(foreground, journalReport(orderID))
		if !errors.Is(err, ErrSetupAlreadyAdmitted) {
			t.Fatalf("journal write over a completed onboarding = %v, want ErrSetupAlreadyAdmitted", err)
		}
		stored := reloadProgressOrder(t, db, orderID)
		if stored.Status != "ready" || stored.Step != models.GigahostDeployStepReady || stored.ServerID != 0 {
			t.Fatalf("the completed journal was overwritten: %+v", stored)
		}
	})

	t.Run("no entry is created for an order another attempt holds", func(t *testing.T) {
		db := openSetupIntentTestDB(t)
		const orderID = "ord_journal_no_row"
		// The attempt took an order with no ledger row and no approval; an approval then
		// appeared and was claimed. The insert it is about to attempt is the same loss as
		// an overwrite: a first entry the winner does not own.
		foreground := scopeContext(immediateScope(orderID, 0, false))
		now := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
		if err := db.CreateGigahostSetupIntent(ctx, &models.GigahostSetupIntent{
			OrderID: orderID, State: models.SetupStateReadyForSetup, CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("seed the approval: %v", err)
		}
		if _, claimed, err := db.ClaimGigahostSetupInstall(ctx, orderID); err != nil || !claimed {
			t.Fatalf("the saved attempt must claim the order: claimed=%v err=%v", claimed, err)
		}

		err := db.RecordGigahostDeployProgress(foreground, journalReport(orderID))
		if !errors.Is(err, ErrSetupAttemptSuperseded) {
			t.Fatalf("superseded insert error = %v, want ErrSetupAttemptSuperseded", err)
		}
		if _, found, err := db.GetGigahostOrder(ctx, orderID); err != nil || found {
			t.Fatalf("a refused report created a ledger row: found=%v err=%v", found, err)
		}
	})

	t.Run("a report over a recorded ending still answers with the ending", func(t *testing.T) {
		db := openSetupIntentTestDB(t)
		const orderID = "ord_journal_ended"
		seedOwnershipOrder(t, db, orderID, "cancelled", "", "", "", 0)
		foreground := scopeContext(immediateScope(orderID, 0, false))

		err := db.RecordGigahostDeployProgress(foreground, journalReport(orderID))
		if !errors.Is(err, ErrOrderEnded) {
			t.Fatalf("journal write over a recorded ending = %v, want ErrOrderEnded", err)
		}
		requireJournalUnchanged(t, db, orderID, "cancelled", "", "")
	})

	t.Run("the attempt that recorded the completion still writes its ready mirror", func(t *testing.T) {
		db := openSetupIntentTestDB(t)
		const orderID = "ord_journal_winner"
		// Mid-flight ledger, and the job has admitted: the winner's mirror is the last
		// thing the attempt writes and it is the record of its own work.
		seedOwnershipOrder(t, db, orderID, "installing_protocol", "server_registration",
			models.SetupStateReady, models.SetupPhaseEnabled, 7)
		winner := scopeContext(savedScope(orderID, 7))

		if err := db.RecordGigahostDeployProgress(winner, GigahostDeployProgress{
			OrderID: orderID, Status: "ready", Step: "ready",
			ProviderServerID: 6412, NexusServerID: 22, AssignedIP: "198.51.100.213",
		}); err != nil {
			t.Fatalf("the winner's ready mirror was refused: %v", err)
		}
		stored := reloadProgressOrder(t, db, orderID)
		if stored.Status != "ready" || stored.Step != "ready" || stored.NexusServerID != 22 {
			t.Fatalf("the winner's mirror was not recorded: %+v", stored)
		}
	})

	t.Run("a saved attempt whose claim moved writes nothing", func(t *testing.T) {
		db := openSetupIntentTestDB(t)
		const orderID = "ord_journal_saved_moved"
		seedOwnershipOrder(t, db, orderID, "installing_protocol", "server_registration",
			models.SetupStateReady, models.SetupPhaseEnabled, 9)
		staleSaved := scopeContext(savedScope(orderID, 8))

		err := db.RecordGigahostDeployProgress(staleSaved, journalReport(orderID))
		if !errors.Is(err, ErrSetupAlreadyAdmitted) {
			t.Fatalf("stale saved mirror error = %v, want ErrSetupAlreadyAdmitted", err)
		}
		requireJournalUnchanged(t, db, orderID, "installing_protocol", "server_registration", "")
	})

	t.Run("a live saved claim still journals its own step", func(t *testing.T) {
		db := openSetupIntentTestDB(t)
		const orderID = "ord_journal_saved_live"
		seedOwnershipOrder(t, db, orderID, "installing_protocol", "ssh_verified",
			models.SetupStateInstalling, "", 11)
		liveSaved := scopeContext(savedScope(orderID, 11))

		if err := db.RecordGigahostDeployProgress(liveSaved, GigahostDeployProgress{
			OrderID: orderID, Status: "installing_protocol", Step: "protocol_installed",
		}); err != nil {
			t.Fatalf("the live claim's own report was refused: %v", err)
		}
		stored := reloadProgressOrder(t, db, orderID)
		if stored.Step != "protocol_installed" {
			t.Fatalf("the live claim's report was not recorded: %+v", stored)
		}
	})

	t.Run("a caller acting for no attempt keeps writing", func(t *testing.T) {
		// The provider status refresh and the retirement reconciliation carry no attempt
		// identity: they are not acting for an order's setup and must keep narrating it.
		db := openSetupIntentTestDB(t)
		const orderID = "ord_journal_generic"
		seedOwnershipOrder(t, db, orderID, "deploying", "ssh_verifying",
			models.SetupStateReady, models.SetupPhaseEnabled, 2)

		if err := db.RecordGigahostDeployProgress(ctx, GigahostDeployProgress{
			OrderID: orderID, Status: "ready", Step: "ready",
		}); err != nil {
			t.Fatalf("a caller with no attempt identity was refused: %v", err)
		}
		stored := reloadProgressOrder(t, db, orderID)
		if stored.Status != "ready" || stored.Step != "ready" {
			t.Fatalf("the generic report was not recorded: %+v", stored)
		}
	})
}
