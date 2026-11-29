package database

// A recorded failure the panel's own onboarding journal accompanies is live, and a provider
// progress answer must not replace it.
//
// The polling loop now decides which rows are worth a provider read through
// models.GigahostOrder.Retired, which is what makes a journal-backed failure a LIVE row -
// the operator ran an install and it failed, so the deployment still exists and its state is
// still worth asking about. Asking produces the provider's progress word for a VPS that is
// up, and writing that word over the failure reported the install as merely not-started-yet
// and took away the Retry the operator needs.
//
// The two facts are different: the recorded failure is the panel's execution outcome, the
// provider's word is an adjective about the server. Neither may wear the other's name, which
// is the same rule gigahostInventoryStatusRecorded states for the inventory writer.
//
// Each refusal below is paired with the direction that must still be applied, because what is
// refused is a progress word replacing an execution outcome - not the provider's own ending,
// and not the panel's own later execution, which reaches this column through
// RecordGigahostDeployProgress.

import (
	"context"
	"errors"
	"testing"
)

// journaledFailureOrder seeds an order whose status is a failure AND whose onboarding
// journal recorded an install attempt, which is what makes it recoverable rather than
// provider-final.
func journaledFailureOrder(t *testing.T, db *DB, orderID string) {
	t.Helper()
	seedProgressOrder(t, db, orderID, "failed")
	if err := db.RecordGigahostDeployProgress(context.Background(), GigahostDeployProgress{
		OrderID: orderID,
		Status:  "failed",
		Step:    "installing_protocol",
	}); err != nil {
		t.Fatalf("journal the install attempt for %s: %v", orderID, err)
	}
	if stored := reloadProgressOrder(t, db, orderID); !stored.HasSetupJournalEvidence() {
		t.Fatalf("fixture: %s must carry onboarding-journal evidence, got %+v", orderID, stored)
	}
}

// TestProviderProgressCannotReplaceAJournaledFailure is the refusal direction.
func TestProviderProgressCannotReplaceAJournaledFailure(t *testing.T) {
	ctx := context.Background()
	db := openSetupIntentTestDB(t)
	const orderID = "ord_journaled_failure_progress"
	journaledFailureOrder(t, db, orderID)

	// The provider answers with progress: the VPS is up and the deployment is where the
	// panel left it. That is not an ending, and it must not replace the failure.
	answer := reloadProgressOrder(t, db, orderID)
	answer.Status = statusInstallFixture
	if err := db.UpdateGigahostOrderObservation(ctx, answer, nil); !errors.Is(err, ErrOrderEnded) {
		t.Fatalf("a provider progress answer over a journaled failure = %v, want ErrOrderEnded", err)
	}
	if stored := reloadProgressOrder(t, db, orderID); stored.Status != "failed" {
		t.Fatalf("the recorded failure was replaced: %q", stored.Status)
	}
}

// TestProviderEndingStillReplacesAJournaledFailure is the control: the provider has said how
// the deployment ended, which is a fact about this order rather than a progress word.
func TestProviderEndingStillReplacesAJournaledFailure(t *testing.T) {
	ctx := context.Background()
	for _, ending := range []string{"cancelled", "deleted", "terminated"} {
		t.Run(ending, func(t *testing.T) {
			db := openSetupIntentTestDB(t)
			const orderID = "ord_journaled_failure_ending"
			journaledFailureOrder(t, db, orderID)

			answer := reloadProgressOrder(t, db, orderID)
			answer.Status = ending
			if err := db.UpdateGigahostOrderObservation(ctx, answer, nil); err != nil {
				t.Fatalf("the provider's own ending (%s) was refused: %v", ending, err)
			}
			if stored := reloadProgressOrder(t, db, orderID); stored.Status != ending {
				t.Fatalf("the provider's ending was not recorded: %q", stored.Status)
			}
		})
	}
}

// TestProviderFinalFailureIsStillDecidedByTheEndingRule pins the relationship between the two
// conditions: a journal-free failure is refused by the pre-existing ending rule, and the new
// condition must not claim it - otherwise a guarantee could be silently inherited by a
// narrower one when the ending rule changes.
func TestProviderFinalFailureIsStillDecidedByTheEndingRule(t *testing.T) {
	ctx := context.Background()
	db := openSetupIntentTestDB(t)
	const orderID = "ord_provider_final_progress"
	seedProgressOrder(t, db, orderID, "failed")

	answer := reloadProgressOrder(t, db, orderID)
	answer.Status = statusReadyFixture
	if err := db.UpdateGigahostOrderObservation(ctx, answer, nil); !errors.Is(err, ErrOrderEnded) {
		t.Fatalf("a provider-final failure admitted a provider answer: %v", err)
	}

	recorded := reloadProgressOrder(t, db, orderID)
	if !recorded.FailureIsProviderFinal() {
		t.Fatalf("fixture: a journal-free failure must read as provider-final, got %+v", recorded)
	}
	incoming := *recorded
	incoming.Status = statusReadyFixture
	// The new condition answers "yes, admitted" for this row, because the derived
	// provider-final reading is the ending rule's business. The refusal above is therefore
	// the ending rule's, which is what this test exists to keep true.
	if !gigahostRecordedFailureAdmitsStatus(recorded, &incoming) {
		t.Error("the journaled-failure rule claimed a journal-free failure; the ending rule owns it")
	}
	if !recorded.Retired() {
		t.Error("fixture: a journal-free failure must be retired")
	}
}

// TestNothingElseIsRefusedByTheFailureRule pins the scope: ordinary live rows, and rows that
// hold no failure at all, are decided by the pre-existing rules alone.
func TestNothingElseIsRefusedByTheFailureRule(t *testing.T) {
	ctx := context.Background()

	t.Run("ordinary-progress", func(t *testing.T) {
		db := openSetupIntentTestDB(t)
		const orderID = "ord_no_failure_progress"
		seedProgressOrder(t, db, orderID, "deploying")

		answer := reloadProgressOrder(t, db, orderID)
		answer.Status = statusReadyFixture
		if err := db.UpdateGigahostOrderObservation(ctx, answer, nil); err != nil {
			t.Fatalf("ordinary progress was refused: %v", err)
		}
		if stored := reloadProgressOrder(t, db, orderID); stored.Status != statusReadyFixture {
			t.Fatalf("ordinary progress was not recorded: %q", stored.Status)
		}
	})

	t.Run("repeated-failure", func(t *testing.T) {
		db := openSetupIntentTestDB(t)
		const orderID = "ord_repeated_failure"
		journaledFailureOrder(t, db, orderID)

		// A report that repeats the recorded failure replaces nothing, so it is admitted
		// and the provenance around it may move.
		answer := reloadProgressOrder(t, db, orderID)
		if err := db.UpdateGigahostOrderObservation(ctx, answer, nil); err != nil {
			t.Fatalf("a repeated failure report was refused: %v", err)
		}
	})
}
