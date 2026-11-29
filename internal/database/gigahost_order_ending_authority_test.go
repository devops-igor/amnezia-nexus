package database

// The store-level half of the observation-overwrite guard.
//
// The progress writer already refuses to replace an ending, and the install admission and its
// durable commits are fenced. What was still open is the OTHER writer of the same column: the
// ordinary provider-observation commit. Its only consistency check compared the repair stamp,
// so an ending that changed no stamp - a provider cancellation, or a journal-free terminal
// failure - left an older read free to write its live answer over it. Every downstream fence
// then truthfully observed an order that had come back to life.
//
// These cases are about the COMMIT, not about a caller's read: the row is decided and written
// in one critical section, so the question and the write cannot be separated. Each refusal is
// paired with the same write against a live row, because what is refused is replacing an
// ending, not recording a provider answer.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// TestOrdinaryObservationCannotReplaceARecordedEnding is the store regression for the route
// the fifth review left open: an ordinary refresh began before the ending and must not replace
// it when it returns.
func TestOrdinaryObservationCannotReplaceARecordedEnding(t *testing.T) {
	ctx := context.Background()

	t.Run("cancellation-committed-first", func(t *testing.T) {
		db := openSetupIntentTestDB(t)
		const orderID = "ord_ending_cancelled"
		seedProgressOrder(t, db, orderID, statusCancelledFixture)

		// The older read's answer: the order was live when that read began.
		stale := reloadProgressOrder(t, db, orderID)
		stale.Status = statusReadyFixture
		err := db.UpdateGigahostOrderObservation(ctx, stale, nil)
		if !errors.Is(err, ErrOrderEnded) {
			t.Fatalf("an older live answer over a cancellation = %v, want ErrOrderEnded", err)
		}
		stored := reloadProgressOrder(t, db, orderID)
		if stored.Status != statusCancelledFixture || !stored.Retired() {
			t.Fatalf("the cancellation did not survive the older answer: %+v", stored)
		}
	})

	t.Run("provider-final-failure-committed-first", func(t *testing.T) {
		// A journal-free `failed` row is a hard stop too: the provider ended provisioning
		// before any panel work existed. This writer cannot clear a journal, so the derived
		// reading is not circular here.
		db := openSetupIntentTestDB(t)
		const orderID = "ord_ending_failed"
		seedProgressOrder(t, db, orderID, "failed")

		stale := reloadProgressOrder(t, db, orderID)
		stale.Status = statusReadyFixture
		if err := db.UpdateGigahostOrderObservation(ctx, stale, nil); !errors.Is(err, ErrOrderEnded) {
			t.Fatalf("an older live answer over a terminal failure = %v, want ErrOrderEnded", err)
		}
		if stored := reloadProgressOrder(t, db, orderID); stored.Status != "failed" {
			t.Fatalf("the terminal failure did not survive the older answer: %+v", stored)
		}
	})

	t.Run("absence-committed-first", func(t *testing.T) {
		// The same protection holds for the panel's other ending record: an order a complete
		// listing proved gone is not made live again by an answer that still describes it.
		db := openSetupIntentTestDB(t)
		const orderID = "ord_ending_absent"
		seedProgressOrder(t, db, orderID, statusReadyFixture)
		if err := db.SetGigahostOrderAbsence(ctx, orderID, time.Now().UTC(), "1111", true); err != nil {
			t.Fatalf("record the absence: %v", err)
		}

		stale := reloadProgressOrder(t, db, orderID)
		stale.Status = statusDeployingFixture
		if err := db.UpdateGigahostOrderObservation(ctx, stale, nil); !errors.Is(err, ErrOrderEnded) {
			t.Fatalf("an older live answer over a recorded absence = %v, want ErrOrderEnded", err)
		}
		stored := reloadProgressOrder(t, db, orderID)
		if !stored.ProviderAbsent() || stored.Status != statusReadyFixture {
			t.Fatalf("the existence observation did not survive: %+v", stored)
		}
	})

	t.Run("ordinary-writer-is-guarded-too", func(t *testing.T) {
		// The purchase call and the reconciliation pass share the same commit as an orders
		// refresh. A guard that lived only in the orders path would leave those two able to
		// erase the ending, so the refusal is asserted through both entry points.
		db := openSetupIntentTestDB(t)
		const orderID = "ord_ending_ordinary"
		seedProgressOrder(t, db, orderID, statusCancelledFixture)

		stale := reloadProgressOrder(t, db, orderID)
		stale.Status = statusReadyFixture
		if err := db.UpdateGigahostOrder(ctx, stale); !errors.Is(err, ErrOrderEnded) {
			t.Fatalf("the ordinary writer over a cancellation = %v, want ErrOrderEnded", err)
		}
		if stored := reloadProgressOrder(t, db, orderID); !stored.Retired() {
			t.Fatalf("the ordinary writer erased the recorded ending: %+v", stored)
		}
	})

	t.Run("repeating-the-ending-is-admitted", func(t *testing.T) {
		// A deployment still reports the step it reached after the order ended. Repeating the
		// recorded status replaces nothing, so it must stay writable - otherwise every failure
		// path on an ended order would be unable to record its diagnosis.
		db := openSetupIntentTestDB(t)
		const orderID = "ord_ending_repeated"
		seedProgressOrder(t, db, orderID, statusCancelledFixture)

		same := reloadProgressOrder(t, db, orderID)
		same.AssignedIP = "198.51.100.74"
		if err := db.UpdateGigahostOrderObservation(ctx, same, nil); err != nil {
			t.Fatalf("a report repeating the recorded ending was refused: %v", err)
		}
		stored := reloadProgressOrder(t, db, orderID)
		if stored.Status != statusCancelledFixture || stored.AssignedIP != "198.51.100.74" {
			t.Fatalf("repeating the ending did not record its provenance: %+v", stored)
		}
	})

	t.Run("live-row-takes-the-answer", func(t *testing.T) {
		// The control: the identical write against a live row records the provider answer, so
		// what is refused above is replacing an ending rather than writing a status at all.
		db := openSetupIntentTestDB(t)
		const orderID = "ord_ending_live"
		seedProgressOrder(t, db, orderID, statusDeployingFixture)

		live := reloadProgressOrder(t, db, orderID)
		live.Status = statusReadyFixture
		if err := db.UpdateGigahostOrderObservation(ctx, live, nil); err != nil {
			t.Fatalf("a live order refused the provider answer: %v", err)
		}
		if stored := reloadProgressOrder(t, db, orderID); stored.Status != statusReadyFixture {
			t.Fatalf("the live answer was not recorded: %+v", stored)
		}
	})
}

// TestDeletionCorrectionIsTheOnlyEndingAnInventoryListingReplaces pins the one exception, in
// both directions.
//
// A deletion claims the deployed server is gone, and an affirmative listing of that same server
// is the newer observation of the same fact - so it corrects the record. A cancellation is the
// order's own outcome, which no inventory read can decide, so the same correction writer must
// refuse it. Without the negative direction the exception would be a hole through which any
// live answer could reach any ending.
func TestDeletionCorrectionIsTheOnlyEndingAnInventoryListingReplaces(t *testing.T) {
	ctx := context.Background()

	t.Run("deletion-is-corrected-by-a-live-listing", func(t *testing.T) {
		db := openSetupIntentTestDB(t)
		const orderID = "ord_ending_deleted_repair"
		seedProgressOrder(t, db, orderID, "deleted")

		repair := time.Now().UTC()
		corrected := reloadProgressOrder(t, db, orderID)
		observedRepair := corrected.LiveRepairedAt
		corrected.Status = statusReadyFixture
		corrected.LiveRepairedAt = &repair
		if err := db.CorrectGigahostOrderDeletion(ctx, corrected, observedRepair); err != nil {
			t.Fatalf("the affirmative listing did not correct the deletion: %v", err)
		}
		stored := reloadProgressOrder(t, db, orderID)
		if stored.Status != statusReadyFixture || stored.Retired() {
			t.Fatalf("the corrected row still reads as an ending: %+v", stored)
		}
		if stored.LiveRepairedAt == nil || !stored.LiveRepairedAt.Equal(repair) {
			t.Fatalf("the correction lost its evidence: %+v", stored.LiveRepairedAt)
		}
	})

	t.Run("cancellation-is-not-correctable", func(t *testing.T) {
		db := openSetupIntentTestDB(t)
		const orderID = "ord_ending_cancel_repair"
		seedProgressOrder(t, db, orderID, statusCancelledFixture)

		repair := time.Now().UTC()
		attempt := reloadProgressOrder(t, db, orderID)
		attempt.Status = statusReadyFixture
		attempt.LiveRepairedAt = &repair
		if err := db.CorrectGigahostOrderDeletion(ctx, attempt, attempt.LiveRepairedAt); !errors.Is(err, ErrOrderEnded) {
			t.Fatalf("a listing corrected a cancellation: %v", err)
		}
		stored := reloadProgressOrder(t, db, orderID)
		if stored.Status != statusCancelledFixture || !stored.Retired() {
			t.Fatalf("the cancellation did not survive the listing: %+v", stored)
		}
		if stored.LiveRepairedAt != nil {
			t.Fatalf("the refused correction still wrote its evidence: %+v", stored.LiveRepairedAt)
		}
	})

	t.Run("correction-writer-cannot-record-another-ending", func(t *testing.T) {
		// The correction writer admits a live status over a deletion and nothing else: the
		// one ending it may replace must not become a general licence to swap endings.
		db := openSetupIntentTestDB(t)
		const orderID = "ord_ending_deleted_to_cancelled"
		seedProgressOrder(t, db, orderID, "terminated")

		attempt := reloadProgressOrder(t, db, orderID)
		attempt.Status = statusCancelledFixture
		if err := db.CorrectGigahostOrderDeletion(ctx, attempt, nil); !errors.Is(err, ErrOrderEnded) {
			t.Fatalf("the correction writer replaced one ending with another: %v", err)
		}
		if stored := reloadProgressOrder(t, db, orderID); stored.Status != "terminated" {
			t.Fatalf("the recorded deletion was replaced by another ending: %+v", stored)
		}
	})
}

// TestGigahostWriteKindsKeepTheirOwnConsistencyChecks pins the three entry points' identities,
// because the repair consistency check the observation entry has always carried must not be
// lost in the merge, and the deletion correction must not silently acquire it.
func TestGigahostWriteKindsKeepTheirOwnConsistencyChecks(t *testing.T) {
	if gigahostWriteIsFenced(gigahostWriteObservation) {
		t.Error("the ordinary writer must leave the repair stamp alone")
	}
	if !gigahostWriteIsFenced(gigahostWriteObservationFenced) {
		t.Error("the observation entry must keep the repair consistency check it has always carried")
	}
	if !gigahostWriteIsFenced(gigahostWriteDeletionRepair) {
		t.Error("the deletion correction records the repair, so it must write the stamp")
	}
	if gigahostWriteObservation == gigahostWriteObservationFenced {
		t.Error("the two observation entries must be distinct kinds")
	}
}

// TestDeletedStatusVocabularyIsAClosedSubsetOfEnded pins the relationship the store's exception
// depends on: every spelling that claims the server is gone is also a recorded ending, and the
// cancellation spellings are not deletions. A spelling added to one list alone would otherwise
// make an inventory listing the authority over an order the provider cancelled.
func TestDeletedStatusVocabularyIsAClosedSubsetOfEnded(t *testing.T) {
	// The spellings are declared in the model, so the table is written over the exported
	// predicates rather than over the store's copy of the list.
	for _, spelling := range []string{"deleted", "terminated", "DELETED", " Terminated "} {
		if !models.IsGigahostOrderDeletedStatus(spelling) {
			t.Errorf("%q must be treated as a deletion a listing can correct", spelling)
		}
		if !models.IsGigahostOrderEndedStatus(spelling) {
			t.Errorf("%q claims the server is gone but is not a recorded ending", spelling)
		}
	}
	for _, spelling := range []string{"cancelled", "canceled", "failed", "error", "ready", ""} {
		if models.IsGigahostOrderDeletedStatus(spelling) {
			t.Errorf("%q must not be treated as a deletion a listing can correct", spelling)
		}
	}
	if models.IsGigahostOrderDeletedStatus("failed") {
		t.Error("a failure is not a claim about the server that an inventory listing corrects")
	}
}
