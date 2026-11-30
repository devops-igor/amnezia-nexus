package database

// The durable half of the association audit trail, and the fence a withdrawal puts around the
// omission that follows it.
//
// The two are the same subject from opposite sides. A statement authorizes an omission, so a
// withdrawal has to reach the decision that uses it (not only the column it clears), and the
// decision has to survive the writes that come after it - otherwise the panel cannot say who
// made it, which is the whole audit record this feature exists to keep.

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// stateStoreOrder states an owner for one order under a fresh association authority, which is
// the production path the bulk confirmation uses. It returns the instant the statement
// recorded, so a case can assert the history carries exactly that.
func stateStoreOrder(t *testing.T, db *DB, orderID, account, statedBy string) time.Time {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	epoch, err := db.GigahostConfigEpoch(ctx)
	if err != nil {
		t.Fatalf("read the configuration epoch: %v", err)
	}
	authority := GigahostAssociationAuthority{
		Admin: "admin-1", Token: "token-history-" + orderID, Account: account,
		ConfigEpoch: epoch, ExpiresAt: now.Add(time.Minute),
	}
	if err := db.StoreGigahostAssociationAuthority(ctx, authority); err != nil {
		t.Fatalf("store the authority: %v", err)
	}
	stored, found, err := db.LoadGigahostAssociationAuthority(ctx, "admin-1", "token-history-"+orderID, now)
	if err != nil || !found {
		t.Fatalf("reload the authority: found=%v err=%v", found, err)
	}
	written, err := db.BindGigahostOrderProviderAccountUnderAuthority(
		ctx, orderID, account, statedBy, stored, 0, now)
	if err != nil {
		t.Fatalf("state the owner: %v", err)
	}
	if !written {
		t.Fatalf("the statement wrote nothing for order %q", orderID)
	}
	return now
}

// decisionsFor reads one order's decision record, which is the durable history beside the
// current attribution.
func decisionsFor(t *testing.T, db *DB, orderID string) []models.GigahostOrderAccountDecision {
	t.Helper()
	decisions, err := db.ListGigahostOrderAccountDecisions(context.Background(), orderID)
	if err != nil {
		t.Fatalf("read the account decisions of %q: %v", orderID, err)
	}
	return decisions
}

// TestStatementDecisionSurvivesAProviderPresenceObservation is the store half of the audit
// finding: a routine inventory read that names the order supersedes the statement's
// authority, and must not erase the record of who decided it.
//
// The read is the shipped one, and the assertion is made after the store is reopened, so the
// history is what a later process sees rather than what the writing process held.
func TestStatementDecisionSurvivesAProviderPresenceObservation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "statement_history_presence.db")
	const secretKey = "test-secret-key-1234567890abcdef1234567890abcdef"
	db, err := Open(path, secretKey)
	if err != nil {
		t.Fatalf("open the store: %v", err)
	}
	ctx := context.Background()
	insertStoreOrder(t, db, "ord_history_presence", "")

	statedAt := stateStoreOrder(t, db, "ord_history_presence", storeAccountB, "alice")
	if err := db.SetGigahostOrderPresenceObservation(ctx, "ord_history_presence", statedAt.Add(time.Minute)); err != nil {
		t.Fatalf("record the provider presence: %v", err)
	}

	// What a reader of the current row still holds: the statement is no longer withdrawable,
	// because a provider answer outranks it.
	observed := readStoreOrder(t, db, "ord_history_presence")
	if observed.ProviderAccountStated() {
		t.Fatalf("an observed owner still reads as a withdrawable statement: %+v", observed)
	}
	// The decision itself is on the row as history, and it is still exactly what alice wrote.
	if observed.ProviderAccountStatedBy != "alice" || observed.ProviderAccountStatedAt == "" {
		t.Fatalf("the presence observation erased the statement's provenance: %+v", observed)
	}

	if err := db.Close(); err != nil {
		t.Fatalf("close the store: %v", err)
	}
	reopened, err := Open(path, secretKey)
	if err != nil {
		t.Fatalf("reopen the store: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })

	history := decisionsFor(t, reopened, "ord_history_presence")
	if len(history) != 1 {
		t.Fatalf("the reopened store holds %d decisions, want the one statement: %+v", len(history), history)
	}
	if history[0].Action != GigahostAccountDecisionStated || history[0].AccountID != storeAccountB {
		t.Fatalf("the recorded decision is %+v, want alice's statement of %q", history[0], storeAccountB)
	}
	if history[0].Actor != "alice" {
		t.Fatalf("the decision names %q as its actor, want alice", history[0].Actor)
	}
	if !history[0].RecordedAt.Equal(statedAt.UTC().Truncate(time.Second)) {
		t.Fatalf("the decision records %s, want %s", history[0].RecordedAt, statedAt.UTC().Truncate(time.Second))
	}
}

// TestStatementHistorySurvivesACorrection is the second audit case: a withdrawal and a
// replacement statement are two more decisions, and the earlier one must still be readable.
//
// The account a withdrawal takes back is the part the current-attribution columns cannot
// carry - the withdrawal clears the owner - so it has to be in the decision record, or the
// panel loses the only copy of what the corrected decision had named.
func TestStatementHistorySurvivesACorrection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "statement_history_correction.db")
	const secretKey = "test-secret-key-1234567890abcdef1234567890abcdef"
	db, err := Open(path, secretKey)
	if err != nil {
		t.Fatalf("open the store: %v", err)
	}
	ctx := context.Background()
	insertStoreOrder(t, db, "ord_history_correction", "")

	stateStoreOrder(t, db, "ord_history_correction", storeAccountA, "alice")
	withdrawnAt := time.Date(2026, 11, 29, 13, 0, 0, 0, time.UTC)
	withdrawn, err := db.WithdrawGigahostOrderProviderAccount(
		ctx, "ord_history_correction", storeAccountA, "bob", withdrawnAt)
	if err != nil || !withdrawn {
		t.Fatalf("withdraw the statement: withdrawn=%v err=%v", withdrawn, err)
	}
	stateStoreOrder(t, db, "ord_history_correction", storeAccountB, "carol")

	if err := db.Close(); err != nil {
		t.Fatalf("close the store: %v", err)
	}
	reopened, err := Open(path, secretKey)
	if err != nil {
		t.Fatalf("reopen the store: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })

	history := decisionsFor(t, reopened, "ord_history_correction")
	if len(history) != 3 {
		t.Fatalf("the reopened store holds %d decisions, want stated/withdrawn/stated: %+v", len(history), history)
	}
	wants := []struct{ action, account, actor string }{
		{GigahostAccountDecisionStated, storeAccountA, "alice"},
		{GigahostAccountDecisionWithdrawn, storeAccountA, "bob"},
		{GigahostAccountDecisionStated, storeAccountB, "carol"},
	}
	for i, want := range wants {
		got := history[i]
		if got.Action != want.action || got.AccountID != want.account || got.Actor != want.actor {
			t.Fatalf("decision %d is %+v, want action=%q account=%q actor=%q",
				i, got, want.action, want.account, want.actor)
		}
		if got.RecordedAt.IsZero() {
			t.Fatalf("decision %d records no instant: %+v", i, got)
		}
	}

	// The current attribution is the replacement, and the earlier decision is not the active
	// statement - the two facts are separate, which is what lets a later reader audit one
	// without mistaking it for the other.
	current := readStoreOrder(t, reopened, "ord_history_correction")
	if current.ProviderAccountID != storeAccountB || !current.ProviderAccountStated() {
		t.Fatalf("the current attribution is %+v, want %q stated", current, storeAccountB)
	}
}

// TestOmissionIsRefusedOnceTheStatementItRelledOnWasWithdrawn is the F1015-01 fence at the
// store, where the decision and the write are one critical section.
//
// The caller's copy is what an inventory read holds while it waits on the provider: the row
// still stated the account that answered. The withdrawal lands in between. The commit must
// read the row as it stands - no owner, a withdrawn statement - and refuse, because the
// answer describes an association the operator has since corrected.
func TestOmissionIsRefusedOnceTheStatementItReliedOnWasWithdrawn(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	insertStoreOrder(t, db, "ord_absence_fenced", "")

	statedAt := stateStoreOrder(t, db, "ord_absence_fenced", storeAccountA, "alice")

	// What the pending request loaded before its provider read.
	pending := readStoreOrder(t, db, "ord_absence_fenced")
	if pending.ProviderAccountID != storeAccountA {
		t.Fatalf("the fixture premise is wrong: %+v", pending)
	}

	if withdrawn, err := db.WithdrawGigahostOrderProviderAccount(
		ctx, "ord_absence_fenced", storeAccountA, "bob", statedAt.Add(time.Minute)); err != nil || !withdrawn {
		t.Fatalf("withdraw the statement: withdrawn=%v err=%v", withdrawn, err)
	}

	observedAt := statedAt.Add(2 * time.Minute)
	err := db.SetGigahostOrderAbsence(ctx, "ord_absence_fenced", observedAt, storeAccountA, true)
	if !errors.Is(err, ErrGigahostAbsenceAuthorityChanged) {
		t.Fatalf("an omission committed after the withdrawal it relied on = %v, want the authority refusal", err)
	}
	stored := readStoreOrder(t, db, "ord_absence_fenced")
	if stored.ProviderAbsent() {
		t.Fatalf("the refused omission recorded an absence anyway: %+v", stored)
	}
	if stored.ProviderAccountKnown() {
		t.Fatalf("the refused omission re-attributed the order to %q", stored.ProviderAccountID)
	}
	if stored.Retired() {
		t.Fatalf("a refused omission retired the order: %+v", stored)
	}
}

// TestOmissionIsRefusedOnceTheOwnerWasReplaced is the same fence for the other correction: the
// account that answered is no longer the account the row records, so the answer is about a
// previous owner.
func TestOmissionIsRefusedOnceTheOwnerWasReplaced(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	insertStoreOrder(t, db, "ord_absence_replaced", "")

	statedAt := stateStoreOrder(t, db, "ord_absence_replaced", storeAccountA, "alice")
	if withdrawn, err := db.WithdrawGigahostOrderProviderAccount(
		ctx, "ord_absence_replaced", storeAccountA, "bob", statedAt.Add(time.Minute)); err != nil || !withdrawn {
		t.Fatalf("withdraw the statement: withdrawn=%v err=%v", withdrawn, err)
	}
	stateStoreOrder(t, db, "ord_absence_replaced", storeAccountB, "carol")

	err := db.SetGigahostOrderAbsence(ctx, "ord_absence_replaced", statedAt.Add(2*time.Minute), storeAccountA, true)
	if !errors.Is(err, ErrGigahostAbsenceAuthorityChanged) {
		t.Fatalf("an omission read under a replaced owner = %v, want the authority refusal", err)
	}
	if stored := readStoreOrder(t, db, "ord_absence_replaced"); stored.ProviderAbsent() {
		t.Fatalf("the refused omission recorded an absence anyway: %+v", stored)
	}

	// The control: the account the row now records is still authorized to retire it, so the
	// refusal above is about the association rather than about omissions having stopped.
	if err := db.SetGigahostOrderAbsence(ctx, "ord_absence_replaced", statedAt.Add(3*time.Minute), storeAccountB, true); err != nil {
		t.Fatalf("the order's own account must still be able to record an omission: %v", err)
	}
	if stored := readStoreOrder(t, db, "ord_absence_replaced"); !stored.ProviderAbsent() {
		t.Fatalf("the control omission recorded nothing: %+v", stored)
	}
}

// TestOmissionIsStillAcceptedForANeverWithdrawnUnknownOwner is the other direction of the
// fence: an owner nobody ever stated and nobody withdrew keeps the pre-existing behaviour, so
// the guard above is about a withdrawal rather than about unknown owners in general.
func TestOmissionIsStillAcceptedForANeverWithdrawnUnknownOwner(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	insertStoreOrder(t, db, "ord_absence_unknown", "")

	if err := db.SetGigahostOrderAbsence(ctx, "ord_absence_unknown", time.Now().UTC(), "1111", true); err != nil {
		t.Fatalf("an omission for a never-withdrawn unknown owner was refused: %v", err)
	}
	stored := readStoreOrder(t, db, "ord_absence_unknown")
	if !stored.ProviderAbsent() || stored.ProviderAbsentAccountID != "1111" {
		t.Fatalf("the accepted omission is not recorded: %+v", stored)
	}

	// Clearing an absence needs no authority at all: it is positive evidence, and it is how a
	// deployment the provider lists again becomes live.
	if err := db.SetGigahostOrderAbsence(ctx, "ord_absence_unknown", time.Now().UTC().Add(time.Minute), "", false); err != nil {
		t.Fatalf("clearing an absence was refused: %v", err)
	}
	if stored := readStoreOrder(t, db, "ord_absence_unknown"); stored.ProviderAbsent() {
		t.Fatalf("the cleared absence is still recorded: %+v", stored)
	}
}

// TestRepeatedWithdrawalAppendsNoSecondDecision keeps the journal honest about repetition: a
// withdrawal that writes nothing must not record a decision it did not make.
func TestRepeatedWithdrawalAppendsNoSecondDecision(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	insertStoreOrder(t, db, "ord_history_repeat", "")

	statedAt := stateStoreOrder(t, db, "ord_history_repeat", storeAccountA, "alice")
	if withdrawn, err := db.WithdrawGigahostOrderProviderAccount(
		ctx, "ord_history_repeat", storeAccountA, "bob", statedAt.Add(time.Minute)); err != nil || !withdrawn {
		t.Fatalf("withdraw the statement: withdrawn=%v err=%v", withdrawn, err)
	}
	again, err := db.WithdrawGigahostOrderProviderAccount(
		ctx, "ord_history_repeat", storeAccountA, "bob", statedAt.Add(time.Hour))
	if err != nil || again {
		t.Fatalf("a repeated withdrawal wrote again: written=%v err=%v", again, err)
	}
	if history := decisionsFor(t, db, "ord_history_repeat"); len(history) != 2 {
		t.Fatalf("a repeated withdrawal appended a decision: %+v", history)
	}
}

// TestDecisionRecordOfAnOrderNobodyStatedIsEmpty pins the read's fail-safe shape: an id the
// caller did not supply asks nothing, and an order with no decisions answers an empty record
// rather than an error or a nil the caller has to nil-check.
func TestDecisionRecordOfAnOrderNobodyStatedIsEmpty(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()

	// No id, nothing to ask about.
	if decisions, err := db.ListGigahostOrderAccountDecisions(ctx, "   "); err != nil || decisions != nil {
		t.Fatalf("a blank order id answered %+v, err=%v; want nothing at all", decisions, err)
	}

	insertStoreOrder(t, db, "ord_history_empty", storeAccountA)
	decisions, err := db.ListGigahostOrderAccountDecisions(ctx, "ord_history_empty")
	if err != nil {
		t.Fatalf("read the decisions of an order nobody stated: %v", err)
	}
	if len(decisions) != 0 {
		t.Fatalf("an order whose owner the purchase wrote reports %d decisions: %+v", len(decisions), decisions)
	}
}
