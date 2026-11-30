package database

// The ledger's provider-account identity, at the store boundary.
//
// These are the writes the purchase path and the association action depend on, so the
// properties under test are about durable state rather than about a planner:
//
//   - the purchase INSERT records the owning account with the row;
//   - a row that already records an owner is never rewritten, whichever owner is
//     offered, because the association is a one-time statement;
//   - the fenced form additionally requires the preview's authority to still be current
//     under the provider configuration in force;
//   - the population helpers count and list exactly the rows whose owner is unknown.

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const (
	storeAccountA = "5101"
	storeAccountB = "5202"
)

// insertStoreOrder writes one ledger order with the owner it was bought under, which is
// what the purchase writer does. An empty owner is recorded as unknown.
func insertStoreOrder(t *testing.T, db *DB, orderID, account string) {
	t.Helper()
	now := time.Date(2026, 11, 29, 11, 0, 0, 0, time.UTC)
	if err := db.InsertGigahostOrder(context.Background(), &models.GigahostOrder{
		OrderID:           orderID,
		Status:            "ready",
		PurchaseOrigin:    models.PurchaseOriginPanelPurchase,
		ProviderAccountID: account,
		CreatedAt:         now,
		UpdatedAt:         now,
	}); err != nil {
		t.Fatalf("insert order %q: %v", orderID, err)
	}
}

// readStoreOrder reloads one row so every assertion is about durable state.
func readStoreOrder(t *testing.T, db *DB, orderID string) *models.GigahostOrder {
	t.Helper()
	order, found, err := db.GetGigahostOrder(context.Background(), orderID)
	if err != nil || !found {
		t.Fatalf("reload order %q: found=%v err=%v", orderID, found, err)
	}
	return order
}

// TestInsertGigahostOrderRecordsTheOwningAccount pins requirement one at the store: the
// purchase writes the owner with the row.
func TestInsertGigahostOrderRecordsTheOwningAccount(t *testing.T) {
	db, _ := setupTestDB(t)
	insertStoreOrder(t, db, "ord_store_purchase", storeAccountA)

	stored := readStoreOrder(t, db, "ord_store_purchase")
	if stored.ProviderAccountID != storeAccountA {
		t.Fatalf("stored owner = %q, want %q", stored.ProviderAccountID, storeAccountA)
	}
	if !stored.ProviderAccountKnown() {
		t.Fatal("a row written with an owner reports its owner as unknown")
	}
	// Provenance is unaffected by the extra column.
	if stored.PurchaseOrigin != models.PurchaseOriginPanelPurchase {
		t.Fatalf("purchase provenance = %q", stored.PurchaseOrigin)
	}
}

// TestInsertGigahostOrderRecordsAnUnknownOwnerAsUnknown is the fail-safe default: an
// empty account is recorded as empty, never filled in from anywhere else.
func TestInsertGigahostOrderRecordsAnUnknownOwnerAsUnknown(t *testing.T) {
	db, _ := setupTestDB(t)
	insertStoreOrder(t, db, "ord_store_unknown", "")

	stored := readStoreOrder(t, db, "ord_store_unknown")
	if stored.ProviderAccountID != "" {
		t.Fatalf("an empty owner was replaced by %q", stored.ProviderAccountID)
	}
	if stored.ProviderAccountKnown() {
		t.Fatal("a row written without an owner reports a known one")
	}
}

// TestBindGigahostOrderProviderAccountIsWriteOnce pins the one-time statement: a row that
// already records an owner keeps it, and the call reports that it wrote nothing.
func TestBindGigahostOrderProviderAccountIsWriteOnce(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	insertStoreOrder(t, db, "ord_store_owned", storeAccountA)
	insertStoreOrder(t, db, "ord_store_unowned", "")

	written, err := db.BindGigahostOrderProviderAccount(ctx, "ord_store_owned", storeAccountB)
	if err != nil {
		t.Fatalf("bind an already-owned row: %v", err)
	}
	if written {
		t.Fatal("an owned row was rewritten")
	}
	if got := readStoreOrder(t, db, "ord_store_owned").ProviderAccountID; got != storeAccountA {
		t.Fatalf("the recorded owner changed to %q, want %q", got, storeAccountA)
	}

	written, err = db.BindGigahostOrderProviderAccount(ctx, "ord_store_unowned", storeAccountB)
	if err != nil {
		t.Fatalf("bind an unowned row: %v", err)
	}
	if !written {
		t.Fatal("an unowned row was not associated")
	}
	if got := readStoreOrder(t, db, "ord_store_unowned").ProviderAccountID; got != storeAccountB {
		t.Fatalf("the associated owner is %q, want %q", got, storeAccountB)
	}

	// A repeated run reports "nothing further associated" rather than counting again.
	written, err = db.BindGigahostOrderProviderAccount(ctx, "ord_store_unowned", storeAccountB)
	if err != nil {
		t.Fatalf("repeat the bind: %v", err)
	}
	if written {
		t.Fatal("a repeated bind wrote again")
	}
}

// TestBindGigahostOrderProviderAccountRefusesAnEmptyAccount keeps the association from
// becoming a way to clear one.
func TestBindGigahostOrderProviderAccountRefusesAnEmptyAccount(t *testing.T) {
	db, _ := setupTestDB(t)
	insertStoreOrder(t, db, "ord_store_clear", storeAccountA)

	if _, err := db.BindGigahostOrderProviderAccount(context.Background(), "ord_store_clear", "  "); err == nil {
		t.Fatal("binding an empty account was accepted")
	}
	if got := readStoreOrder(t, db, "ord_store_clear").ProviderAccountID; got != storeAccountA {
		t.Fatalf("a refused bind changed the owner to %q", got)
	}
}

// TestBindGigahostOrderProviderAccountUnderAuthorityRequiresACurrentAuthority pins the
// fence: the row is written only while the preview's authority is still current under the
// configuration in force, so a key saved after the preview cannot authorize a write.
func TestBindGigahostOrderProviderAccountUnderAuthorityRequiresACurrentAuthority(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	insertStoreOrder(t, db, "ord_store_fenced", "")

	epoch, err := db.GigahostConfigEpoch(ctx)
	if err != nil {
		t.Fatalf("read the configuration epoch: %v", err)
	}
	now := time.Now()
	authority := GigahostAssociationAuthority{
		Admin:       "admin-1",
		Token:       "token-1",
		Account:     storeAccountB,
		ConfigEpoch: epoch,
		ExpiresAt:   now.Add(time.Minute),
	}
	if err := db.StoreGigahostAssociationAuthority(ctx, authority); err != nil {
		t.Fatalf("store the authority: %v", err)
	}
	// Storing advances the version; the caller must present the stored one.
	stored, found, err := db.LoadGigahostAssociationAuthority(ctx, "admin-1", "token-1", now)
	if err != nil || !found {
		t.Fatalf("reload the authority: found=%v err=%v", found, err)
	}

	written, err := db.BindGigahostOrderProviderAccountUnderAuthority(ctx, "ord_store_fenced", storeAccountB, "admin-1", stored, 0, now)
	if err != nil {
		t.Fatalf("bind under a current authority: %v", err)
	}
	if !written {
		t.Fatal("a current authority did not authorize the write")
	}
	if got := readStoreOrder(t, db, "ord_store_fenced").ProviderAccountID; got != storeAccountB {
		t.Fatalf("the fenced bind recorded %q, want %q", got, storeAccountB)
	}

	// The control: the same statement, on an unowned row, under an authority the
	// configuration has since invalidated, writes nothing.
	insertStoreOrder(t, db, "ord_store_fenced_late", "")
	if err := db.SetSetting(ctx, "gigahost", map[string]any{"api_key": "a-different-key"}); err != nil {
		t.Fatalf("save a new provider key: %v", err)
	}
	written, err = db.BindGigahostOrderProviderAccountUnderAuthority(ctx, "ord_store_fenced_late", storeAccountB, "admin-1", stored, 0, time.Now())
	if err != nil {
		t.Fatalf("bind under an invalidated authority: %v", err)
	}
	if written {
		t.Fatal("an authority invalidated by a key save still authorized a write")
	}
	if got := readStoreOrder(t, db, "ord_store_fenced_late").ProviderAccountID; got != "" {
		t.Fatalf("a refused fenced bind recorded %q", got)
	}
}

// TestGigahostOrdersWithoutProviderAccountListsExactlyTheUnownedRows pins the population
// the preview reports and the action writes: both helpers read the same column, so they
// cannot disagree about which rows need an answer.
func TestGigahostOrdersWithoutProviderAccountListsExactlyTheUnownedRows(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	insertStoreOrder(t, db, "ord_store_bound_a", storeAccountA)
	insertStoreOrder(t, db, "ord_store_bound_b", storeAccountB)
	insertStoreOrder(t, db, "ord_store_free_1", "")
	insertStoreOrder(t, db, "ord_store_free_2", "")

	count, err := db.GigahostOrdersWithoutProviderAccount(ctx)
	if err != nil {
		t.Fatalf("count the unowned orders: %v", err)
	}
	ids, err := db.ListGigahostOrderIDsWithoutProviderAccount(ctx)
	if err != nil {
		t.Fatalf("list the unowned orders: %v", err)
	}
	if count != len(ids) {
		t.Fatalf("the count (%d) and the list (%d) disagree", count, len(ids))
	}
	if count != 2 {
		t.Fatalf("count = %d, want the two unowned rows", count)
	}
	seen := map[string]bool{}
	for _, id := range ids {
		seen[id] = true
	}
	for _, want := range []string{"ord_store_free_1", "ord_store_free_2"} {
		if !seen[want] {
			t.Errorf("the unowned row %q is missing from the list: %v", want, ids)
		}
	}
	for _, owned := range []string{"ord_store_bound_a", "ord_store_bound_b"} {
		if seen[owned] {
			t.Errorf("the owned row %q was reported as needing an association", owned)
		}
	}
}

// TestStatementRecordsWhoAndWhenAndSurvivesARestart pins the durability half of the
// administrator's statement: the owner, the actor and the instant are written by one
// statement, so a row can never record an owner somebody stated without recording who, and
// the whole record survives the process that wrote it.
func TestStatementRecordsWhoAndWhenAndSurvivesARestart(t *testing.T) {
	// A named file rather than setupTestDB, because this case has to reopen the same store:
	// the point is that the record is durable, not that a second handle to a fresh database
	// agrees with the first.
	path := filepath.Join(t.TempDir(), "statement_restart.db")
	const secretKey = "test-secret-key-1234567890abcdef1234567890abcdef"
	db, err := Open(path, secretKey)
	if err != nil {
		t.Fatalf("open the store: %v", err)
	}
	ctx := context.Background()
	insertStoreOrder(t, db, "ord_store_stated", "")

	epoch, err := db.GigahostConfigEpoch(ctx)
	if err != nil {
		t.Fatalf("read the configuration epoch: %v", err)
	}
	now := time.Now()
	authority := GigahostAssociationAuthority{
		Admin:       "admin-1",
		Token:       "token-statement",
		Account:     storeAccountB,
		ConfigEpoch: epoch,
		ExpiresAt:   now.Add(time.Minute),
	}
	if err := db.StoreGigahostAssociationAuthority(ctx, authority); err != nil {
		t.Fatalf("store the authority: %v", err)
	}
	stored, found, err := db.LoadGigahostAssociationAuthority(ctx, "admin-1", "token-statement", now)
	if err != nil || !found {
		t.Fatalf("reload the authority: found=%v err=%v", found, err)
	}

	written, err := db.BindGigahostOrderProviderAccountUnderAuthority(
		ctx, "ord_store_stated", storeAccountB, "alice", stored, 0, now)
	if err != nil {
		t.Fatalf("state the owner: %v", err)
	}
	if !written {
		t.Fatal("the statement wrote nothing")
	}

	statement := readStoreOrder(t, db, "ord_store_stated")
	if statement.ProviderAccountID != storeAccountB {
		t.Fatalf("stored owner = %q, want %q", statement.ProviderAccountID, storeAccountB)
	}
	if !statement.ProviderAccountStated() {
		t.Fatalf("the row does not report a statement: %+v", statement)
	}
	if statement.ProviderAccountStatedBy != "alice" {
		t.Fatalf("the statement records actor %q, want %q", statement.ProviderAccountStatedBy, "alice")
	}
	if statement.ProviderAccountStatedAt == "" {
		t.Fatal("the statement records no instant")
	}
	// The instant the row records is the caller's, not the clock at write time, so a
	// statement an operator made at a known moment keeps that moment.
	if got, err := time.Parse(time.RFC3339, statement.ProviderAccountStatedAt); err != nil {
		t.Fatalf("the recorded instant is not RFC3339: %q", statement.ProviderAccountStatedAt)
	} else if !got.Equal(now.UTC().Truncate(time.Second)) {
		t.Fatalf("the recorded instant is %s, want %s", got, now.UTC().Truncate(time.Second))
	}
	// A statement decides nothing about existence: that is the inventory read's job.
	if statement.ProviderAbsent() {
		t.Fatalf("the statement wrote an existence observation: %+v", statement)
	}

	// A second administrator watches the row through a fresh process.
	if err := db.Close(); err != nil {
		t.Fatalf("close the store: %v", err)
	}
	reopened, err := Open(path, secretKey)
	if err != nil {
		t.Fatalf("reopen the store: %v", err)
	}
	t.Cleanup(func() { _ = reopened.Close() })

	reread := readStoreOrder(t, reopened, "ord_store_stated")
	if !reread.ProviderAccountStated() || reread.ProviderAccountStatedBy != "alice" {
		t.Fatalf("the statement did not survive a restart: %+v", reread)
	}
}

// TestWithdrawalRemovesOnlyTheStatedOwnerAndKeepsTheObservation pins the two facts a
// withdrawal must keep apart: the owner it takes back, and the existence record an omission
// already wrote.
func TestWithdrawalRemovesOnlyTheStatedOwnerAndKeepsTheObservation(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	insertStoreOrder(t, db, "ord_store_withdrawn", "")

	now := time.Now()
	const statedBy = "alice"
	epoch, err := db.GigahostConfigEpoch(ctx)
	if err != nil {
		t.Fatalf("read the configuration epoch: %v", err)
	}
	authority := GigahostAssociationAuthority{
		Admin:       "admin-1",
		Token:       "token-withdrawal",
		Account:     storeAccountB,
		ConfigEpoch: epoch,
		ExpiresAt:   now.Add(time.Minute),
	}
	if err := db.StoreGigahostAssociationAuthority(ctx, authority); err != nil {
		t.Fatalf("store the authority: %v", err)
	}
	stored, found, err := db.LoadGigahostAssociationAuthority(ctx, "admin-1", "token-withdrawal", now)
	if err != nil || !found {
		t.Fatalf("reload the authority: found=%v err=%v", found, err)
	}
	if _, err := db.BindGigahostOrderProviderAccountUnderAuthority(
		ctx, "ord_store_withdrawn", storeAccountB, statedBy, stored, 0, now); err != nil {
		t.Fatalf("state the owner: %v", err)
	}
	// An omission performed while the statement stood.
	observed := now.Add(time.Minute)
	if err := db.SetGigahostOrderAbsence(ctx, "ord_store_withdrawn", observed, storeAccountB, true); err != nil {
		t.Fatalf("record the absence: %v", err)
	}

	withdrawn, err := db.WithdrawGigahostOrderProviderAccount(ctx, "ord_store_withdrawn", storeAccountB, "bob", observed.Add(time.Minute))
	if err != nil {
		t.Fatalf("withdraw the statement: %v", err)
	}
	if !withdrawn {
		t.Fatal("the withdrawal wrote nothing")
	}

	after := readStoreOrder(t, db, "ord_store_withdrawn")
	if after.ProviderAccountKnown() {
		t.Fatalf("the withdrawal left the owner %q recorded", after.ProviderAccountID)
	}
	if after.ProviderAccountStated() {
		t.Fatalf("the withdrawal left the statement standing: %+v", after)
	}
	// The statement's own history is kept, so "stated then corrected" stays readable as
	// different from "never stated".
	if after.ProviderAccountStatedBy != statedBy {
		t.Fatalf("the withdrawal erased the original actor (%q)", after.ProviderAccountStatedBy)
	}
	if after.ProviderAccountWithdrawnBy != "bob" || after.ProviderAccountWithdrawnAt == "" {
		t.Fatalf("the withdrawal does not record who took it back and when: %+v", after)
	}
	if !after.ProviderAbsent() {
		t.Fatalf("the withdrawal cleared the recorded absence: %+v", after)
	}
	if after.ProviderAbsentAccountID != storeAccountB {
		t.Fatalf("the withdrawal rewrote the observation's account to %q", after.ProviderAbsentAccountID)
	}
	if !after.Retired() {
		t.Fatalf("an order retired by a recorded absence reads as live after a withdrawal: %+v", after)
	}

	// Repeating it is a no-op, not a second withdrawal: an idempotent correction must not
	// rewrite the instant it was first made.
	again, err := db.WithdrawGigahostOrderProviderAccount(ctx, "ord_store_withdrawn", storeAccountB, "bob", observed.Add(time.Hour))
	if err != nil {
		t.Fatalf("repeat the withdrawal: %v", err)
	}
	if again {
		t.Fatal("a repeated withdrawal wrote again")
	}
	if got := readStoreOrder(t, db, "ord_store_withdrawn").ProviderAccountWithdrawnAt; got != after.ProviderAccountWithdrawnAt {
		t.Fatalf("a repeated withdrawal changed the recorded instant from %q to %q", after.ProviderAccountWithdrawnAt, got)
	}
}

// TestWithdrawalRefusesAnOwnerNobodyStated keeps reversal from becoming a general way to
// clear an owner: an account the purchase wrote, or a provider answer named, is a fact about
// a deployment rather than a decision somebody made.
func TestWithdrawalRefusesAnOwnerNobodyStated(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	insertStoreOrder(t, db, "ord_store_observed", storeAccountA)

	withdrawn, err := db.WithdrawGigahostOrderProviderAccount(ctx, "ord_store_observed", storeAccountA, "bob", time.Now())
	if err != nil {
		t.Fatalf("withdraw an observed owner: %v", err)
	}
	if withdrawn {
		t.Fatal("an observed owner was withdrawn")
	}
	if got := readStoreOrder(t, db, "ord_store_observed").ProviderAccountID; got != storeAccountA {
		t.Fatalf("the refused withdrawal changed the owner to %q", got)
	}

	// The identity is part of the predicate: a withdrawal naming another account cannot
	// take back a statement that names this one.
	insertStoreOrder(t, db, "ord_store_other_statement", "")
	now := time.Now()
	epoch, err := db.GigahostConfigEpoch(ctx)
	if err != nil {
		t.Fatalf("read the configuration epoch: %v", err)
	}
	authority := GigahostAssociationAuthority{
		Admin: "admin-1", Token: "token-identity", Account: storeAccountA,
		ConfigEpoch: epoch, ExpiresAt: now.Add(time.Minute),
	}
	if err := db.StoreGigahostAssociationAuthority(ctx, authority); err != nil {
		t.Fatalf("store the authority: %v", err)
	}
	stored, found, err := db.LoadGigahostAssociationAuthority(ctx, "admin-1", "token-identity", now)
	if err != nil || !found {
		t.Fatalf("reload the authority: found=%v err=%v", found, err)
	}
	if _, err := db.BindGigahostOrderProviderAccountUnderAuthority(
		ctx, "ord_store_other_statement", storeAccountA, "alice", stored, 0, now); err != nil {
		t.Fatalf("state the owner: %v", err)
	}

	withdrawn, err = db.WithdrawGigahostOrderProviderAccount(ctx, "ord_store_other_statement", storeAccountB, "bob", time.Now())
	if err != nil {
		t.Fatalf("withdraw naming another account: %v", err)
	}
	if withdrawn {
		t.Fatal("a withdrawal naming another account took back the statement")
	}
	if got := readStoreOrder(t, db, "ord_store_other_statement").ProviderAccountID; got != storeAccountA {
		t.Fatalf("the refused withdrawal changed the owner to %q", got)
	}
}

// TestStatementIsWriteOnceEvenAgainstADifferentActor keeps the association's own rule: the
// first writer owns the row, and a later statement cannot replace it whichever person made
// it. Without this, an administrator could silently overwrite another's decision with no
// withdrawal and no audit event.
func TestStatementIsWriteOnceEvenAgainstADifferentActor(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	insertStoreOrder(t, db, "ord_store_contended", "")

	now := time.Now()
	epoch, err := db.GigahostConfigEpoch(ctx)
	if err != nil {
		t.Fatalf("read the configuration epoch: %v", err)
	}
	authority := GigahostAssociationAuthority{
		Admin: "admin-1", Token: "token-contended", Account: storeAccountA,
		ConfigEpoch: epoch, ExpiresAt: now.Add(time.Minute),
	}
	if err := db.StoreGigahostAssociationAuthority(ctx, authority); err != nil {
		t.Fatalf("store the authority: %v", err)
	}
	stored, found, err := db.LoadGigahostAssociationAuthority(ctx, "admin-1", "token-contended", now)
	if err != nil || !found {
		t.Fatalf("reload the authority: found=%v err=%v", found, err)
	}
	if _, err := db.BindGigahostOrderProviderAccountUnderAuthority(
		ctx, "ord_store_contended", storeAccountA, "alice", stored, 0, now); err != nil {
		t.Fatalf("state the owner: %v", err)
	}
	written, err := db.BindGigahostOrderProviderAccountUnderAuthority(
		ctx, "ord_store_contended", storeAccountB, "bob", stored, 0, now.Add(time.Second))
	if err != nil {
		t.Fatalf("state the owner a second time: %v", err)
	}
	if written {
		t.Fatal("a second statement replaced the first")
	}

	final := readStoreOrder(t, db, "ord_store_contended")
	if final.ProviderAccountID != storeAccountA || final.ProviderAccountStatedBy != "alice" {
		t.Fatalf("the row records %q stated by %q, want %q stated by alice",
			final.ProviderAccountID, final.ProviderAccountStatedBy, storeAccountA)
	}
}

// TestAProviderObservationSupersedesAStatement pins the precedence between the two ways an
// owner is recorded. A listing that names this order is the provider saying who holds it, and
// that outranks a person's earlier statement about the same order: the row is then a fact
// about a deployment, and the withdrawal route must stop offering to take it back. Without
// this, a confirmed owner could be returned to "unknown" - which is a state no inventory read
// may judge, so the panel would stop managing a deployment it had just been told about.
func TestAProviderObservationSupersedesAStatement(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	insertStoreOrder(t, db, "ord_store_superseded", "")

	now := time.Now()
	epoch, err := db.GigahostConfigEpoch(ctx)
	if err != nil {
		t.Fatalf("read the configuration epoch: %v", err)
	}
	authority := GigahostAssociationAuthority{
		Admin: "admin-1", Token: "token-superseded", Account: storeAccountA,
		ConfigEpoch: epoch, ExpiresAt: now.Add(time.Minute),
	}
	if err := db.StoreGigahostAssociationAuthority(ctx, authority); err != nil {
		t.Fatalf("store the authority: %v", err)
	}
	stored, found, err := db.LoadGigahostAssociationAuthority(ctx, "admin-1", "token-superseded", now)
	if err != nil || !found {
		t.Fatalf("reload the authority: found=%v err=%v", found, err)
	}
	if _, err := db.BindGigahostOrderProviderAccountUnderAuthority(
		ctx, "ord_store_superseded", storeAccountA, "alice", stored, 0, now); err != nil {
		t.Fatalf("state the owner: %v", err)
	}
	if !readStoreOrder(t, db, "ord_store_superseded").ProviderAccountStated() {
		t.Fatal("the statement was not recorded")
	}

	// The provider's own presence observation, which the reconciliation writes whenever a
	// complete listing names the order.
	if err := db.SetGigahostOrderPresenceObservation(ctx, "ord_store_superseded", now.Add(time.Minute)); err != nil {
		t.Fatalf("record the presence observation: %v", err)
	}
	observed := readStoreOrder(t, db, "ord_store_superseded")
	if observed.ProviderAccountID != storeAccountA {
		t.Fatalf("the observation changed the owner to %q", observed.ProviderAccountID)
	}
	if observed.ProviderAccountStated() {
		t.Fatalf("an observed owner still reads as a statement somebody can withdraw: %+v", observed)
	}

	withdrawn, err := db.WithdrawGigahostOrderProviderAccount(ctx, "ord_store_superseded", storeAccountA, "bob", now.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("withdraw an observed owner: %v", err)
	}
	if withdrawn {
		t.Fatal("an owner an observation recorded was withdrawn")
	}
	if got := readStoreOrder(t, db, "ord_store_superseded").ProviderAccountID; got != storeAccountA {
		t.Fatalf("the refused withdrawal changed the owner to %q", got)
	}

	// The order-level account writer (the path the reconciliation uses when a listing names
	// the order) clears the provenance the same way.
	insertStoreOrder(t, db, "ord_store_superseded_2", storeAccountB)
	if err := db.SetGigahostOrderProviderAccount(ctx, "ord_store_superseded_2", storeAccountA); err != nil {
		t.Fatalf("record an account from an answer: %v", err)
	}
	if got := readStoreOrder(t, db, "ord_store_superseded_2"); got.ProviderAccountStated() {
		t.Fatalf("the answer-writing path left a statement standing: %+v", got)
	}
}
