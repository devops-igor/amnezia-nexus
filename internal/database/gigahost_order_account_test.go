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

	written, err := db.BindGigahostOrderProviderAccountUnderAuthority(ctx, "ord_store_fenced", storeAccountB, stored, 0, now)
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
	written, err = db.BindGigahostOrderProviderAccountUnderAuthority(ctx, "ord_store_fenced_late", storeAccountB, stored, 0, time.Now())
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
