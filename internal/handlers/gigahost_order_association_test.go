package handlers

// The administrator's one-time association, extended to the order ledger.
//
// An order whose owning provider account the panel does not know is never judged by an
// inventory read, so the panel cannot report that its deployment was deleted. That is the
// safe direction, but it is also a limit: the operator needs one deliberate act that states
// the account, reusing the action the panel already has for server rows.
//
// These cases drive the real preview and action endpoints and assert durable state, so the
// property under test is the one an existing order needs rather than a unit of the planner:
//
//  1. an order this account's listing names is associated with the account that answered;
//  2. an order the listing does not name stays unknown, and keeps being managed - the
//     omission is never turned into an ownership;
//  3. the association is bound to the preview that produced it, so a credential change
//     between preview and confirmation writes nothing.

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// seedUnownedOrder writes a ledger order whose owning provider account the panel does not
// know, which is the state a record written before the purchase stamped its owner is in.
func seedUnownedOrder(t *testing.T, h *Handlers, orderID string, providerServerID int64) {
	t.Helper()
	now := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	if err := h.saveGigahostOrder(context.Background(), &GigahostOrderRecord{
		OrderID:        orderID,
		Status:         "ready",
		ServerID:       providerServerID,
		AssignedIP:     "198.51.100.61",
		PurchaseOrigin: models.PurchaseOriginPanelPurchase,
		CreatedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("seed the unowned order %q: %v", orderID, err)
	}
}

// TestAssociationRecordsTheOwnerOfAnOrderTheListingNames is the order-half positive case:
// the account's own listing names the order, so the association records that account, and
// the row is afterwards judicable by exactly that account.
func TestAssociationRecordsTheOwnerOfAnOrderTheListingNames(t *testing.T) {
	f := newInventoryFixture(t)
	const orderID = "ord_assoc_named"
	seedUnownedOrder(t, f.h, orderID, 611)

	// The listing names the order, both by its order id and by its provider server id.
	f.provider.set(inventoryJSON(611))
	f.provider.answerPerServer(611, http.StatusOK)

	preview := f.associationPreviewCall()
	if preview.OrderCandidates != 1 {
		t.Fatalf("the preview counted %d order candidates, want 1: %+v", preview.OrderCandidates, preview)
	}

	result := f.associationActionCall(false)
	if result.Associated != 1 {
		t.Fatalf("the action associated %d rows, want the one order: %+v", result.Associated, result)
	}

	stored := storedOrder(t, f.h, orderID)
	if stored.ProviderAccountID != fixtureAccount {
		t.Fatalf("the order was associated with %q, want %q", stored.ProviderAccountID, fixtureAccount)
	}
	if stored.ProviderAbsent() {
		t.Fatal("the association itself marked the order absent; only an inventory read may")
	}
	// The action states ownership and decides nothing about existence.
	if stored.Status != "ready" {
		t.Fatalf("the association changed the recorded status to %q", stored.Status)
	}
}

// TestAssociationLeavesAnOrderTheListingOmitsUnknown is the safe direction for orders, and
// it is the case the review is about: the listing does not name the order, so the panel
// learns nothing about who owns it. Nothing is retired by the omission, and the row keeps
// being managed.
//
// This case pinned a stronger rule before this round: that such an order could not be
// associated at all, because an order id is not a server the provider can be asked about and
// "not listed" is the same answer another account's key would give. That part is
// deliberately retargeted. Refusing the inference is what the rule is for, and it still
// holds - nothing here derives an owner from the omission - but it left a legacy order
// permanently unjudicable, which is the state issue #1015 exists to end. The association is
// now offered by hand instead, as its own explicit consent, and this case still asserts what
// it was written to protect: an omission associates and retires nothing on its own.
func TestAssociationLeavesAnOrderTheListingOmitsUnknown(t *testing.T) {
	f := newInventoryFixture(t)
	const orderID = "ord_assoc_omitted"
	seedUnownedOrder(t, f.h, orderID, 612)

	// A successful, complete listing that names a different server only.
	f.provider.set(inventoryJSON(613))
	f.provider.answerPerServer(612, http.StatusNotFound)

	preview := f.associationPreviewCall()
	if preview.OrderCandidates != 1 {
		t.Fatalf("the preview counted %d order candidates, want 1: %+v", preview.OrderCandidates, preview)
	}
	// The order is offered for an explicit statement, and only there: it is named in the
	// preview's own list so the administrator approves a row, not a count, and it is not
	// counted as attributable because the provider named no account for it.
	if len(preview.UnstatedOrders) != 1 || preview.UnstatedOrders[0] != orderID {
		t.Fatalf("the preview did not offer the omitted order by hand: %+v", preview)
	}
	if preview.Attributable != 0 {
		t.Fatalf("the preview derived an association from an omission: %+v", preview)
	}
	// The offered order is reported as the row the administrator may settle, and NOT also
	// as an unattributed row: one order counted twice would tell the operator there are two
	// problems where there is one decision to make.
	if preview.Unattributed != 0 {
		t.Fatalf("the offered order is also counted as unattributed: %+v", preview)
	}
	if hasReason(preview.Reasons, string(gigahostAssociationOrderUnnamed)) {
		t.Fatalf("the offered order is reported as unattributable as well as offered: %+v", preview.Reasons)
	}
	// A confirmation that does not authorise the order half writes nothing for it. The
	// field is its own consent for the same reason the unlisted one is: stating an owner
	// for a row nobody was shown must never be a default.
	if preview.PreviewID == "" {
		t.Fatalf("the preview issued no consent for the row it offered: %+v", preview)
	}
	result := f.associationActionCallWithConfirmation(preview.PreviewID, false, false)
	if result.OrderStatements != 0 {
		t.Fatalf("a confirmation that authorised no order statement wrote %d: %+v", result.OrderStatements, result)
	}
	// The row is still counted as needing an answer - it keeps being managed and no
	// inventory read may judge it - and it is named with its own reason rather than as a
	// deletion that was not confirmed, because nothing was offered for deletion.
	if result.Unattributed == 0 {
		t.Fatalf("an unauthorised order statement reported an all-clear: %+v", result)
	}
	if !hasReason(result.Reasons, string(gigahostAssociationNotConfirmed)) {
		t.Fatalf("the left-alone order is not reported with its reason: %+v", result.Reasons)
	}

	stored := storedOrder(t, f.h, orderID)
	if stored.ProviderAccountID != "" {
		t.Fatalf("an omission was turned into an ownership: %q", stored.ProviderAccountID)
	}
	if stored.ProviderAbsent() {
		t.Fatalf("the association retired an order whose owner it could not learn: %+v", stored)
	}
	if stored.ProviderAccountKnown() {
		t.Fatal("an unassociated order reports a known owner")
	}
}

// TestAssociationIsBoundToTheAccountItPreviewed is the account-switch guard, on the order
// half: the administrator previews account A, and a different key is configured before the
// confirmation arrives. No order may be associated under the account that merely happens to
// be configured when the answer lands.
func TestAssociationIsBoundToTheAccountItPreviewed(t *testing.T) {
	f := newInventoryFixture(t)
	const orderID = "ord_assoc_bound"
	seedUnownedOrder(t, f.h, orderID, 614)

	f.provider.set(inventoryJSON(614))
	f.provider.answerPerServer(614, http.StatusOK)
	preview := f.associationPreviewCall()
	if preview.OrderCandidates != 1 || preview.PreviewID == "" {
		t.Fatalf("the preview must offer the order and a consent: %+v", preview)
	}

	// Another account answers, and its listing names the same order - the answer that
	// would associate it under the wrong account if the consent were not bound.
	f.provider.setAccount(otherAccount)
	f.provider.set(inventoryJSON(614))
	f.provider.answerPerServer(614, http.StatusOK)

	rec := f.associationActionRaw(`{"preview_id":"` + preview.PreviewID + `","include_unlisted":false}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("the confirmation under a different account answered %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if stored := storedOrder(t, f.h, orderID); stored.ProviderAccountID != "" {
		t.Fatalf("the fenced confirmation associated the order with %q", stored.ProviderAccountID)
	}
	if strings.Contains(rec.Body.String(), "associated") {
		t.Fatalf("the refusal reported a success: %s", rec.Body.String())
	}
}
