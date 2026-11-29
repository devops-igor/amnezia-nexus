package handlers

// Ordering between two provider inventory answers.
//
// Two reads complete in whatever order the provider answers them: the response that
// arrives second may describe the earlier instant. The existence record on the order
// ledger is a fact about the provider's view at one instant, so "the last writer wins"
// is not a rule - it is the defect. A listing taken before a removal would return a
// deployment to live, and, the direction that costs money and safety, an omission taken
// before the deployment came back would retire a deployment a newer listing had just
// confirmed. Retirement now closes saved approvals and blocks registration, so the
// stale answer is not merely a wrong label.
//
// These cases are deterministic on purpose: each one records the newer answer first,
// then hands the reconciliation the older one, which is exactly the interleaving the
// defect needs. Nothing is raced, because the property is about which answer the ledger
// accepts, not about timing.
//
// Every direction is paired with a control that hands the reconciliation the newer
// answer, so a passing case cannot be a reconciliation that stopped recording anything.

import (
	"context"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
)

// existenceObservationAt is the instant one listing is stamped with. Fixed, so the
// assertions are about the recorded instant rather than about how long the test ran.
func existenceObservationAt(offset time.Duration) time.Time {
	return time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC).Add(offset)
}

// reconcileExistence runs the production reconciliation over one freshly loaded row.
func reconcileExistence(
	t *testing.T, h *Handlers, client gigahost.Client, orderID string,
	inventory []gigahost.ServerInfo, observedAt time.Time,
) {
	t.Helper()
	h.gigahostReconcileOrderExistence(context.Background(), client,
		[]GigahostOrderRecord{*storedOrder(t, h, orderID)}, nil, inventory, true, observedAt)
}

// TestAnOlderInventoryOmissionCannotRetireANewerListedOrder is the reported defect: a
// newer listing is recorded first and an older omission is applied afterwards, so the
// deployment must stay live.
func TestAnOlderInventoryOmissionCannotRetireANewerListedOrder(t *testing.T) {
	h, _, _ := setupTestHandlers(t)
	const orderID = "ord_ordering_omitted_after_listed"
	seedExistenceOrder(t, h, orderID, 7301, models.PurchaseOriginPanelPurchase)

	newer, older := existenceObservationAt(30*time.Minute), existenceObservationAt(0)
	client := existenceProvider(t, nil, nil, nil)

	listed := []gigahost.ServerInfo{{ID: 7301, OrderID: orderID, Status: gigahost.StatusReady}}
	reconcileExistence(t, h, client, orderID, listed, newer)
	if got := storedOrder(t, h, orderID).ProviderObservedAt; got != newer.Format(time.RFC3339Nano) {
		t.Fatalf("a listing must record its observation instant, got %q", got)
	}

	// The older read omitted the order. It describes an instant already superseded.
	reconcileExistence(t, h, client, orderID, nil, older)

	stored := storedOrder(t, h, orderID)
	if stored.ProviderAbsent() {
		t.Fatalf("an older omission retired a deployment a newer listing confirmed: %+v", stored)
	}
	if stored.ProviderAbsentAccountID != "" {
		t.Fatalf("the stale answer stamped an absence account: %q", stored.ProviderAbsentAccountID)
	}
	if stored.ProviderObservedAt != newer.Format(time.RFC3339Nano) {
		t.Fatalf("the stale answer moved the recorded instant to %q", stored.ProviderObservedAt)
	}
}

// TestANewerInventoryOmissionRetiresAnOlderListedOrder is the control for that case:
// the same two facts in the other order are applied.
func TestANewerInventoryOmissionRetiresAnOlderListedOrder(t *testing.T) {
	h, _, _ := setupTestHandlers(t)
	const orderID = "ord_ordering_listed_before_omitted"
	seedExistenceOrder(t, h, orderID, 7302, models.PurchaseOriginPanelPurchase)

	newer, older := existenceObservationAt(30*time.Minute), existenceObservationAt(0)
	client := existenceProvider(t, nil, nil, nil)

	listed := []gigahost.ServerInfo{{ID: 7302, OrderID: orderID, Status: gigahost.StatusReady}}
	reconcileExistence(t, h, client, orderID, listed, older)
	reconcileExistence(t, h, client, orderID, nil, newer)

	stored := storedOrder(t, h, orderID)
	if !stored.ProviderAbsent() {
		t.Fatalf("a newer omission must record the absence: %+v", stored)
	}
	if stored.ProviderAbsentAccountID != existenceAccount {
		t.Fatalf("the observation must name the answering account, got %q", stored.ProviderAbsentAccountID)
	}
}

// TestAnOlderInventoryListingCannotClearANewerRecordedAbsence is the mirror direction: a
// listing taken before the removal must not return a retired deployment to live.
func TestAnOlderInventoryListingCannotClearANewerRecordedAbsence(t *testing.T) {
	h, _, _ := setupTestHandlers(t)
	const orderID = "ord_ordering_listed_before_absence"
	seedExistenceOrder(t, h, orderID, 7303, models.PurchaseOriginPanelPurchase)

	newer, older := existenceObservationAt(30*time.Minute), existenceObservationAt(0)
	if err := h.db.SetGigahostOrderAbsence(context.Background(), orderID, newer, existenceAccount, true); err != nil {
		t.Fatalf("record the newer absence: %v", err)
	}

	listed := []gigahost.ServerInfo{{ID: 7303, OrderID: orderID, Status: gigahost.StatusReady}}
	reconcileExistence(t, h, existenceProvider(t, nil, nil, nil), orderID, listed, older)

	if stored := storedOrder(t, h, orderID); !stored.ProviderAbsent() {
		t.Fatalf("an older listing cleared a newer recorded absence: %+v", stored)
	}
}

// TestANewerInventoryListingClearsAnOlderRecordedAbsence is the control for the mirror
// direction: the provider lists the order again, which is the recovery this record
// exists to keep possible.
func TestANewerInventoryListingClearsAnOlderRecordedAbsence(t *testing.T) {
	h, _, _ := setupTestHandlers(t)
	const orderID = "ord_ordering_absence_before_listed"
	seedExistenceOrder(t, h, orderID, 7304, models.PurchaseOriginPanelPurchase)

	newer, older := existenceObservationAt(30*time.Minute), existenceObservationAt(0)
	if err := h.db.SetGigahostOrderAbsence(context.Background(), orderID, older, existenceAccount, true); err != nil {
		t.Fatalf("record the older absence: %v", err)
	}

	listed := []gigahost.ServerInfo{{ID: 7304, OrderID: orderID, Status: gigahost.StatusReady}}
	reconcileExistence(t, h, existenceProvider(t, nil, nil, nil), orderID, listed, newer)

	stored := storedOrder(t, h, orderID)
	if stored.ProviderAbsent() {
		t.Fatalf("a newer listing must clear the absence: %+v", stored)
	}
	if stored.ProviderAccountID != existenceAccount {
		t.Fatalf("the listing that named the order must record its account, got %q", stored.ProviderAccountID)
	}
}

// TestTheExistenceWriterRefusesAnObservationItAlreadyHolds pins the store's own rule: an
// answer that does not advance the recorded instant is refused, the refusal changes
// nothing, and a zero instant is a caller defect rather than a clear.
func TestTheExistenceWriterRefusesAnObservationItAlreadyHolds(t *testing.T) {
	h, _, _ := setupTestHandlers(t)
	const orderID = "ord_ordering_store_rule"
	seedExistenceOrder(t, h, orderID, 7305, models.PurchaseOriginPanelPurchase)
	ctx := context.Background()
	at := existenceObservationAt(0)

	if err := h.db.SetGigahostOrderAbsence(ctx, orderID, at, existenceAccount, true); err != nil {
		t.Fatalf("record the observation: %v", err)
	}
	if err := h.db.SetGigahostOrderAbsence(ctx, orderID, at, existenceAccount, true); err == nil {
		t.Fatalf("a repeated observation instant was accepted; the record must be ordered")
	}
	if err := h.db.SetGigahostOrderAbsence(ctx, orderID, at.Add(-time.Minute), existenceAccount, true); err == nil {
		t.Fatalf("an older observation instant was accepted; the record must be ordered")
	}
	if stored := storedOrder(t, h, orderID); stored.ProviderObservedAt != at.Format(time.RFC3339Nano) {
		t.Fatalf("a refused write moved the recorded instant: %q", stored.ProviderObservedAt)
	}
	// A zero instant records nothing: it cannot be ordered, so it is not an observation.
	if err := h.db.SetGigahostOrderAbsence(ctx, orderID, time.Time{}, "", false); err != nil {
		t.Fatalf("a zero instant must be a no-op, got %v", err)
	}
	if stored := storedOrder(t, h, orderID); !stored.ProviderAbsent() {
		t.Fatalf("a zero instant cleared the record: %+v", stored)
	}
}
