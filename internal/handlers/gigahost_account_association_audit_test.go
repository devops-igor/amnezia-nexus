package handlers

// What the association's response and audit event are allowed to claim.
//
// An order can be associated from two different facts, and they are not the same act:
//
//   - the provider's listing names the order, so the account that answered owns it - an
//     observation;
//   - an administrator states, by hand, that a legacy order belongs to the account - a
//     decision.
//
// Only the second is a statement, and the response count and the audit event must both
// say so. Reporting an observed association as a statement puts a decision in the audit
// trail that nobody made, and an operator reading the log afterwards cannot tell which
// rows a person actually decided.
//
// The batch below mixes both populations on purpose. It is the only shape that can
// distinguish the two, because a batch of stated rows alone would pass either way.

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestAssociationAuditNamesOnlyStatedOrders is the mixed batch: one order the listing
// names (observed) and one legacy order the administrator states by hand (stated).
//
// The association records both, so the response's associated count is two. The
// order_statements count and the audit event name only the stated row, because only that
// one carries a statement author.
func TestAssociationAuditNamesOnlyStatedOrders(t *testing.T) {
	f := newInventoryFixture(t)
	const (
		observedOrderID = "ord_audit_observed"
		statedOrderID   = "ord_audit_stated"
	)
	// The observed order is named by the account's own listing; the stated one is not,
	// so it is offered for an explicit statement and has no provider answer to read.
	seedUnownedOrder(t, f.h, observedOrderID, 901)
	seedUnownedOrder(t, f.h, statedOrderID, 902)
	f.provider.set(inventoryJSON(901))
	f.provider.answerPerServer(901, http.StatusOK)
	f.provider.answerPerServer(902, http.StatusNotFound)

	// Capture the audit event this run writes, so the assertion is about the log line the
	// operator would read rather than about the handler's own return value.
	var logBuf testSyncWriter
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	slog.SetDefault(slog.New(slog.NewTextHandler(&logBuf, nil)))

	preview := f.associationPreviewCall()
	if len(preview.UnstatedOrders) != 1 || preview.UnstatedOrders[0] != statedOrderID {
		t.Fatalf("the preview did not offer exactly the unstated order: %+v", preview.UnstatedOrders)
	}

	result := f.associationActionCallWithConfirmation(preview.PreviewID, false, true)
	if result.Associated != 2 {
		t.Fatalf("the action associated %d rows, want both orders: %+v", result.Associated, result)
	}
	// The observed order recorded its owner, but no administrator stated it. A count of
	// two here would claim a decision for a row the provider named.
	if result.OrderStatements != 1 {
		t.Fatalf("the response reports %d statements, want only the stated order: %+v",
			result.OrderStatements, result)
	}

	recorded := logBuf.String()
	if !strings.Contains(recorded, gigahostOrderAccountStatedEvent) {
		t.Fatalf("the run wrote no statement event: %s", recorded)
	}
	if !strings.Contains(recorded, statedOrderID) {
		t.Fatalf("the statement event does not name the stated order: %s", recorded)
	}
	// The observed order must not appear anywhere in the statement event. Split the log
	// per line so a mention in the ordinary association log line cannot be mistaken for
	// the statement event.
	for _, line := range strings.Split(recorded, "\n") {
		if !strings.Contains(line, gigahostOrderAccountStatedEvent) {
			continue
		}
		if strings.Contains(line, observedOrderID) {
			t.Fatalf("the statement event names the observed order %q: %s", observedOrderID, line)
		}
		if !strings.Contains(line, "count=1") {
			t.Fatalf("the statement event does not report exactly one statement: %s", line)
		}
	}

	// Both rows record their owner: the observation is real state, it is only not a
	// statement. Without this the case would pass for a feature that wrote nothing.
	for _, id := range []string{observedOrderID, statedOrderID} {
		if stored := storedOrder(t, f.h, id); stored.ProviderAccountID != fixtureAccount {
			t.Fatalf("the order %q records %q, want %q", id, stored.ProviderAccountID, fixtureAccount)
		}
	}
	// And the difference is durable: only the stated row carries a statement author, which
	// is what makes it withdrawable at all.
	observed := storedOrder(t, f.h, observedOrderID)
	if observed.ProviderAccountStated() {
		t.Fatalf("the observed order records an administrator statement: %+v", observed)
	}
	stated := storedOrder(t, f.h, statedOrderID)
	if !stated.ProviderAccountStated() {
		t.Fatalf("the stated order records no administrator statement: %+v", stated)
	}
}

// TestAssociationSelectionIsValidatedAgainstThePreview proves the per-order selection is
// checked server-side rather than trusted.
//
// The interface lets an administrator name the exact orders that are theirs, which means
// the ids arrive from the client. Two things must be refused, and both are refused whole
// so no row of a rejected selection is written:
//
//  1. an id the preview never offered - an invented one, or a row carried over from
//     another screen - so a token cannot name a row nobody was shown;
//  2. an offered id that has stopped being a candidate between the preview and the
//     confirmation, so a stale screen cannot state an owner for a row that moved.
//
// The control is the same confirmation with the offered id: it writes, which is what
// distinguishes a refusal about the selection from a feature that writes nothing.
func TestAssociationSelectionIsValidatedAgainstThePreview(t *testing.T) {
	t.Run("an identifier the preview never offered is refused", func(t *testing.T) {
		f := newInventoryFixture(t)
		const orderID = "ord_selection_invented"
		seedUnownedOrder(t, f.h, orderID, 911)
		f.stateProviderListed()
		f.provider.answerPerServer(911, http.StatusNotFound)

		preview := f.associationPreviewCall()
		if len(preview.UnstatedOrders) != 1 {
			t.Fatalf("the preview did not offer the legacy order: %+v", preview)
		}

		rec := f.associationActionRaw(
			`{"preview_id":"` + preview.PreviewID + `","include_unlisted":false,` +
				`"include_unstated_orders":true,"order_ids":["ord_invented"]}`)
		if rec.Code != http.StatusConflict {
			t.Fatalf("an invented identifier answered %d, want 409: %s", rec.Code, rec.Body.String())
		}
		if got := decodeStatementError(t, rec.Body.String()); got != "gigahost_association_order_not_offered" {
			t.Fatalf("the refusal is %q, want the not-offered code", got)
		}
		// Refused whole: the offered order is not written either.
		if stored := storedOrder(t, f.h, orderID); stored.ProviderAccountKnown() {
			t.Fatalf("a refused selection associated the offered order with %q", stored.ProviderAccountID)
		}
	})

	t.Run("an offered identifier that stopped being a candidate is refused", func(t *testing.T) {
		f := newInventoryFixture(t)
		const orderID = "ord_selection_stale"
		seedUnownedOrder(t, f.h, orderID, 912)
		f.stateProviderListed()
		f.provider.answerPerServer(912, http.StatusNotFound)

		preview := f.associationPreviewCall()
		if len(preview.UnstatedOrders) != 1 {
			t.Fatalf("the preview did not offer the legacy order: %+v", preview)
		}
		// Another writer binds the row before this confirmation lands. It is no longer a
		// candidate, so stating its owner from this screen would report a decision.
		if _, err := f.db.BindGigahostOrderProviderAccount(t.Context(), orderID, fixtureAccount); err != nil {
			t.Fatalf("bind the order out from under the preview: %v", err)
		}
		if stored := storedOrder(t, f.h, orderID); !stored.ProviderAccountKnown() {
			t.Fatalf("the fixture could not bind the order out from under the preview: %+v", stored)
		}

		rec := f.associationActionRaw(
			`{"preview_id":"` + preview.PreviewID + `","include_unlisted":false,` +
				`"include_unstated_orders":true,"order_ids":["` + orderID + `"]}`)
		if rec.Code != http.StatusConflict {
			t.Fatalf("a stale offered identifier answered %d, want 409: %s", rec.Code, rec.Body.String())
		}
		if got := decodeStatementError(t, rec.Body.String()); got != "gigahost_association_order_changed" {
			t.Fatalf("the refusal is %q, want the changed code", got)
		}
		// The other writer's statement is untouched.
		if stored := storedOrder(t, f.h, orderID); stored.ProviderAccountID != fixtureAccount {
			t.Fatalf("the refusal rewrote the statement to %q", stored.ProviderAccountID)
		}
	})

	t.Run("the offered identifier is written", func(t *testing.T) {
		f := newInventoryFixture(t)
		const orderID = "ord_selection_control"
		seedUnownedOrder(t, f.h, orderID, 913)
		f.stateProviderListed()
		f.provider.answerPerServer(913, http.StatusNotFound)

		preview := f.associationPreviewCall()
		if len(preview.UnstatedOrders) != 1 {
			t.Fatalf("the preview did not offer the legacy order: %+v", preview)
		}
		result := f.associationActionCallWithConfirmation(preview.PreviewID, false, true)
		if result.OrderStatements != 1 {
			t.Fatalf("the control confirmation recorded %d statements, want 1: %+v",
				result.OrderStatements, result)
		}
		if stored := storedOrder(t, f.h, orderID); stored.ProviderAccountID != fixtureAccount {
			t.Fatalf("the control confirmation recorded %q, want %q", stored.ProviderAccountID, fixtureAccount)
		}
	})
}

// TestAssociationSelectionLeavesUnselectedOrdersUntouched proves the per-order choice
// does what it exists for: naming one order does not settle the others beside it.
func TestAssociationSelectionLeavesUnselectedOrdersUntouched(t *testing.T) {
	f := newInventoryFixture(t)
	const (
		mine   = "ord_selection_mine"
		theirs = "ord_selection_theirs"
	)
	seedUnownedOrder(t, f.h, mine, 914)
	seedUnownedOrder(t, f.h, theirs, 915)
	f.stateProviderListed()
	f.provider.answerPerServer(914, http.StatusNotFound)
	f.provider.answerPerServer(915, http.StatusNotFound)

	preview := f.associationPreviewCall()
	if len(preview.UnstatedOrders) != 2 {
		t.Fatalf("the preview offered %v, want both legacy orders", preview.UnstatedOrders)
	}

	rec := f.associationActionRaw(
		`{"preview_id":"` + preview.PreviewID + `","include_unlisted":false,` +
			`"include_unstated_orders":true,"order_ids":["` + mine + `"]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("the selection answered %d: %s", rec.Code, rec.Body.String())
	}
	result := decodeAssociationResult(t, rec)
	if result.OrderStatements != 1 {
		t.Fatalf("the selection recorded %d statements, want 1: %+v", result.OrderStatements, result)
	}
	// The row the administrator did not name keeps being managed: it records no owner, so
	// no inventory read may judge it and it stays live.
	if stored := storedOrder(t, f.h, mine); stored.ProviderAccountID != fixtureAccount {
		t.Fatalf("the selected order records %q, want %q", stored.ProviderAccountID, fixtureAccount)
	}
	if stored := storedOrder(t, f.h, theirs); stored.ProviderAccountKnown() {
		t.Fatalf("an unselected order was associated with %q", stored.ProviderAccountID)
	}
	// A row left behind is reported as needing an answer rather than as an all-clear.
	if result.Unattributed != 1 {
		t.Fatalf("the result reports %d unattributed rows, want the unselected one: %+v",
			result.Unattributed, result)
	}
	// And the statement on file names only the selected order, so the surface that offers
	// the reversal does not claim a decision about the row nobody named.
	stated, err := f.h.db.ListGigahostOrders(t.Context())
	if err != nil {
		t.Fatalf("read the ledger: %v", err)
	}
	for _, order := range stated {
		switch order.OrderID {
		case mine:
			if !order.ProviderAccountStated() {
				t.Fatalf("the selected order records no statement: %+v", order)
			}
		case theirs:
			if order.ProviderAccountStated() {
				t.Fatalf("the unselected order records an administrator statement: %+v", order)
			}
		}
	}
}

// TestAssociationSelectionKeepsTheBulkMeaning proves the field this round extended still
// behaves the way the shipped screen and any existing client expect: an answer that names
// no ids states every order the preview offered.
func TestAssociationSelectionKeepsTheBulkMeaning(t *testing.T) {
	f := newInventoryFixture(t)
	const (
		first  = "ord_bulk_first"
		second = "ord_bulk_second"
	)
	seedUnownedOrder(t, f.h, first, 916)
	seedUnownedOrder(t, f.h, second, 917)
	f.stateProviderListed()
	f.provider.answerPerServer(916, http.StatusNotFound)
	f.provider.answerPerServer(917, http.StatusNotFound)

	preview := f.associationPreviewCall()
	if len(preview.UnstatedOrders) != 2 {
		t.Fatalf("the preview offered %v, want both legacy orders", preview.UnstatedOrders)
	}
	result := f.associationActionCallWithConfirmation(preview.PreviewID, false, true)
	if result.OrderStatements != 2 {
		t.Fatalf("the bulk confirmation recorded %d statements, want both: %+v",
			result.OrderStatements, result)
	}
	for _, id := range []string{first, second} {
		if stored := storedOrder(t, f.h, id); stored.ProviderAccountID != fixtureAccount {
			t.Fatalf("the bulk confirmation left %q at %q", id, stored.ProviderAccountID)
		}
	}
}

// decodeAssociationResult reads a successful action response.
func decodeAssociationResult(t *testing.T, rec *httptest.ResponseRecorder) associationResult {
	t.Helper()
	var result associationResult
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatalf("failed to decode the association outcome: %v (%s)", err, rec.Body.String())
	}
	return result
}
