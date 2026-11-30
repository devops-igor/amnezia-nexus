package handlers

// The four states issue #1015 is about, driven through the production HTTP surfaces, the
// real ledger and the shipping provider client against a controlled fixture.
//
// The issue exists because retirement deliberately refuses to infer ownership: an order with
// no recorded buying account is never retired by an inventory omission, which is correct and
// leaves a legacy order unable to reach DELETED. Those two sentences only hold together if
// the association is explicit, so each state below is one side of that pair:
//
//  1. unassociated and omitted: the order stays live, is not retired, and the list response
//     says its ownership is unknown;
//  2. associated by an administrator and then omitted: the omission records absence and the
//     deployment is presented as DELETED, like any other;
//  3. associated, then omitted under a different account: nothing changes, which is the
//     property the association must not weaken - one account's listing says nothing about
//     another account's order;
//  4. reversal stops a future omission counting, while a retirement the omission already
//     performed stays, because a recorded observation is not a decision to undo.
//
// Two account switches appear on purpose and they are different: 3 changes the credential the
// panel is pointed at, and shows that an omission from an account that is not the recorded
// owner is still ignored; 4 uses the order's own account and shows that a withdrawal returns
// the row to "unknown", which is then unjudicable again.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// statementOrderAction drives the shipped withdrawal route as an administrator, with the
// order id bound the way the router binds it. The handler is reached through the route so the
// path parameter, the role check and the body decode are all the production ones.
func (f *inventoryFixture) statementOrderAction(orderID, body string) *httptest.ResponseRecorder {
	f.t.Helper()
	router := chi.NewRouter()
	router.Delete("/orders/{order_id}/account-statement", f.h.GigahostOrderAccountWithdrawalHandler)

	req := httptest.NewRequest(http.MethodDelete, "/orders/"+orderID+"/account-statement", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
		UserID:   "admin-1",
		Username: "admin",
		Role:     models.RoleAdmin,
	}))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// decodeStatementPayload reads a successful withdrawal response.
func decodeStatementPayload(t *testing.T, body string) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("the withdrawal response is not JSON: %v %s", err, body)
	}
	return payload
}

// decodeStatementError reads the error code a refused withdrawal answers with, so a case can
// assert which refusal it got rather than only that it was refused.
func decodeStatementError(t *testing.T, body string) string {
	t.Helper()
	var payload struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		t.Fatalf("the refusal is not JSON: %v %s", err, body)
	}
	return payload.Error
}

// deploymentRowForOrder is the Servers page's own decision about this order: the ledger row as
// it now stands, run through the shipped card builder. It reads durable state through the same
// call the page makes, so the assertion is about what the operator would be shown rather than
// about a field this test could have set.
func deploymentRowForOrder(t *testing.T, f *inventoryFixture, orderID string) gigahostDeploymentRow {
	t.Helper()
	row, listed := deploymentRowForOrderIfListed(t, f, orderID)
	if !listed {
		rows, _ := f.db.ListGigahostDeployments(context.Background())
		servers, _ := f.db.GetAllServers(context.Background())
		t.Fatalf("the Servers page lists no card for order %q (rows: %v)", orderID,
			gigahostDeploymentsForServers(rows, servers))
	}
	return row
}

// deploymentRowForOrderIfListed is deploymentRowForOrder for an order that is EXPECTED to be
// absent from the Servers section. #1014 made "ended" mean "not a row of this section at
// all", so a case asserting that rule needs a lookup that reports absence rather than
// failing on it; the record itself is still proven present in the history beside it.
func deploymentRowForOrderIfListed(t *testing.T, f *inventoryFixture, orderID string) (gigahostDeploymentRow, bool) {
	t.Helper()
	orders, err := f.db.ListGigahostDeployments(context.Background())
	if err != nil {
		t.Fatalf("read the ledger for the page: %v", err)
	}
	servers, err := f.db.GetAllServers(context.Background())
	if err != nil {
		t.Fatalf("read the servers for the page: %v", err)
	}
	for _, row := range gigahostDeploymentsForServers(orders, servers) {
		if row.OrderID == orderID {
			return row, true
		}
	}
	return gigahostDeploymentRow{}, false
}

// stateProviderListed is the existing fixture's own listing: the account's inventory with no
// servers in it, which is the answer that records an omission for an order it does not name.
func (f *inventoryFixture) stateProviderListed() {
	f.provider.set(inventoryJSON())
}

// TestLegacyOrderUnassociatedAndOmittedStaysLive is state one: the omission changes nothing,
// and the row says why - its owner is unknown, so no inventory read may judge it.
func TestLegacyOrderUnassociatedAndOmittedStaysLive(t *testing.T) {
	f := newInventoryFixture(t)
	const orderID = "ord_1015_unassociated"
	seedUnownedOrder(t, f.h, orderID, 801)

	// A successful, complete listing of the account that does not name the order.
	f.stateProviderListed()
	f.provider.answerPerServer(801, http.StatusNotFound)

	read := gigahostOrderStatusRead(t, f.h, "")

	stored := storedOrder(t, f.h, orderID)
	if stored.ProviderAbsent() {
		t.Fatalf("an omission retired an order nobody associated: %+v", stored)
	}
	if stored.ProviderAccountKnown() {
		t.Fatalf("an omission was turned into an ownership: %q", stored.ProviderAccountID)
	}
	if absenceMark(t, read.Orders, orderID) {
		t.Fatalf("the list reported an absence the panel never recorded: %s", read.Orders)
	}
	if !unknownOwnerMark(t, read.Orders, orderID) {
		t.Fatalf("an order nobody can judge is not reported as unknown-owner: %s", read.Orders)
	}
	// And the deployment is still presented as live work, because that is what the panel's
	// own records say: nothing has established that it is gone.
	row := deploymentRowForOrder(t, f, orderID)
	if row.Stage == gigahostDeploymentStageDeleted {
		t.Fatalf("an unassociated, omitted order presented as deleted: %+v", row)
	}
	if !row.OwnershipUnknown {
		t.Fatalf("the card does not say the ownership is unknown: %+v", row)
	}
}

// TestLegacyOrderAssociatedThenOmittedIsDeleted is state two, and the whole point of the
// issue: the administrator states the account, and from then on the provider's own answer
// retires the deployment exactly as it does for an order that recorded its account at
// purchase.
func TestLegacyOrderAssociatedThenOmittedIsDeleted(t *testing.T) {
	f := newInventoryFixture(t)
	const orderID = "ord_1015_associated"
	seedUnownedOrder(t, f.h, orderID, 802)

	// The listing does not name the order, which is why it is offered by hand.
	f.stateProviderListed()
	f.provider.answerPerServer(802, http.StatusNotFound)

	preview := f.associationPreviewCall()
	if len(preview.UnstatedOrders) != 1 || preview.UnstatedOrders[0] != orderID {
		t.Fatalf("the preview did not offer the legacy order: %+v", preview)
	}
	result := f.associationActionCallWithConfirmation(preview.PreviewID, false, true)
	if result.OrderStatements != 1 {
		t.Fatalf("the confirmation recorded %d order statements, want 1: %+v", result.OrderStatements, result)
	}

	// The statement is durable, and it carries who made it and when.
	associated := storedOrder(t, f.h, orderID)
	if associated.ProviderAccountID != fixtureAccount {
		t.Fatalf("the order was associated with %q, want %q", associated.ProviderAccountID, fixtureAccount)
	}
	if !associated.ProviderAccountStated() {
		t.Fatalf("the association records no statement: %+v", associated)
	}
	if associated.ProviderAccountStatedBy == "" {
		t.Fatal("the association records no administrator")
	}
	if associated.ProviderAbsent() {
		t.Fatalf("the statement itself retired the order; only an inventory read may: %+v", associated)
	}

	// The next successful, attributed inventory read omits it, so absence is recorded.
	read := gigahostOrderStatusRead(t, f.h, "")

	retired := storedOrder(t, f.h, orderID)
	if !retired.ProviderAbsent() {
		t.Fatalf("a complete listing that omits an associated order recorded no absence: %+v", retired)
	}
	if retired.ProviderAbsentAccountID != fixtureAccount {
		t.Fatalf("the absence names account %q, want %q", retired.ProviderAbsentAccountID, fixtureAccount)
	}
	if !retired.Retired() {
		t.Fatalf("an order with a recorded absence does not report as retired: %+v", retired)
	}
	if !absenceMark(t, read.Orders, orderID) {
		t.Fatalf("the list response does not carry the recorded absence: %s", read.Orders)
	}
	if unknownOwnerMark(t, read.Orders, orderID) {
		t.Fatalf("an associated order is still reported as unknown-owner: %s", read.Orders)
	}

	// The retirement rule #1014 established: an order whose life has ended is not a card
	// in the Servers section at all, so there is no grid presentation left to assert. What
	// the association feature is actually about - that the provider's omission retired the
	// order - is asserted above on durable state, and the DELETED label that record
	// deserves is proven where it now lives, in the deployment history.
	if _, listed := deploymentRowForOrderIfListed(t, f, orderID); listed {
		t.Fatalf("an associated, omitted order still has a card in the Servers section: " +
			"an ended order is not a row of that section")
	}
}

// TestAssociatedOrderOmittedUnderAnotherAccountChangesNothing is state three.
//
// Pointing the panel at a different credential is the failure this whole design exists to
// prevent: before the association was recorded, a key change made every order bought under
// the previous account look omitted, and the omission retired live, still-billed deployments.
// The association is what makes the comparison possible, and this case proves the comparison
// is actually made rather than the omission being taken at face value.
func TestAssociatedOrderOmittedUnderAnotherAccountChangesNothing(t *testing.T) {
	f := newInventoryFixture(t)
	const orderID = "ord_1015_other_account"
	seedUnownedOrder(t, f.h, orderID, 803)

	f.stateProviderListed()
	f.provider.answerPerServer(803, http.StatusNotFound)
	preview := f.associationPreviewCall()
	if len(preview.UnstatedOrders) != 1 {
		t.Fatalf("the preview did not offer the legacy order: %+v", preview)
	}
	if got := f.associationActionCallWithConfirmation(preview.PreviewID, false, true); got.OrderStatements != 1 {
		t.Fatalf("the confirmation recorded %d order statements: %+v", got.OrderStatements, got)
	}

	// A different account now answers, and its listing omits the order as well. That is
	// exactly what a key change produces, and it says nothing about this order.
	f.provider.setAccount(otherAccount)
	f.stateProviderListed()

	read := gigahostOrderStatusRead(t, f.h, "")

	stored := storedOrder(t, f.h, orderID)
	if stored.ProviderAbsent() {
		t.Fatalf("another account's omission retired the order: %+v", stored)
	}
	if stored.ProviderAccountID != fixtureAccount {
		t.Fatalf("another account's answer rewrote the recorded owner to %q", stored.ProviderAccountID)
	}
	if absenceMark(t, read.Orders, orderID) {
		t.Fatalf("another account's listing produced an absence mark: %s", read.Orders)
	}
	if row := deploymentRowForOrder(t, f, orderID); row.Stage == gigahostDeploymentStageDeleted {
		t.Fatalf("another account's listing presented the deployment as deleted: %+v", row)
	}

	// The control: the order's own account, asked the same question, does retire it. Without
	// this the case above cannot distinguish "the account was compared" from "no omission
	// ever retires anything".
	f.provider.setAccount(fixtureAccount)
	f.stateProviderListed()
	_ = gigahostOrderStatusRead(t, f.h, "")
	if control := storedOrder(t, f.h, orderID); !control.ProviderAbsent() {
		t.Fatalf("the order's own account, omitting it, recorded no absence: %+v", control)
	}
}

// TestWithdrawalStopsFutureOmissionsAndKeepsAnExistingRetirement is state four, and it is two
// assertions because the issue asks for two things that would otherwise be conflated.
//
// A withdrawal is a correction of a decision, so it must stop the next omission counting. It
// is not a correction of an observation, so it must not un-retire a deployment the provider
// already answered about: that record is the panel's evidence, and there is no new evidence in
// somebody saying they named the wrong account.
func TestWithdrawalStopsFutureOmissionsAndKeepsAnExistingRetirement(t *testing.T) {
	f := newInventoryFixture(t)
	const orderID = "ord_1015_withdrawn"
	const controlID = "ord_1015_kept"
	seedUnownedOrder(t, f.h, orderID, 804)
	seedUnownedOrder(t, f.h, controlID, 805)

	f.stateProviderListed()
	f.provider.answerPerServer(804, http.StatusNotFound)
	f.provider.answerPerServer(805, http.StatusNotFound)
	preview := f.associationPreviewCall()
	if len(preview.UnstatedOrders) != 2 {
		t.Fatalf("the preview offered %v, want both legacy orders", preview.UnstatedOrders)
	}
	if got := f.associationActionCallWithConfirmation(preview.PreviewID, false, true); got.OrderStatements != 2 {
		t.Fatalf("the confirmation recorded %d order statements, want 2: %+v", got.OrderStatements, got)
	}

	// Both rows now carry an administrator's statement naming the account.
	for _, id := range []string{orderID, controlID} {
		if stored := storedOrder(t, f.h, id); !stored.ProviderAccountStated() {
			t.Fatalf("order %q records no statement after the association: %+v", id, stored)
		}
	}

	// The first is retired by an omission while the statement stands.
	_ = gigahostOrderStatusRead(t, f.h, "")
	retired := storedOrder(t, f.h, orderID)
	if !retired.ProviderAbsent() {
		t.Fatalf("the associated order was not retired by the omission: %+v", retired)
	}

	// The administrator corrects the decision. It names the account it takes back, so a
	// stale screen cannot withdraw a later statement.
	rec := f.statementOrderAction(orderID, `{"account_id":"`+fixtureAccount+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("the withdrawal answered %d: %s", rec.Code, rec.Body.String())
	}
	payload := decodeStatementPayload(t, rec.Body.String())
	if payload["withdrawn_by"] == "" || payload["withdrawn_at"] == "" {
		t.Fatalf("the response does not record who withdrew the statement and when: %v", payload)
	}
	if payload["ownership_stated"] != false {
		t.Fatalf("the response claims a statement still stands: %v", payload)
	}
	if payload["provider_absent"] != true {
		t.Fatalf("the response claims the retirement was cleared: %v", payload)
	}
	if payload["retired"] != true {
		t.Fatalf("the response claims the order is live again: %v", payload)
	}

	withdrawn := storedOrder(t, f.h, orderID)
	if withdrawn.ProviderAccountKnown() {
		t.Fatalf("the withdrawal left the owner recorded as %q", withdrawn.ProviderAccountID)
	}
	if withdrawn.ProviderAccountStated() {
		t.Fatalf("the withdrawal left the statement standing: %+v", withdrawn)
	}
	if withdrawn.ProviderAccountWithdrawnBy == "" {
		t.Fatal("the withdrawal records no administrator")
	}
	if !withdrawn.ProviderAbsent() {
		t.Fatalf("the withdrawal cleared a recorded absence: %+v", withdrawn)
	}
	if !withdrawn.Retired() {
		t.Fatalf("an order retired by a recorded absence reports as live after a withdrawal: %+v", withdrawn)
	}

	// And the next omission changes nothing, because the row is unknown again: no inventory
	// read may judge it, which is the state the association lifted.
	_ = gigahostOrderStatusRead(t, f.h, "")
	after := storedOrder(t, f.h, orderID)
	if after.ProviderAccountKnown() {
		t.Fatalf("an inventory read re-associated the withdrawn order: %q", after.ProviderAccountID)
	}
	if after.ProviderAbsentAccountID != retired.ProviderAbsentAccountID {
		t.Fatalf("a later omission replaced the recorded observation account %q with %q",
			retired.ProviderAbsentAccountID, after.ProviderAbsentAccountID)
	}
	if after.ProviderAbsentAt != retired.ProviderAbsentAt {
		t.Fatalf("a later omission changed the recorded observation instant: %q -> %q",
			retired.ProviderAbsentAt, after.ProviderAbsentAt)
	}

	// The control order was never withdrawn, so its statement still stands and still makes
	// it judicable: the assertion above is about the withdrawal, not about the whole
	// mechanism having stopped working.
	if control := storedOrder(t, f.h, controlID); !control.ProviderAccountKnown() {
		t.Fatalf("the control order lost its owner: %+v", control)
	}
}

// TestWithdrawalRefusesAnOwnerTheProviderNamed is the guard that keeps reversal from being a
// general way to clear an owner.
//
// An account read from a provider answer that named this order is a fact about a deployment
// that existed, not a decision somebody made, so there is nothing to withdraw. Without this
// the endpoint would be a route that turns any order back into "unknown" - and an unknown
// order is one the panel stops managing, which is the direction that costs money.
func TestWithdrawalRefusesAnOwnerTheProviderNamed(t *testing.T) {
	f := newInventoryFixture(t)
	const orderID = "ord_1015_observed_owner"
	// The purchase records the account it bought under, which is an observation of the
	// sale rather than an administrator's decision. It is written by the row's own INSERT,
	// so the statement columns stay empty.
	seedExistenceOrder(t, f.h, orderID, 806, models.PurchaseOriginPanelPurchase)

	recorded := storedOrder(t, f.h, orderID)
	if !recorded.ProviderAccountKnown() {
		t.Fatalf("the fixture order records no owner: %+v", recorded)
	}
	if recorded.ProviderAccountStated() {
		t.Fatalf("a purchase-recorded owner reads as an administrator statement: %+v", recorded)
	}

	rec := f.statementOrderAction(orderID, `{"account_id":"`+recorded.ProviderAccountID+`"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("withdrawing an observed owner answered %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if got := decodeStatementError(t, rec.Body.String()); got != "gigahost_order_statement_absent" {
		t.Fatalf("the refusal is %q, want the statement-absent code", got)
	}
	if stored := storedOrder(t, f.h, orderID); stored.ProviderAccountID != recorded.ProviderAccountID {
		t.Fatalf("a refused withdrawal changed the owner from %q to %q",
			recorded.ProviderAccountID, stored.ProviderAccountID)
	}
}

// TestWithdrawalRefusesAStaleAccount keeps the endpoint from taking back a decision made after
// the screen the request came from.
func TestWithdrawalRefusesAStaleAccount(t *testing.T) {
	f := newInventoryFixture(t)
	const orderID = "ord_1015_stale_account"
	seedUnownedOrder(t, f.h, orderID, 807)

	f.stateProviderListed()
	f.provider.answerPerServer(807, http.StatusNotFound)
	preview := f.associationPreviewCall()
	if got := f.associationActionCallWithConfirmation(preview.PreviewID, false, true); got.OrderStatements != 1 {
		t.Fatalf("the fixture order was not associated: %+v", got)
	}

	rec := f.statementOrderAction(orderID, `{"account_id":"`+otherAccount+`"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("a withdrawal naming another account answered %d, want 409: %s", rec.Code, rec.Body.String())
	}
	if got := decodeStatementError(t, rec.Body.String()); got != "gigahost_order_statement_account_changed" {
		t.Fatalf("the refusal is %q, want the account-changed code", got)
	}
	if stored := storedOrder(t, f.h, orderID); stored.ProviderAccountID != fixtureAccount {
		t.Fatalf("a refused withdrawal changed the owner to %q", stored.ProviderAccountID)
	}
}

// TestOrderStatementIsNotAppliedUnderAnotherAccountsConsent closes the one window the bulk
// confirmation has that a single-order route does not: its rows are addressed by id, not by
// path, so a consent taken under one account could otherwise be confirmed after another
// account answered and would state the wrong owner for every order in the batch.
//
// Nothing is written, and the control is the same confirmation under the account it was
// previewed with - without it the case would pass for a feature that never writes anything.
func TestOrderStatementIsNotAppliedUnderAnotherAccountsConsent(t *testing.T) {
	f := newInventoryFixture(t)
	const orderID = "ord_1015_wrong_consent"
	seedUnownedOrder(t, f.h, orderID, 809)

	f.stateProviderListed()
	f.provider.answerPerServer(809, http.StatusNotFound)
	preview := f.associationPreviewCall()
	if len(preview.UnstatedOrders) != 1 {
		t.Fatalf("the preview did not offer the legacy order: %+v", preview)
	}

	// Another account now answers, and its listing omits the order as well.
	f.provider.setAccount(otherAccount)
	f.stateProviderListed()

	// The confirmation names the preview taken under the first account while a different
	// account is answering, and asks for the order half. Every route to a write has to
	// refuse, so the assertion is that nothing lands and the refusal is the panel's own.
	rec := f.associationActionRaw(
		`{"preview_id":"` + preview.PreviewID + `","include_unlisted":false,"include_unstated_orders":true}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("a consent granted under %q was honoured while %q answered: %d %s",
			fixtureAccount, otherAccount, rec.Code, rec.Body.String())
	}
	if got := decodeStatementError(t, rec.Body.String()); got != "gigahost_association_account_changed" {
		t.Fatalf("the refusal is %q, want the account-changed code", got)
	}
	if stored := storedOrder(t, f.h, orderID); stored.ProviderAccountKnown() {
		t.Fatalf("the order was stated as %q from another account's consent", stored.ProviderAccountID)
	}

	// The control: the account the preview was taken under does state it, so the refusal
	// above is about the account change rather than about the feature writing nothing.
	f.provider.setAccount(fixtureAccount)
	f.stateProviderListed()
	renewed := f.associationPreviewCall()
	if len(renewed.UnstatedOrders) != 1 {
		t.Fatalf("the control preview did not offer the order: %+v", renewed)
	}
	if got := f.associationActionCallWithConfirmation(renewed.PreviewID, false, true); got.OrderStatements != 1 {
		t.Fatalf("the control confirmation did not state the owner it offered: %+v", got)
	}
	if stored := storedOrder(t, f.h, orderID); stored.ProviderAccountID != fixtureAccount {
		t.Fatalf("the control confirmation recorded %q, want %q", stored.ProviderAccountID, fixtureAccount)
	}
}
