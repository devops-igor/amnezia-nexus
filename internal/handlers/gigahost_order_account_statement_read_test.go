package handlers

// The stated-orders read, which is the panel's own account of the decisions it holds.
//
// The active list is the set of statements an administrator can still take back. Beside it the
// same read answers the population the active list used to hide: orders whose decisions are on
// file but whose current attribution is no longer withdrawable - a statement a provider answer
// superseded, or one withdrawn and not replaced. Without those rows the panel cannot say
// afterwards that an association was ever made, which is the audit record the feature promises.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// statedOrderRow mirrors one entry of the stated-orders response.
type statedOrderRow struct {
	OrderID         string `json:"order_id"`
	ProviderAccount string `json:"provider_account"`
	StatedBy        string `json:"stated_by"`
	StatedAt        string `json:"stated_at"`
	WithdrawnBy     string `json:"withdrawn_by"`
	ProviderAbsent  bool   `json:"provider_absent"`
	Retired         bool   `json:"retired"`
	History         []struct {
		Action     string `json:"action"`
		Account    string `json:"account"`
		Actor      string `json:"actor"`
		RecordedAt string `json:"recorded_at"`
	} `json:"history"`
}

// statedOrdersCall drives the shipped read as the given role.
func (f *inventoryFixture) statedOrdersCall(role models.UserRole) (*httptest.ResponseRecorder, map[string]json.RawMessage) {
	f.t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/admin/hosting/gigahost/stated-orders", nil)
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
		UserID: "admin-1", Role: role,
	}))
	rec := httptest.NewRecorder()
	f.h.GigahostStatedOrderAccountsHandler(rec, req)
	var payload map[string]json.RawMessage
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			f.t.Fatalf("the stated-orders response is not JSON: %v %s", err, rec.Body.String())
		}
	}
	return rec, payload
}

// TestStatedOrdersReadCarriesEveryDecisionItHolds is the read half of the audit trail: the
// active statement is offered with the control that takes it back, and the superseded one is
// still readable with its account, actor and instant.
//
// The two orders differ only in whether a provider answer arrived, so the assertion
// distinguishes "the active list is filtered" from "the decision was never recorded".
func TestStatedOrdersReadCarriesEveryDecisionItHolds(t *testing.T) {
	f := newInventoryFixture(t)
	const activeID = "ord_stated_read_active"
	const supersededID = "ord_stated_read_superseded"
	seedUnownedOrder(t, f.h, activeID, 9301)
	seedUnownedOrder(t, f.h, supersededID, 9302)
	f.stateProviderListed()

	preview := f.associationPreviewCall()
	if got := f.associationActionCallWithConfirmation(preview.PreviewID, false, true); got.OrderStatements != 2 {
		t.Fatalf("the confirmation recorded %d statements, want 2: %+v", got.OrderStatements, got)
	}
	// The provider names one of them, which supersedes that statement's authority.
	f.provider.set(inventoryJSON(9302))
	_ = gigahostOrderStatusRead(t, f.h, "")

	rec, payload := f.statedOrdersCall(models.RoleAdmin)
	if rec.Code != http.StatusOK {
		t.Fatalf("the stated-orders read answered %d: %s", rec.Code, rec.Body.String())
	}

	var active []statedOrderRow
	if err := json.Unmarshal(payload["stated_orders"], &active); err != nil {
		t.Fatalf("decode the active list: %v (%s)", err, payload["stated_orders"])
	}
	if len(active) != 1 || active[0].OrderID != activeID {
		t.Fatalf("the active list is %+v, want only %q", active, activeID)
	}
	if active[0].StatedBy == "" || active[0].StatedAt == "" {
		t.Fatalf("the active statement carries no actor or instant: %+v", active[0])
	}
	if len(active[0].History) != 1 || active[0].History[0].Action != "stated" {
		t.Fatalf("the active statement's history is %+v, want the one statement", active[0].History)
	}

	var historical []statedOrderRow
	if err := json.Unmarshal(payload["historical_orders"], &historical); err != nil {
		t.Fatalf("decode the historical list: %v (%s)", err, payload["historical_orders"])
	}
	if len(historical) != 1 || historical[0].OrderID != supersededID {
		t.Fatalf("the historical list is %+v, want only %q", historical, supersededID)
	}
	if len(historical[0].History) != 1 {
		t.Fatalf("the superseded order's history is %+v, want the one statement", historical[0].History)
	}
	decision := historical[0].History[0]
	if decision.Action != "stated" || decision.Account != fixtureAccount || decision.Actor == "" || decision.RecordedAt == "" {
		t.Fatalf("the superseded decision is %+v, want %q stated by an administrator", decision, fixtureAccount)
	}
}

// TestStatedOrdersReadListsAWithdrawnDecision is the other historical population: an order whose
// statement was taken back, whose owner is therefore unknown again, still reports the decision
// and who withdrew it.
func TestStatedOrdersReadListsAWithdrawnDecision(t *testing.T) {
	f := newInventoryFixture(t)
	const orderID = "ord_stated_read_withdrawn"
	seedUnownedOrder(t, f.h, orderID, 9303)
	f.stateProviderListed()

	preview := f.associationPreviewCall()
	if got := f.associationActionCallWithConfirmation(preview.PreviewID, false, true); got.OrderStatements != 1 {
		t.Fatalf("the fixture order was not associated: %+v", got)
	}
	if rec := f.statementOrderAction(orderID, `{"account_id":"`+fixtureAccount+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("the withdrawal answered %d: %s", rec.Code, rec.Body.String())
	}

	rec, payload := f.statedOrdersCall(models.RoleAdmin)
	if rec.Code != http.StatusOK {
		t.Fatalf("the stated-orders read answered %d: %s", rec.Code, rec.Body.String())
	}
	var active, historical []statedOrderRow
	if err := json.Unmarshal(payload["stated_orders"], &active); err != nil {
		t.Fatalf("decode the active list: %v", err)
	}
	if err := json.Unmarshal(payload["historical_orders"], &historical); err != nil {
		t.Fatalf("decode the historical list: %v", err)
	}
	if len(active) != 0 {
		t.Fatalf("a withdrawn statement is still offered for reversal: %+v", active)
	}
	if len(historical) != 1 || historical[0].OrderID != orderID {
		t.Fatalf("the historical list is %+v, want %q", historical, orderID)
	}
	if historical[0].WithdrawnBy == "" {
		t.Fatalf("the historical row does not name who withdrew the decision: %+v", historical[0])
	}
	if len(historical[0].History) != 2 {
		t.Fatalf("the historical row's history is %+v, want stated then withdrawn", historical[0].History)
	}
	if historical[0].History[1].Action != "withdrawn" || historical[0].History[1].Account != fixtureAccount {
		t.Fatalf("the withdrawal decision is %+v, want %q withdrawn", historical[0].History[1], fixtureAccount)
	}
}

// TestStatedOrdersReadRefusesANonAdministrator keeps the new history behind the same boundary as
// the control it sits beside: a decision's actor and account are hosting-visible facts.
func TestStatedOrdersReadRefusesANonAdministrator(t *testing.T) {
	f := newInventoryFixture(t)
	for _, role := range []models.UserRole{models.RoleUser, models.RoleSupport, ""} {
		rec, _ := f.statedOrdersCall(role)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("role %q reached the stated-orders read: %d %s", role, rec.Code, rec.Body.String())
		}
	}
}
