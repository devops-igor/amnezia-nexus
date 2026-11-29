package handlers

// The shipped regressions for the round that made a withdrawal reach the decisions that use
// it, and the association's history outlive the writes that follow it.
//
// These drive the production routes and the production reconciliation, and every assertion is
// made against a reread row or a reopened store: the subject is what the panel's own records
// say, not what this process held while it wrote.

import (
	"context"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
)

// TestWithdrawnStatementStopsOmissionThroughTheLinkedServer is the F1015-02 regression, and it
// is the sequential case: no overlap, no in-flight read, nothing but a fresh attributed
// inventory read after a successful withdrawal.
//
// The order and the panel server were both associated, so the server row carries the account
// that used to own the order as well. A withdrawal clears only the order's column, so resolving
// the owner from that identity-linked server row would honor the correction where it is
// written and ignore it where the omission is decided.
func TestWithdrawnStatementStopsOmissionThroughTheLinkedServer(t *testing.T) {
	f := newInventoryFixture(t)
	const orderID = "ord_withdrawn_with_linked_server"
	seedUnownedOrder(t, f.h, orderID, 9101)
	f.seedLegacyServer("linked legacy deployment", 9101)

	// Both rows are offered, and both are associated under the one consent.
	f.stateProviderListed()
	preview := f.associationPreviewCall()
	if preview.Candidates == 0 || len(preview.UnstatedOrders) != 1 {
		t.Fatalf("the preview offered %d servers and orders %v, want both populations",
			preview.Candidates, preview.UnstatedOrders)
	}
	if got := f.associationActionCallWithConfirmation(preview.PreviewID, false, true); got.OrderStatements != 1 {
		t.Fatalf("the confirmation recorded %d order statements, want 1: %+v", got.OrderStatements, got)
	}
	if stored := storedOrder(t, f.h, orderID); stored.ProviderAccountID != fixtureAccount {
		t.Fatalf("the order was associated with %q, want %q", stored.ProviderAccountID, fixtureAccount)
	}

	// Withdraw the order's statement before any omission is recorded.
	rec := f.statementOrderAction(orderID, `{"account_id":"`+fixtureAccount+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("the withdrawal answered %d: %s", rec.Code, rec.Body.String())
	}
	withdrawn := storedOrder(t, f.h, orderID)
	if withdrawn.ProviderAccountKnown() || withdrawn.ProviderAbsent() || withdrawn.Retired() {
		t.Fatalf("the withdrawal did not leave the order live and unowned: %+v", withdrawn)
	}

	// A new, wholly sequential read under the account that withdrew.
	_ = gigahostOrderStatusRead(t, f.h, "")

	after := storedOrder(t, f.h, orderID)
	if after.ProviderAbsent() {
		t.Fatalf("a fresh omission retired the order through the linked server's account: %+v", after)
	}
	if after.ProviderAccountKnown() {
		t.Fatalf("the omission re-attributed the order to %q through the linked server", after.ProviderAccountID)
	}
	if after.Retired() {
		t.Fatalf("the withdrawn order reads as retired: %+v", after)
	}
	// And the shared presentation predicate agrees: this order is live, not a deletion. The
	// card itself is deliberately absent while a panel server represents the deployment, so
	// the stage is read from the same function the card builder uses.
	if stage := gigahostDeploymentStage(*after); stage == gigahostDeploymentStageDeleted {
		t.Fatalf("the withdrawn order presents as %q", stage)
	}
	if after.ProviderAccountKnown() == after.ProviderAccountWithdrawn() {
		t.Fatalf("the withdrawn order's attribution state is inconsistent: %+v", after)
	}
}

// TestLinkedServerStillAttributesANeverWithdrawnOrder is the positive control beside the case
// above: the same rows and the same read, without a withdrawal, still retire the order. Without
// it the assertion could not distinguish "the withdrawal is honored" from "the linked-server
// fallback never worked".
func TestLinkedServerStillAttributesANeverWithdrawnOrder(t *testing.T) {
	f := newInventoryFixture(t)
	const orderID = "ord_linked_server_control"
	seedUnownedOrder(t, f.h, orderID, 9102)
	f.seedLegacyServer("linked control deployment", 9102)

	f.stateProviderListed()
	preview := f.associationPreviewCall()
	if got := f.associationActionCallWithConfirmation(preview.PreviewID, false, true); got.OrderStatements != 1 {
		t.Fatalf("the control confirmation recorded %d order statements: %+v", got.OrderStatements, got)
	}

	_ = gigahostOrderStatusRead(t, f.h, "")

	stored := storedOrder(t, f.h, orderID)
	if !stored.ProviderAbsent() {
		t.Fatalf("a never-withdrawn order with a linked server was not retired by the omission: %+v", stored)
	}
	if stored.ProviderAbsentAccountID != fixtureAccount {
		t.Fatalf("the control absence names %q, want %q", stored.ProviderAbsentAccountID, fixtureAccount)
	}
}

// TestWithdrawalIsObservedWhenAnInFlightOmissionCommits is the F1015-01 regression through the
// real HTTP surface: the orders request has loaded the stated owner and is waiting on the
// provider when the withdrawal completes, and the inventory answer arrives afterwards.
//
// The commit reads the row as it stands, so the answer describes an association that no longer
// exists and records nothing.
func TestWithdrawalIsObservedWhenAnInFlightOmissionCommits(t *testing.T) {
	f := newInventoryFixture(t)
	const orderID = "ord_withdrawal_in_flight"
	seedUnownedOrder(t, f.h, orderID, 9103)

	f.stateProviderListed()
	preview := f.associationPreviewCall()
	if got := f.associationActionCallWithConfirmation(preview.PreviewID, false, true); got.OrderStatements != 1 {
		t.Fatalf("the fixture order was not associated: %+v", got)
	}

	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan *httptestRecorderResult, 1)
	var once sync.Once
	f.h.SetGigahostClient(&mockGigahostClient{
		getAccountFn: func(context.Context) (*gigahost.AccountInfo, error) {
			return &gigahost.AccountInfo{CustID: fixtureAccount}, nil
		},
		getServersFn: func(ctx context.Context) ([]gigahost.ServerInfo, error) {
			once.Do(func() { close(entered) })
			select {
			case <-release:
				return nil, nil
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		},
	})
	var releaseOnce sync.Once
	releaseNow := func() { releaseOnce.Do(func() { close(release) }) }
	defer func() {
		releaseNow()
		select {
		case result := <-done:
			done <- result
		case <-time.After(12 * time.Second):
		}
	}()

	go func() {
		w := readOrdersThroughHandler(f.h)
		done <- &httptestRecorderResult{code: w.Code, body: w.Body.String()}
	}()
	waitForSignal(t, entered, "the in-flight inventory read holding the stated owner")

	rec := f.statementOrderAction(orderID, `{"account_id":"`+fixtureAccount+`"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("the withdrawal answered %d: %s", rec.Code, rec.Body.String())
	}
	if pending := storedOrder(t, f.h, orderID); pending.ProviderAccountKnown() || pending.Retired() {
		t.Fatalf("the pre-release control is wrong: %+v", pending)
	}

	releaseNow()
	result := <-done
	done <- result
	if result.code != http.StatusOK {
		t.Fatalf("the orders request answered %d: %s", result.code, result.body)
	}

	after := storedOrder(t, f.h, orderID)
	if after.ProviderAbsent() {
		t.Fatalf("an omission committed after the withdrawal retired the order: %+v", after)
	}
	if after.Retired() {
		t.Fatalf("the withdrawn order reads as retired: %+v", after)
	}
}

// httptestRecorderResult carries one handler response back from another goroutine without
// depending on the recorder type at the call site.
type httptestRecorderResult struct {
	code int
	body string
}

// TestAssociationDecisionSurvivesProviderPresenceAfterAReload is the F1015-03 regression
// through the routes: an ordinary inventory read that names the order, then a durable reload.
//
// The current attribution is the provider's, so the statement is no longer withdrawable - and
// the decision itself is still on the record, which is what the panel has to be able to say
// afterwards.
func TestAssociationDecisionSurvivesProviderPresenceAfterAReload(t *testing.T) {
	f := newInventoryFixture(t)
	const orderID = "ord_audit_trail_presence"
	seedUnownedOrder(t, f.h, orderID, 9104)

	f.stateProviderListed()
	preview := f.associationPreviewCall()
	if got := f.associationActionCallWithConfirmation(preview.PreviewID, false, true); got.OrderStatements != 1 {
		t.Fatalf("the fixture order was not associated: %+v", got)
	}
	assigned := storedOrder(t, f.h, orderID)
	if assigned.ProviderAccountStatedBy == "" || assigned.ProviderAccountStatedAt == "" {
		t.Fatalf("the association recorded no decision: %+v", assigned)
	}

	// The provider names the order, which supersedes the statement's authority.
	f.provider.set(inventoryJSON(9104))
	_ = gigahostOrderStatusRead(t, f.h, "")

	// A durable reload: a second process reading the same database.
	f.restart()

	after := storedOrder(t, f.h, orderID)
	if after.ProviderAccountStatedBy != assigned.ProviderAccountStatedBy {
		t.Fatalf("a provider presence erased the decision's actor: %q -> %q",
			assigned.ProviderAccountStatedBy, after.ProviderAccountStatedBy)
	}
	if after.ProviderAccountStatedAt != assigned.ProviderAccountStatedAt {
		t.Fatalf("a provider presence erased the decision's instant: %q -> %q",
			assigned.ProviderAccountStatedAt, after.ProviderAccountStatedAt)
	}
	if after.ProviderAccountStated() {
		t.Fatalf("the provider's owner still reads as a withdrawable statement: %+v", after)
	}
	history := accountDecisionsFor(t, f, orderID)
	if len(history) == 0 {
		t.Fatal("the association left no durable decision record")
	}
	if history[0].Actor != assigned.ProviderAccountStatedBy || history[0].AccountID != fixtureAccount {
		t.Fatalf("the durable decision is %+v, want %q stated by %q",
			history[0], fixtureAccount, assigned.ProviderAccountStatedBy)
	}
}

// TestAssociationHistorySurvivesACorrectionAfterAReload is the correction half of the same
// requirement: associate, withdraw, associate again, then read the history from a reopened
// store. Every one of those decisions has to still be there, with its own account and actor.
func TestAssociationHistorySurvivesACorrectionAfterAReload(t *testing.T) {
	f := newInventoryFixture(t)
	const orderID = "ord_audit_trail_correction"
	seedUnownedOrder(t, f.h, orderID, 9105)

	f.stateProviderListed()
	preview := f.associationPreviewCall()
	if got := f.associationActionCallWithConfirmation(preview.PreviewID, false, true); got.OrderStatements != 1 {
		t.Fatalf("the fixture order was not associated: %+v", got)
	}
	first := storedOrder(t, f.h, orderID)

	if rec := f.statementOrderAction(orderID, `{"account_id":"`+fixtureAccount+`"}`); rec.Code != http.StatusOK {
		t.Fatalf("the withdrawal answered %d: %s", rec.Code, rec.Body.String())
	}
	f.provider.setAccount(otherAccount)
	f.stateProviderListed()
	corrected := f.associationPreviewCall()
	if corrected.PreviewID == "" {
		t.Fatalf("the correction preview answered nothing: %+v", corrected)
	}
	if got := f.associationActionCallWithConfirmation(corrected.PreviewID, false, true); got.OrderStatements != 1 {
		t.Fatalf("the correction recorded %d order statements: %+v", got.OrderStatements, got)
	}

	// The correction is a second statement, so it is still withdrawable; the earlier one is
	// not, and neither is erased.
	if current := storedOrder(t, f.h, orderID); current.ProviderAccountID != otherAccount || !current.ProviderAccountStated() {
		t.Fatalf("the corrected attribution is %+v, want %q stated", current, otherAccount)
	}

	f.restart()

	history := accountDecisionsFor(t, f, orderID)
	if len(history) != 3 {
		t.Fatalf("the reopened store holds %d decisions, want stated/withdrawn/stated: %+v", len(history), history)
	}
	if history[0].AccountID != fixtureAccount || history[0].Actor != first.ProviderAccountStatedBy {
		t.Fatalf("the first decision is %+v, want %q stated by %q",
			history[0], fixtureAccount, first.ProviderAccountStatedBy)
	}
	if history[1].Action != "withdrawn" || history[1].AccountID != fixtureAccount {
		t.Fatalf("the withdrawal decision is %+v, want %q withdrawn", history[1], fixtureAccount)
	}
	if history[2].AccountID != otherAccount {
		t.Fatalf("the replacement decision is %+v, want %q", history[2], otherAccount)
	}
	for i, decision := range history {
		if decision.RecordedAt.IsZero() {
			t.Fatalf("decision %d records no instant: %+v", i, decision)
		}
	}
}

// accountDecisionsFor reads one order's decision record through the store, so a case asserts
// what the panel persisted rather than what a handler returned.
func accountDecisionsFor(t *testing.T, f *inventoryFixture, orderID string) []models.GigahostOrderAccountDecision {
	t.Helper()
	decisions, err := f.db.ListGigahostOrderAccountDecisions(context.Background(), orderID)
	if err != nil {
		t.Fatalf("read the account decisions of %q: %v", orderID, err)
	}
	return decisions
}
