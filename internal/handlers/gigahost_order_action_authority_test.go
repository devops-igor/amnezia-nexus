package handlers

// Every control that dispatches the admin immediate-setup POST obeys the server's decision, and
// a later read inside one refresh outranks the list snapshot it replaced.
//
// Two consumer defects, both in the same exchange between the orders response and the page:
//
//   - the history row's Retry was exempt from the server's `setup_action`. Retry dispatches the
//     same immediate setup as the main action, so an order whose saved setup had admitted its
//     backend but whose best-effort ledger mirror had failed (row still `failed` + `ssh_verifying`)
//     offered Retry, and pressing it re-entered the deploy path on the live backend and disabled
//     it before reinstalling.
//   - the list response is read before the per-order read, and the page rendered the list's
//     `offered` decision even when the later read in the same refresh proved onboarding had
//     completed in between.
//
// Both fixes stay on the server's side of the line: the Retry gate reads the same `setup_action`
// the main action reads, and the later read states the same two answers again so the page can let
// the fresher one win. Nothing here decides registration or eligibility in the browser.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
)

const (
	// admittedRetryOrderID is the F1024-04 subject: an order whose earlier immediate attempt
	// failed, whose saved setup later admitted the backend, and whose ledger mirror then failed.
	admittedRetryOrderID = "ord_1024_admitted_retry"
	// unfinishedRetryOrderID is the control: a journal-backed failure that never finished, which
	// must keep its Retry.
	unfinishedRetryOrderID = "ord_1024_unfinished_retry"
)

// TestGigahostRetryObeysTheServerOnAnAdmittedSavedSetup is the F1024-04 regression.
func TestGigahostRetryObeysTheServerOnAnAdmittedSavedSetup(t *testing.T) {
	env := newInstallEnv(t, models.ProtocolAWG)
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 16, 0, 0, 0, time.UTC)

	const (
		providerServerID = int64(6207)
		address          = "198.51.100.217"
		controlAddress   = "198.51.100.218"
	)

	// The order arrives as a journal-backed failure from an earlier immediate attempt.
	env.seedOrder(admittedRetryOrderID, providerServerID, address)
	if err := env.h.updateDeployOrderStatus(ctx, admittedRetryOrderID,
		DeployStatusFailed, DeployStatusSSHVerifying, "SSH timeout to the provider address",
		providerServerID, 0, address); err != nil {
		t.Fatalf("record the failed immediate attempt: %v", err)
	}

	// Saved setup then runs for the same order and admits the backend: approval, tracker pass,
	// registration, install, enablement, admission, with `ready` journalled on the intent.
	env.seedManagedCredential(admittedRetryOrderID)
	env.providerServes(admittedRetryOrderID, providerServerID, address)
	env.approve(admittedRetryOrderID, models.ProtocolAWG, "51820", installFixtureFingerprint)
	env.trackerAndInstall()

	intent := env.requireState(admittedRetryOrderID, models.SetupStateReady)
	if intent.NexusServerID <= 0 {
		t.Fatalf("the fixture must journal the registered panel server on the intent, got %d", intent.NexusServerID)
	}
	server := env.registeredServer(providerServerID)
	if server == nil || server.ID != intent.NexusServerID {
		t.Fatalf("the fixture must register the panel server %d, got %+v", intent.NexusServerID, server)
	}

	// Only the ledger mirror failed. The mirror is the last, best-effort write of a completed
	// install, so this restores exactly the row it would have left: the failure that was there
	// before, with none of the mirror's values. The admission, the intent and the server are
	// untouched - they are what makes this order registered now.
	if _, err := env.db.ExecContext(ctx,
		`UPDATE gigahost_orders SET status = ?, step = ?, last_error = ?, nexus_server_id = 0 WHERE order_id = ?`,
		DeployStatusFailed, DeployStatusSSHVerifying, "SSH timeout to the provider address",
		admittedRetryOrderID); err != nil {
		t.Fatalf("clear the ledger mirror: %v", err)
	}
	if stored := storedOrder(t, env.h, admittedRetryOrderID); stored.Status != DeployStatusFailed ||
		stored.Step != DeployStatusSSHVerifying || stored.NexusServerID != 0 {
		t.Fatalf("fixture premise: the row must be the failed install with no mirror, got status=%q step=%q server=%d",
			stored.Status, stored.Step, stored.NexusServerID)
	}

	// The paired control: a journal-backed failure that never finished. No server, no approval.
	insertServersPageOrder(t, env.db, models.GigahostOrder{
		OrderID: unfinishedRetryOrderID, Status: DeployStatusDeploying, AssignedIP: controlAddress,
		PlanID: 1, RegionID: 1, CreatedAt: now, UpdatedAt: now,
	})
	if err := env.h.updateDeployOrderStatus(ctx, unfinishedRetryOrderID,
		DeployStatusFailed, DeployStatusSSHVerifying, "SSH timeout to the provider address",
		0, 0, controlAddress); err != nil {
		t.Fatalf("write the control order's failed journal: %v", err)
	}

	// Five newer deployments hold the ordinary window, so both subjects sit beyond it.
	later := make([]string, 0, 5)
	for i := 1; i <= 5; i++ {
		orderID := fmt.Sprintf("ord_1024_retry_later_%d", i)
		later = append(later, orderID)
		insertServersPageOrder(t, env.db, models.GigahostOrder{
			OrderID: orderID, Status: DeployStatusDeploying,
			AssignedIP: fmt.Sprintf("198.51.100.23%d", i), PlanID: 1, RegionID: 1,
			CreatedAt: now, UpdatedAt: now,
		})
	}

	// The provider answers for the whole ledger: both subjects are running VPSs, the newer rows are
	// still deploying, and the registered server is listed.
	env.provider.getDeployStatusFn = func(_ context.Context, orderID string) (*gigahost.DeployStatusResponse, error) {
		switch orderID {
		case admittedRetryOrderID:
			return &gigahost.DeployStatusResponse{OrderID: orderID, Status: gigahost.StatusReady, AssignedIP: address}, nil
		case unfinishedRetryOrderID:
			return &gigahost.DeployStatusResponse{OrderID: orderID, Status: gigahost.StatusReady, AssignedIP: controlAddress}, nil
		}
		return &gigahost.DeployStatusResponse{OrderID: orderID, Status: gigahost.StatusDeploying}, nil
	}
	env.provider.getServersFn = func(context.Context) ([]gigahost.ServerInfo, error) {
		servers := []gigahost.ServerInfo{
			{ID: providerServerID, OrderID: admittedRetryOrderID, IPv4: address, Status: gigahost.StatusReady},
			{ID: 9500, OrderID: unfinishedRetryOrderID, IPv4: controlAddress, Status: gigahost.StatusReady},
		}
		for i := 1; i <= 5; i++ {
			servers = append(servers, gigahost.ServerInfo{
				ID: int64(9500 + i), OrderID: fmt.Sprintf("ord_1024_retry_later_%d", i),
				IPv4: fmt.Sprintf("198.51.100.23%d", i), Status: gigahost.StatusDeploying,
			})
		}
		return servers, nil
	}

	labels := englishTranslations(t)
	retryLabel := labels["deploy_retry_btn"]
	setupLabel := labels["deploy_setup_btn"]
	approveLabel := labels["setup_intents_approve"]
	if retryLabel == "" || setupLabel == "" || approveLabel == "" {
		t.Fatalf("the shipped labels this regression asserts are missing")
	}

	page := renderServersPage(t, env.h)
	if !strings.Contains(page, serverCardID(server.ID)) {
		t.Fatalf("the admitted order must keep its server card: it is a registered server")
	}
	if strings.Contains(page, `id="deployment-`+admittedRetryOrderID+`"`) {
		t.Fatalf("the admitted order already has a panel server and must not be a deployment card")
	}

	responses := readRecoveredDeploymentResponses(t, env.h)
	states := panelServerStatesOf(t, responses.Orders)
	if got := states[admittedRetryOrderID]; got.PanelServer != gigahostPanelServerRegistered || got.SetupAction != gigahostSetupActionWithheld {
		t.Fatalf("a saved setup that admitted its backend must answer registered/withheld for %s, got %+v",
			admittedRetryOrderID, got)
	}
	if got := states[unfinishedRetryOrderID]; got.PanelServer != gigahostPanelServerNone || got.SetupAction != gigahostSetupActionOffered {
		t.Fatalf("an unfinished install with no server must answer none/offered, got %+v", got)
	}
	// The list read must not have repaired the mirrored failure: this test is about the row the
	// failed mirror leaves behind.
	if stored := storedOrder(t, env.h, admittedRetryOrderID); stored.NexusServerID != 0 ||
		stored.Status != DeployStatusFailed {
		t.Fatalf("the failed mirror must still be the state under test, got status=%q server=%d",
			stored.Status, stored.NexusServerID)
	}

	render := renderRecoveredDeploymentPage(t, page, responses, nil)

	// The admitted order is still a recorded failure, so it is still named here - and it offers
	// nothing: Retry dispatches the same immediate setup as Setup, and the server withheld it.
	admittedRow, ok := render.rows[admittedRetryOrderID]
	if !ok {
		t.Fatalf("the recorded failure must still be named in the history; rendered rows: %v", render.rowIDs)
	}
	if len(admittedRow.actions) != 0 {
		t.Fatalf("an admitted backend must offer no action from the history row, got %v", admittedRow.actions)
	}
	for _, forbidden := range []string{retryLabel, setupLabel, approveLabel} {
		if slicesContains(admittedRow.actions, forbidden) {
			t.Fatalf("an admitted backend must never be offered %q, got %v", forbidden, admittedRow.actions)
		}
	}
	if render.cards["deployment-"+admittedRetryOrderID] {
		t.Fatalf("the refresh must not create a deployment card for a registered order")
	}
	if !render.cards[fmt.Sprintf("server-%d", server.ID)] {
		t.Fatalf("the registered server card must stay on the page")
	}

	// The paired control: the unfinished install keeps its Retry, which is the one action the
	// server still offers it.
	unfinishedRow, ok := render.rows[unfinishedRetryOrderID]
	if !ok {
		t.Fatalf("the unfinished failure must stay reachable in the history; rendered rows: %v", render.rowIDs)
	}
	if !slicesContains(unfinishedRow.actions, retryLabel) {
		t.Fatalf("an unfinished journal-backed failure must keep its Retry, got %v", unfinishedRow.actions)
	}
	if slicesContains(unfinishedRow.actions, setupLabel) {
		t.Fatalf("a failure offers Retry, not the setup control, got %v", unfinishedRow.actions)
	}

	// Both subjects are beyond the five newest rows, so neither assertion above depends on the
	// row being inside the window.
	if len(render.rowIDs) != 7 {
		t.Fatalf("the default five plus both reachable failures must render, got %v", render.rowIDs)
	}
	for _, orderID := range later {
		if _, ok := render.rows[orderID]; !ok {
			t.Fatalf("the default recent list lost %s, so the cutoff moved", orderID)
		}
	}
}

// TestGigahostOrderAnswersRefuseToGuess pins the safe direction of the per-order answer read: a
// panel with no store, a missing order id and an order the ledger does not hold all answer
// unknown/unknown rather than "no server", because none of them read a record that says so, and
// "unknown" is what makes the page offer nothing.
func TestGigahostOrderAnswersRefuseToGuess(t *testing.T) {
	var noStore *Handlers
	if panel, setup := noStore.gigahostOrderAnswers(context.Background(), "ord_1024_nostore"); panel != gigahostPanelServerUnknown || setup != gigahostSetupActionUnknown {
		t.Fatalf("a handler with no store must answer unknown/unknown, got %q/%q", panel, setup)
	}
	h, _, _ := setupTestHandlers(t)
	if panel, setup := h.gigahostOrderAnswers(context.Background(), "  "); panel != gigahostPanelServerUnknown || setup != gigahostSetupActionUnknown {
		t.Fatalf("a missing order id must answer unknown/unknown, got %q/%q", panel, setup)
	}
	if panel, setup := h.gigahostOrderAnswers(context.Background(), "ord_1024_not_in_ledger"); panel != gigahostPanelServerUnknown || setup != gigahostSetupActionUnknown {
		t.Fatalf("an order the ledger does not hold must answer unknown/unknown, got %q/%q", panel, setup)
	}
}

// TestGigahostRefreshLetsALaterAdmissionOutrankTheListSnapshot is the F1024-05 regression.
func TestGigahostRefreshLetsALaterAdmissionOutrankTheListSnapshot(t *testing.T) {
	env := newInstallEnv(t, models.ProtocolAWG)
	const (
		orderID          = "ord_1024_mid_admission"
		controlOrderID   = "ord_1024_mid_control"
		providerServerID = int64(6208)
		address          = "198.51.100.219"
		controlAddress   = "198.51.100.220"
	)

	// A saved setup that has been approved and is still running: no server yet, nothing completed.
	env.seedOrder(orderID, providerServerID, address)
	env.seedManagedCredential(orderID)
	env.providerServes(orderID, providerServerID, address)
	env.approve(orderID, models.ProtocolAWG, "51820", installFixtureFingerprint)

	// A genuinely unregistered deployment in the same window, seeded before the list read so it is
	// part of that snapshot: it keeps the recovery surface, which is what makes the assertion below
	// about this one order rather than about a renderer that offers nothing.
	insertServersPageOrder(t, env.db, models.GigahostOrder{
		OrderID: controlOrderID, Status: DeployStatusDeploying, AssignedIP: controlAddress,
		PlanID: 1, RegionID: 1, CreatedAt: time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC),
		UpdatedAt: time.Date(2026, 12, 1, 15, 0, 0, 0, time.UTC),
	})

	// The list read the page performs FIRST. It samples the order before admission finished, so
	// it states no panel server and offers the setup action.
	before := gigahostOrderStatusRead(t, env.h, "")
	beforeStates := panelServerStatesOf(t, before.Orders)
	if got := beforeStates[orderID]; got.PanelServer != gigahostPanelServerNone || got.SetupAction != gigahostSetupActionOffered {
		t.Fatalf("fixture premise: the pre-admission list must answer none/offered, got %+v", got)
	}

	// Admission completes between that list call and the later per-order read of the same refresh.
	env.trackerAndInstall()
	intent := env.requireState(orderID, models.SetupStateReady)
	if intent.NexusServerID <= 0 {
		t.Fatalf("the fixture must have admitted the backend, intent server id %d", intent.NexusServerID)
	}

	// The later read of the same refresh. It states the same two answers again, and they now say
	// onboarding completed.
	detailBody := readGigahostOrderStatusDetail(t, env.h, orderID)
	var detail struct {
		PanelServer string `json:"panel_server"`
		SetupAction string `json:"setup_action"`
		Deploy      struct {
			Step     string `json:"step"`
			ServerID int64  `json:"server_id"`
		} `json:"deploy"`
	}
	if err := json.Unmarshal([]byte(detailBody), &detail); err != nil {
		t.Fatalf("the per-order response is not the documented shape: %v", err)
	}
	if detail.PanelServer != gigahostPanelServerRegistered || detail.SetupAction != gigahostSetupActionWithheld {
		t.Fatalf("the later read must state registered/withheld, got %+v from %s", detail, detailBody)
	}
	if detail.Deploy.ServerID <= 0 || detail.Deploy.Step != DeployStatusReady {
		t.Fatalf("the later read must carry the admitted registration, got %+v", detail.Deploy)
	}

	env.provider.getDeployStatusFn = func(_ context.Context, id string) (*gigahost.DeployStatusResponse, error) {
		switch id {
		case orderID:
			return &gigahost.DeployStatusResponse{OrderID: id, Status: gigahost.StatusReady, AssignedIP: address}, nil
		case controlOrderID:
			return &gigahost.DeployStatusResponse{OrderID: id, Status: gigahost.StatusDeploying, AssignedIP: controlAddress}, nil
		}
		return &gigahost.DeployStatusResponse{OrderID: id, Status: gigahost.StatusDeploying}, nil
	}
	env.provider.getServersFn = func(context.Context) ([]gigahost.ServerInfo, error) {
		return []gigahost.ServerInfo{
			{ID: providerServerID, OrderID: orderID, IPv4: address, Status: gigahost.StatusReady},
			{ID: 9600, OrderID: controlOrderID, IPv4: controlAddress, Status: gigahost.StatusDeploying},
		}, nil
	}

	page := renderServersPage(t, env.h)
	setupLabel := englishTranslations(t)["deploy_setup_btn"]
	if setupLabel == "" {
		t.Fatalf("the shipped setup label this regression asserts is missing")
	}

	// The mixed generation: the list body the page read first, the per-order body it read later.
	mixed := gigahostOrderStatusResponses{
		Orders:   before.Orders,
		Intents:  before.Intents,
		Backends: `{"status":"ok","backends":[]}`,
		Details:  map[string]string{orderID: detailBody},
	}
	render := renderRecoveredDeploymentPage(t, page, mixed, nil)
	admittingRow, ok := render.rows[orderID]
	if !ok {
		t.Fatalf("the order must still be rendered; rows: %v", render.rowIDs)
	}
	if len(admittingRow.actions) != 0 {
		t.Fatalf("a later read that proved admission must leave no setup action from the earlier "+
			"snapshot, got %v", admittingRow.actions)
	}
	controlRow, ok := render.rows[controlOrderID]
	if !ok || !slicesContains(controlRow.actions, setupLabel) {
		t.Fatalf("the unregistered control must keep its Setup control on the same render, got %+v",
			render.rows)
	}

	// The control for the same page with every read fresh: nothing is offered for the admitted
	// order either, so the assertion above is about ordering and not about the mixed fixture.
	fresh := readRecoveredDeploymentResponses(t, env.h)
	freshRender := renderRecoveredDeploymentPage(t, page, fresh, nil)
	if row, ok := freshRender.rows[orderID]; !ok || len(row.actions) != 0 {
		t.Fatalf("an admitted order must offer nothing on an all-fresh read too, got %+v", row)
	}
}
