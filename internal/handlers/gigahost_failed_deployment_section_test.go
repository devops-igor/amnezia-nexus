package handlers

// A recorded failure leaves the Servers section, and its Retry arrives in the history.
//
// #1014 established that an order whose life has ENDED is not a row of the Servers
// section. A journal-backed failure is deliberately not retired - the operator's install
// may still be retried - so it survived that rule and kept a card in a section about
// servers that can carry traffic: no panel server, an address that no longer answers, and
// no way for an administrator to remove it. The owner reported exactly that state.
//
// The retry that card offered was the reason it was kept, and that reason has moved: the
// deployment history lists the same order and offers the same Retry from the same
// classification. So the two directions are one change, and this file proves them in one
// run:
//
//   - the failed deployment is ABSENT from the Servers section;
//   - the same order is PRESENT in Recent Deployments, WITH its retry;
//   - a live deployment and a real server row are both still listed with their controls,
//     so the rule cannot be a "hide everything" that happens to satisfy the first
//     assertion;
//   - the ledger row survives, because "hidden from this view" and "dropped by the write
//     path" are different facts that rendered markup alone cannot separate.
//
// The history half is the shipped renderer executed in JSDOM over the response the real
// orders handler produced, so the stage and the action are the product's own rather than a
// second copy of the rule in this file.

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
	"github.com/devops-igor/amnezia-nexus/web"
)

// failedDeploymentSubject is the order under test: a recorded failure that carries
// onboarding progress, which is the state neither Retired() nor the grid's earlier rule
// removed.
const failedDeploymentSubject = "ord_1024_journal"

// seedFailedDeploymentWithJournal records the reported state through the panel's own
// onboarding journal: a status of `failed`, the step that was reached when SSH to the
// provider address timed out, and no panel server registered.
//
// step is the whole point of the fixture - it is what keeps this order out of Retired(),
// so a test that dropped the journal would be exercising a different, already-fixed rule.
func seedFailedDeploymentWithJournal(t *testing.T, h *Handlers, orderID string) {
	t.Helper()
	now := time.Date(2026, 11, 30, 15, 0, 0, 0, time.UTC)
	insertServersPageOrder(t, h.db, models.GigahostOrder{
		OrderID: orderID, Status: "failed", AssignedIP: "198.51.100.141",
		PlanID: 1, RegionID: 1, CreatedAt: now, UpdatedAt: now,
	})
	// The onboarding journal the panel wrote when the install's SSH hop timed out: the
	// recorded status is the attempt's outcome and the step is the phase it reached. Both
	// columns matter - the outcome is what this finding is about, and the step is what
	// keeps the order out of Retired(), which passed the status alone through.
	if err := h.updateDeployOrderStatus(context.Background(), orderID,
		DeployStatusFailed, DeployStatusSSHVerifying,
		"SSH timeout to the provider address", 5102, 0, "198.51.100.141"); err != nil {
		t.Fatalf("write the onboarding journal for %s: %v", orderID, err)
	}
	// The fixture must be the state the finding names, or the assertions below would be
	// about a retired order another rule already handles.
	stored := storedOrder(t, h, orderID)
	if stored.Retired() {
		t.Fatalf("%s must be the un-retired, journal-backed failure this finding is about: %+v",
			orderID, stored)
	}
	if stored.Step != DeployStatusSSHVerifying {
		t.Fatalf("%s must carry the journal step %q, got %q", orderID, DeployStatusSSHVerifying, stored.Step)
	}
	if !models.IsGigahostOrderFailedStatus(stored.Status) {
		t.Fatalf("%s must record a failure, got status %q", orderID, stored.Status)
	}
}

// gigahostProviderAnswers is the provider this file's fixtures run against: a reachable
// account whose inventory lists exactly the addresses it is given, so a read that answers
// nothing usable is a decision and never an outage.
//
// A listed address is what makes a row a deployment the panel manages. An address the
// fixture omits is the absence question instead - a different rule, and not this finding's
// subject - so every fixture here lists its rows.
type gigahostProviderAnswers struct {
	listed map[string]bool
}

// accountAddressesResult is the shape the deploy-status read answers with: a ready VPS at
// the address the fixture assigned. The order failed in the panel's own install, not at the
// provider, which is the state the reported order is in and the one whose Retry the
// operator still needs. A provider that confirmed `failed` would be the provider-final
// class instead: a different rule that already leaves the section.
func (a gigahostProviderAnswers) provider(t *testing.T, h *Handlers) {
	t.Helper()
	h.SetGigahostClient(&mockGigahostClient{
		getAccountFn: func(context.Context) (*gigahost.AccountInfo, error) {
			return &gigahost.AccountInfo{CustID: existenceAccount}, nil
		},
		getServersFn: func(context.Context) ([]gigahost.ServerInfo, error) {
			servers := make([]gigahost.ServerInfo, 0, len(a.listed))
			for address := range a.listed {
				servers = append(servers, gigahost.ServerInfo{
					ID: 7000, IPv4: address, Status: gigahost.StatusReady,
				})
			}
			return servers, nil
		},
		getDeployStatusFn: func(_ context.Context, orderID string) (*gigahost.DeployStatusResponse, error) {
			return &gigahost.DeployStatusResponse{
				OrderID: orderID, Status: gigahost.StatusReady, AssignedIP: "198.51.100.141",
			}, nil
		},
	})
}

// TestRecordedFailureLeavesTheServersSectionAndKeepsItsRetryInHistory is the #1024
// regression, and it is one run over one ledger: absent from the section, present in the
// history with its retry, and a live deployment and a server row still listed.
func TestRecordedFailureLeavesTheServersSectionAndKeepsItsRetryInHistory(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()

	seedFailedDeploymentWithJournal(t, h, failedDeploymentSubject)

	// The controls. A live deployment that awaits setup, and a real server row: both must
	// keep behaving exactly as before, or the section would be empty rather than correct.
	const liveOrderID = "ord_1024_live"
	insertServersPageOrder(t, db, models.GigahostOrder{
		OrderID: liveOrderID, Status: "ready", AssignedIP: "198.51.100.142", PlanID: 1, RegionID: 1,
	})
	liveServerID := createPresentationServer(t, h, models.Server{
		Name: "Operator-added box", Host: "198.51.100.143",
		Protocols: map[string]any{"wireguard": map[string]any{"installed": true}},
	})
	gigahostProviderAnswers{listed: map[string]bool{
		"198.51.100.141": true, // the failed deployment
		"198.51.100.142": true, // the live deployment
	}}.provider(t, h)

	body := renderServersPage(t, h)

	// --- Criterion 1: the failed deployment is not in the Servers section. ---
	//
	// The whole page, not only the grid: a card that escaped the grid would still be a
	// failed deployment the owner sees on this page, and the section is the one surface
	// this change is about.
	if strings.Contains(body, `id="deployment-`+failedDeploymentSubject+`"`) {
		t.Fatalf("%s is a recorded failure and must not have a card on the Servers page: "+
			"the deployment history is the surface that keeps it", failedDeploymentSubject)
	}
	grid := serversSectionGrid(t, body)
	if strings.Contains(grid, `id="deployment-`+failedDeploymentSubject+`"`) {
		t.Fatalf("%s is a recorded failure and must not be a card in the Servers section", failedDeploymentSubject)
	}

	// --- The controls: nothing that can carry traffic moved. ---
	liveCard := deploymentCard(t, body, liveOrderID)
	if !badgeWithState(liveCard, "badge-secondary", "ready", "Ready at provider") {
		t.Fatalf("a live deployment must keep the state it had, got card: %s", liveCard)
	}
	if !strings.Contains(liveCard, "triggerGigahostSetup('"+liveOrderID+"')") {
		t.Fatalf("a live deployment must keep its Setup control, got card: %s", liveCard)
	}
	if !strings.Contains(grid, serverCardID(liveServerID)) {
		t.Fatalf("a server row disappeared from the Servers section: the order rule must never " +
			"hide a server")
	}

	// --- Criterion 2: the same order is in the history, with its retry. ---
	//
	// Read back from durable state first: a markup-only assertion cannot distinguish
	// "filtered out of this view" from "dropped by the write path", and only the second
	// loses the record - and with it the retry the operator needs.
	stored, found, err := db.GetGigahostOrder(ctx, failedDeploymentSubject)
	if err != nil || !found || stored == nil {
		t.Fatalf("%s is gone from the ledger, so the history has nothing to show: found=%v err=%v",
			failedDeploymentSubject, found, err)
	}
	if stored.Retired() {
		t.Fatalf("the history must keep an order that is retryable; %+v reads as ended", stored)
	}

	rows := runHistoryRows(t, h)
	row, ok := rows[failedDeploymentSubject]
	if !ok {
		t.Fatalf("%s is missing from the deployment history: it must keep the record, and the "+
			"retry, that the Servers section no longer offers", failedDeploymentSubject)
	}
	// The control that left the grid is present where the record renders. It is the same
	// action name the history row's own Retry button carries, so this asserts the specific
	// control rather than "some button exists".
	if !slicesContains(row.actions, "Retry") {
		t.Fatalf("%s must keep its Retry in the history, got actions %v", failedDeploymentSubject, row.actions)
	}
	if len(row.actions) == 0 {
		t.Fatalf("%s is listed in the history and offers nothing: the retry MUST NOT be lost",
			failedDeploymentSubject)
	}
	// The record stays identifiable, which is what lets the operator act on it at all.
	if !strings.Contains(row.identity, failedDeploymentSubject) {
		t.Fatalf("%s lost its order identity in the history, got %q", failedDeploymentSubject, row.identity)
	}
	// A setup failure must not wear the provider's vocabulary: the provider axis is unknown
	// for it, which is the pre-existing rule this change must not disturb.
	if row.stage != "unknown" {
		t.Fatalf("a journal-backed failure must read unknown on the provider axis, got %q", row.stage)
	}

	// The control on the history surface too: the live order is rendered there and does not
	// carry the retry, so the assertion above is about this state and not about every row.
	live, ok := rows[liveOrderID]
	if !ok {
		t.Fatalf("the live deployment must be in the history, got rows %v", rows)
	}
	if slicesContains(live.actions, "Retry") {
		t.Fatalf("a live deployment must not offer a retry, got actions %v", live.actions)
	}
}

// TestRecordedFailureBeyondTheRecentFiveIsStillReachableWithItsRetry is the cap's half.
//
// The history renders the five newest orders by default. A failed deployment older than
// those five is refused by the Servers section and outside the default window, so if the
// overflow exemption were still "deleted rows only" the order would have no surface at all -
// the record, and the retry that must not be lost, would be unreachable rather than merely
// unlisted. The row is therefore older than five newer ones, and this asserts both that the
// default five still render and that the failed order joins them with its control.
func TestRecordedFailureBeyondTheRecentFiveIsStillReachableWithItsRetry(t *testing.T) {
	h, _, _ := setupTestHandlers(t)
	ctx := context.Background()
	now := time.Date(2026, 11, 30, 15, 30, 0, 0, time.UTC)

	// The oldest row: a journal-backed failure, exactly like the reported order.
	seedFailedDeploymentWithJournal(t, h, failedDeploymentSubject)

	newer := make([]string, 0, 5)
	for i := 1; i <= 5; i++ {
		orderID := fmt.Sprintf("ord_1024_newer_%d", i)
		newer = append(newer, orderID)
		// A DISTINCT address per row: the provider's listing is what the refresh matches
		// rows against, and rows sharing one address would be read as one deployment.
		if err := h.saveGigahostOrder(ctx, &GigahostOrderRecord{
			OrderID: orderID, Status: DeployStatusDeploying,
			AssignedIP: fmt.Sprintf("198.51.100.%d", 151+i), CreatedAt: now, UpdatedAt: now,
		}); err != nil {
			t.Fatalf("seed %s: %v", orderID, err)
		}
	}
	gigahostProviderAnswers{listed: map[string]bool{
		"198.51.100.141": true, // the failed deployment, oldest
		"198.51.100.152": true, "198.51.100.153": true, "198.51.100.154": true,
		"198.51.100.155": true, "198.51.100.156": true, // the five newer rows
	}}.provider(t, h)

	rows := runHistoryRows(t, h)
	if len(rows) < 6 {
		t.Fatalf("the default five plus the refused failure must render, got %d rows: %v", len(rows), rows)
	}
	// The control: the cap itself is unchanged, so every newer row still renders.
	for _, orderID := range newer {
		if _, ok := rows[orderID]; !ok {
			t.Fatalf("the default recent list lost %s, so the cap moved rather than the exemption", orderID)
		}
	}
	row, ok := rows[failedDeploymentSubject]
	if !ok {
		t.Fatalf("a failed deployment older than the default five is unreachable: the Servers " +
			"section refuses it and the history dropped it, so its retry has no home")
	}
	if !slicesContains(row.actions, "Retry") {
		t.Fatalf("%s must keep its Retry beyond the default five, got actions %v",
			failedDeploymentSubject, row.actions)
	}
	// And the Servers page is still the section that refuses it, in the same run.
	if body := renderServersPage(t, h); strings.Contains(body, `id="deployment-`+failedDeploymentSubject+`"`) {
		t.Fatalf("%s must not be a card in the Servers section", failedDeploymentSubject)
	}
}

// failedHistoryRow is one rendered history row as these cases read it: the state it
// declares, the order it names and the exact labels of the controls it offers.
//
// It is local to this file rather than shared with the other history regressions because
// the controls are this file's subject; a struct the neighbouring cases extend for their
// own purposes would let an assertion here silently start reading a different field.
type failedHistoryRow struct {
	stage    string
	identity string
	actions  []string
}

// runHistoryRows executes the shipped history renderer over the orders response the
// production handler produced for this ledger, and returns one entry per rendered row.
func runHistoryRows(t *testing.T, h *Handlers) map[string]failedHistoryRow {
	t.Helper()
	node := gigahostOrderStatusNode(t)
	responses := gigahostOrderStatusRead(t, h, "")
	// The per-order deploy read is the panel's onboarding journal, and it is what keeps a
	// setup failure from wearing the provider's vocabulary. The list's own response cannot
	// answer that question, so the fixture supplies the body the real handler returns for
	// every row instead of an empty one - an empty deploy would silently classify these
	// rows by a different rule than the product uses.
	responses.Details = map[string]string{}
	for _, orderID := range gigahostOrderIDsIn(t, responses.Orders) {
		responses.Details[orderID] = readGigahostOrderStatusDetail(t, h, orderID)
	}

	modelModule, statusModule, err := readShippedOrderStatusModules()
	if err != nil {
		t.Fatalf("read the shipped status modules: %v", err)
	}
	intentsModule, err := web.StaticFS.ReadFile("static/js/gigahost_setup_intents.js")
	if err != nil {
		t.Fatalf("read the shipped intents module: %v", err)
	}
	detailModule, err := readShippedStatusDetailModule()
	if err != nil {
		t.Fatalf("read the shipped detail module: %v", err)
	}

	encodedOrders, _ := json.Marshal(responses.Orders)
	encodedIntentsResponse, _ := json.Marshal(responses.Intents)
	encodedDetails, _ := json.Marshal(responses.Details)
	// The shipped English dictionary, so the action label asserted below is the word the
	// operator really reads rather than an echo of the key that produced it. A test that
	// accepted the key could not tell "Retry" from a label naming another control.
	locale, err := json.Marshal(englishTranslations(t))
	if err != nil {
		t.Fatalf("encode the English dictionary: %v", err)
	}
	encodedModel, _ := json.Marshal(string(modelModule))
	encodedStatus, _ := json.Marshal(string(statusModule))
	encodedDetail, _ := json.Marshal(string(detailModule))
	encodedIntents, _ := json.Marshal(string(intentsModule))

	script := gigahostOrderStatusJSDOMBootstrap + fmt.Sprintf(`
const ordersBody = %s, intentsBody = %s, detailsBody = %s, locale = %s;
const dom = new JSDOM('<div id="recentOrdersContainer"></div>', {runScripts:'outside-only'});
const w = dom.window;
w._ = (key, ...args) => {
  const value = locale[key];
  if (typeof value !== 'string') return key;
  return args.length
    ? value.replace(/\{(\d+)\}/g, (m, i) => (args[Number(i)] === undefined ? m : args[Number(i)]))
    : value;
};
w.UI = {toast:()=>{}};
w.triggerGigahostSetup = () => {};
w.prompt = () => null;
w.confirm = () => false;
w.API = {
  get: async url => {
    if (url === '/api/admin/hosting/gigahost/orders') return JSON.parse(ordersBody);
    if (url === '/api/admin/hosting/gigahost/setup-intents') return JSON.parse(intentsBody);
    if (url === '/api/vpn/backends') return {backends: []};
    const m = String(url).match(/\/orders\/(.+)\/status$/);
    if (m) {
      const id = decodeURIComponent(m[1]);
      if (Object.prototype.hasOwnProperty.call(detailsBody, id)) return JSON.parse(detailsBody[id]);
      // A retired order is never asked about; answering empty keeps the fixture honest
      // about the fact that the panel does not go and ask.
      return {status:'ok', deploy: {}};
    }
    throw new Error('unexpected GET ' + url);
  },
  post: async () => { throw new Error('the history must not POST'); },
  delete: async () => { throw new Error('the history must not DELETE'); }
};
w.eval(%s);
w.eval(%s + '\n//# sourceURL=gigahost_order_status_model.js');
w.eval(%s + '\n//# sourceURL=gigahost_order_status_detail.js');
w.eval(%s + '\n//# sourceURL=gigahost_order_status.js');
(async () => {
  await w.loadRecentOrders();
  const container = w.document.getElementById('recentOrdersContainer');
  const rows = {};
  container.querySelectorAll('.gigahost-order-row').forEach(row => {
    const cell = row.querySelector('.gigahost-order-status');
    if (!cell) return;
    const id = cell.getAttribute('data-order-id');
    if (!id) return;
    rows[id] = {
      stage: cell.getAttribute('data-stage'),
      identity: (row.querySelector('.gigahost-order-identity') || {}).textContent || '',
      actions: Array.from(row.querySelectorAll('button:not(.gigahost-order-status-toggle)'))
        .map(b => b.textContent.replace(/\s+/g, ' ').trim())
    };
  });
  process.stdout.write('HISTORY_ROWS=' + JSON.stringify(rows) + '\n');
  dom.window.close();
})().catch(err => { console.error(err); process.exit(1); });
`, string(encodedOrders), string(encodedIntentsResponse), string(encodedDetails), string(locale), string(encodedIntents),
		string(encodedModel), string(encodedDetail), string(encodedStatus))

	cmd := exec.Command(node)
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the history renderer failed: %v\n%s", err, out)
	}
	// A regression whose whole job is to fail must not inherit a shared fixture's optional
	// skip: a skipped guard prints the same green line as a passing one.
	if strings.Contains(string(out), "JSDOM_NOT_AVAILABLE") {
		t.Fatalf("jsdom is required for this regression and was not available: %s", out)
	}
	const marker = "HISTORY_ROWS="
	index := strings.Index(string(out), marker)
	if index < 0 {
		t.Fatalf("the history renderer produced no result marker:\n%s", out)
	}
	line := string(out)[index+len(marker):]
	if stop := strings.IndexByte(line, '\n'); stop >= 0 {
		line = line[:stop]
	}
	var rendered map[string]struct {
		Stage    string   `json:"stage"`
		Identity string   `json:"identity"`
		Actions  []string `json:"actions"`
	}
	if err := json.Unmarshal([]byte(line), &rendered); err != nil {
		t.Fatalf("decode the rendered history rows: %v\n%s", err, line)
	}
	rows := make(map[string]failedHistoryRow, len(rendered))
	for id, row := range rendered {
		rows[id] = failedHistoryRow{stage: row.Stage, identity: row.Identity, actions: row.Actions}
	}
	return rows
}

// gigahostOrderIDsIn reads the order ids out of an orders response, in the order the
// handler returned them. The fixture addresses rows by that id, so a key this helper
// invented could not be answered by the harness and would silently become an empty read.
func gigahostOrderIDsIn(t *testing.T, ordersResponse string) []string {
	t.Helper()
	var body struct {
		Orders []struct {
			OrderID string `json:"order_id"`
		} `json:"orders"`
	}
	if err := json.Unmarshal([]byte(ordersResponse), &body); err != nil {
		t.Fatalf("the orders response is not the documented shape: %v", err)
	}
	ids := make([]string, 0, len(body.Orders))
	for _, order := range body.Orders {
		if id := strings.TrimSpace(order.OrderID); id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

// slicesContains reports whether one exact value appears in a rendered action list. It
// deliberately compares whole labels rather than substrings, so "Retry" is asserted and a
// "Retry setup" lookalike would not satisfy it.
func slicesContains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
