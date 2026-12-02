package handlers

// A deployment that a Retry returns to life must keep a control on the open page.
//
// #1024 took a recorded failure out of the Servers section and left its Retry in the
// deployment history, including beyond the recent-five window. That is only half of the
// recovery. Retry posts the same setup request without `wait_ready`, so the handler records
// `deploying` and returns before SSH, registration or install. The order is then
// nonterminal and still unregistered - the state the Servers section exists to list - but the
// page the administrator is looking at cannot show it: the grid is rendered from the database
// when the page is served and a refresh only ever removes cards, so the order has no card and
// never gains one. The history's overflow exemption was keyed on the order still BEING a
// failure, so it dropped the row the moment the response turned the order live. A billable,
// provisioning VPS was left with no Setup control anywhere on that page until a full reload.
//
// This is the deterministic regression the review asked for. It drives the REAL setup handler
// and the REAL order-status handler through failed -> deploying -> ready against one order
// placed outside the default five, and renders the page that was SERVED while the order was
// hidden with the shipped scripts. Three things are asserted together:
//
//   - the failed state stays out of the Servers section and keeps its Retry in the history;
//   - the nonterminal, unregistered state keeps a Setup control on the same open page, with
//     no reload, while no card is created for it;
//   - an unrelated older live deployment whose card IS on the page keeps the ordinary
//     five-row window, so the rule is not a widened cutoff.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
	"github.com/devops-igor/amnezia-nexus/web"
	"github.com/go-chi/chi/v5"
)

const (
	// recoveredDeploymentSubject is the order the operator retried: a journal-backed setup
	// failure older than the five newest, with no panel server behind it.
	recoveredDeploymentSubject = "ord_1024_recovered"
	// recoveredDeploymentUnrelated is the control: an older live deployment that already has
	// its card on the page, so the history window must not widen for it.
	recoveredDeploymentUnrelated = "ord_1024_unrelated"

	recoveredDeploymentSubjectIP   = "198.51.100.200"
	recoveredDeploymentUnrelatedIP = "198.51.100.201"
)

// recoveredHistoryRow is one rendered history row as this file reads it: the state it
// declares and the exact labels of the controls it offers.
type recoveredHistoryRow struct {
	stage   string
	actions []string
}

// recoveredDeploymentRender is one page after the shipped scripts refreshed it: the history
// rows in document order and the grid cards that survived.
type recoveredDeploymentRender struct {
	rowIDs  []string
	rows    map[string]recoveredHistoryRow
	cardIDs []string
	cards   map[string]bool
}

// TestGigahostRetriedDeploymentKeepsItsSetupOnTheOpenPage is the F1024-01 regression.
//
// The name carries the subsystem, like the rest of the Gigahost regressions, so the
// repository's Gigahost selection runs it instead of leaving it to a filter that happens to
// name it.
func TestGigahostRetriedDeploymentKeepsItsSetupOnTheOpenPage(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

	// The ledger read is ordered by insert id, newest first, so the two oldest rows are
	// inserted first: they are the ones the default five does not show.
	insertServersPageOrder(t, db, models.GigahostOrder{
		OrderID: recoveredDeploymentSubject, Status: DeployStatusDeploying,
		AssignedIP: recoveredDeploymentSubjectIP, PlanID: 1, RegionID: 1,
		CreatedAt: now, UpdatedAt: now,
	})
	insertServersPageOrder(t, db, models.GigahostOrder{
		OrderID: recoveredDeploymentUnrelated, Status: DeployStatusReady,
		AssignedIP: recoveredDeploymentUnrelatedIP, PlanID: 1, RegionID: 1,
		CreatedAt: now, UpdatedAt: now,
	})
	newer := make([]string, 0, 5)
	for i := 1; i <= 5; i++ {
		orderID := fmt.Sprintf("ord_1024_after_%d", i)
		newer = append(newer, orderID)
		insertServersPageOrder(t, db, models.GigahostOrder{
			OrderID: orderID, Status: DeployStatusDeploying,
			AssignedIP: fmt.Sprintf("198.51.100.21%d", i), PlanID: 1, RegionID: 1,
			CreatedAt: now, UpdatedAt: now,
		})
	}

	// The provider's answer, in the order the operator meets it: 1 is the read failure that
	// makes the first Setup attempt fail, 2 is the VPS still provisioning after Retry, 3 is
	// the ready VPS the provider now reports. Every other row keeps the answer its own ledger
	// state names, so the transition is the subject's alone.
	phase := 1
	newerStatus := gigahost.StatusDeploying
	h.SetGigahostClient(&mockGigahostClient{
		getAccountFn: func(context.Context) (*gigahost.AccountInfo, error) {
			return &gigahost.AccountInfo{CustID: existenceAccount}, nil
		},
		getServersFn: func(context.Context) ([]gigahost.ServerInfo, error) {
			if phase == 1 {
				return nil, fmt.Errorf("controlled provider outage")
			}
			subjectStatus := gigahost.StatusDeploying
			if phase >= 3 {
				subjectStatus = gigahost.StatusReady
			}
			servers := []gigahost.ServerInfo{
				{ID: 9100, OrderID: recoveredDeploymentSubject, IPv4: recoveredDeploymentSubjectIP, Status: subjectStatus},
				{ID: 9101, OrderID: recoveredDeploymentUnrelated, IPv4: recoveredDeploymentUnrelatedIP, Status: gigahost.StatusReady},
			}
			for i, orderID := range newer {
				servers = append(servers, gigahost.ServerInfo{
					ID: int64(9200 + i), OrderID: orderID,
					IPv4: fmt.Sprintf("198.51.100.21%d", i+1), Status: newerStatus,
				})
			}
			return servers, nil
		},
		getDeployStatusFn: func(_ context.Context, orderID string) (*gigahost.DeployStatusResponse, error) {
			if phase == 1 {
				return nil, fmt.Errorf("controlled provider outage")
			}
			if orderID == recoveredDeploymentSubject {
				if phase >= 3 {
					return &gigahost.DeployStatusResponse{
						OrderID: orderID, Status: gigahost.StatusReady,
						AssignedIP: recoveredDeploymentSubjectIP,
					}, nil
				}
				return &gigahost.DeployStatusResponse{OrderID: orderID, Status: gigahost.StatusDeploying}, nil
			}
			if orderID == recoveredDeploymentUnrelated {
				return &gigahost.DeployStatusResponse{OrderID: orderID, Status: gigahost.StatusReady}, nil
			}
			return &gigahost.DeployStatusResponse{OrderID: orderID, Status: newerStatus}, nil
		},
	})

	setupLabel := englishTranslations(t)["deploy_setup_btn"]
	retryLabel := englishTranslations(t)["deploy_retry_btn"]
	if setupLabel == "" || retryLabel == "" {
		t.Fatalf("the shipped labels this regression asserts are missing: setup=%q retry=%q", setupLabel, retryLabel)
	}

	// --- Phase 1: the recorded failure, and the page served while it was hidden. ---

	code, body := postRecoveredDeploymentSetup(t, h, recoveredDeploymentSubject)
	if code != http.StatusBadGateway {
		t.Fatalf("a setup attempt whose provider read failed must answer 502, got %d: %s", code, body)
	}
	stored := storedOrder(t, h, recoveredDeploymentSubject)
	if !models.IsGigahostOrderFailedStatus(stored.Status) || stored.Step != DeployStatusDeploying {
		t.Fatalf("the failed attempt must record status %q with journal step %q, got status %q step %q",
			DeployStatusFailed, DeployStatusDeploying, stored.Status, stored.Step)
	}
	if stored.Retired() {
		t.Fatalf("a journal-backed failure is deliberately not retired - it is the state that keeps its Retry: %+v", stored)
	}
	assertNoPanelServer(t, h, "the failed attempt reached no registration")

	// The page an administrator is looking at: served from the database while the order was
	// failed, so it has no card for it - and the surrounding cards are all there, which is
	// what makes the absent one a decision rather than an empty fixture.
	page := renderServersPage(t, h)
	if strings.Contains(page, `id="deployment-`+recoveredDeploymentSubject+`"`) {
		t.Fatalf("a recorded failure must not be a card in the Servers section: %s", recoveredDeploymentSubject)
	}
	for _, orderID := range append([]string{recoveredDeploymentUnrelated}, newer...) {
		if !strings.Contains(page, `id="deployment-`+orderID+`"`) {
			t.Fatalf("the served page must carry the control card %q, or the assertion above proves nothing", orderID)
		}
	}

	render := renderRecoveredDeploymentPage(t, page, readRecoveredDeploymentResponses(t, h), nil)
	subjectRow, ok := render.rows[recoveredDeploymentSubject]
	if !ok {
		t.Fatalf("the failed deployment must keep its record, and its Retry, in the history; rendered rows: %v", render.rowIDs)
	}
	if !slicesContains(subjectRow.actions, retryLabel) {
		t.Fatalf("the failed deployment must offer its Retry in the history, got %v", subjectRow.actions)
	}
	if render.cards["deployment-"+recoveredDeploymentSubject] {
		t.Fatalf("the refresh must not create a card for a recorded failure")
	}
	if !render.cards["deployment-"+recoveredDeploymentUnrelated] {
		t.Fatalf("the refresh must leave an unrelated live card on the page")
	}
	// The control for the window: an older live deployment that has its card is NOT pulled
	// into the history, so the cutoff did not simply widen for every old row.
	if _, ok := render.rows[recoveredDeploymentUnrelated]; ok {
		t.Fatalf("an older live deployment whose card is on the page must stay outside the five-row window")
	}

	// --- Phase 2: the Retry, answered with the deployment still provisioning. ---

	phase = 2
	code, body = postRecoveredDeploymentSetup(t, h, recoveredDeploymentSubject)
	if code != http.StatusOK {
		t.Fatalf("a Retry against a reachable provider must be accepted, got %d: %s", code, body)
	}
	if deployStatus := deployStatusOf(t, body); deployStatus != DeployStatusDeploying {
		t.Fatalf("a provider still provisioning must answer %q, got %q: %s", DeployStatusDeploying, deployStatus, body)
	}
	stored = storedOrder(t, h, recoveredDeploymentSubject)
	if stored.Status != DeployStatusDeploying {
		t.Fatalf("the Retry must record the deployment it restarted, got status %q", stored.Status)
	}
	if stored.Retired() {
		t.Fatalf("the restarted deployment is nonterminal and must not read as ended: %+v", stored)
	}
	assertNoPanelServer(t, h, "no setup step completed, so the deployment registered nothing")

	// A page rendered NOW would list it again - that is the state the section manages - and
	// the open page therefore has to carry the control itself, because it cannot gain a card.
	if !strings.Contains(renderServersPage(t, h), `id="deployment-`+recoveredDeploymentSubject+`"`) {
		t.Fatalf("a nonterminal, unregistered deployment must be in the Servers section's population")
	}

	render = renderRecoveredDeploymentPage(t, page, readRecoveredDeploymentResponses(t, h), nil)
	subjectRow, ok = render.rows[recoveredDeploymentSubject]
	if !ok {
		t.Fatalf("after Retry the deployment left every surface on the open page: no card (the grid is "+
			"removal-only) and no history row. Rendered rows: %v", render.rowIDs)
	}
	if !slicesContains(subjectRow.actions, setupLabel) {
		t.Fatalf("the nonterminal, unregistered deployment must keep a Setup control without a reload, got %v", subjectRow.actions)
	}
	if render.cards["deployment-"+recoveredDeploymentSubject] {
		t.Fatalf("the open page must not gain a card it never rendered")
	}
	if _, ok := render.rows[recoveredDeploymentUnrelated]; ok {
		t.Fatalf("the five-row cutoff must not widen for an unrelated live deployment")
	}
	// The default five are still exactly the newest five, and the subject is beyond them:
	// that is what makes this a statement about the exemption rather than about the window.
	if len(render.rowIDs) != 6 {
		t.Fatalf("the default five plus the reachable row must render, got %v", render.rowIDs)
	}
	for _, orderID := range newer {
		if _, ok := render.rows[orderID]; !ok {
			t.Fatalf("the default recent list lost %s, so the cutoff moved rather than the exemption", orderID)
		}
	}
	if render.rowIDs[len(render.rowIDs)-1] != recoveredDeploymentSubject {
		t.Fatalf("the reachable row must be the older order, beyond the default five: %v", render.rowIDs)
	}

	// --- Phase 3: the provider reports the VPS ready, with no server registered. ---

	phase = 3
	// The list read is the observation path: it records what the provider answered on the
	// ledger, and it does not register a server - only a completed setup step does that.
	responses := readRecoveredDeploymentResponses(t, h)
	stored = storedOrder(t, h, recoveredDeploymentSubject)
	if stored.Status != DeployStatusReady {
		t.Fatalf("the order refresh must record the provider's ready answer, got %q", stored.Status)
	}
	if stored.Retired() {
		t.Fatalf("a ready deployment with no panel server has not ended: %+v", stored)
	}
	assertNoPanelServer(t, h, "the ready VPS is still unregistered")

	render = renderRecoveredDeploymentPage(t, page, responses, nil)
	subjectRow, ok = render.rows[recoveredDeploymentSubject]
	if !ok {
		t.Fatalf("a ready, unregistered deployment was dropped from the open page again; rendered rows: %v", render.rowIDs)
	}
	if subjectRow.stage != "ready" {
		t.Fatalf("the row must present the provider's ready answer, got %q", subjectRow.stage)
	}
	if !slicesContains(subjectRow.actions, setupLabel) {
		t.Fatalf("a ready deployment nobody onboarded must keep the Setup control that onboards it, got %v", subjectRow.actions)
	}
	if render.cards["deployment-"+recoveredDeploymentSubject] {
		t.Fatalf("the open page must not fabricate a card for the recovered deployment")
	}
}

// postRecoveredDeploymentSetup posts the Retry exactly as the shipped setup script does:
// the same route, the same body, an administrator session, through the real handler.
func postRecoveredDeploymentSetup(t *testing.T, h *Handlers, orderID string) (int, string) {
	t.Helper()
	router := chi.NewRouter()
	router.Post("/orders/{order_id}/setup", h.GigahostDeployHandler)
	payload, err := json.Marshal(GigahostDeployRequest{UseOrderCredential: true, Protocol: "awg"})
	if err != nil {
		t.Fatalf("encode the setup payload: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "/orders/"+orderID+"/setup", bytes.NewReader(payload))
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
		UserID: "admin-1024", Username: "admin", Role: models.RoleAdmin,
	}))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w.Code, w.Body.String()
}

// deployStatusOf reads the status out of a setup response body.
func deployStatusOf(t *testing.T, body string) string {
	t.Helper()
	var response struct {
		Deploy struct {
			Status string `json:"status"`
		} `json:"deploy"`
	}
	if err := json.Unmarshal([]byte(body), &response); err != nil {
		t.Fatalf("the setup response is not the documented shape: %v\n%s", err, body)
	}
	return response.Deploy.Status
}

// assertNoPanelServer reads the panel's own server table: a deployment that never completed a
// setup step is unregistered, which is the state the Servers section lists.
func assertNoPanelServer(t *testing.T, h *Handlers, why string) {
	t.Helper()
	servers, err := h.db.GetAllServers(context.Background())
	if err != nil {
		t.Fatalf("read the panel's servers: %v", err)
	}
	if len(servers) != 0 {
		t.Fatalf("%s, so the panel must hold no server, got %d", why, len(servers))
	}
}

// readRecoveredDeploymentResponses captures the three response bodies the view consumes, for
// the current provider phase, through the production handlers.
func readRecoveredDeploymentResponses(t *testing.T, h *Handlers) gigahostOrderStatusResponses {
	t.Helper()
	responses := gigahostOrderStatusRead(t, h, "")
	responses.Details = map[string]string{}
	for _, orderID := range gigahostOrderIDsIn(t, responses.Orders) {
		responses.Details[orderID] = readGigahostOrderStatusDetail(t, h, orderID)
	}
	return responses
}

// renderRecoveredDeploymentPage runs the shipped scripts over the REAL page that was served
// while the order was hidden, so "no card for this order" is a fact about the product and not
// about a fixture grid. It returns the history rows in document order and the grid cards that
// survived the refresh.
//
// failingDetailIDs names orders whose per-order status request must fail in this run, while the
// list response is untouched. Since registration and the setup action are answered by the list
// response (panel_server / setup_action), a scenario that also fails those reads proves they
// cannot change either decision.
func renderRecoveredDeploymentPage(t *testing.T, pageHTML string, responses gigahostOrderStatusResponses, failingDetailIDs []string) recoveredDeploymentRender {
	t.Helper()
	node := gigahostOrderStatusNode(t)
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
	locale, err := json.Marshal(englishTranslations(t))
	if err != nil {
		t.Fatalf("encode the English dictionary: %v", err)
	}

	encodedPage, _ := json.Marshal(pageHTML)
	encodedOrders, _ := json.Marshal(responses.Orders)
	encodedIntentsResponse, _ := json.Marshal(responses.Intents)
	encodedDetails, _ := json.Marshal(responses.Details)
	encodedModel, _ := json.Marshal(string(modelModule))
	encodedStatus, _ := json.Marshal(string(statusModule))
	encodedDetail, _ := json.Marshal(string(detailModule))
	encodedIntents, _ := json.Marshal(string(intentsModule))
	if failingDetailIDs == nil {
		failingDetailIDs = []string{}
	}
	encodedFailingDetail, _ := json.Marshal(failingDetailIDs)

	script := gigahostOrderStatusJSDOMBootstrap + fmt.Sprintf(`
const pageHTML = %s, ordersBody = %s, intentsBody = %s, detailsBody = %s, locale = %s;
const failingDetail = new Set(%s);
const dom = new JSDOM(pageHTML, {runScripts:'outside-only'});
const w = dom.window;
w._ = (key, ...args) => {
  const value = locale[key];
  if (typeof value !== 'string') return key;
  return value.replace(/\{(\d+)\}/g, (m, i) => (args[Number(i)] === undefined ? m : args[Number(i)]));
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
      // A failed per-order read: the panel could not be asked about this order.
      if (failingDetail.has(id)) throw new Error('controlled per-order read failure');
      if (Object.prototype.hasOwnProperty.call(detailsBody, id)) return JSON.parse(detailsBody[id]);
      // A retired order is never asked about; answering empty keeps the fixture honest.
      return {status:'ok', deploy: {}};
    }
    throw new Error('unexpected GET ' + url);
  },
  post: async () => { throw new Error('the status view must not POST'); },
  delete: async () => { throw new Error('the status view must not DELETE'); }
};
w.eval(%s);
w.eval(%s + '\n//# sourceURL=gigahost_order_status_model.js');
w.eval(%s + '\n//# sourceURL=gigahost_order_status_detail.js');
w.eval(%s + '\n//# sourceURL=gigahost_order_status.js');
(async () => {
  const container = w.document.getElementById('recentOrdersContainer');
  if (!container) { throw new Error('the served page has no recent-orders container'); }
  await w.loadRecentOrders();
  const rowIDs = [], rows = {};
  container.querySelectorAll('.gigahost-order-row').forEach(row => {
    const cell = row.querySelector('.gigahost-order-status');
    if (!cell) return;
    const id = cell.getAttribute('data-order-id');
    if (!id) return;
    rowIDs.push(id);
    rows[id] = {
      stage: cell.getAttribute('data-stage'),
      actions: Array.from(row.querySelectorAll('button:not(.gigahost-order-status-toggle)'))
        .map(b => b.textContent.replace(/\s+/g, ' ').trim())
    };
  });
  const cardIDs = Array.from(w.document.querySelectorAll('#serverGrid .card[id]'))
    .map(c => c.getAttribute('id'));
  process.stdout.write('RECOVERED_RENDER=' + JSON.stringify({rowIDs, rows, cardIDs}) + '\n');
  dom.window.close();
})().catch(err => { console.error(err); process.exit(1); });
`, string(encodedPage), string(encodedOrders), string(encodedIntentsResponse), string(encodedDetails), string(locale),
		string(encodedFailingDetail),
		string(encodedIntents), string(encodedModel), string(encodedDetail), string(encodedStatus))

	cmd := exec.Command(node)
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the shipped renderer failed on the real page: %v\n%s", err, out)
	}
	// This regression exists to fail on a regression, so it must not inherit an optional
	// fixture's skip: a skipped guard prints the same green line as a passing one.
	if strings.Contains(string(out), "JSDOM_NOT_AVAILABLE") {
		t.Fatalf("jsdom is required for this regression and was not available: %s", out)
	}
	const marker = "RECOVERED_RENDER="
	index := strings.Index(string(out), marker)
	if index < 0 {
		t.Fatalf("the renderer produced no result marker:\n%s", out)
	}
	line := string(out)[index+len(marker):]
	if stop := strings.IndexByte(line, '\n'); stop >= 0 {
		line = line[:stop]
	}
	var rendered struct {
		RowIDs []string `json:"rowIDs"`
		Rows   map[string]struct {
			Stage   string   `json:"stage"`
			Actions []string `json:"actions"`
		} `json:"rows"`
		CardIDs []string `json:"cardIDs"`
	}
	if err := json.Unmarshal([]byte(line), &rendered); err != nil {
		t.Fatalf("decode the rendered page: %v\n%s", err, line)
	}
	render := recoveredDeploymentRender{
		rowIDs:  rendered.RowIDs,
		rows:    make(map[string]recoveredHistoryRow, len(rendered.Rows)),
		cardIDs: rendered.CardIDs,
		cards:   make(map[string]bool, len(rendered.CardIDs)),
	}
	for id, row := range rendered.Rows {
		render.rows[id] = recoveredHistoryRow{stage: row.Stage, actions: row.Actions}
	}
	for _, id := range rendered.CardIDs {
		render.cards[id] = true
	}
	return render
}
