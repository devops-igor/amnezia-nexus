package handlers

// An ended order is out of the Servers section and still in the history.
//
// The Servers section exists to manage servers that can carry traffic. A deployment whose
// order has ended has no panel server and no control an administrator could use, so it is
// not a server this panel can do anything with - and the owner reported exactly those
// cards, naming two orders, with no way to remove them.
//
// The fix is a filter at the ONE decision that owns that section, and this file proves it
// from both directions in a single run over a real ledger rendered on the real page:
//
//   - the ended orders are ABSENT from the Servers section;
//   - the same orders are PRESENT in the deployment history, in their DELETED state;
//   - a live deployment and a real server row are both still listed, so the rule cannot be
//     a "hide everything" that happens to satisfy the first assertion;
//   - the ledger rows survive in durable state, because "hidden from this view" and
//     "dropped by the write path" are different facts that rendered markup cannot separate.
//
// The history half is asserted on the shipped renderer executed in JSDOM over the response
// the real orders handler produced, so the DELETED label is the one the operator really
// sees rather than a second copy of the rule.

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/web"
)

// serversSectionGrid returns the Servers page's one grid, from its opening element to the
// hosting card that follows it. Below that card are the hosting controls and the history
// containers, which are not the section under test.
func serversSectionGrid(t *testing.T, body string) string {
	t.Helper()
	start := strings.Index(body, `id="serverGrid"`)
	if start < 0 {
		t.Fatalf("the Servers page has no grid")
	}
	grid := body[start:]
	if end := strings.Index(grid, `id="gigahostCard"`); end >= 0 {
		grid = grid[:end]
	}
	return grid
}

// TestEndedOrdersAreAbsentFromTheServersSectionAndPresentInHistory is the #1014 regression.
func TestEndedOrdersAreAbsentFromTheServersSectionAndPresentInHistory(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()

	// The provider's inventory no longer lists it: the panel's recorded absence. It is
	// written through the same setter the reconciliation uses, because the purchase
	// INSERT does not carry that column.
	insertServersPageOrder(t, db, models.GigahostOrder{
		OrderID: "ord_1014_gone", Status: "ready", AssignedIP: "198.51.100.32", PlanID: 1, RegionID: 1,
	})
	if err := db.SetGigahostOrderAbsence(ctx, "ord_1014_gone", time.Now().UTC(), "acct_1014", true); err != nil {
		t.Fatalf("record the absence: %v", err)
	}
	ended := []models.GigahostOrder{
		// A cancellation: the order's own outcome.
		{OrderID: "ord_1014_cancelled", Status: statusCancelled, AssignedIP: "198.51.100.31", PlanID: 1, RegionID: 1},
		// The provider's inventory no longer lists it: the panel's recorded absence.
		{OrderID: "ord_1014_gone", Status: "ready", AssignedIP: "198.51.100.32", PlanID: 1, RegionID: 1},
		// A recorded deletion with no inventory read behind it.
		{OrderID: "ord_1014_deleted", Status: "deleted", AssignedIP: "198.51.100.33", PlanID: 1, RegionID: 1},
		// Ended at the provider before any panel setup: no journal, so it is over.
		{OrderID: "ord_1014_provider_final", Status: "failed", AssignedIP: "198.51.100.34", PlanID: 1, RegionID: 1},
	}
	for _, order := range ended {
		// The absent one is already written above.
		if order.OrderID == "ord_1014_gone" {
			continue
		}
		insertServersPageOrder(t, db, order)
	}

	// The controls: a live deployment that has had no setup requested, and a real server
	// row. Both must stay listed, or the assertion above would be satisfied by a section
	// that lists nothing at all.
	insertServersPageOrder(t, db, models.GigahostOrder{
		OrderID: "ord_1014_live", Status: "ready", AssignedIP: "198.51.100.35", PlanID: 1, RegionID: 1,
	})
	serverID := createPresentationServer(t, h, models.Server{
		Name: "Operator-added box", Host: "198.51.100.36",
		Protocols: map[string]any{"wireguard": map[string]any{"installed": true}},
	})

	body := renderServersPage(t, h)
	grid := serversSectionGrid(t, body)

	// --- Criterion 1: an ended order is not in the Servers section. ---
	for _, order := range ended {
		if strings.Contains(grid, `id="deployment-`+order.OrderID+`"`) {
			t.Fatalf("%s has ended and must not appear in the Servers section", order.OrderID)
		}
		// The whole page, not only the grid: a card that escaped the grid would still be a
		// terminal deployment the owner sees on this page.
		if strings.Contains(body, `id="deployment-`+order.OrderID+`"`) {
			t.Fatalf("%s has ended and must not have a card anywhere on the Servers page: "+
				"the history is the surface that keeps it", order.OrderID)
		}
	}

	// --- The control: nothing that can be acted on was hidden. ---
	if !strings.Contains(grid, `id="deployment-ord_1014_live"`) {
		t.Fatalf("a live deployment that awaits setup disappeared from the Servers section")
	}
	if !strings.Contains(grid, serverCardID(serverID)) {
		t.Fatalf("a server row disappeared from the Servers section: the order rule must never " +
			"hide a server")
	}
	liveCard := deploymentCard(t, body, "ord_1014_live")
	if !strings.Contains(liveCard, "triggerGigahostSetup('ord_1014_live')") {
		t.Fatalf("the live deployment lost its setup control: %s", liveCard)
	}

	// --- Criterion 2: the same orders remain in the history, as DELETED. ---
	// Read back from durable state first: "filtered out of this view" and "dropped by the
	// write path" are indistinguishable in markup, and only the second loses the record.
	for _, order := range ended {
		stored, found, err := db.GetGigahostOrder(ctx, order.OrderID)
		if err != nil || !found || stored == nil {
			t.Fatalf("%s is gone from the ledger, so the history has nothing to show: found=%v err=%v",
				order.OrderID, found, err)
		}
	}

	// The history renders these rows from the ledger response the page reads, produced by
	// the real handler. The shipped renderer classifies them and the shipped English bundle
	// supplies the word, so the DELETED label is the product's own rather than a
	// restatement of the rule in this test.
	rows := runHistoryStages(t, h)
	for _, order := range ended {
		row, ok := rows[order.OrderID]
		if !ok {
			t.Fatalf("%s is missing from the deployment history: it must keep the record the "+
				"Servers section no longer lists", order.OrderID)
		}
		if row.stage != "deleted" {
			t.Fatalf("%s must stay DELETED in the history, got stage %q", order.OrderID, row.stage)
		}
		// The word the operator reads, not only the data attribute: a deletion rendered
		// with another state's label tells them the wrong thing.
		if !strings.Contains(row.labels, "Deleted") {
			t.Fatalf("%s must carry the Deleted label in the history, got %q", order.OrderID, row.labels)
		}
		// The record survives whole: the order identity is still named on the row.
		if !strings.Contains(row.identity, order.OrderID) {
			t.Fatalf("%s lost its order identity in the history, got %q", order.OrderID, row.identity)
		}
	}
	// The control on this surface too: the live order is in the history and is not deleted.
	if row, ok := rows["ord_1014_live"]; !ok || row.stage == "deleted" {
		t.Fatalf("the live deployment must be in the history and not deleted, got %+v present=%v", row, ok)
	}
}

// runHistoryStages executes the shipped history renderer over the orders response the
// production handler produced for this ledger, and returns the stage rendered per order.
func runHistoryStages(t *testing.T, h *Handlers) map[string]historyRow {
	t.Helper()
	node := gigahostOrderStatusNode(t)

	responses := gigahostOrderStatusRead(t, h, "")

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
	encodedModel, _ := json.Marshal(string(modelModule))
	encodedStatus, _ := json.Marshal(string(statusModule))
	encodedDetail, _ := json.Marshal(string(detailModule))
	encodedIntents, _ := json.Marshal(string(intentsModule))
	// The shipped English dictionary, so `_` resolves the label the operator really reads
	// rather than echoing the key back. A test that accepts the key cannot tell "Deleted"
	// from a label that names another state.
	locale, err := json.Marshal(englishTranslations(t))
	if err != nil {
		t.Fatalf("encode the English dictionary: %v", err)
	}

	script := gigahostOrderStatusJSDOMBootstrap + fmt.Sprintf(`
const ordersBody = %s, intentsBody = %s, locale = %s;
const dom = new JSDOM('<div id="recentOrdersContainer"></div>', {runScripts:'outside-only'});
const w = dom.window;
w._ = (key, ...args) => {
  const value = locale[key];
  if (typeof value !== 'string') return key;
  return args.length ? value.replace(/\{(\d+)\}/g, (m, i) => (args[Number(i)] === undefined ? m : args[Number(i)])) : value;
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
    // A retired order is never asked about; answering empty here keeps the fixture honest
    // about the fact that the panel does not go and ask.
    if (m) return {status:'ok', deploy: {}};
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
    const toggle = row.querySelector('.gigahost-order-status-toggle');
    rows[id] = {
      stage: cell.getAttribute('data-stage'),
      identity: (row.querySelector('.gigahost-order-identity') || {}).textContent || '',
      labels: toggle ? toggle.textContent.replace(/\s+/g, ' ').trim() : ''
    };
  });
  process.stdout.write('HISTORY_STAGES=' + JSON.stringify(rows) + '\n');
  dom.window.close();
})().catch(err => { console.error(err); process.exit(1); });
`, string(encodedOrders), string(encodedIntentsResponse), string(locale), string(encodedIntents),
		string(encodedModel), string(encodedDetail), string(encodedStatus))

	cmd := exec.Command(node)
	cmd.Stdin = strings.NewReader(script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the history renderer failed: %v\n%s", err, out)
	}
	// A regression whose whole job is to fail must not inherit a shared fixture's optional
	// skip: a skipped guard prints the same green line as a passing one. The dependency is
	// probed here and the test fails with the prerequisite named.
	if strings.Contains(string(out), "JSDOM_NOT_AVAILABLE") {
		t.Fatalf("jsdom is required for this regression and was not available: %s", out)
	}
	const marker = "HISTORY_STAGES="
	index := strings.Index(string(out), marker)
	if index < 0 {
		t.Fatalf("the history renderer produced no result marker:\n%s", out)
	}
	line := string(out)[index+len(marker):]
	if stop := strings.IndexByte(line, '\n'); stop >= 0 {
		line = line[:stop]
	}
	var rendered map[string]struct {
		Stage    string `json:"stage"`
		Identity string `json:"identity"`
		Labels   string `json:"labels"`
	}
	if err := json.Unmarshal([]byte(line), &rendered); err != nil {
		t.Fatalf("decode the rendered history rows: %v\n%s", err, line)
	}
	rows := make(map[string]historyRow, len(rendered))
	for id, row := range rendered {
		rows[id] = historyRow{stage: row.Stage, identity: row.Identity, labels: row.Labels}
	}
	return rows
}

// historyRow is one rendered history row: the state it declares, the order it names and the
// label the operator reads.
type historyRow struct {
	stage    string
	identity string
	labels   string
}

// englishTranslations reads the shipped English bundle, which is what the page hands to
// `_`. Using the shipped dictionary keeps the label assertion about the product's words.
func englishTranslations(t *testing.T) map[string]string {
	t.Helper()
	transFS, err := web.GetTranslationsSubFS()
	if err != nil {
		t.Fatalf("read the translations: %v", err)
	}
	body, err := fs.ReadFile(transFS, "en.json")
	if err != nil {
		t.Fatalf("read en.json: %v", err)
	}
	var dict map[string]string
	if err := json.Unmarshal(body, &dict); err != nil {
		t.Fatalf("decode en.json: %v", err)
	}
	return dict
}
