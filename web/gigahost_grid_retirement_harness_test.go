package web

// A harness that runs the shipped order-status module over a page that already contains
// the Servers grid.
//
// The existing harness owns the Recent Deployments container alone. The grid-retirement
// guard needs both surfaces at once, because its whole subject is that they agree: the
// card is server-rendered and the list is refreshed, so a fixture with only one of them
// cannot observe the defect.
//
// The modules are the shipped bytes and the container is the supplied markup, so the
// assertions are about the real ids and the real classification.

import (
	"encoding/json"
	"fmt"
	"testing"
)

func gigahostOrderStatusPageHarness(t *testing.T, cardMarkupJSON, scenario string) string {
	t.Helper()
	statusModule, err := StaticFS.ReadFile("static/js/gigahost_order_status.js")
	if err != nil {
		t.Fatalf("read the order status module: %v", err)
	}
	modelModule, err := StaticFS.ReadFile("static/js/gigahost_order_status_model.js")
	if err != nil {
		t.Fatalf("read the order status classification module: %v", err)
	}
	intentsModule, err := StaticFS.ReadFile("static/js/gigahost_setup_intents.js")
	if err != nil {
		t.Fatalf("read the setup intents module: %v", err)
	}
	detailModule, err := StaticFS.ReadFile("static/js/gigahost_order_status_detail.js")
	if err != nil {
		t.Fatalf("read the status detail module: %v", err)
	}
	encodedStatus, _ := json.Marshal(string(statusModule))
	encodedIntents, _ := json.Marshal(string(intentsModule))
	encodedModel, _ := json.Marshal(string(modelModule))
	encodedDetail, _ := json.Marshal(string(detailModule))
	return jsdomBootstrapSnippet + fmt.Sprintf(`
const dom = new JSDOM(
  '<div id="serverGrid">' + %s + '</div><div id="recentOrdersContainer"></div>',
  {runScripts:'outside-only'});
const w = dom.window;
w._ = key => key;
w.UI = {toast:()=>{}};
w.triggerGigahostSetup = () => {};

let orders = [], intents = [], backends = [], deployByOrder = {}, observationByOrder = {}, absenceByOrder = {};
let failOrders = false, failIntents = false, failBackends = false, failList = false;
const calls = [];
w.prompt = () => null;
w.confirm = () => false;
w.API = {
  get: async url => {
    calls.push({method:'GET', url});
    if (url === '/api/admin/hosting/gigahost/orders') {
      if (failOrders) throw new Error('offline');
      return {orders: orders, provider_observations: observationByOrder, provider_absent_orders: absenceByOrder};
    }
    if (url === '/api/admin/hosting/gigahost/setup-intents') {
      if (failIntents) throw new Error('offline');
      return {setup_intents: intents};
    }
    if (url === '/api/vpn/backends') {
      if (failBackends) throw new Error('offline');
      return {backends: backends};
    }
    const match = String(url).match(/\/orders\/(.+)\/status$/);
    if (match) {
      const id = decodeURIComponent(match[1]);
      if (failList) throw new Error('offline');
      const detail = deployByOrder[id];
      return {status:'ok', deploy: detail === undefined ? {status:'pending'} : detail};
    }
    throw new Error('unexpected GET ' + url);
  },
  post: async (url, body) => { calls.push({method:'POST', url, body}); return {status:'ok'}; },
  delete: async url => { calls.push({method:'DELETE', url}); return {status:'ok'}; }
};

w.eval(%s);
w.eval(%s + '\n//# sourceURL=gigahost_order_status_model.js');
w.eval(%s + '\n//# sourceURL=gigahost_order_status_detail.js');
w.eval(%s + '\n//# sourceURL=gigahost_order_status.js');

const container = () => w.document.getElementById('recentOrdersContainer');
// The scenarios below run in this scope, not inside the page, so the document they
// address is the JSDOM window's.
const document = w.document;

(async()=>{
%s
})().catch(err=>{console.error(err);process.exit(1)});
`, cardMarkupJSON, string(encodedIntents), string(encodedModel), string(encodedDetail), string(encodedStatus), scenario)
}
