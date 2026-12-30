package web

// The server page must clear the previous host's stats pills after a committed
// host change and ignore late success or failure from the superseded poll view.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestServerHostEditClearsStatsViewAndGuardsLateResponses(t *testing.T) {
	actionsJS, err := StaticFS.ReadFile("static/js/server_actions.js")
	if err != nil {
		t.Fatalf("read server_actions.js: %v", err)
	}
	telemetryJS, err := StaticFS.ReadFile("static/js/server_telemetry.js")
	if err != nil {
		t.Fatalf("read server_telemetry.js: %v", err)
	}
	actionsJSON, _ := json.Marshal(string(actionsJS))
	telemetryJSON, _ := json.Marshal(string(telemetryJS))

	node := requireJSDOM(t)
	script := jsdomBootstrapSnippet + fmt.Sprintf(`
const dom = new JSDOM('<div id="serverHostDisplay">192.0.2.10</div><div id="serverStats"></div><input id="editHostInput"><div id="editHostModal"></div>', { runScripts: 'outside-only', url: 'https://nexus.invalid/servers/7' });
const w = dom.window;
w._ = key => (key === 'vpn_diag_peer_sync_unavailable' ? 'UNAVAILABLE_LABEL' : key);
w.UI = { formatBytes: bytes => String(bytes), escapeHtml: value => String(value), toast: () => {}, confirm: async () => true };
w.openModal = () => {};
w.closeModal = () => {};
w.SERVER_ID = 7;
w.__hostMode = 'ok';
const heldStats = [];
w.API = {
  post: (url, body) => {
    if (String(url).endsWith('/stats')) {
      return new Promise((resolve, reject) => { heldStats.push({ resolve, reject }); });
    }
    if (String(url).endsWith('/host')) {
      if (w.__hostMode === 'reject') return Promise.reject(new Error('host update failed'));
      return Promise.resolve({ status: 'ok', host: body && body.host });
    }
    return Promise.resolve({});
  }
};
w.eval(%s);
w.eval(%s);

(async () => {
  const statsEl = () => w.document.getElementById('serverStats');
  const hostEl = w.document.getElementById('serverHostDisplay');
  const input = w.document.getElementById('editHostInput');
  const sample = cpu => ({
    cpu, ram_used: 1024, ram_total: 4096, ram_percent: 25,
    disk_used: 10, disk_total: 40, disk_percent: 25,
    net_rx: 100, net_tx: 200, uptime: 'up 1 day', status: 'fresh',
    stale: false, measured_at: '2026-12-23T12:00:00Z', age_seconds: 0, ttl_seconds: 30
  });
  const held = () => heldStats[heldStats.length - 1];

  // Initial host A renders CPU 11.
  let poll = w.loadServerStats();
  held().resolve(sample(11));
  await poll;
  assert(/CPU: 11/.test(statsEl().textContent), 'initial host A must render');

  // A poll is still in flight when the operator commits A -> B.
  const lateA = w.loadServerStats();
  const heldLateA = held();
  w.openEditHostModal(7, '192.0.2.10');
  input.value = '192.0.2.99';
  await w.submitEditHost();
  assert.strictEqual(hostEl.textContent, '192.0.2.99', 'host display must advance to B');
  assert(/UNAVAILABLE_LABEL/.test(statsEl().textContent) && !/CPU: 11/.test(statsEl().textContent), 'host change must clear A pills');

  // Late success from the A view cannot paint A again.
  heldLateA.resolve(sample(11));
  await lateA;
  assert(/UNAVAILABLE_LABEL/.test(statsEl().textContent) && !/CPU: 11/.test(statsEl().textContent), 'late A success must be ignored');

  // The next ordinary poll renders B.
  poll = w.loadServerStats();
  held().resolve(sample(77));
  await poll;
  assert(/CPU: 77/.test(statsEl().textContent) && !/UNAVAILABLE_LABEL/.test(statsEl().textContent), 'next poll must render B');

  // A poll from the B view is held; B -> C commits; C renders; the held poll
  // then fails and must not overwrite C.
  const lateFail = w.loadServerStats();
  const heldLateFail = held();
  w.openEditHostModal(7, '192.0.2.99');
  input.value = '192.0.2.100';
  await w.submitEditHost();
  assert(/UNAVAILABLE_LABEL/.test(statsEl().textContent), 'second host change must clear B pills');
  poll = w.loadServerStats();
  held().resolve(sample(99));
  await poll;
  assert(/CPU: 99/.test(statsEl().textContent), 'C poll must render C');
  heldLateFail.reject(new Error('late stats failure'));
  let lateRejected = false;
  try { await lateFail; } catch (err) { lateRejected = true; }
  assert(!lateRejected, 'superseded failure must be ignored without rejecting');
  assert(/CPU: 99/.test(statsEl().textContent) && !/UNAVAILABLE_LABEL/.test(statsEl().textContent), 'late failure must not overwrite C');

  // A failed edit leaves the current view intact.
  w.__hostMode = 'reject';
  w.openEditHostModal(7, '192.0.2.100');
  input.value = '192.0.2.200';
  await w.submitEditHost();
  assert.strictEqual(hostEl.textContent, '192.0.2.100', 'failed edit leaves host display');
  assert(/CPU: 99/.test(statsEl().textContent) && !/UNAVAILABLE_LABEL/.test(statsEl().textContent), 'failed edit leaves view intact');

  // A no-op edit leaves the view intact and does not advance the view guard:
  // a poll started before it still renders when it lands.
  w.__hostMode = 'ok';
  const noopPoll = w.loadServerStats();
  const heldNoop = held();
  w.openEditHostModal(7, '192.0.2.100');
  input.value = '192.0.2.100';
  await w.submitEditHost();
  assert.strictEqual(hostEl.textContent, '192.0.2.100', 'no-op edit keeps host display');
  assert(/CPU: 99/.test(statsEl().textContent) && !/UNAVAILABLE_LABEL/.test(statsEl().textContent), 'no-op edit leaves view intact');
  heldNoop.resolve(sample(88));
  await noopPoll;
  assert(/CPU: 88/.test(statsEl().textContent), 'poll started before no-op edit must still render');
  console.log('PASS');
})();
`, actionsJSON, telemetryJSON)

	out, err := execNodeScript(node, script)
	if err != nil || !strings.Contains(string(out), "PASS") {
		t.Fatalf("server host edit stats view guard: %v\n%s", err, string(out))
	}
}
