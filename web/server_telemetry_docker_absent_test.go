package web

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// TestServerTelemetry_CheckWithDockerAbsentOffersInstall drives the shipped
// checkServer and updateProtocolCard with the exact response shapes the check
// handler answers, and asserts every affected card and the toast sequence:
//
//  1. fresh host runtime-missing: all four cards Not installed with Install,
//     exactly one completion success toast;
//  2. privileged-inventory outage with Telemt still answering: the three
//     Docker cards Unknown with no actions, Telemt preserved as Not installed
//     with Install, exactly one partial error toast and no completion;
//  3. mixed settled answers: running keeps its controls, stopped offers
//     Start/Reinstall rather than a fresh Install, and only genuinely absent
//     protocols offer Install, with exactly one completion success toast.
//
// The first payload is the exact shape produced when the privileged witness is
// admitted; the partial and mixed payloads mirror the manager-answer and
// unknown shapes the handler classifies per request.
func TestServerTelemetry_CheckWithDockerAbsentOffersInstall(t *testing.T) {
	module, err := StaticFS.ReadFile("static/js/server_telemetry.js")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(string(module))
	if err != nil {
		t.Fatal(err)
	}
	dict := vpnDiagnosticsLocale(t, "en")
	for _, key := range []string{
		"not_installed", "install", "reinstall", "stop", "stop_btn", "start_btn", "run",
		"container_status_unknown", "check_done", "check_partial_unknown",
		"ssh_ok", "docker_not_installed",
	} {
		if strings.TrimSpace(dict[key]) == "" {
			t.Fatalf("english dictionary lacks %q, so the rendered labels cannot be asserted", key)
		}
	}
	dictJSON, err := json.Marshal(dict)
	if err != nil {
		t.Fatal(err)
	}

	node := requireTelemetryRefusalJSDOM(t)
	script := jsdomBootstrapSnippet + fmt.Sprintf(`
const dict = %s;
const protocols = ['awg', 'telemt', 'vless', 'naive'];
const dom = new JSDOM(
  '<div id="serverStatus" class="hidden"></div><div id="statusBadges"></div>' +
  '<button id="checkBtn"></button><span id="checkBtnText"></span>' +
  '<span id="checkSpinner" class="hidden"></span><span id="checkIcon"></span>' +
  '<span id="protocols-count"></span>' +
  '<section id="connectionsSection"><select id="connProtoSelect"></select></section>' +
  protocols.map(p => '<div id="' + p + '-status"></div>' +
    '<div id="' + p + '-info" class="hidden"></div><div id="' + p + '-info-grid"></div>' +
    '<div id="' + p + '-actions"></div><div id="' + p + '-ctrl"></div>').join(''),
  {runScripts:'outside-only'});
const w = dom.window;
const byID = id => w.document.getElementById(id);
const actionsOf = proto => Array.from(byID(proto + '-actions').querySelectorAll('button'));
const controlsOf = proto => Array.from(byID(proto + '-ctrl').querySelectorAll('button'));
const installButtonOf = proto => actionsOf(proto)
  .find(b => (b.getAttribute('onclick') || '').includes("openInstallModal('" + proto + "')"));
const buttonLabels = buttons => buttons.map(b => b.textContent.replace(/\s+/g, ' ').trim());
let toasts = [], payload;
w._ = key => (typeof dict[key] === 'string' ? dict[key] : key);
w.SERVER_ID = 7;
w.UI = {toast: (...args) => toasts.push(args), escapeHtml: x => String(x), formatBytes: x => String(x)};
w.getProtoTitle = proto => proto;
w.API = {
  post: async url => { assert.strictEqual(url, '/api/servers/7/check'); return payload; },
  get: async () => ({}),
};
w.eval(%s);
function assertCardState(proto, expected) {
  const status = byID(proto + '-status');
  assert.strictEqual(status.textContent.trim(), expected.title,
    proto + ' card title, got ' + JSON.stringify(status.textContent));
  const install = installButtonOf(proto);
  assert.strictEqual(Boolean(install), expected.install,
    proto + ' install button presence, actions=' +
    JSON.stringify(actionsOf(proto).map(b => b.getAttribute('onclick'))));
  if (expected.installLabel) {
    assert(install && install.textContent.includes(expected.installLabel),
      proto + ' install label, got ' + JSON.stringify(install && install.textContent));
  }
  const labels = buttonLabels(controlsOf(proto));
  assert.strictEqual(labels.includes(dict.start_btn), Boolean(expected.start),
    proto + ' start control, controls=' + JSON.stringify(labels));
  assert.strictEqual(labels.includes(dict.stop_btn), Boolean(expected.stop),
    proto + ' stop control, controls=' + JSON.stringify(labels));
  assert.strictEqual(Boolean(status.querySelector('.badge-success')), Boolean(expected.healthy),
    proto + ' healthy badge, html=' + status.innerHTML);
}
function assertExactlyOneToast(message) {
  assert.strictEqual(toasts.length, 1, 'want exactly one toast, got ' + JSON.stringify(toasts));
  assert.deepStrictEqual(toasts[0], [dict[message], message === 'check_done' ? 'success' : 'error'],
    'unexpected toast ' + JSON.stringify(toasts[0]));
}
(async () => {
  // 1. Fresh host: the privileged missing-runtime witness plus Telemt's own
  // settled not_found answer.
  payload = {connection: 'ok', docker_installed: false, protocols: {
    awg: {container_running: false, container_state: 'absent'},
    telemt: {protocol: 'telemt', container_exists: false, container_running: false},
    vless: {container_running: false, container_state: 'absent'},
    naive: {container_running: false, container_state: 'absent'},
  }};
  toasts = [];
  await w.checkServer();
  for (const proto of protocols) {
    assertCardState(proto, {title: dict.not_installed, install: true, installLabel: dict.install,
      start: false, stop: false, healthy: false});
    assert.strictEqual(byID(proto + '-ctrl').innerHTML, '', proto + ' must not offer container controls');
  }
  assertExactlyOneToast('check_done');
  assert(!toasts.some(t => t[1] === 'error' || t[0] === dict.check_partial_unknown),
    'no partial-unknown error toast may fire: ' + JSON.stringify(toasts));
  const badges = byID('statusBadges').textContent.replace(/\s+/g, ' ').trim();
  assert.strictEqual(badges, [dict.ssh_ok, dict.docker_not_installed].join(' '),
    'badges must report SSH ok and Docker not installed, got ' + JSON.stringify(badges));
  assert.strictEqual(byID('statusBadges').querySelectorAll('.badge-success').length, 1,
    'only the SSH badge may be a success badge: ' + byID('statusBadges').innerHTML);

  // 2. Outage: the three Docker managers failed before answering, Telemt still
  // settled its own not_found. Every affected card is checked.
  payload = {connection: 'ok', docker_installed: false, protocols: {
    awg: {status_unknown: true},
    telemt: {protocol: 'telemt', container_exists: false, container_running: false},
    vless: {status_unknown: true},
    naive: {status_unknown: true},
  }};
  toasts = [];
  await w.checkServer();
  for (const proto of ['awg', 'vless', 'naive']) {
    assertCardState(proto, {title: dict.container_status_unknown, install: false, start: false, stop: false, healthy: false});
    assert.strictEqual(actionsOf(proto).length, 0,
      proto + ' Unknown must offer no action: ' + JSON.stringify(actionsOf(proto).map(b => b.getAttribute('onclick'))));
    assert.strictEqual(byID(proto + '-ctrl').innerHTML, '', proto + ' Unknown must offer no container controls');
  }
  assertCardState('telemt', {title: dict.not_installed, install: true, installLabel: dict.install,
    start: false, stop: false, healthy: false});
  assertExactlyOneToast('check_partial_unknown');
  assert(!toasts.some(t => t[0] === dict.check_done), 'a partially measured check must not claim completion');

  // 3. Mixed settled answers: running AWG, stopped VLESS, absent Naive and
  // Telemt's own absent answer. Only the genuinely absent protocols offer
  // Install; the stopped card offers Start/Reinstall.
  payload = {connection: 'ok', docker_installed: false, protocols: {
    awg: {protocol: 'awg', container_exists: true, container_running: true, port: 51820, clients_count: 1},
    telemt: {protocol: 'telemt', container_exists: false, container_running: false},
    vless: {container_running: false, container_state: 'stopped'},
    naive: {container_running: false, container_state: 'absent'},
  }};
  toasts = [];
  await w.checkServer();
  assertCardState('awg', {title: dict.run, install: false, start: false, stop: true, healthy: true});
  assertCardState('vless', {title: dict.stop, install: true, installLabel: dict.reinstall,
    start: true, stop: false, healthy: false});
  assert.notStrictEqual(installButtonOf('vless').textContent.replace(/\s+/g, ' ').trim(), dict.install,
    'stopped vless must not be offered a fresh Install');
  assertCardState('naive', {title: dict.not_installed, install: true, installLabel: dict.install,
    start: false, stop: false, healthy: false});
  assertCardState('telemt', {title: dict.not_installed, install: true, installLabel: dict.install,
    start: false, stop: false, healthy: false});
  assertExactlyOneToast('check_done');
  console.log('PASS');
})().catch(err => { console.error(err && err.stack || err); process.exit(1); });
`, string(dictJSON), string(encoded))
	out, err := execNodeScript(node, script)
	if err != nil || !strings.Contains(string(out), "PASS") {
		t.Fatalf("docker-absent check rendering: %v\n%s", err, out)
	}
}
