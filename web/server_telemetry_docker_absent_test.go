package web

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// TestServerTelemetry_CheckWithDockerAbsentOffersInstall drives the shipped
// checkServer with the response the handler answers on a host whose Docker CLI
// probe reported the CLI absent: every protocol card must read Not installed
// with its Install action present, and the check must finish as a success
// rather than toasting the partial-unknown error that used to accompany the
// Unknown card and its withdrawn actions.
//
// The paired control in the same script sends one status_unknown protocol:
// that card must still read Unknown with no Install action and the partial
// toast must still fire, so the assertions distinguish the two outcomes.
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
	for _, key := range []string{"not_installed", "install", "container_status_unknown", "check_done", "check_partial_unknown", "ssh_ok", "docker_not_installed"} {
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
let toasts = [], payload;
w._ = key => (typeof dict[key] === 'string' ? dict[key] : key);
w.SERVER_ID = 7;
w.UI = {toast: (...args) => toasts.push(args), escapeHtml: x => String(x), formatBytes: x => String(x)};
w.API = {
  post: async url => { assert.strictEqual(url, '/api/servers/7/check'); return payload; },
  get: async () => ({}),
};
w.eval(%s);
(async () => {
  // Required outcome: the check response for a host whose Docker CLI probe
  // reported the CLI absent.
  payload = {connection: 'ok', docker_installed: false, protocols: {
    awg: {container_running: false, container_state: 'absent'},
    telemt: {container_running: false, container_state: 'absent'},
    vless: {container_running: false, container_state: 'absent'},
    naive: {container_running: false, container_state: 'absent'},
  }};
  toasts = [];
  await w.checkServer();
  for (const proto of protocols) {
    const status = byID(proto + '-status');
    assert.strictEqual(status.textContent.trim(), dict.not_installed,
      proto + ' card must read Not installed, got ' + JSON.stringify(status.textContent));
    assert(!status.textContent.includes(dict.container_status_unknown),
      proto + ' card still shows the unknown label: ' + status.textContent);
    const installs = actionsOf(proto).filter(b => (b.getAttribute('onclick') || '').includes("openInstallModal('" + proto + "')"));
    assert.strictEqual(installs.length, 1, proto + ' must keep its Install action, buttons=' +
      JSON.stringify(actionsOf(proto).map(b => b.getAttribute('onclick'))));
    assert(installs[0].textContent.includes(dict.install),
      proto + ' action must read Install, got ' + JSON.stringify(installs[0].textContent));
    assert.strictEqual(byID(proto + '-ctrl').innerHTML, '', proto + ' must not offer container controls');
  }
  assert.strictEqual(toasts.length, 1, 'the check must toast exactly once: ' + JSON.stringify(toasts));
  assert.deepStrictEqual(toasts[0], [dict.check_done, 'success'],
    'a check with no unmeasured protocol must finish as a success, got ' + JSON.stringify(toasts[0]));
  assert(!toasts.some(t => t[1] === 'error' || t[0] === dict.check_partial_unknown),
    'no partial-unknown error toast may fire: ' + JSON.stringify(toasts));
  const badges = byID('statusBadges').textContent.replace(/\s+/g, ' ').trim();
  assert.strictEqual(badges, [dict.ssh_ok, dict.docker_not_installed].join(' '),
    'badges must report SSH ok and Docker not installed, got ' + JSON.stringify(badges));
  assert.strictEqual(byID('statusBadges').querySelectorAll('.badge-success').length, 1,
    'only the SSH badge may be a success badge: ' + byID('statusBadges').innerHTML);

  // Paired control: one unmeasured protocol still renders Unknown without
  // actions and still withholds the completion claim.
  payload = {connection: 'ok', docker_installed: true, protocols: {
    awg: {container_running: false, container_state: 'absent'},
    telemt: {container_running: false, container_state: 'absent'},
    vless: {status_unknown: true},
    naive: {container_running: false, container_state: 'absent'},
  }};
  toasts = [];
  await w.checkServer();
  assert.strictEqual(byID('vless-status').textContent.trim(), dict.container_status_unknown,
    'an unmeasured protocol must still read Unknown');
  assert.strictEqual(actionsOf('vless').length, 0,
    'an unmeasured protocol must offer no action: ' + JSON.stringify(actionsOf('vless').map(b => b.getAttribute('onclick'))));
  assert(toasts.some(t => t[0] === dict.check_partial_unknown && t[1] === 'error'),
    'a partially measured check must still toast the partial-unknown error: ' + JSON.stringify(toasts));
  assert(!toasts.some(t => t[0] === dict.check_done), 'a partially measured check must not claim completion');
  assert.strictEqual(byID('awg-status').textContent.trim(), dict.not_installed,
    'the answered sibling beside it keeps its Not installed card');
  console.log('PASS');
})().catch(err => { console.error(err && err.stack || err); process.exit(1); });
`, string(dictJSON), string(encoded))
	out, err := execNodeScript(node, script)
	if err != nil || !strings.Contains(string(out), "PASS") {
		t.Fatalf("docker-absent check rendering: %v\n%s", err, out)
	}
}
