package web

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// The install log reports what the panel received, and part of that text comes
// from the managed server: a refusal can describe an observed value, and the
// response body is not trusted. The log must therefore show it as text — a
// marker that a hostile node supplies must not become an element in the
// privileged panel origin — while the operator can still read the failure.
func TestServerInstallLogRendersReceivedTextAsText(t *testing.T) {
	module, err := StaticFS.ReadFile("static/js/server_actions.js")
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(string(module))
	if err != nil {
		t.Fatal(err)
	}
	node := requireJSDOM(t)
	script := jsdomBootstrapSnippet + fmt.Sprintf(`
const dom = new JSDOM(
  '<input id="installPort" value="51820">' +
  '<button id="installBtn"><span id="installBtnText"></span><span id="installSpinner" class="hidden"></span></button>' +
  '<form id="installForm"></form><div id="installProgress"></div><div id="installLog"></div>' +
  '<div id="installProgressFill"></div><div id="installDone"></div>',
  {runScripts: 'outside-only'});
const w = dom.window;
// Keep the module's own init pass from running against this minimal DOM.
Object.defineProperty(w.document, 'readyState', {value: 'loading', configurable: true});
w._ = k => k;
w.SERVER_ID = 7;
const toasts = [];
w.UI = {toast: (...args) => toasts.push(args)};
const marker = '<img src=x onerror="window.__injected=1">';
let failure = null;
let result = null;
w.API = {post: async () => { if (failure) throw failure; return result; }};
w.eval(%s);
(async () => {
  failure = Object.assign(new Error(marker), {status: 409});
  await w.installProtocol();
  const log = w.document.getElementById('installLog');
  assert.strictEqual(log.querySelectorAll('img').length, 0, 'a node-supplied marker was parsed into an element');
  assert(log.innerHTML.includes('&lt;img'), 'the marker was not encoded as text in the log');
  assert(log.textContent.includes(marker), 'the operator cannot read the failure as text');
  assert.strictEqual(log.getElementsByClassName('log-line error').length, 1, 'the failure is not reported as one error line');

  // A conflict about a saved setting carries its in-place remedy in the detail.
  // The browser must show the server's text, so the operator can act on it.
  failure = Object.assign(new Error('AWG installation settings differ: apply the change through the Config view on this server: edit the configuration text and click Save; alternatively, remove the protocol through the Uninstall action on this server and install it again'), {status: 409});
  await w.installProtocol();
  assert(log.textContent.includes('Config view'), 'the in-place remedy is not shown to the operator');
  assert(log.textContent.includes('Uninstall action'), 'the alternative remedy is not shown to the operator');

  failure = null;
  result = {status: 'ok', log: ['built <b>container</b>']};
  await w.installProtocol();
  assert.strictEqual(log.querySelectorAll('b').length, 0, 'a server log line was parsed into an element');
  assert(log.textContent.includes('built <b>container</b>'), 'the operator cannot read the log line as text');
  assert.strictEqual(log.getElementsByClassName('log-line success').length, 1, 'the successful line is not reported');
  console.log('PASS');
})().catch(err => { console.error(err && err.stack || err); process.exit(1); });
`, encoded)

	out, err := execNodeScript(node, script)
	if err != nil || !strings.Contains(string(out), "PASS") {
		t.Fatalf("install log text rendering: %v\n%s", err, out)
	}
}
