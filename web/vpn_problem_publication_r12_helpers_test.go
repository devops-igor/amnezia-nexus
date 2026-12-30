package web

// Shared JSDOM instrumentation for the PR #1167 R12 publication fixtures.
//
// The harness is the real /vpn template, boot and shipped JS assets with the
// existing controllable API/status prelude. This helper adds recording of every
// history write, every storage write, every focusin and every scroll call so a
// fixture can assert that a pending problem action publishes nothing until its
// terminal effect, and that a completed Backends outcome publishes the canonical
// fragment once, after the live target took focus.

import (
	"encoding/json"
	"strings"
	"testing"
)

const vpnR12InstrumentTemplate = `
const r12Seed = {{SEED}};
if (r12Seed) Object.keys(r12Seed).forEach(function (k) { w.sessionStorage.setItem(k, r12Seed[k]); });
const r12RawReplace = w.History.prototype.replaceState;
if ({{URL}}) r12RawReplace.call(w.history, null, '', {{URL}});
w.r12Writes = [];
function r12Active() {
    const a = w.document.activeElement;
    return a ? (a.id || (a.getAttribute && a.getAttribute('data-backend-name')) || a.tagName) : '';
}
const r12RawPush = w.History.prototype.pushState;
const r12RawReplaceState = w.History.prototype.replaceState;
w.History.prototype.pushState = function (state, title, url) {
    w.r12Writes.push({ kind: 'push', url: String(url), active: r12Active() });
    return r12RawPush.call(this, state, title, url);
};
w.History.prototype.replaceState = function (state, title, url) {
    w.r12Writes.push({ kind: 'replace', url: String(url), active: r12Active() });
    return r12RawReplaceState.call(this, state, title, url);
};
w.r12Storage = [];
const r12Set = w.Storage.prototype.setItem, r12Remove = w.Storage.prototype.removeItem, r12Clear = w.Storage.prototype.clear;
w.Storage.prototype.setItem = function (k, v) { w.r12Storage.push('set:' + k); return r12Set.call(this, k, v); };
w.Storage.prototype.removeItem = function (k) { w.r12Storage.push('remove:' + k); return r12Remove.call(this, k); };
w.Storage.prototype.clear = function () { w.r12Storage.push('clear'); return r12Clear.call(this); };
w.r12Focus = [];
w.document.addEventListener('focusin', function (e) {
    const t = e.target;
    const row = t && t.closest ? t.closest('tr[data-tunnel-id]') : null;
    w.r12Focus.push({ id: (t && t.id) || '', name: t && t.getAttribute ? (t.getAttribute('data-backend-name') || '') : '', tunnel: row ? row.getAttribute('data-tunnel-id') : '' });
});
w.r12Scrolls = [];
const r12PriorScroll = w.HTMLElement.prototype.scrollIntoView;
w.HTMLElement.prototype.scrollIntoView = function () {
    const row = this.closest ? this.closest('tr[data-tunnel-id]') : null;
    w.r12Scrolls.push(row ? 'tunnel:' + row.getAttribute('data-tunnel-id') : (this.id || this.tagName));
    if (r12PriorScroll) return r12PriorScroll.apply(this, arguments);
};
w.r12Reset = function () {
    w.r12Writes.length = 0; w.r12Storage.length = 0; w.r12Focus.length = 0; w.r12Scrolls.length = 0;
    if (w.vpnTestMoves) w.vpnTestMoves.length = 0;
};
w.r12Snap = function () {
    const a = w.document.activeElement;
    return {
        href: w.location.href, hash: w.location.hash, hist: w.history.length,
        writes: w.r12Writes.slice(), storage: w.r12Storage.slice(),
        focus: w.r12Focus.map(function (x) { return x.id || x.name || x.tunnel || '?'; }),
        scrolls: w.r12Scrolls.slice(),
        active: a ? (a.id || (a.getAttribute && a.getAttribute('data-backend-name')) || a.tagName) : ''
    };
};
w.r12Count = function (arr, needle) { return arr.filter(function (v) { return v === needle; }).length; };
w.r12StorageOps = function () { return w.r12Storage.slice(); };
w.vpnTestStatusPayload = {{STATUS}};
`

type vpnR12Options struct {
	URL          string
	StatusJS     string
	ExtraPrelude string
	SeedStorage  map[string]string
	HoldBackends bool
	Script       string
	Token        string
	Context      string
}

// vpnR12Prelude builds the shared prelude for one fixture realm.
func vpnR12Prelude(opts vpnR12Options) string {
	seed := "{}"
	if len(opts.SeedStorage) > 0 {
		encoded, err := json.Marshal(opts.SeedStorage)
		if err != nil {
			panic(err)
		}
		seed = string(encoded)
	}
	urlJS := "null"
	if opts.URL != "" {
		urlJS = vpn1166JSString(opts.URL)
	}
	statusJS := opts.StatusJS
	if statusJS == "" {
		statusJS = "null"
	}
	instrumented := vpnR12InstrumentTemplate
	instrumented = strings.ReplaceAll(instrumented, "{{SEED}}", seed)
	instrumented = strings.ReplaceAll(instrumented, "{{URL}}", urlJS)
	instrumented = strings.ReplaceAll(instrumented, "{{STATUS}}", statusJS)
	return vpnFixturesJS + vpnBootReadyJS + instrumented + opts.ExtraPrelude
}

// runVPNR12 executes one fixture realm and returns the node output. When
// HoldBackends is set the real backends_page source is withheld behind the boot's
// lazy loader; the script releases it by calling R12ReleaseBackends().
func runVPNR12(t *testing.T, opts vpnR12Options) string {
	t.Helper()
	fixture := NewVPNTestFixtureForPage(t, "vpn")
	if fixture.NodePath == "" {
		t.Fatal("R12 publication fixtures require Node.js (see CONTRIBUTING.md)")
	}
	live := fixture.BackendsPageJS
	script := opts.Script
	if opts.HoldBackends {
		if !strings.Contains(live, "vpnApplyBackendsLanding") || !strings.Contains(live, "vpnMarkModule") {
			t.Fatal("fixture did not read the shipped inventory controller")
		}
		fixture.BackendsPageJS = "/* hold the declared inventory controller until released */"
		script = "let R12ReleaseBackends = null;\n" +
			"w.vpnLoadModuleImpl = function (module) {\n" +
			"    if (module.name !== 'backends_page') return Promise.resolve(false);\n" +
			"    return new Promise(function (resolve) { R12ReleaseBackends = function () { addScript(" + vpn1166JSString(live) + "); resolve(true); }; });\n" +
			"};\n" + script
	} else {
		script = "const R12ReleaseBackends = null;\n" + script
	}
	src := fixture.BuildJSDOMHarness(JSDOMHarnessOptions{
		IncludeFakeClock:     true,
		IncludeRealTelemetry: true,
		IncludeNexusTable:    true,
		PreludeJS:            vpnR12Prelude(opts),
		ExtraJS:              script,
	})
	out, err := execNodeScript(fixture.NodePath, src)
	if err != nil {
		t.Fatalf("R12 fixture %q failed: %v\nOutput:\n%s\nContext:\n%s", opts.Token, err, out, opts.Context)
	}
	if strings.HasPrefix(strings.TrimSpace(string(out)), "JSDOM_NOT_AVAILABLE:") {
		t.Fatalf("R12 publication fixtures require jsdom; install it and set NODE_PATH (see CONTRIBUTING.md):\n%s", out)
	}
	if strings.Contains(string(out), "no tests to run") {
		t.Fatalf("R12 fixture %q ran no assertion:\n%s", opts.Token, out)
	}
	if opts.Token != "" && !strings.Contains(string(out), opts.Token) {
		t.Fatalf("R12 fixture did not report %q\nOutput:\n%s", opts.Token, out)
	}
	return string(out)
}
