package web

// Cold-load activation regressions for the Active problems actions.
//
// The Active problems rows are painted by an eager module while the section's
// controllers (sessions.js and diagnostics_page.js) are declared deferred in the
// template and fetched when that section is first activated. That leaves an
// ordinary window where an enabled problem button is visible and focused before
// the diagnostics controller has been evaluated. The fixture holds the real
// controllers behind that boundary - it replaces their bodies with inert text and
// releases the genuine sources through the page boot's own vpnLoadModule seam - and
// asserts that the first click, Enter or Space reaches exactly one real reveal
// when the controller arrives, with no thrown error and no second activation.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

// vpn1166ColdLoadScaffold is the shared page-side harness. It withholds the two
// deferred controllers, installs the page boot's lazy-load seam (never delivering
// until the case releases), renders a real producer status through the ordinary
// first tick, and exposes the rows/owner helpers the assertions use.
const vpn1166ColdLoadScaffold = `(async () => {
const assert = require('assert');
const d = w.document;
const liveSessions = {{SESSIONS}};
const liveDiagnostics = {{DIAGNOSTICS}};
w.vpnTestStatusPayload = {{PAYLOAD}};
w.__focusCalls = 0;
w.__loadRequests = [];
w.__releaseModule = {};
w.__navDestinations = [];
const errors = [];
w.addEventListener('error', function (event) {
    errors.push(String((event && event.message) || event));
    event.preventDefault();
});
// The full-page fixture installs a convenience getter for the deferred
// controller's module-scoped lexical; the shipped document has no such property.
assert(delete w.vpnShowAllRoutes);
assert.strictEqual(w.vpnModuleRegistered('sessions'), false, 'sessions controller must not be delivered yet');
assert.strictEqual(w.vpnModuleRegistered('diagnostics_page'), false, 'diagnostics controller must not be delivered yet');
assert.strictEqual(typeof w.vpnFocusIssueTarget, 'undefined', 'the diagnostics controller exports nothing before delivery');
w.vpnLoadModuleImpl = function (module) {
    w.__loadRequests.push(module.name);
    return new Promise(function (resolve) {
        w.__releaseModule[module.name] = function () {
            const source = module.name === 'sessions' ? liveSessions
                : (module.name === 'diagnostics_page' ? liveDiagnostics : null);
            if (source) addScript(source);
            resolve(true);
        };
    });
};
w.__deliverDeferredSection = function () {
    ['sessions', 'diagnostics_page'].forEach(function (name) {
        const release = w.__releaseModule[name];
        if (!release) return;
        delete w.__releaseModule[name];
        release();
    });
};
w.__wrapFocusCounter = function () {
    const real = w.vpnFocusIssueTarget;
    assert.strictEqual(typeof real, 'function', 'the real controller arrived before wrapping');
    w.vpnFocusIssueTarget = function (row) { w.__focusCalls++; return real(row); };
};
function rowContaining(text) {
    const rows = Array.from(d.querySelectorAll('#vpn-fwd-problem-list li'));
    const row = rows.find(function (candidate) { return candidate.textContent.includes(text); });
    assert(row, 'expected a problem row containing ' + text + '; rows=' +
        JSON.stringify(rows.map(function (r) { return r.textContent; })));
    return row;
}
function sectionOwnerOf(readoutId) {
    const readout = d.getElementById(readoutId);
    assert(readout, 'the shipped template carries the readout ' + readoutId);
    const section = readout.closest('section.vpn-diag-section');
    assert(section, readoutId + ' sits inside a diagnostic section');
    return section.getAttribute('aria-labelledby');
}
async function drain() {
    for (let i = 0; i < 80; i++) await Promise.resolve();
}
await w.bootReady();
{{BODY}}
assert.deepStrictEqual(errors, [], 'no window error was reported during the activation');
console.log({{TOKEN}});
})().catch(function (err) { console.error(err); process.exit(1); });`

func vpn1166JSString(value string) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return string(encoded)
}

func vpn1166ProducerPayload(t *testing.T, status vpn.Status) string {
	t.Helper()
	payload, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal production status: %v", err)
	}
	return string(payload)
}

// runVPN1166ColdLoadScript runs one cold-load case on the full VPN page with the
// real deferred controllers held behind the boot's lazy-load seam.
func runVPN1166ColdLoadScript(t *testing.T, payload, body, wantToken string) {
	t.Helper()
	fixture := NewVPNTestFixtureForPage(t, "vpn")
	if fixture.NodePath == "" {
		t.Fatal("cold-load problem activation tests require Node.js (see CONTRIBUTING.md)")
	}
	liveSessions := fixture.SessionsJS
	liveDiagnostics := fixture.DiagnosticsPageJS
	if !strings.Contains(liveSessions, "vpnLastSessions") || !strings.Contains(liveDiagnostics, "vpnFocusIssueTarget") {
		t.Fatal("fixture did not read the shipped deferred controller sources")
	}
	// The harness has no network, so an inert body is what "not yet delivered"
	// means. The scaffold evaluates the genuine sources through the page boot's
	// vpnLoadModule seam when the case releases the held request.
	fixture.SessionsJS = "/* deferred: sessions controller not yet delivered */"
	fixture.DiagnosticsPageJS = "/* deferred: diagnostics controller not yet delivered */"

	scaffold := vpn1166ColdLoadScaffold
	scaffold = strings.ReplaceAll(scaffold, "{{SESSIONS}}", vpn1166JSString(liveSessions))
	scaffold = strings.ReplaceAll(scaffold, "{{DIAGNOSTICS}}", vpn1166JSString(liveDiagnostics))
	scaffold = strings.ReplaceAll(scaffold, "{{PAYLOAD}}", payload)
	scaffold = strings.ReplaceAll(scaffold, "{{BODY}}", body)
	scaffold = strings.ReplaceAll(scaffold, "{{TOKEN}}", vpn1166JSString(wantToken))

	script := fixture.BuildJSDOMHarness(JSDOMHarnessOptions{
		IncludeFakeClock:     true,
		IncludeRealTelemetry: true,
		PreludeJS:            vpnFixturesJS + vpnBootReadyJS,
		ExtraJS:              scaffold,
	})
	out, err := execNodeScript(fixture.NodePath, script)
	if err != nil {
		t.Fatalf("cold-load activation script failed: %v\nOutput:\n%s", err, out)
	}
	if strings.HasPrefix(string(out), "JSDOM_NOT_AVAILABLE:") {
		t.Fatalf("cold-load problem activation tests require jsdom; install it and set NODE_PATH (see CONTRIBUTING.md):\n%s", out)
	}
	if strings.Contains(string(out), "no tests to run") {
		t.Fatalf("cold-load script ran no assertion:\n%s", out)
	}
	if !strings.HasSuffix("\n"+strings.TrimSpace(string(out)), "\n"+wantToken) {
		t.Fatalf("cold-load script did not report %q\nOutput:\n%s", wantToken, out)
	}
}

func TestVPN1166ColdLoadProblemActivationIsReadinessAware(t *testing.T) {
	p95 := vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{
		P95HealthMS: 220, P95HealthSamples: 40, P95HealthWindowSec: 60,
		StallsRecent: 0, StallsWindowSec: 30,
	}, vpn.DropCategoryBreakdown{})
	vpn1166RequireCondition(t, p95, "High forward write latency", "latency", "DEGRADED")
	p95Payload := vpn1166ProducerPayload(t, p95)

	drops := vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{P95HealthWindowSec: 60}, vpn.DropCategoryBreakdown{
		RatesAvailable:        true,
		ReturnInjectionErrors: 9,
		ReturnTotalDrops:      9,
		TotalDrops:            9,
		ReturnDropRatePps:     14.1,
		TotalDropRatePps:      14.1,
		ReasonRates:           map[string]float64{"return_injection_errors": 14.1},
	})
	vpn1166RequireCondition(t, drops, "Return-path injection failures", "drops", "CRITICAL")
	dropsPayload := vpn1166ProducerPayload(t, drops)

	t.Run("EarlyEnterOnP95RowRevealsTrafficPerformanceOwner", func(t *testing.T) {
		runVPN1166ColdLoadScript(t, p95Payload, `
const panel = d.getElementById('vpn-diagnostics');
const entry = d.getElementById('vpn-advanced-entry');
const owner = sectionOwnerOf('vpn-diag-lat-percentiles');
assert.strictEqual(owner, 'vpn-traffic-performance-title');
assert.strictEqual(w.readsOf('/api/vpn/status'), 1, 'the ordinary status tick ran');
assert.strictEqual(panel.hidden, true, 'the panel starts closed');
const row = rowContaining('High forward write latency');
const action = row.querySelector('button');
assert(action && action.tagName === 'BUTTON' && action.type === 'button' && !action.disabled,
    'the produced condition offers an enabled native button');
assert.strictEqual(action.textContent, w._('vpn_issue_inspect'), 'the button keeps the existing label');
assert(w.isVisible(action), 'the action is painted before the controller arrives');
action.focus();
assert.strictEqual(d.activeElement, action, 'the button has keyboard focus');
await drain();
assert.deepStrictEqual(w.__loadRequests.slice().sort(), ['diagnostics_page', 'sessions'],
    'focus started the normal lazy load of the section controllers');
assert.strictEqual(panel.hidden, true, 'nothing opened while the controller is still loading');
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter);
await drain();
assert.strictEqual(enter.defaultPrevented, true, 'the early Enter is accepted rather than silently dropped');
assert.strictEqual(panel.hidden, true, 'the reveal waits for the controller');
assert.strictEqual(d.activeElement, action, 'the button keeps focus while the activation is pending');
assert.strictEqual(w.__focusCalls, 0, 'no activation ran before the controller arrived');
assert.deepStrictEqual(errors, [], 'the early key raised no console/window error');
w.__deliverDeferredSection();
w.__wrapFocusCounter();
await drain();
assert.strictEqual(w.__focusCalls, 1, 'the early Enter activated the row exactly once on arrival');
assert.strictEqual(panel.hidden, false, 'the matching detail opened');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true', 'the owning disclosure reports expanded');
assert.strictEqual(d.activeElement.id, owner, 'focus landed on the heading that owns the percentile readout');
assert.strictEqual(d.activeElement.getAttribute('tabindex'), '-1', 'the landing heading is programmatically focusable');
assert(w.isVisible(d.activeElement), 'the focused heading is actually visible');
assert(w.isVisible(d.getElementById('vpn-diag-lat-percentiles')), 'the measured readout is revealed');
assert(d.getElementById('vpn-diag-lat-percentiles').textContent.includes('220.0'),
    'the readout holds the measured value');
assert(action.isConnected, 'the problem row remained in place');
await drain();
assert.strictEqual(w.__focusCalls, 1, 'no second activation followed the replay');
`, "VPN1166_COLD_ENTRY_P95_OK")
	})

	t.Run("EarlySpaceOnInjectionRowRevealsRoutingDropsOwner", func(t *testing.T) {
		runVPN1166ColdLoadScript(t, dropsPayload, `
const panel = d.getElementById('vpn-diagnostics');
const entry = d.getElementById('vpn-advanced-entry');
const owner = sectionOwnerOf('vpn-diag-drop-reasons');
assert.strictEqual(owner, 'vpn-routing-drops-title');
const row = rowContaining('Return-path injection failures');
const action = row.querySelector('button');
assert(action && !action.disabled, 'the produced drop condition offers an enabled button');
assert.strictEqual(action.textContent, w._('vpn_issue_inspect'));
action.focus();
assert.strictEqual(d.activeElement, action, 'the button has keyboard focus');
await drain();
assert.deepStrictEqual(w.__loadRequests.slice().sort(), ['diagnostics_page', 'sessions'],
    'focus started the normal lazy load of the section controllers');
assert.strictEqual(panel.hidden, true);
const space = new w.KeyboardEvent('keydown', { key: ' ', bubbles: true, cancelable: true });
action.dispatchEvent(space);
await drain();
assert.strictEqual(space.defaultPrevented, true, 'the early Space is accepted rather than silently dropped');
assert.strictEqual(panel.hidden, true, 'the reveal waits for the controller');
assert.strictEqual(d.activeElement, action, 'the button keeps focus while the activation is pending');
assert.deepStrictEqual(errors, [], 'the early Space raised no console/window error');
w.__deliverDeferredSection();
w.__wrapFocusCounter();
await drain();
assert.strictEqual(w.__focusCalls, 1, 'the early Space activated the row exactly once on arrival');
assert.strictEqual(panel.hidden, false, 'the matching detail opened');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true');
assert.strictEqual(d.activeElement.id, owner, 'focus landed on the heading that owns the drop readout');
assert(w.isVisible(d.activeElement), 'the focused heading is actually visible');
assert(d.getElementById('vpn-diag-drop-reasons').textContent.includes('14.10 pps'),
    'the drop readout holds the measured rate');
await drain();
assert.strictEqual(w.__focusCalls, 1, 'no second activation followed the replay');
`, "VPN1166_COLD_SPACE_DROPS_OK")
	})

	t.Run("EarlyClickControlRevealsOnceOnArrival", func(t *testing.T) {
		runVPN1166ColdLoadScript(t, p95Payload, `
const panel = d.getElementById('vpn-diagnostics');
const entry = d.getElementById('vpn-advanced-entry');
const owner = sectionOwnerOf('vpn-diag-lat-percentiles');
const row = rowContaining('High forward write latency');
const action = row.querySelector('button');
assert(action && !action.disabled, 'the produced condition offers an enabled button');
action.focus();
assert.strictEqual(d.activeElement, action, 'the button has keyboard focus');
await drain();
assert.deepStrictEqual(w.__loadRequests.slice().sort(), ['diagnostics_page', 'sessions'],
    'focus started the normal lazy load of the section controllers');
const click = new w.MouseEvent('click', { bubbles: true, cancelable: true });
action.dispatchEvent(click);
await drain();
assert.strictEqual(click.defaultPrevented, false,
    'an accepted click keeps its default: the activation owner delivers it');
assert.strictEqual(panel.hidden, true, 'the reveal waits for the controller');
assert.strictEqual(d.activeElement, action, 'the button keeps focus while the activation is pending');
assert.deepStrictEqual(errors, [], 'the early click raised no console/window error');
w.__deliverDeferredSection();
w.__wrapFocusCounter();
await drain();
assert.strictEqual(w.__focusCalls, 1, 'the accepted click activated the row exactly once');
assert.strictEqual(panel.hidden, false, 'the matching detail opened');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true');
assert.strictEqual(d.activeElement.id, owner, 'focus landed on the heading that owns the percentile readout');
assert(w.isVisible(d.activeElement), 'the focused heading is actually visible');
await drain();
assert.strictEqual(w.__focusCalls, 1, 'no second activation followed the replay');
`, "VPN1166_COLD_CLICK_P95_OK")
	})

	t.Run("LoadedKeysAndClickActOnceSynchronously", func(t *testing.T) {
		runVPN1166ColdLoadScript(t, p95Payload, `
const panel = d.getElementById('vpn-diagnostics');
const entry = d.getElementById('vpn-advanced-entry');
const owner = sectionOwnerOf('vpn-diag-lat-percentiles');
const row = rowContaining('High forward write latency');
const action = row.querySelector('button');
assert(action && !action.disabled);
// Focus activates the section; releasing the held load makes the controller ready
// before any activation is pressed, which is the ordinary loaded state.
action.focus();
await drain();
assert.deepStrictEqual(w.__loadRequests.slice().sort(), ['diagnostics_page', 'sessions']);
w.__deliverDeferredSection();
w.__wrapFocusCounter();
await drain();
assert.strictEqual(typeof w.vpnFocusIssueTarget, 'function', 'the controller is loaded');
assert.strictEqual(panel.hidden, true, 'the panel is still closed before an activation');
assert.strictEqual(d.activeElement, action, 'the button still holds focus');
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter);
assert.strictEqual(enter.defaultPrevented, true, 'loaded Enter is consumed once');
assert.strictEqual(w.__focusCalls, 1, 'loaded Enter activated the row exactly once');
assert.strictEqual(panel.hidden, false);
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true');
assert.strictEqual(d.activeElement.id, owner);
action.focus();
assert.strictEqual(d.activeElement, action);
const space = new w.KeyboardEvent('keydown', { key: ' ', bubbles: true, cancelable: true });
action.dispatchEvent(space);
assert.strictEqual(space.defaultPrevented, true, 'loaded Space is consumed once');
assert.strictEqual(w.__focusCalls, 2, 'loaded Space activated the row exactly once more');
assert.strictEqual(panel.hidden, false, 'the panel stays open');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true');
assert.strictEqual(d.activeElement.id, owner);
action.focus();
assert.strictEqual(d.activeElement, action);
action.click();
assert.strictEqual(w.__focusCalls, 3, 'a loaded click activated the row exactly once more');
assert.strictEqual(panel.hidden, false, 'the panel stays open');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true');
assert.strictEqual(d.activeElement.id, owner);
`, "VPN1166_COLD_LOADED_OK")
	})

	t.Run("EarlySessionInspectDeliversOnceOnArrival", func(t *testing.T) {
		payload := `{"forwarder_available":true,"health_assessment":{"status":"CRITICAL","conditions":[{"severity":"CRITICAL","category":"routing","message":"Active session has no forwarder route","session_id":"S-1166-COLD"}]}}`
		runVPN1166ColdLoadScript(t, payload, `
const panel = d.getElementById('vpn-diagnostics');
const entry = d.getElementById('vpn-advanced-entry');
const row = rowContaining('Active session has no forwarder route');
const action = row.querySelector('button');
assert.strictEqual(action.textContent, w._('vpn_issue_inspect_session'), 'session label stays Inspect session');
action.focus();
await drain();
assert.deepStrictEqual(w.__loadRequests.slice().sort(), ['diagnostics_page', 'sessions']);
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter);
await drain();
assert.strictEqual(enter.defaultPrevented, true, 'the early key is queued');
assert.strictEqual(panel.hidden, true);
assert.strictEqual(d.activeElement, action, 'focus stays on the button while waiting');
w.__deliverDeferredSection();
w.__wrapFocusCounter();
await drain();
assert.strictEqual(w.__focusCalls, 1, 'the early session Inspect activated exactly once on arrival');
assert.strictEqual(d.activeElement.id, 'vpn-troubleshooting-title', 'focus lands on the connection destination');
assert.strictEqual(d.getElementById('vpn-fwd-headline-summary').textContent,
    w._('vpn_issue_entity_missing_session'), 'the missing-session explanation is preserved');
assert.strictEqual(panel.hidden, true, 'session Inspect never opens Advanced Diagnostics');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'false');
assert.strictEqual(w.__navDestinations.length, 0, 'session Inspect never navigates to the backend inventory');
`, "VPN1166_COLD_SESSION_OK")
	})

	t.Run("EarlyConnectionInspectDeliversOnceOnArrival", func(t *testing.T) {
		payload := `{"forwarder_available":true,"health_assessment":{"status":"CRITICAL","conditions":[{"severity":"CRITICAL","category":"routing","message":"Active connection has no forwarder route","connection_id":"C-1166-COLD"}]}}`
		runVPN1166ColdLoadScript(t, payload, `
const panel = d.getElementById('vpn-diagnostics');
const row = rowContaining('Active connection has no forwarder route');
const action = row.querySelector('button');
assert.strictEqual(action.textContent, w._('vpn_issue_inspect_session'), 'connection keeps Inspect session label');
action.focus();
await drain();
assert.deepStrictEqual(w.__loadRequests.slice().sort(), ['diagnostics_page', 'sessions']);
const space = new w.KeyboardEvent('keydown', { key: ' ', bubbles: true, cancelable: true });
action.dispatchEvent(space);
await drain();
assert.strictEqual(space.defaultPrevented, true, 'the early key is queued');
assert.strictEqual(panel.hidden, true);
assert.strictEqual(d.activeElement, action, 'focus stays on the button while waiting');
w.__deliverDeferredSection();
w.__wrapFocusCounter();
await drain();
assert.strictEqual(w.__focusCalls, 1, 'the early connection Inspect activated exactly once on arrival');
assert.strictEqual(d.activeElement.id, 'vpn-troubleshooting-title', 'connection Inspect keeps its destination');
assert.strictEqual(d.getElementById('vpn-fwd-headline-summary').textContent,
    w._('vpn_issue_entity_missing_session'));
assert.strictEqual(panel.hidden, true, 'connection Inspect never opens Advanced Diagnostics');
assert.strictEqual(w.__navDestinations.length, 0);
`, "VPN1166_COLD_CONNECTION_OK")
	})

	t.Run("EarlyBackendInspectHandsOffOnceOnArrival", func(t *testing.T) {
		payload := `{"forwarder_available":true,"health_assessment":{"status":"CRITICAL","conditions":[{"severity":"CRITICAL","category":"backend","message":"Backend unhealthy","backend_id":43}]}}`
		runVPN1166ColdLoadScript(t, payload, `
const panel = d.getElementById('vpn-diagnostics');
const entry = d.getElementById('vpn-advanced-entry');
const row = rowContaining('Backend unhealthy');
const action = row.querySelector('button');
assert.strictEqual(action.textContent, w._('vpn_issue_inspect'), 'backend keeps the existing label');
action.focus();
await drain();
assert.deepStrictEqual(w.__loadRequests.slice().sort(), ['diagnostics_page', 'sessions']);
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter);
await drain();
assert.strictEqual(enter.defaultPrevented, true, 'the early key is queued');
assert.strictEqual(panel.hidden, true);
assert.strictEqual(d.activeElement, action, 'focus stays on the button while waiting');
w.__deliverDeferredSection();
w.vpnNavigateToBackends = function (targetId) {
    w.__navDestinations.push('#' + targetId);
    if (targetId.startsWith('vpn-inspect-')) w.history.replaceState(null, '', '#vpn-inspect-' + targetId.slice('vpn-inspect-'.length));
};
w.__wrapFocusCounter();
await drain();
assert.strictEqual(w.__focusCalls, 1, 'the early backend Inspect activated exactly once on arrival');
assert.strictEqual(w.__navDestinations.length, 1, 'backend Inspect navigates exactly once');
assert(w.__navDestinations[0].startsWith('#vpn-inspect-'), 'it lands on its identified inventory arrival');
assert.strictEqual(w.vpnConsumeBackendHandoff(), '43', 'the handoff carries tunnel 43, not a server id');
assert.strictEqual(w.vpnConsumeBackendHandoff(), null, 'the one-shot slot is consumed exactly once');
assert.strictEqual(panel.hidden, true, 'backend Inspect never opens Advanced Diagnostics');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'false');
`, "VPN1166_COLD_BACKEND_OK")
	})

	t.Run("LoadedEntityInspectRoutesRemainUnchanged", func(t *testing.T) {
		payload := `{"forwarder_available":true,"health_assessment":{"status":"CRITICAL","conditions":[{"severity":"CRITICAL","category":"routing","message":"Active session has no forwarder route","session_id":"S-1166-COLD"},{"severity":"CRITICAL","category":"routing","message":"Active connection has no forwarder route","connection_id":"C-1166-COLD"},{"severity":"CRITICAL","category":"backend","message":"Backend unhealthy","backend_id":43}]}}`
		runVPN1166ColdLoadScript(t, payload, `
const panel = d.getElementById('vpn-diagnostics');
const entry = d.getElementById('vpn-advanced-entry');
const sessionAction = rowContaining('Active session has no forwarder route').querySelector('button');
const connectionAction = rowContaining('Active connection has no forwarder route').querySelector('button');
const backendAction = rowContaining('Backend unhealthy').querySelector('button');
assert.strictEqual(sessionAction.textContent, w._('vpn_issue_inspect_session'));
assert.strictEqual(connectionAction.textContent, w._('vpn_issue_inspect_session'));
assert.strictEqual(backendAction.textContent, w._('vpn_issue_inspect'));
// Reach the section through focus, then let the real controllers arrive before
// any press: this is the already-loaded entity control.
sessionAction.focus();
await drain();
assert.deepStrictEqual(w.__loadRequests.slice().sort(), ['diagnostics_page', 'sessions']);
w.__deliverDeferredSection();
w.__wrapFocusCounter();
w.vpnNavigateToBackends = function (targetId) {
    w.__navDestinations.push('#' + targetId);
    if (targetId.startsWith('vpn-inspect-')) w.history.replaceState(null, '', '#vpn-inspect-' + targetId.slice('vpn-inspect-'.length));
};
await drain();
assert.strictEqual(typeof w.vpnFocusIssueTarget, 'function', 'the controller is loaded');
assert.strictEqual(panel.hidden, true);
sessionAction.focus();
sessionAction.click();
assert.strictEqual(w.__focusCalls, 1, 'loaded session Inspect activates exactly once');
assert.strictEqual(d.activeElement.id, 'vpn-troubleshooting-title');
assert.strictEqual(d.getElementById('vpn-fwd-headline-summary').textContent,
    w._('vpn_issue_entity_missing_session'));
assert.strictEqual(panel.hidden, true, 'session Inspect never opens Advanced Diagnostics');
connectionAction.focus();
connectionAction.click();
assert.strictEqual(w.__focusCalls, 2, 'loaded connection Inspect activates exactly once');
assert.strictEqual(d.activeElement.id, 'vpn-troubleshooting-title');
assert.strictEqual(panel.hidden, true);
backendAction.focus();
backendAction.click();
assert.strictEqual(w.__focusCalls, 3, 'loaded backend Inspect activates exactly once');
assert.strictEqual(w.__navDestinations.length, 1, 'loaded backend Inspect navigates exactly once');
assert(w.__navDestinations[0].startsWith('#vpn-inspect-'));
assert.strictEqual(w.vpnConsumeBackendHandoff(), '43');
assert.strictEqual(w.vpnConsumeBackendHandoff(), null);
assert.strictEqual(panel.hidden, true);
assert.strictEqual(entry.getAttribute('aria-expanded'), 'false');
`, "VPN1166_COLD_LOADED_ENTITIES_OK")
	})
}

// TestVPN1166UnqueuedEarlyKeyIsNotCancelled is the guard's negative direction: a
// host with no mount/replay path cannot deliver a key pressed before the controller
// loads, so the handler must leave the native activation alone instead of
// swallowing it. The loaded click control afterwards proves the restored
// controller still activates the row.
func TestVPN1166UnqueuedEarlyKeyIsNotCancelled(t *testing.T) {
	fixture := NewVPNTestFixtureForPage(t, "vpn_diagnostics")
	if fixture.NodePath == "" {
		t.Fatal("cold-load problem activation tests require Node.js (see CONTRIBUTING.md)")
	}
	script := fixture.BuildJSDOMHarness(JSDOMHarnessOptions{
		ExtraJS: `(async () => {
const assert = require('assert');
const d = w.document;
const errors = [];
w.addEventListener('error', function (event) {
    errors.push(String((event && event.message) || event));
    event.preventDefault();
});
assert.strictEqual(typeof w.vpnFocusIssueTarget, 'function', 'precondition: controller is loaded');
assert.strictEqual(typeof w.vpnMountSection, 'undefined', 'precondition: this host has no page boot replay path');
const real = w.vpnFocusIssueTarget;
w.vpnFocusIssueTarget = undefined;
w.vpnRenderForwarderHealth({
    forwarder_available: true,
    health_assessment: {
        status: 'CRITICAL',
        conditions: [{ severity: 'CRITICAL', category: 'drops', message: 'Return-path injection failures: 3.0 errors/sec' }]
    }
});
const action = d.querySelector('#vpn-fwd-problem-list li button');
assert(action, 'the problem row rendered its action');
action.focus();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter);
assert.strictEqual(enter.defaultPrevented, false,
    'a key that cannot be delivered or queued must not be cancelled');
assert.deepStrictEqual(errors, [], 'the early key raised no console/window error');
action.click();
assert.deepStrictEqual(errors, [], 'the early click raised no console/window error');
assert.strictEqual(d.getElementById('vpn-diagnostics').hidden, true, 'nothing activated while missing');
w.vpnFocusIssueTarget = real;
action.focus();
action.click();
assert.strictEqual(d.getElementById('vpn-diagnostics').hidden, false, 'the restored controller still activates');
assert.strictEqual(d.activeElement.id, 'vpn-routing-drops-title', 'and lands on the matching owner');
assert.deepStrictEqual(errors, [], 'no console/window error was reported');
console.log('VPN1166_COLD_UNQUEUED_KEY_OK');
})().catch(function (err) { console.error(err); process.exit(1); });`,
	})
	out, err := execNodeScript(fixture.NodePath, script)
	if err != nil {
		t.Fatalf("unqueued key script failed: %v\nOutput:\n%s", err, out)
	}
	if strings.HasPrefix(string(out), "JSDOM_NOT_AVAILABLE:") {
		t.Fatalf("cold-load problem activation tests require jsdom; install it and set NODE_PATH (see CONTRIBUTING.md):\n%s", out)
	}
	if !strings.HasSuffix("\n"+strings.TrimSpace(string(out)), "\nVPN1166_COLD_UNQUEUED_KEY_OK") {
		t.Fatalf("unqueued key script did not report its token\nOutput:\n%s", out)
	}
}
