package web

// Fleet-heading landing waits for committed matching status and module readiness.
//
// A deferred fleet Show details press is held by the Active problems owner until
// BOTH the page boot's declared Backends controllers are ready AND the latest
// health status is a committed matching painted sample. These cases pin that joint
// condition against the real Go evaluator payload, the shipped template and
// controllers, controllable status/config/module barriers and actual DOM focus and
// scroll counts.

import (
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

const vpn1166FleetAuthPrelude = vpnFixturesJS + vpnBootReadyJS + vpnRoundThreeJS + `
w.vpnTestStatusPayload = {{MATCHING}};
`

const vpn1166FleetAuthScript = `(async () => {
const assert = require('assert'), d = w.document, live = {{LIVE}};
async function drain() { for (let i = 0; i < 120; i++) await Promise.resolve(); }
function fleetButton() {
    const li = Array.from(d.querySelectorAll('#vpn-fwd-problem-list li')).find(row => row.textContent.includes('No healthy backends available'));
    return li ? li.querySelector('button') : undefined;
}
const heading = d.getElementById('backends');
let headingFocuses = 0;
d.addEventListener('focusin', e => { if (e.target === heading) headingFocuses++; });
const scrollsOfBackends = () => w.vpnTestMoves.filter(m => m === 'scroll:backends').length;
function counts() {
    const active = d.activeElement;
    return { focus: headingFocuses, scroll: scrollsOfBackends(), active: active ? (active.id || active.tagName) : '' };
}
function assertNoMove(message) {
    const c = counts();
    assert.strictEqual(c.focus, 0, message + ': no heading focus (c=' + JSON.stringify(c) + ')');
    assert.strictEqual(c.scroll, 0, message + ': no Backends scroll (c=' + JSON.stringify(c) + ')');
    assert.notStrictEqual(c.active, 'backends', message + ': focus stays off the heading (c=' + JSON.stringify(c) + ')');
}
function assertLandedOnce(message) {
    const c = counts();
    assert.strictEqual(c.focus, 1, message + ': exactly one heading focus (c=' + JSON.stringify(c) + ')');
    assert.strictEqual(c.scroll, 1, message + ': exactly one Backends scroll (c=' + JSON.stringify(c) + ')');
    assert.strictEqual(c.active, 'backends', message + ': focus is the Backends heading (c=' + JSON.stringify(c) + ')');
    assert.strictEqual(w.location.hash, '#backends', message + ': the completed outcome published the canonical bookmark');
}
const matching = {{MATCHING}};
const clear = {{CLEAR}};
await w.bootReady();
const fleet = fleetButton();
assert(fleet && w.isVisible(fleet), 'the Go-produced fleet condition renders its native action');
assert.strictEqual(w.readsOf('/api/vpn/backends'), 0, 'PRE-CONDITION: the inventory has not been requested');
let releaseModule = null;
w.vpnLoadModuleImpl = function (module) {
    assert.strictEqual(module.name, 'backends_page', 'the only held module is the deferred inventory controller');
    return new Promise(resolve => { releaseModule = function () { addScript(live); resolve(true); }; });
};
const pressTime = w.Date.now();
fleet.focus();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
fleet.dispatchEvent(enter);
await drain();
assert(enter.defaultPrevented, 'the real fleet action accepted Enter');
assert.strictEqual(typeof releaseModule, 'function', 'the accepted press requested the deferred inventory controller');
assert.strictEqual(w.location.hash, '', 'the accepted press publishes no destination before it can land');
assert.strictEqual(w.sessionStorage.getItem('vpn.backend-inspect.tunnel'), null, 'the fleet condition carries no entity handoff');
assertNoMove('the held press performs no focus or scroll before the controller arrives');
{{BODY}}
console.log({{TOKEN}});
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });`

// TestVPN1166FleetLandingAuthority pins the deferred fleet heading's joint
// authority: module readiness plus committed matching status plus the current
// unexpired press, with cancellation and ordinary navigation controls.
func TestVPN1166FleetLandingAuthority(t *testing.T) {
	latency := vpn.ForwardLatencyDiagnostics{P95HealthMS: 220, P95HealthSamples: 40, P95HealthWindowSec: 60, StallsWindowSec: 30}
	matchingStatus := vpn1166R10FailedFleetStatus(t, latency)
	clearStatus := vpn1166ProducerStatus(latency, vpn.DropCategoryBreakdown{})
	vpn1166RequireCondition(t, matchingStatus, "No healthy backends available", "backend", "CRITICAL")
	vpn1166RequireCondition(t, clearStatus, "High forward write latency", "latency", "DEGRADED")
	for _, c := range clearStatus.HealthAssessment.Conditions {
		if strings.Contains(c.Message, "No healthy backends available") {
			t.Fatal("the omission control still carries the fleet condition")
		}
	}
	matchingPayload := vpn1166ProducerPayload(t, matchingStatus)
	clearPayload := vpn1166ProducerPayload(t, clearStatus)

	cases := []struct {
		name  string
		token string
		body  string
	}{
		{
			name:  "RefusedStatusHoldsUntilMatchingCommit",
			token: "VPN1166_FLEET_REFUSED_OK",
			body: `
const realGet = w.API.get;
let refuse = true;
w.API.get = function (ep) {
    if (ep === '/api/vpn/status' && refuse) return Promise.reject(new Error('status refused'));
    return realGet.call(w.API, ep);
};
await w.vpnTickOnce(); await drain();
assert.strictEqual(d.getElementById('vpn-fwd-problems-empty').textContent, w._('vpn_problems_unavailable'), 'the refused status paints the unavailable line');
assertNoMove('a refused status authorises no landing while the controller is held');
releaseModule(); await drain();
assertNoMove('releasing the controller during refused status still moves nothing');
refuse = false;
w.vpnTestStatusPayload = matching;
await w.vpnTickOnce(); await drain();
assertLandedOnce('the later matching committed paint lands the held press without a second press');
await w.vpnTickOnce(); await drain();
assertLandedOnce('a later matching tick does not replay the landing');
`,
		},
		{
			name:  "HTTPUnavailableHoldsUntilMatchingCommit",
			token: "VPN1166_FLEET_UNAVAILABLE_OK",
			body: `
const realGet = w.API.get;
let unavailable = true;
w.API.get = function (ep) {
    if (ep === '/api/vpn/status' && unavailable) return Promise.resolve({ forwarder_available: false });
    return realGet.call(w.API, ep);
};
await w.vpnTickOnce(); await drain();
assert.strictEqual(d.getElementById('vpn-fwd-problems-empty').textContent, w._('vpn_problems_unavailable'), 'the HTTP-success unavailable sample paints the unavailable line');
assertNoMove('an unavailable status authorises no landing while the controller is held');
releaseModule(); await drain();
assertNoMove('releasing the controller during HTTP-success unavailable status moves nothing');
unavailable = false;
w.vpnTestStatusPayload = matching;
await w.vpnTickOnce(); await drain();
assertLandedOnce('the later matching committed paint lands the held press without a second press');
await w.vpnTickOnce(); await drain();
assertLandedOnce('a later matching tick does not replay the landing');
`,
		},
		{
			name:  "MatchingSampleAwaitingPaintHoldsUntilCommit",
			token: "VPN1166_FLEET_AWAITING_PAINT_OK",
			body: `
const realGet = w.API.get;
let configHeld = true, configSeen = false, releaseConfig = null;
const configGate = new Promise(resolve => { releaseConfig = resolve; });
w.API.get = function (ep) {
    if (ep === '/api/vpn/status') return Promise.resolve(matching);
    if (ep === '/api/vpn/config' && configHeld) { configSeen = true; return configGate; }
    return realGet.call(w.API, ep);
};
const ticking = w.vpnTickOnce();
await drain();
assert(configSeen, 'the matching status outcome was observed while the independent config request still holds the paint');
assert(fleetButton() === fleet && fleet.isConnected, 'the held paint leaves the current problem control in place');
assertNoMove('a matching staged sample whose paint is held authorises no landing while the controller is held');
releaseModule(); await drain();
assertNoMove('releasing the controller while the matching paint is still held moves nothing');
configHeld = false;
releaseConfig({});
await ticking; await drain();
assertLandedOnce('the committed matching paint lands the held press exactly once');
await drain();
assertLandedOnce('no later replay follows the landing');
`,
		},
		{
			name:  "CommittedFleetLandsOnce",
			token: "VPN1166_FLEET_COMMITTED_OK",
			body: `
releaseModule(); await drain();
assertLandedOnce('the current committed fleet press lands once when the controller is ready');
assert(w.backendRow('43') && w.backendRow('43').isConnected, 'the released controller painted the ordinary inventory');
await w.vpnTickOnce(); await drain();
assertLandedOnce('a later tick does not land the same press again');
`,
		},
		{
			name:  "UnknownThenLaterMatchingCommitLandsExactlyOnce",
			token: "VPN1166_FLEET_UNKNOWN_OK",
			body: `
const realGet = w.API.get;
let refuse = true;
w.API.get = function (ep) {
    if (ep === '/api/vpn/status' && refuse) return Promise.reject(new Error('status refused'));
    return realGet.call(w.API, ep);
};
await w.vpnTickOnce(); await drain();
await w.vpnTickOnce(); await drain();
assertNoMove('repeated unknown status ticks hold the press without moving');
releaseModule(); await drain();
assertNoMove('the controller release during unknown status moves nothing');
await w.vpnTickOnce(); await drain();
assertNoMove('further unknown status still moves nothing');
refuse = false;
w.vpnTestStatusPayload = matching;
await w.vpnTickOnce(); await drain();
assertLandedOnce('the first matching committed paint lands it exactly once');
await w.vpnTickOnce(); await drain();
assertLandedOnce('and repeats do not replay');
`,
		},
		{
			name:  "OmissionCancelsWithoutRevival",
			token: "VPN1166_FLEET_OMISSION_OK",
			body: `
w.vpnTestStatusPayload = clear;
await w.vpnTickOnce(); await drain();
assert.strictEqual(fleetButton(), undefined, 'the usable sample without the fleet condition removes its control');
releaseModule(); await drain();
assertNoMove('the controller release after a proven omission moves nothing');
w.vpnTestStatusPayload = matching;
await w.vpnTickOnce(); await drain();
assert(fleetButton() && fleetButton().isConnected, 'the condition reappears as a fresh control');
assertNoMove('reappearance does not revive the revoked press');
const fresh = fleetButton();
fresh.focus();
const again = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
fresh.dispatchEvent(again);
await drain();
assert(again.defaultPrevented, 'a fresh press on the reappeared condition is accepted');
assertLandedOnce('the fresh press lands once on the ready heading');
`,
		},
		{
			name:  "ExpiryCancelsHeldLanding",
			token: "VPN1166_FLEET_EXPIRY_OK",
			body: `
w.Date.now = function () { return pressTime + 61000; };
w.vpnTestStatusPayload = matching;
await w.vpnTickOnce(); await drain();
assertNoMove('the matching paint after the press lifetime expires cancels the press');
releaseModule(); await drain();
assertNoMove('releasing the controller after expiry moves nothing');
`,
		},
		{
			name:  "PageLeaveCancelsHeldLanding",
			token: "VPN1166_FLEET_PAGELEAVE_OK",
			body: `
w.dispatchEvent(new w.Event('pagehide'));
releaseModule(); await drain();
assertNoMove('pagehide cancels the held press before the controller arrives');
w.vpnTestStatusPayload = matching;
await w.vpnTickOnce(); await drain();
assertNoMove('a matching committed paint after pagehide does not revive the cancelled press');
`,
		},
		{
			name:  "OrdinaryRailInSameWindowLandsOnce",
			token: "VPN1166_FLEET_RAIL_OK",
			body: `
const realGet = w.API.get;
let refuse = true;
w.API.get = function (ep) {
    if (ep === '/api/vpn/status' && refuse) return Promise.reject(new Error('status refused'));
    return realGet.call(w.API, ep);
};
await w.vpnTickOnce(); await drain();
assertNoMove('a refused status holds the fleet press without moving');
const rail = d.querySelector('#vpnSubnav a[href="#backends"]');
assert(rail, 'the template carries the ordinary Backends rail link');
rail.focus();
rail.click();
await drain();
assert.strictEqual(typeof releaseModule, 'function', 'the rail navigation requested the held controller');
releaseModule(); await drain();
assertLandedOnce('the independent rail lands once under refused status');
refuse = false;
w.vpnTestStatusPayload = matching;
await w.vpnTickOnce(); await drain();
assertLandedOnce('the cancelled fleet press does not replay after the rail landing');
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fixture := NewVPNTestFixtureForPage(t, "vpn")
			if fixture.NodePath == "" {
				t.Fatal("fleet status authority tests require Node.js (see CONTRIBUTING.md)")
			}
			live := fixture.BackendsPageJS
			if !strings.Contains(live, "vpnApplyBackendsLanding") || !strings.Contains(live, "vpnMarkModule") {
				t.Fatal("fixture did not read the shipped inventory controller")
			}
			fixture.BackendsPageJS = "/* hold the declared inventory controller until released */"

			prelude := strings.ReplaceAll(vpn1166FleetAuthPrelude, "{{MATCHING}}", matchingPayload)
			script := vpn1166FleetAuthScript
			script = strings.ReplaceAll(script, "{{LIVE}}", vpn1166JSString(live))
			script = strings.ReplaceAll(script, "{{MATCHING}}", matchingPayload)
			script = strings.ReplaceAll(script, "{{CLEAR}}", clearPayload)
			script = strings.ReplaceAll(script, "{{BODY}}", tc.body)
			script = strings.ReplaceAll(script, "{{TOKEN}}", vpn1166JSString(tc.token))

			src := fixture.BuildJSDOMHarness(JSDOMHarnessOptions{
				IncludeFakeClock:     true,
				IncludeRealTelemetry: true,
				IncludeNexusTable:    true,
				PreludeJS:            prelude,
				ExtraJS:              script,
			})
			out, err := execNodeScript(fixture.NodePath, src)
			if err != nil {
				t.Fatalf("fleet status script failed: %v\nOutput:\n%s", err, out)
			}
			if strings.HasPrefix(strings.TrimSpace(string(out)), "JSDOM_NOT_AVAILABLE:") {
				t.Fatalf("fleet status authority tests require jsdom; install it and set NODE_PATH (see CONTRIBUTING.md):\n%s", out)
			}
			if strings.Contains(string(out), "no tests to run") {
				t.Fatalf("fleet status script ran no assertion:\n%s", out)
			}
			if !strings.Contains(string(out), tc.token) {
				t.Fatalf("fleet status script did not report %q\nOutput:\n%s", tc.token, out)
			}
		})
	}
}
