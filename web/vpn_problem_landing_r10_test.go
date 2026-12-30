package web

// Deferred fleet-heading landing and refused-session-read authority.
//
// Two accepted-press schedules are pinned against the real evaluator status, the
// shipped page boot, the real Active problems owner and the real DOM outcome:
//
//   - a fleet condition with no entity id dispatches the canonical #backends
//     heading while the deferred inventory controller is still loading. That
//     landing stays under the accepted press's authority until it actually acts:
//     a newer accepted press (p95 Show details) or an authoritative status
//     without the fleet condition revokes it, so the late controller completion
//     neither scrolls nor takes focus;
//   - a terminal missing-session statement needs the CURRENT successful painted
//     sessions read. An earlier successful empty paint is only a display cache:
//     a refused refresh must not spend the Inspect press on the missing
//     fallback, and the later successful read that contains the session reveals
//     and focuses its live action cell with the drill-down open.

import (
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

const vpn1166R10Drain = `
async function drain() { for (let i = 0; i < 90; i++) await Promise.resolve(); }
`

// vpn1166R10FailedFleetStatus drives the real evaluator with an eligible but
// unhealthy fleet, so the Go producer emits the ID-less fleet condition.
func vpn1166R10FailedFleetStatus(t *testing.T, latency vpn.ForwardLatencyDiagnostics) vpn.Status {
	t.Helper()
	failed := vpn1166ProducerStatus(latency, vpn.DropCategoryBreakdown{})
	failed.Backends = vpn.BackendsDiagnostics{HealthyCount: 0, TotalCount: 2, EnabledCount: 2, EligibilityKnown: true}
	failed.HealthAssessment = vpn.EvaluateForwarderHealth(true, true, failed.QueuePressure, failed.ForwardLatency, failed.DropCategories,
		failed.VirtualTUN, nil, failed.RoutingConsistency, failed.HandshakeFreshness, failed.Backends)
	return failed
}

// vpn1166R10SessionStatus drives the real producer for one connected session,
// whose actionable issue is the active-session-without-route condition.
func vpn1166R10SessionStatus(t *testing.T, sessionID string) vpn.Status {
	t.Helper()
	status := vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{}, vpn.DropCategoryBreakdown{})
	problems := vpn.SynthesizeActionableProblems(nil, []vpn.Session{{ID: sessionID, Status: "connected", ConnectionName: "Office"}})
	if len(problems) != 1 || problems[0].SessionID != sessionID || problems[0].MessageKey != "vpn_problem_session_without_route" {
		t.Fatalf("expected the producer's session-without-route issue, got %+v", problems)
	}
	status.HealthAssessment = vpn.EvaluateForwarderHealth(true, true, status.QueuePressure, status.ForwardLatency, status.DropCategories,
		status.VirtualTUN, nil, status.RoutingConsistency, status.HandshakeFreshness, status.Backends, problems...)
	return status
}

// TestVPN1166R10DeferredFleetLandingKeepsPressAuthority holds the real inventory
// controller behind the page boot's deferred-module seam and presses the
// Go-produced fleet condition before it arrives.
func TestVPN1166R10DeferredFleetLandingKeepsPressAuthority(t *testing.T) {
	latency := vpn.ForwardLatencyDiagnostics{P95HealthMS: 220, P95HealthSamples: 40, P95HealthWindowSec: 60, StallsWindowSec: 30}
	failed := vpn1166R10FailedFleetStatus(t, latency)
	recovered := vpn1166ProducerStatus(latency, vpn.DropCategoryBreakdown{})
	vpn1166RequireCondition(t, failed, "No healthy backends available", "backend", "CRITICAL")
	vpn1166RequireCondition(t, failed, "High forward write latency", "latency", "DEGRADED")
	vpn1166RequireCondition(t, recovered, "High forward write latency", "latency", "DEGRADED")

	during := map[string]string{
		"CurrentFleetStillLands": ``,
		"NewerP95PressOwnsFocus": `
const p95 = button('High forward write latency');
assert(p95 && w.isVisible(p95), 'the active p95 condition is independently actionable');
p95.focus();
p95.click();
await drain();
assert.strictEqual(d.activeElement.id, 'vpn-traffic-performance-title', 'the newer accepted p95 press landed on its own detail');
`,
		"AuthoritativeClearanceRevokesLanding": `
w.vpnTestStatusPayload = ` + vpn1166ProducerPayload(t, recovered) + `;
await w.vpnTickOnce();
await drain();
assert.strictEqual(button('No healthy backends available'), undefined, 'the authoritative recovery removed the fleet condition');
`,
	}
	after := map[string]string{
		"CurrentFleetStillLands": `
assert.strictEqual(d.activeElement.id, 'backends', 'a still-current fleet press lands on the Backends heading once the controller is ready');
assert(w.isVisible(d.activeElement), 'the landed heading is painted');
assert.strictEqual(w.location.hash, '#backends', 'the completed landing published the canonical bookmark once');
assert.strictEqual(w.vpnTestMoves.length, moves + 1, 'the landing scrolled once: ' + JSON.stringify(w.vpnTestMoves));
assert.strictEqual(w.vpnTestMoves[moves], 'scroll:backends', 'the landing scrolled the Backends heading into view');
// Same-measure / same-press control: the condition still offers its action and a
// second accepted press on it lands again.
const repeat = button('No healthy backends available');
assert(repeat && repeat.isConnected && w.isVisible(repeat), 'the fleet condition remains actionable after the landing');
repeat.focus();
const again = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
repeat.dispatchEvent(again);
await drain();
assert(again.defaultPrevented, 'the repeat press on the same condition is accepted');
assert.strictEqual(d.activeElement.id, 'backends', 'the repeat press lands on the same Backends heading');
assert.strictEqual(w.vpnTestMoves.length, moves + 2, 'the repeat press scrolled the heading again: ' + JSON.stringify(w.vpnTestMoves));
`,
		"NewerP95PressOwnsFocus": `
assert.strictEqual(d.activeElement.id, 'vpn-traffic-performance-title', 'the newer accepted press keeps focus when the old fleet continuation resumes');
assert.strictEqual(w.vpnTestMoves.length, moves, 'the revoked fleet landing does not scroll: ' + JSON.stringify(w.vpnTestMoves.slice(moves)));
assert.strictEqual(w.location.hash, '', 'the revoked fleet landing publishes no destination');
`,
		"AuthoritativeClearanceRevokesLanding": `
assert.strictEqual(d.activeElement, before, 'the cleared fleet press does not land once the controller arrives');
assert.strictEqual(w.vpnTestMoves.length, moves, 'nor scroll: ' + JSON.stringify(w.vpnTestMoves.slice(moves)));
assert.strictEqual(w.location.hash, '', 'the cleared fleet press publishes no destination');
`,
	}

	for _, mode := range []string{"CurrentFleetStillLands", "NewerP95PressOwnsFocus", "AuthoritativeClearanceRevokesLanding"} {
		t.Run(mode, func(t *testing.T) {
			fixture := NewVPNTestFixtureForPage(t, "vpn")
			if fixture.NodePath == "" {
				t.Fatal("deferred fleet landing tests require Node.js (see CONTRIBUTING.md)")
			}
			live := fixture.BackendsPageJS
			if !strings.Contains(live, "vpnApplyBackendsLanding") || !strings.Contains(live, "vpnMarkModule") {
				t.Fatal("fixture did not read the shipped inventory controller")
			}
			fixture.BackendsPageJS = "/* hold the declared inventory controller until released */"
			extra := `(async () => {
const assert = require('assert'), d = w.document, live = ` + vpn1166JSString(live) + `;
` + vpn1166R10Drain + `
function button(text) {
    const li = Array.from(d.querySelectorAll('#vpn-fwd-problem-list li')).find(row => row.textContent.includes(text));
    return li ? li.querySelector('button') : undefined;
}
await w.bootReady();
const fleet = button('No healthy backends available');
assert(fleet && w.isVisible(fleet), 'the Go-produced fleet condition renders its native action');
assert.strictEqual(w.readsOf('/api/vpn/backends'), 0, 'PRE-CONDITION: the inventory has not been requested');
let release = null;
w.vpnLoadModuleImpl = module => {
    assert.strictEqual(module.name, 'backends_page', 'the only held module is the inventory controller');
    return new Promise(resolve => { release = () => { addScript(live); resolve(true); }; });
};
fleet.focus();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
fleet.dispatchEvent(enter);
await drain();
assert(enter.defaultPrevented, 'the real fleet action accepted Enter');
assert.strictEqual(typeof release, 'function', 'the Enter requested the deferred inventory controller');
assert.strictEqual(w.location.hash, '', 'the accepted fleet press publishes no destination before landing');
assert.strictEqual(w.sessionStorage.getItem('vpn.backend-inspect.tunnel'), null, 'the fleet condition carries no entity handoff');
assert.strictEqual(w.readsOf('/api/vpn/backends'), 0, 'the held controller has not read the inventory');
` + during[mode] + `
const before = d.activeElement, moves = w.vpnTestMoves.length;
release();
await drain();
assert(w.backendRow('43')?.isConnected, 'the released controller painted the ordinary inventory');
` + after[mode] + `
console.log('VPN1166_R10_FLEET_OK');
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });`
			script := fixture.BuildJSDOMHarness(JSDOMHarnessOptions{
				IncludeFakeClock:     true,
				IncludeRealTelemetry: true,
				IncludeNexusTable:    true,
				PreludeJS: vpnFixturesJS + vpnBootReadyJS + vpnRoundThreeJS + `
w.vpnTestStatusPayload = ` + vpn1166ProducerPayload(t, failed) + `;
`,
				ExtraJS: extra,
			})
			out := fixture.RunJSDOM(script)
			if !strings.Contains(out, "VPN1166_R10_FLEET_OK") {
				t.Fatalf("fleet landing script did not report its token\nOutput:\n%s", out)
			}
		})
	}
}

// vpn1166R10SessionsPrelude installs the three controllable sessions answers:
// an empty successful list, a refused read, and the fixture's real list.
func vpn1166R10SessionsPrelude(t *testing.T, clear vpn.Status) string {
	t.Helper()
	return vpnFixturesJS + vpnBootReadyJS + vpnRoundThreeJS + `
w.vpnTestStatusPayload = ` + vpn1166ProducerPayload(t, clear) + `;
w.sessionMode = 0;
const vpn1166SessionGet = w.API.get;
w.API.get = function (endpoint) {
    if (endpoint !== '/api/vpn/sessions') return vpn1166SessionGet(endpoint);
    if (w.sessionMode === 0) return Promise.resolve({ sessions: [] });
    if (w.sessionMode === 1) return Promise.reject(new Error('sessions read refused'));
    return vpn1166SessionGet(endpoint);
};
`
}

// TestVPN1166R10RefusedSessionsReadKeepsPressAuthority pins the terminal
// missing-session rule against a warm empty cache and a refused current read.
func TestVPN1166R10RefusedSessionsReadKeepsPressAuthority(t *testing.T) {
	clear := vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{}, vpn.DropCategoryBreakdown{})
	sessionStatus := vpn1166R10SessionStatus(t, "S-1")
	prelude := vpn1166R10SessionsPrelude(t, clear)

	t.Run("WarmEmptyRefusedThenSuccessLandsOnLiveCell", func(t *testing.T) {
		runVPNBootScript(t, JSDOMHarnessOptions{
			IncludeFakeClock: true, IncludeRealTelemetry: true, IncludeNexusTable: true, PreludeJS: prelude,
		}, `(async () => {
const assert = require('assert'), d = w.document;
`+vpn1166R10Drain+`
await w.bootReady();
w.__vpnIntersect(w.diagnosticsSurface());
await drain();
assert.strictEqual(w.vpnSessionsReadState, 'ok', 'PRE-CONDITION: the first sessions read succeeded');
assert.strictEqual(w.vpnFindSessionRow('S-1'), null, 'PRE-CONDITION: that successful read is genuinely empty');
w.sessionMode = 1;
await w.vpnLoadSessions();
w.vpnRenderSessionsFromCache();
await drain();
assert.strictEqual(w.vpnSessionsReadState, 'failed', 'the current sessions read is explicitly refused');
w.vpnTestStatusPayload = `+vpn1166ProducerPayload(t, sessionStatus)+`;
await w.vpnTickOnce();
await drain();
const button = d.querySelector('#vpn-fwd-problem-list button');
assert(button && w.isVisible(button), 'the producer session issue offers its Inspect action');
button.focus();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
button.dispatchEvent(enter);
await drain();
assert(enter.defaultPrevented, 'the real action accepted the key');
const interim = { focus: d.activeElement.id, summary: d.getElementById('vpn-fwd-headline-summary').textContent };
assert.notStrictEqual(interim.focus, 'vpn-troubleshooting-title',
    'a refused current read must not spend the press on the missing-session heading: ' + JSON.stringify(interim));
assert(!interim.summary.includes(w._('vpn_issue_entity_missing_session')),
    'a refused current read makes no missing-session statement: ' + JSON.stringify(interim));
w.sessionMode = 2;
await w.vpnLoadSessions();
w.vpnRenderSessionsFromCache();
await drain();
const row = w.vpnFindSessionRow('S-1');
assert(row && row.isConnected && w.isVisible(row), 'the later successful read painted the live session');
assert(row.classList.contains('row-expanded'), 'the held press opened the session drill-down');
const cell = row.querySelector('[data-action="vpn-toggle-session"]');
assert(cell && cell.getAttribute('data-session-id') === 'S-1', 'the action cell names the recovered session');
assert.strictEqual(d.activeElement, cell, 'the held press landed on the live session action cell');
assert(!d.getElementById('vpn-fwd-headline-summary').textContent.includes(w._('vpn_issue_entity_missing_session')),
    'the recovery makes no missing-session statement');
const repeat = d.querySelector('#vpn-fwd-problem-list button');
repeat.focus();
repeat.click();
await drain();
const after = w.vpnFindSessionRow('S-1');
assert(after && after.classList.contains('row-expanded'), 'a repeat press on the same issue keeps the drill-down open');
assert.strictEqual(d.activeElement, after.querySelector('[data-action="vpn-toggle-session"]'), 'and lands on the same live cell');
console.log('VPN1166_R10_SESSIONS_HOLD_OK');
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });`, "VPN1166_R10_SESSIONS_HOLD_OK")
	})

	t.Run("GenuineAbsenceAfterSuccessfulEmptyReadStillReportsMissing", func(t *testing.T) {
		runVPNBootScript(t, JSDOMHarnessOptions{
			IncludeFakeClock: true, IncludeRealTelemetry: true, IncludeNexusTable: true, PreludeJS: prelude,
		}, `(async () => {
const assert = require('assert'), d = w.document;
`+vpn1166R10Drain+`
await w.bootReady();
w.__vpnIntersect(w.diagnosticsSurface());
await drain();
assert.strictEqual(w.vpnSessionsReadState, 'ok', 'PRE-CONDITION: the successful empty read is current and painted');
assert.strictEqual(w.vpnFindSessionRow('S-1'), null, 'PRE-CONDITION: the current list really does not contain the session');
w.vpnTestStatusPayload = `+vpn1166ProducerPayload(t, sessionStatus)+`;
await w.vpnTickOnce();
await drain();
const button = d.querySelector('#vpn-fwd-problem-list button');
assert(button && w.isVisible(button), 'the producer session issue offers its Inspect action');
button.focus();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
button.dispatchEvent(enter);
await drain();
assert(enter.defaultPrevented, 'the real action accepted the key');
assert.strictEqual(w.vpnFindSessionRow('S-1'), null, 'the session is absent from the current successful read');
assert.strictEqual(d.activeElement.id, 'vpn-troubleshooting-title', 'a genuinely absent session still lands on the connection destination');
assert.strictEqual(d.getElementById('vpn-fwd-headline-summary').textContent, w._('vpn_issue_entity_missing_session'),
    'the missing-session explanation is preserved');
console.log('VPN1166_R10_SESSIONS_ABSENT_OK');
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });`, "VPN1166_R10_SESSIONS_ABSENT_OK")
	})

	t.Run("SamePressWhenPaintedCurrentLandsAgain", func(t *testing.T) {
		runVPNBootScript(t, JSDOMHarnessOptions{
			IncludeFakeClock: true, IncludeRealTelemetry: true, IncludeNexusTable: true, PreludeJS: prelude,
		}, `(async () => {
const assert = require('assert'), d = w.document;
`+vpn1166R10Drain+`
await w.bootReady();
w.__vpnIntersect(w.diagnosticsSurface());
await drain();
w.sessionMode = 2;
await w.vpnLoadSessions();
w.vpnRenderSessionsFromCache();
await drain();
assert.strictEqual(w.vpnSessionsReadState, 'ok', 'PRE-CONDITION: a current successful read contains the session');
assert(w.vpnFindSessionRow('S-1'), 'PRE-CONDITION: the session row is painted');
w.vpnTestStatusPayload = `+vpn1166ProducerPayload(t, sessionStatus)+`;
await w.vpnTickOnce();
await drain();
let cellFocus = 0;
d.addEventListener('focusin', e => {
    if (e.target.getAttribute && e.target.getAttribute('data-action') === 'vpn-toggle-session') cellFocus++;
});
const button = d.querySelector('#vpn-fwd-problem-list button');
assert(button && w.isVisible(button), 'the producer session issue offers its Inspect action');
button.focus();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
button.dispatchEvent(enter);
await drain();
assert(enter.defaultPrevented, 'the first press is accepted');
const row = w.vpnFindSessionRow('S-1');
assert(row && row.classList.contains('row-expanded'), 'the first press opens the session drill-down');
assert.strictEqual(d.activeElement, row.querySelector('[data-action="vpn-toggle-session"]'), 'the first press lands on the live cell');
assert.strictEqual(cellFocus, 1, 'one real focus event on the session cell');
const again = d.querySelector('#vpn-fwd-problem-list button');
again.focus();
again.click();
await drain();
const after = w.vpnFindSessionRow('S-1');
assert(after && after.classList.contains('row-expanded'), 'the repeat press keeps the drill-down open');
assert.strictEqual(d.activeElement, after.querySelector('[data-action="vpn-toggle-session"]'), 'the repeat press lands on the same live cell');
assert.strictEqual(cellFocus, 2, 'the repeat press delivered once more');
console.log('VPN1166_R10_SESSIONS_SAMEPRESS_OK');
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });`, "VPN1166_R10_SESSIONS_SAMEPRESS_OK")
	})
}
