package web

// Backend inventory boundary round: the entity outcome belongs to the inventory
// read that can answer it, and to no other caller.
//
// The activation owner transfers a backend problem to the inventory once, by exact
// tunnel id, through the existing opaque one-shot Inspect arrival. From that point
// this document's own navigation may not take the request, replay it or announce
// absence, and a successful inventory may only act while the request it answers is
// still the live one for the live arrival - so a later landing, a later accepted
// press, a removed problem or an expired press all end it for good.

import (
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
)

// vpn1166R9BoundaryStatus builds a real status carrying one tunnel-only backend
// route problem, optionally with the recent-window p95 condition alongside it.
func vpn1166R9BoundaryStatus(t *testing.T, latency vpn.ForwardLatencyDiagnostics) vpn.Status {
	t.Helper()
	status := vpn1166ProducerStatus(latency, vpn.DropCategoryBreakdown{})
	problems := vpn.SynthesizeActionableProblems([]forwarder.RouteInfo{{
		AssignedIP: "192.0.2.43", BackendTunnelID: 43,
		Stats: forwarder.RouteQueueStats{QueueFullDropsRecent: 8},
	}}, nil)
	if len(problems) != 1 || problems[0].BackendID != 43 || problems[0].SessionID != "" ||
		problems[0].ConnectionID != "" || problems[0].MessageKey != "vpn_problem_route_queue_drops" {
		t.Fatalf("expected the producer's tunnel-only route issue, got %+v", problems)
	}
	status.HealthAssessment = vpn.EvaluateForwarderHealth(true, true, status.QueuePressure,
		status.ForwardLatency, status.DropCategories, status.VirtualTUN, nil,
		status.RoutingConsistency, status.HandshakeFreshness, status.Backends, problems...)
	return status
}

// vpn1166R9InventoryPrelude holds every inventory read behind the case's gates and
// serves the given status payload on the shared tick. The boundary is installed in
// the PRELUDE because the boot's first status sample happens at module evaluation.
func vpn1166R9InventoryPrelude(t *testing.T, status vpn.Status) string {
	t.Helper()
	return vpnFixturesJS + vpnBootReadyJS + vpnRoundThreeJS + `
w.vpnTestStatusPayload = ` + vpn1166ProducerPayload(t, status) + `;
w.inventoryReads = 0;
w.inventoryCompleted = 0;
w.inventoryGates = [];
w.vpnTestInventoryHold = true;
const vpnTestInventoryGet = w.API.get;
w.API.get = function (endpoint) {
    if (endpoint !== '/api/vpn/backends') return vpnTestInventoryGet(endpoint);
    w.inventoryReads++;
    const pending = w.vpnTestInventoryHold
        ? new Promise((resolve, reject) => w.inventoryGates.push({resolve, reject}))
        : Promise.resolve(w.backendsPayload());
    return pending.then(payload => { w.inventoryCompleted++; return payload; });
};
`
}

// vpn1166R9BoundaryStart boots the page and presses the produced backend Inspect
// action, then proves the request is pending and held.
const vpn1166R9BoundaryStart = `
(async () => {
const assert = require('assert');
const d = w.document;
async function drain() { for (let i = 0; i < 90; i++) await Promise.resolve(); }
async function fragment(hash) {
    const oldURL = w.location.href;
    w.history.pushState(null, '', hash);
    w.dispatchEvent(new w.HashChangeEvent('hashchange', {oldURL, newURL: w.location.href}));
    await drain();
}
function problemButton(text) {
    const row = Array.from(d.querySelectorAll('#vpn-fwd-problem-list li'))
        .find(li => li.textContent.includes(text));
    assert(row, 'expected a problem row containing ' + text + '; rows=' +
        JSON.stringify(Array.from(d.querySelectorAll('#vpn-fwd-problem-list li')).map(li => li.textContent)));
    return row.querySelector('button');
}
await w.bootReady();
const announcement = d.getElementById('vpn-backends-announcement');
const action = problemButton(w._('vpn_problem_route_queue_drops'));
assert(action && w.isVisible(action), 'the Go-produced problem has a live action');
assert.strictEqual(w.inventoryReads, 0, 'inventory is not read before the press');
const backendFocus = [];
d.addEventListener('focusin', e => {
    const row = e.target.closest('tr[data-tunnel-id]');
    if (row) backendFocus.push(row.getAttribute('data-tunnel-id'));
});
action.focus();
const enter = new w.KeyboardEvent('keydown', {key: 'Enter', bubbles: true, cancelable: true});
action.dispatchEvent(enter);
await drain();
assert(enter.defaultPrevented, 'the real action accepted Enter');
assert(w.inventoryReads >= 1 && w.inventoryCompleted === 0, 'Inspect started a held inventory read');
assert.strictEqual(w.location.hash, '', 'the pending Inspect publishes no destination before its terminal effect');
assert.strictEqual(announcement.textContent, '', 'the pending read itself does not announce absence');
assert.deepStrictEqual(backendFocus, [], 'no backend cell can take focus before inventory paints');
assert(!w.backendRow('43'), 'the tunnel has not been painted');
const gates = w.inventoryGates.splice(0);
`

// TestVPN1166R9BackendInspectArrivalBoundary holds the inventory read open past
// every kind of navigation and status change the page can produce.
func TestVPN1166R9BackendInspectArrivalBoundary(t *testing.T) {
	status := vpn1166R9BoundaryStatus(t, vpn.ForwardLatencyDiagnostics{})

	t.Run("UnrelatedBackendFragmentCannotConsumePendingInspect", func(t *testing.T) {
		runVPNBootScript(t, JSDOMHarnessOptions{
			IncludeFakeClock: true, IncludeRealTelemetry: true, IncludeNexusTable: true,
			PreludeJS: vpn1166R9InventoryPrelude(t, status),
		}, vpn1166R9BoundaryStart+`
await fragment('#addBackendModal');
assert.strictEqual(w.inventoryCompleted, 0, 'no successful inventory response preceded the ordinary fragment');
assert.strictEqual(announcement.textContent, '', 'an unrelated fragment must not announce tunnel 43 missing');
assert.strictEqual(d.activeElement.id, 'vpn-add-backend-btn', 'the fragment focuses its own opener');
gates.forEach(gate => gate.resolve(w.backendsPayload()));
await drain();
assert(w.backendRow('43'), 'the late inventory still paints the ordinary rows');
assert.deepStrictEqual(backendFocus, [], 'an abandoned Inspect must not focus tunnel 43 afterwards');
assert.strictEqual(d.activeElement.id, 'vpn-add-backend-btn', 'and must not steal the newer landing focus');
console.log('VPN_R9_BOUNDARY_FRAGMENT_OK');
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });
`, "VPN_R9_BOUNDARY_FRAGMENT_OK")
	})

	t.Run("LaterOverviewLandingIsNotOverwrittenByLateInventory", func(t *testing.T) {
		runVPNBootScript(t, JSDOMHarnessOptions{
			IncludeFakeClock: true, IncludeRealTelemetry: true, IncludeNexusTable: true,
			PreludeJS: vpn1166R9InventoryPrelude(t, status),
		}, vpn1166R9BoundaryStart+`
await fragment('#editEndpointModal');
const opener = d.getElementById('vpn-edit-endpoint-btn');
assert.strictEqual(d.activeElement, opener, 'the independent Overview fragment landed');
gates.forEach(gate => gate.resolve(w.backendsPayload()));
await drain();
const row = w.backendRow('43');
assert(row && row.isConnected, 'a successful response really painted tunnel 43');
assert.deepStrictEqual(backendFocus, [], 'an abandoned Inspect must not focus tunnel 43 on late inventory success');
assert.strictEqual(d.activeElement, opener, 'the late response must not steal focus');
assert.strictEqual(announcement.textContent, '', 'and must not announce anything');
console.log('VPN_R9_BOUNDARY_OVERVIEW_OK');
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });
`, "VPN_R9_BOUNDARY_OVERVIEW_OK")
	})

	t.Run("RefusedReadRetainsTheSameArrivalRequest", func(t *testing.T) {
		runVPNBootScript(t, JSDOMHarnessOptions{
			IncludeFakeClock: true, IncludeRealTelemetry: true, IncludeNexusTable: true,
			PreludeJS: vpn1166R9InventoryPrelude(t, status),
		}, vpn1166R9BoundaryStart+`
gates.forEach(gate => gate.reject(new Error('inventory refused')));
await drain();
assert.strictEqual(announcement.textContent, '', 'an HTTP refusal is not absence');
const retry = w.vpnLoadBackends();
assert.strictEqual(w.inventoryGates.length, 1, 'the retry entered the API');
w.inventoryGates[0].resolve(w.backendsPayload());
await retry;
await drain();
const liveCell = w.backendRow('43').querySelector('[data-backend-name]');
assert(liveCell.isConnected && w.isVisible(liveCell), 'the named tunnel has a painted live cell');
assert.strictEqual(liveCell.getAttribute('data-backend-name'), '3', 'tunnel 43 belongs to server 3');
assert.strictEqual(d.activeElement, liveCell, 'the same-arrival retry really focuses its target');
assert.deepStrictEqual(backendFocus, ['43'], 'and completes exactly once');
assert.strictEqual(announcement.textContent, '', 'a revealed row announces nothing');
console.log('VPN_R9_BOUNDARY_RETRY_OK');
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });
`, "VPN_R9_BOUNDARY_RETRY_OK")
	})

	t.Run("ExplicitEmptyInventoryAnnouncesTheMissingBackend", func(t *testing.T) {
		runVPNBootScript(t, JSDOMHarnessOptions{
			IncludeFakeClock: true, IncludeRealTelemetry: true, IncludeNexusTable: true,
			PreludeJS: vpn1166R9InventoryPrelude(t, status),
		}, vpn1166R9BoundaryStart+`
gates.forEach(gate => gate.resolve({ backends: [] }));
await drain();
assert(w.inventoryCompleted >= 1, 'the empty inventory was a real validated response');
assert(announcement.textContent.includes('no longer'),
    'an explicit empty inventory proves the named backend is gone: ' + JSON.stringify(announcement.textContent));
assert.strictEqual(d.activeElement.id, 'backends', 'and lands on the inventory heading');
assert.deepStrictEqual(backendFocus, [], 'with no row to focus');
console.log('VPN_R9_BOUNDARY_EMPTY_OK');
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });
`, "VPN_R9_BOUNDARY_EMPTY_OK")
	})

	t.Run("UnusableResponseIsUnknownNotAbsent", func(t *testing.T) {
		runVPNBootScript(t, JSDOMHarnessOptions{
			IncludeFakeClock: true, IncludeRealTelemetry: true, IncludeNexusTable: true,
			PreludeJS: vpn1166R9InventoryPrelude(t, status),
		}, vpn1166R9BoundaryStart+`
gates.forEach(gate => gate.resolve({ status: 'warming up' }));
await drain();
assert.strictEqual(announcement.textContent, '', 'a response with no inventory array proves nothing');
assert.deepStrictEqual(backendFocus, [], 'and focuses nothing');
assert.strictEqual(w.backendRow('43'), null, 'and paints no row');
const retry = w.vpnLoadBackends();
assert.strictEqual(w.inventoryGates.length, 1, 'the unusable answer kept the request for a later read');
w.inventoryGates[0].resolve(w.backendsPayload());
await retry;
await drain();
const liveCell = w.backendRow('43').querySelector('[data-backend-name]');
assert.strictEqual(d.activeElement, liveCell, 'the next validated paint delivers the same request once');
console.log('VPN_R9_BOUNDARY_UNUSABLE_OK');
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });
`, "VPN_R9_BOUNDARY_UNUSABLE_OK")
	})

	t.Run("AbandonedInspectIsNeverRevivedByALaterRead", func(t *testing.T) {
		runVPNBootScript(t, JSDOMHarnessOptions{
			IncludeFakeClock: true, IncludeRealTelemetry: true, IncludeNexusTable: true,
			PreludeJS: vpn1166R9InventoryPrelude(t, status),
		}, vpn1166R9BoundaryStart+`
await fragment('#editEndpointModal');
const opener = d.getElementById('vpn-edit-endpoint-btn');
gates.forEach(gate => gate.resolve(w.backendsPayload()));
await drain();
assert.deepStrictEqual(backendFocus, [], 'the abandoned arrival focuses nothing');
assert.strictEqual(d.activeElement, opener, 'the newer landing keeps its focus');
w.vpnTestInventoryHold = false;
await w.vpnLoadBackends();
await drain();
assert.deepStrictEqual(backendFocus, [], 'a later ordinary read never revives the abandoned Inspect');
assert.strictEqual(d.activeElement, opener, 'and leaves the reader where they are');
assert.strictEqual(announcement.textContent, '', 'and announces nothing about the tunnel');
console.log('VPN_R9_BOUNDARY_NO_REVIVAL_OK');
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });
`, "VPN_R9_BOUNDARY_NO_REVIVAL_OK")
	})

	t.Run("LaterGlobalAcceptanceEndsTheInventoryHandoff", func(t *testing.T) {
		both := vpn1166R9BoundaryStatus(t, vpn.ForwardLatencyDiagnostics{
			P95HealthMS: 220, P95HealthSamples: 40, P95HealthWindowSec: 60, StallsWindowSec: 30,
		})
		vpn1166RequireCondition(t, both, "High forward write latency", "latency", "DEGRADED")
		runVPNBootScript(t, JSDOMHarnessOptions{
			IncludeFakeClock: true, IncludeRealTelemetry: true, IncludeNexusTable: true,
			PreludeJS: vpn1166R9InventoryPrelude(t, both),
		}, vpn1166R9BoundaryStart+`
const panel = d.getElementById('vpn-diagnostics');
const p95 = problemButton('High forward write latency');
p95.focus();
p95.click();
await drain();
assert.strictEqual(panel.hidden, false, 'the later global press opened its own detail');
assert.strictEqual(d.activeElement.id, 'vpn-traffic-performance-title', 'and focused its own heading');
assert.strictEqual(w.location.hash, '', 'the newer acceptance publishes no destination');
gates.forEach(gate => gate.resolve(w.backendsPayload()));
await drain();
assert(w.backendRow('43') && w.backendRow('43').isConnected, 'the inventory still paints its rows');
assert.deepStrictEqual(backendFocus, [], 'the earlier Inspect ends when a later press is accepted');
assert.strictEqual(d.activeElement.id, 'vpn-traffic-performance-title', 'and it never steals the newer focus');
assert.strictEqual(announcement.textContent, '', 'and announces nothing');
console.log('VPN_R9_BOUNDARY_LATER_PRESS_OK');
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });
`, "VPN_R9_BOUNDARY_LATER_PRESS_OK")
	})
}

// TestVPN1166R9ProblemHandoffEligibility keeps a handed-off backend Inspect under
// the press owner's authority: unknown status holds, an authoritative removal
// cancels for good, and the ORIGINAL press lifetime - not a renewed one - bounds it.
func TestVPN1166R9ProblemHandoffEligibility(t *testing.T) {
	status := vpn1166R9BoundaryStatus(t, vpn.ForwardLatencyDiagnostics{})

	t.Run("UnknownStatusHoldsUntilTheProblemIsConfirmed", func(t *testing.T) {
		runVPNBootScript(t, JSDOMHarnessOptions{
			IncludeFakeClock: true, IncludeRealTelemetry: true, IncludeNexusTable: true,
			PreludeJS: vpn1166R9InventoryPrelude(t, status),
		}, vpn1166R9BoundaryStart+`
const realGet = w.API.get;
let refuse = true;
const writes = [];
const rawPush = w.History.prototype.pushState;
w.History.prototype.pushState = function (state, title, url) { writes.push(String(url)); return rawPush.call(this, state, title, url); };
const scrolls = [];
const rawScroll = w.HTMLElement.prototype.scrollIntoView;
w.HTMLElement.prototype.scrollIntoView = function () { scrolls.push(this.getAttribute && this.getAttribute('data-backend-name')); if (rawScroll) return rawScroll.apply(this, arguments); };
w.vpnTestStatusReadRefuse = function () { return refuse; };
w.API.get = function (endpoint) {
    if (endpoint === '/api/vpn/status' && refuse) { refuse = false; return Promise.reject(new Error('status refused')); }
    return realGet(endpoint);
};
await w.vpnTickOnce();
assert.strictEqual(d.getElementById('vpn-fwd-problems-empty').textContent, w._('vpn_problems_unavailable'),
    'the status read was refused, so health is unknown');
gates.forEach(gate => gate.resolve(w.backendsPayload()));
await drain();
assert(w.backendRow('43') && w.backendRow('43').isConnected, 'the inventory itself painted');
assert.deepStrictEqual(backendFocus, [], 'unknown status holds the handed-off Inspect');
assert.strictEqual(announcement.textContent, '', 'and never announces absence from unknown status');
assert(!d.activeElement.closest('#vpn-backends-tbody'), 'and no backend cell takes focus');
await w.vpnTickOnce();
await drain();
const liveCell = w.backendRow('43').querySelector('[data-backend-name]');
assert.strictEqual(d.activeElement, liveCell, 'the confirmed problem delivers on the status commit');
assert.deepStrictEqual(backendFocus, ['43'], 'one terminal outcome at the confirmed commit');
assert.strictEqual(writes.length, 1, 'one canonical publication at the confirmed commit');
assert.strictEqual(scrolls.length, 1, 'one terminal reveal scroll at the confirmed commit');
w.vpnTestInventoryHold = false;
await w.vpnLoadBackends();
await drain();
const refreshedCell = w.backendRow('43').querySelector('[data-backend-name]');
assert.strictEqual(d.activeElement, refreshedCell, 'the repaint keeps focus on the same live cell');
assert(backendFocus.every(id => id === '43'), 'the terminal outcome never moved to another row');
assert.strictEqual(writes.length, 1, 'a later repaint never repeats the terminal publication');
assert.strictEqual(scrolls.length, 1, 'a later repaint never repeats the terminal reveal');
console.log('VPN_R9_ELIGIBILITY_UNKNOWN_OK');
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });
`, "VPN_R9_ELIGIBILITY_UNKNOWN_OK")
	})

	t.Run("AuthoritativeRemovalCancelsForGood", func(t *testing.T) {
		runVPNBootScript(t, JSDOMHarnessOptions{
			IncludeFakeClock: true, IncludeRealTelemetry: true, IncludeNexusTable: true,
			PreludeJS: vpn1166R9InventoryPrelude(t, status),
		}, vpn1166R9BoundaryStart+`
const healthy = { forwarder_available: true, health_assessment: { status: 'HEALTHY', conditions: [] } };
w.vpnTestStatusPayload = healthy;
await w.vpnTickOnce();
assert.strictEqual(d.querySelectorAll('#vpn-fwd-problem-list li').length, 0, 'the authoritative sample cleared the problem');
gates.forEach(gate => gate.resolve(w.backendsPayload()));
await drain();
assert.deepStrictEqual(backendFocus, [], 'a removed problem cancels the handed-off Inspect');
assert.strictEqual(announcement.textContent, '', 'and is not announced as a missing backend');
assert(!d.activeElement.closest('#vpn-backends-tbody'), 'and no backend cell takes focus');
w.vpnTestStatusPayload = `+vpn1166ProducerPayload(t, status)+`;
await w.vpnTickOnce();
await drain();
w.vpnTestInventoryHold = false;
await w.vpnLoadBackends();
await drain();
assert.deepStrictEqual(backendFocus, [], 'reappearance of the problem never revives the cancelled handoff');
assert.strictEqual(announcement.textContent, '', 'and still announces nothing');
console.log('VPN_R9_ELIGIBILITY_REMOVED_OK');
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });
`, "VPN_R9_ELIGIBILITY_REMOVED_OK")
	})

	t.Run("OriginalPressLifetimeBoundsTheHandoff", func(t *testing.T) {
		runVPNBootScript(t, JSDOMHarnessOptions{
			IncludeFakeClock: true, IncludeRealTelemetry: true, IncludeNexusTable: true,
			PreludeJS: vpn1166R9InventoryPrelude(t, status),
		}, vpn1166R9BoundaryStart+`
const base = w.Date.now();
w.Date.now = function () { return base + 61000; };
gates.forEach(gate => gate.resolve(w.backendsPayload()));
await drain();
assert.deepStrictEqual(backendFocus, [], 'a handoff past the original press lifetime does not act');
assert.strictEqual(announcement.textContent, '', 'and announces nothing');
assert(w.backendRow('43'), 'the inventory still painted its rows');
assert(!d.activeElement.closest('#vpn-backends-tbody'), 'and no backend cell takes focus');
console.log('VPN_R9_ELIGIBILITY_EXPIRED_OK');
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });
`, "VPN_R9_ELIGIBILITY_EXPIRED_OK")
	})
}

// TestVPN1166R9HistoryTraversalIsOneArrival pins the history shapes: a fragment
// traversal that fires popstate AND hashchange lands once, a traversal between two
// entries that display the same fragment still advances the arrival, and a
// navigation to a fragment this document does not know cancels the held Inspect
// without focusing anything.
func TestVPN1166R9HistoryTraversalIsOneArrival(t *testing.T) {
	status := vpn1166R9BoundaryStatus(t, vpn.ForwardLatencyDiagnostics{})

	t.Run("PopstateAndHashchangeForOneStepLandOnce", func(t *testing.T) {
		runVPNBootScript(t, JSDOMHarnessOptions{
			IncludeFakeClock: true, IncludeRealTelemetry: true, IncludeNexusTable: true,
			PreludeJS: vpn1166R9InventoryPrelude(t, status),
		}, `
(async () => {
    const assert = require('assert');
    const d = w.document;
    await w.bootReady();
    for (let i = 0; i < 60; i++) await Promise.resolve();
    w.vpnTestMoves.length = 0;
    w.history.replaceState(null, '', '/vpn#vpn-traffic-performance');
    const oldURL = w.location.href;
    w.dispatchEvent(new w.Event('popstate'));
    w.history.replaceState(null, '', '/vpn#vpn-traffic-performance');
    w.dispatchEvent(new w.HashChangeEvent('hashchange', {oldURL, newURL: w.location.href}));
    for (let i = 0; i < 60; i++) await Promise.resolve();
    const moves = w.vpnTestMoves.filter(m => m.indexOf('scroll:') === 0);
    assert.strictEqual(moves.length, 1,
        'one traversal is one landing, not two: ' + JSON.stringify(w.vpnTestMoves));
    assert.strictEqual(d.activeElement.id, 'vpn-traffic-performance-title',
        'the landing reached the heading the fragment names');
    console.log('VPN_R9_HISTORY_COALESCE_OK');
})().catch(e => { console.error(e); process.exit(1); });
`, "VPN_R9_HISTORY_COALESCE_OK")
	})

	t.Run("SameUrlEntryChangeStillEndsTheHeldInspect", func(t *testing.T) {
		runVPNBootScript(t, JSDOMHarnessOptions{
			IncludeFakeClock: true, IncludeRealTelemetry: true, IncludeNexusTable: true,
			PreludeJS: vpn1166R9InventoryPrelude(t, status),
		}, vpn1166R9BoundaryStart+`
assert.strictEqual(w.location.hash, '', 'the transfer left no destination before the terminal effect');
w.history.replaceState(null, '', '/vpn#backends');
w.dispatchEvent(new w.Event('popstate'));
await drain();
gates.forEach(gate => gate.resolve(w.backendsPayload()));
await drain();
assert(w.backendRow('43') && w.backendRow('43').isConnected, 'the inventory painted its rows');
assert.deepStrictEqual(backendFocus, [], 'a same-URL entry change is still a new arrival and ends the Inspect');
assert.strictEqual(d.activeElement.id, 'backends', 'the traversal lands on the fragment it displays, not on tunnel 43');
assert.strictEqual(announcement.textContent, '', 'and announces nothing');
console.log('VPN_R9_HISTORY_SAME_URL_OK');
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });
`, "VPN_R9_HISTORY_SAME_URL_OK")
	})

	t.Run("UnknownFragmentEndsTheHeldInspectWithoutFocusing", func(t *testing.T) {
		runVPNBootScript(t, JSDOMHarnessOptions{
			IncludeFakeClock: true, IncludeRealTelemetry: true, IncludeNexusTable: true,
			PreludeJS: vpn1166R9InventoryPrelude(t, status),
		}, vpn1166R9BoundaryStart+`
await fragment('#this-id-does-not-exist');
gates.forEach(gate => gate.resolve(w.backendsPayload()));
await drain();
assert(w.backendRow('43') && w.backendRow('43').isConnected, 'the inventory painted its rows');
assert.deepStrictEqual(backendFocus, [], 'an unknown fragment ends the held Inspect');
assert(!d.activeElement.closest('#vpn-backends-tbody'), 'and focuses no unknown target or backend cell');
assert.strictEqual(announcement.textContent, '', 'and announces nothing');
console.log('VPN_R9_HISTORY_UNKNOWN_FRAGMENT_OK');
})().catch(e => { console.error(e && e.stack || e); process.exit(1); });
`, "VPN_R9_HISTORY_UNKNOWN_FRAGMENT_OK")
	})
}
