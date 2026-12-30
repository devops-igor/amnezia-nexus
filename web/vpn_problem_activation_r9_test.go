package web

// Activation contract round: one accepted press, one terminal outcome.
//
// The cases here pin the three R7 failures and the identity/ordering rules they
// share, against real evaluator output, the shipped template and the shipped
// controllers:
//
//   - a status refusal (or a success whose paint has not run yet) between the
//     status read and the independent configuration read authorises nothing, and
//     the held intent still lands once the confirming sample is painted;
//   - two different queue-loss measures do not inherit one another's press, while a
//     rate-only refresh of the same measure still lands;
//   - a session/connection Inspect lands on the LIVE cell after the whole status
//     paint (or after the sessions cache renders), in both data arrival orders;
//   - the same session, connection and tunnel with a different measurement is a
//     different issue.

import (
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
)

// TestVPN1166R9StatusOutcomeFencesDeliveryBeforeConfigCompletes drives a press on a
// real p95 action and then makes the next status read either refuse or return a
// fresh sample whose configuration read is held open.
func TestVPN1166R9StatusOutcomeFencesDeliveryBeforeConfigCompletes(t *testing.T) {
	first := vpn1166P95Status(t, 105)
	recovered := vpn1166P95Status(t, 95)
	vpn1166RequireCondition(t, first, "High forward write latency", "latency", "DEGRADED")
	vpn1166RequireCondition(t, recovered, "Elevated forward write latency", "latency", "WARNING")

	t.Run("RefusedStatusRevokesAuthorityWithoutCancellingTheIntent", func(t *testing.T) {
		body := vpn1166PressEnterScript() + `
const realGet = w.API.get;
let releaseConfig, sawConfig = false;
const configGate = new Promise(resolve => { releaseConfig = resolve; });
w.API.get = function (ep) {
    if (ep === '/api/vpn/status') return Promise.reject(new Error('status refused before the config read'));
    if (ep === '/api/vpn/config') { sawConfig = true; return configGate; }
    return realGet.call(w.API, ep);
};
const ticking = w.vpnTickOnce();
await drain();
assert(sawConfig, 'the status outcome was handled while the independent config read is still pending');
const releaseDiag = w.__releaseModule['diagnostics_page'];
assert.strictEqual(typeof releaseDiag, 'function', 'the diagnostics controller is still held');
delete w.__releaseModule['diagnostics_page'];
releaseDiag();
w.__wrapFocusCounter();
await drain();
const early = { calls: w.__focusCalls, hidden: panel.hidden, active: d.activeElement.id };
assert.strictEqual(w.__focusCalls, 0, 'a refused status read authorises no delivery before the config read settles');
assert.strictEqual(panel.hidden, true, 'and opens no detail: ' + JSON.stringify(early));
releaseConfig({});
await ticking;
await drain();
assert.strictEqual(d.getElementById('vpn-diag-lat-percentiles').textContent, w._('vpn_diag_not_measured'),
    'the refused sample paints Not measured');
assert.strictEqual(d.getElementById('vpn-fwd-problems-empty').textContent, w._('vpn_problems_unavailable'),
    'and states that health is unavailable');
assert.strictEqual(w.__focusCalls, 0, 'the refusal paint delivers nothing and cancels nothing');

// The confirming sample lands the held press exactly once, with the new reading.
w.API.get = realGet;
w.vpnTestStatusPayload = ` + vpn1166ProducerPayload(t, recovered) + `;
await w.vpnTickOnce();
await drain();
assert.strictEqual(w.__focusCalls, 1, 'the confirming sample delivers the held intent exactly once');
assert.strictEqual(panel.hidden, false, 'the matching detail opened');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true');
assert.strictEqual(d.activeElement.id, owner, 'focus landed on the heading that owns the percentile readout');
assert(w.isVisible(d.activeElement), 'the focused heading is visible');
assert(d.getElementById('vpn-diag-lat-percentiles').textContent.includes('95.0'),
    'the readout holds the confirming measurement');
assert.deepStrictEqual(errors, []);
await drain();
assert.strictEqual(w.__focusCalls, 1, 'no later replay followed');
`
		runVPN1166ColdLoadScript(t, vpn1166ProducerPayload(t, first), body, "VPN1166_R9_REFUSAL_FENCE_OK")
	})

	t.Run("SuccessfulSampleAwaitingPaintIsNotALanding", func(t *testing.T) {
		body := vpn1166PressEnterScript() + `
const realGet = w.API.get;
let releaseConfig, sawConfig = false;
const configGate = new Promise(resolve => { releaseConfig = resolve; });
w.API.get = function (ep) {
    if (ep === '/api/vpn/status') return Promise.resolve(` + vpn1166ProducerPayload(t, recovered) + `);
    if (ep === '/api/vpn/config') { sawConfig = true; return configGate; }
    return realGet.call(w.API, ep);
};
const ticking = w.vpnTickOnce();
await drain();
assert(sawConfig, 'the fresh status sample was observed at its own outcome, before the config read');
const releaseDiag = w.__releaseModule['diagnostics_page'];
delete w.__releaseModule['diagnostics_page'];
releaseDiag();
w.__wrapFocusCounter();
await drain();
assert.strictEqual(w.__focusCalls, 0, 'a successful sample whose paint has not run authorises nothing');
assert.strictEqual(panel.hidden, true, 'and opens nothing');
assert(d.getElementById('vpn-diag-lat-percentiles').textContent.includes('105.0'),
    'PRE-CONDITION: the visible readout is still the previous paint');
releaseConfig({});
await ticking;
await drain();
assert.strictEqual(w.__focusCalls, 1, 'the painted sample delivers the held intent exactly once');
assert.strictEqual(panel.hidden, false, 'the matching detail opened after the paint');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true');
assert.strictEqual(d.activeElement.id, owner, 'focus landed on the heading that owns the percentile readout');
assert(d.getElementById('vpn-diag-lat-percentiles').textContent.includes('95.0'),
    'the readout holds the freshly painted measurement');
assert(!d.getElementById('vpn-diag-lat-percentiles').textContent.includes('105.0'),
    'and not the stale one');
assert.deepStrictEqual(errors, []);
await drain();
assert.strictEqual(w.__focusCalls, 1, 'no later replay followed');
`
		runVPN1166ColdLoadScript(t, vpn1166ProducerPayload(t, first), body, "VPN1166_R9_AWAITING_PAINT_OK")
	})
}

// vpn1166R9QueueSample builds a real evaluator status with the two queue-loss
// reasons at the supplied rates: they are distinct feeds and distinct conditions.
func vpn1166R9QueueSample(t *testing.T, ret, client float64) vpn.Status {
	t.Helper()
	st := vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{}, vpn.DropCategoryBreakdown{
		RatesAvailable:    true,
		ReturnDropRatePps: ret,
		ClientDropRatePps: client,
		TotalDropRatePps:  ret + client,
		ReasonRates:       map[string]float64{"return_queue_full": ret, "client_backend_queue_full": client},
	})
	st.QueuePressure.QueueDropRatePps = ret
	st.HealthAssessment = vpn.EvaluateForwarderHealth(true, true, st.QueuePressure, st.ForwardLatency,
		st.DropCategories, st.VirtualTUN, nil, st.RoutingConsistency, st.HandshakeFreshness, st.Backends)
	return st
}

// TestVPN1166R9DifferentQueueMeasuresDoNotInheritIntent covers both directions of
// the measurement identity: a replacement by the OTHER queue-loss reason cancels
// the accepted press, while a rate-only refresh of the SAME reason still lands.
func TestVPN1166R9DifferentQueueMeasuresDoNotInheritIntent(t *testing.T) {
	first := vpn1166R9QueueSample(t, 8, 0)
	replacement := vpn1166R9QueueSample(t, 0, 4)
	refreshed := vpn1166R9QueueSample(t, 6, 0)
	vpn1166RequireCondition(t, first, "Active queue drops:", "drops", "DEGRADED")
	vpn1166RequireCondition(t, replacement, "Active client queue drops:", "drops", "DEGRADED")
	for _, c := range replacement.HealthAssessment.Conditions {
		if strings.Contains(c.Message, "due to full return queues") {
			t.Fatal("the return-queue measure must be absent in the replacement sample")
		}
	}

	t.Run("ReplacementByTheOtherQueueReasonCancels", func(t *testing.T) {
		runVPN1166ColdLoadScript(t, vpn1166ProducerPayload(t, first), `
const panel = d.getElementById('vpn-diagnostics');
const start = rowContaining('due to full return queues').querySelector('button');
start.focus();
await drain();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
start.dispatchEvent(enter);
await drain();
assert(enter.defaultPrevented && panel.hidden && w.__focusCalls === 0, 'the return-loss press is accepted and waiting');
w.vpnTestStatusPayload = `+vpn1166ProducerPayload(t, replacement)+`;
await w.vpnTickOnce();
assert(!d.getElementById('vpn-fwd-problem-list').textContent.includes('due to full return queues'),
    'the authoritative sample no longer carries the pressed measure');
const successor = rowContaining('due to full backend queues').querySelector('button');
assert(successor.isConnected && panel.hidden, 'another measure remains, and only it has a current control');
const release = w.__releaseModule['diagnostics_page'];
delete w.__releaseModule['diagnostics_page'];
release();
w.__wrapFocusCounter();
await drain();
const unexpected = { calls: w.__focusCalls, hidden: panel.hidden, active: d.activeElement.id,
    client: d.getElementById('vpn-diag-drops-client').textContent,
    returned: d.getElementById('vpn-diag-drops-return').textContent };
assert.deepStrictEqual(errors, []);
assert.strictEqual(w.__focusCalls, 0,
    'a sample replacing the return-queue measure with client-queue loss cancels the press: ' + JSON.stringify(unexpected));
assert.strictEqual(panel.hidden, true, 'and opens nothing');
successor.focus();
successor.click();
await drain();
assert.strictEqual(w.__focusCalls, 1, 'a fresh press on the client-queue measure is accepted');
assert.strictEqual(panel.hidden, false, 'and opens the section that carries its directional readout');
assert.strictEqual(d.activeElement.id, 'vpn-routing-drops-title', 'landing on the routing and drops heading');
`, "VPN1166_R9_QUEUE_SWAP_OK")
	})

	t.Run("SameMeasureRateRefreshLandsOnce", func(t *testing.T) {
		runVPN1166ColdLoadScript(t, vpn1166ProducerPayload(t, first), `
const panel = d.getElementById('vpn-diagnostics');
const start = rowContaining('due to full return queues').querySelector('button');
start.focus();
await drain();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
start.dispatchEvent(enter);
await drain();
assert(enter.defaultPrevented && panel.hidden && w.__focusCalls === 0, 'the press is accepted and waiting');
w.vpnTestStatusPayload = `+vpn1166ProducerPayload(t, refreshed)+`;
await w.vpnTickOnce();
const release = w.__releaseModule['diagnostics_page'];
delete w.__releaseModule['diagnostics_page'];
release();
w.__wrapFocusCounter();
await drain();
assert.strictEqual(w.__focusCalls, 1, 'a rate-only refresh of the same measure lands the accepted press once');
assert.strictEqual(panel.hidden, false, 'the owning detail opened');
assert.strictEqual(d.activeElement.id, 'vpn-routing-drops-title', 'focus landed on the routing and drops heading');
assert(d.getElementById('vpn-diag-drops-return').textContent.includes('6.00'),
    'the readout holds the refreshed rate: ' + d.getElementById('vpn-diag-drops-return').textContent);
assert.deepStrictEqual(errors, []);
await drain();
assert.strictEqual(w.__focusCalls, 1, 'no duplicate activation followed');
`, "VPN1166_R9_QUEUE_REFRESH_OK")
	})
}

// TestVPN1166R9SessionRecoveryLandsOnLiveCellAfterFullPaint covers both data arrival
// orders for a synthesized session problem: the terminal outcome must be the live
// session action cell AFTER every writer in the render has finished.
func TestVPN1166R9SessionRecoveryLandsOnLiveCellAfterFullPaint(t *testing.T) {
	status := vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{}, vpn.DropCategoryBreakdown{})
	session := vpn.Session{ID: "S-1", Status: "connected", ConnectionName: "Office"}
	problems := vpn.SynthesizeActionableProblems(nil, []vpn.Session{session})
	if len(problems) != 1 || problems[0].SessionID != "S-1" ||
		problems[0].MessageKey != "vpn_problem_session_without_route" {
		t.Fatalf("expected the producer's session issue, got %+v", problems)
	}
	status.HealthAssessment = vpn.EvaluateForwarderHealth(true, true, status.QueuePressure,
		status.ForwardLatency, status.DropCategories, status.VirtualTUN, nil,
		status.RoutingConsistency, status.HandshakeFreshness, status.Backends, problems...)
	payload := vpn1166ProducerPayload(t, status)

	const press = `
const panel = d.getElementById('vpn-diagnostics');
const action = Array.from(d.querySelectorAll('#vpn-fwd-problem-list button'))
    .find(b => b.textContent === w._('vpn_issue_inspect_session'));
assert(action && !action.disabled, 'the produced session row offers its native action');
action.focus();
await drain();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter);
await drain();
assert(enter.defaultPrevented, 'the first press is accepted before the controllers arrive');
const realGet = w.API.get;
let refuse = true;
w.API.get = function (ep) {
    if (ep === '/api/vpn/status' && refuse) { refuse = false; return Promise.reject(new Error('one refused status read')); }
    return realGet.call(w.API, ep);
};
await w.vpnTickOnce();
assert.strictEqual(d.getElementById('vpn-fwd-problems-empty').textContent, w._('vpn_problems_unavailable'));
const releaseDiag = w.__releaseModule['diagnostics_page'];
const releaseSessions = w.__releaseModule['sessions'];
assert.strictEqual(typeof releaseDiag, 'function');
assert.strictEqual(typeof releaseSessions, 'function');
releaseDiag();
w.__wrapFocusCounter();
let focusedEvents = [];
d.addEventListener('focusin', e => {
    if (e.target.getAttribute('data-action') === 'vpn-toggle-session') focusedEvents.push(e.target);
});
await drain();
assert.strictEqual(w.__focusCalls, 0, 'unknown status authorises nothing');
`
	const check = `
const tr = w.vpnFindSessionRow('S-1');
assert(tr && w.isVisible(tr), 'the session exists in the visible table');
assert(tr.classList.contains('row-expanded'), 'the target drill-down opened');
const cell = tr.querySelector('[data-action="vpn-toggle-session"]');
assert(cell && cell.getAttribute('data-session-id') === 'S-1', 'the action cell names the session');
assert.strictEqual(w.__focusCalls, 1, 'the accepted press delivered exactly once');
assert.strictEqual(focusedEvents.length, 1, 'one real focus event on the session cell');
assert.strictEqual(panel.hidden, true, 'session Inspect does not open Advanced Diagnostics');
assert.strictEqual(d.activeElement, cell, 'the terminal outcome is the LIVE session action cell');
assert(cell.isConnected && w.isVisible(cell), 'and that cell is connected and painted');
assert.deepStrictEqual(errors, []);
`
	t.Run("SessionsReadyDuringUnknownStatus", func(t *testing.T) {
		runVPN1166ColdLoadScript(t, payload, press+`
releaseSessions();
await drain();
assert.strictEqual(w.vpnSessionsReadState, 'ok', 'the sessions read settled while health was unknown');
assert.strictEqual(w.__focusCalls, 0, 'a settled sessions read does not deliver against unknown health');
assert(w.vpnFindSessionRow('S-1'), 'the session read proves S-1 is present, not absent');
await w.vpnTickOnce();
await drain();
`+check, "VPN1166_R9_SESSION_FIRST_OK")
	})
	t.Run("SessionsReadyAfterConfirmation", func(t *testing.T) {
		runVPN1166ColdLoadScript(t, payload, press+`
await w.vpnTickOnce();
await drain();
assert.strictEqual(w.__focusCalls, 0, 'the confirmation cannot deliver before the sessions cache has painted');
releaseSessions();
await drain();
`+check, "VPN1166_R9_CONFIRM_FIRST_OK")
	})
}

// TestVPN1166R9SameEntityDifferentMeasureDoesNotInheritIntent is the class control:
// one session, connection and tunnel carry two different measurements, and only the
// pressed one may be delivered.
func TestVPN1166R9SameEntityDifferentMeasureDoesNotInheritIntent(t *testing.T) {
	makeStatus := func(stats forwarder.RouteQueueStats) vpn.Status {
		status := vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{}, vpn.DropCategoryBreakdown{})
		route := forwarder.RouteInfo{AssignedIP: "192.0.2.9", SessionID: "S-1", ConnectionID: "C-1",
			BackendTunnelID: 43, Stats: stats}
		problems := vpn.SynthesizeActionableProblems([]forwarder.RouteInfo{route}, nil)
		if len(problems) != 1 {
			t.Fatalf("expected one synthesized route problem, got %+v", problems)
		}
		status.HealthAssessment = vpn.EvaluateForwarderHealth(true, true, status.QueuePressure,
			status.ForwardLatency, status.DropCategories, status.VirtualTUN, nil,
			status.RoutingConsistency, status.HandshakeFreshness, status.Backends, problems...)
		return status
	}
	first := makeStatus(forwarder.RouteQueueStats{WriteErrorsRecent: 3})
	replacement := makeStatus(forwarder.RouteQueueStats{QueueFullDropsRecent: 4})
	if first.HealthAssessment.ActionableProblems[0].MessageKey != "vpn_problem_write_errors" ||
		replacement.HealthAssessment.ActionableProblems[0].MessageKey != "vpn_problem_route_queue_drops" {
		t.Fatalf("fixture did not produce two distinct measurements: %+v / %+v",
			first.HealthAssessment.ActionableProblems[0], replacement.HealthAssessment.ActionableProblems[0])
	}

	runVPN1166ColdLoadScript(t, vpn1166ProducerPayload(t, first), `
const panel = d.getElementById('vpn-diagnostics');
const start = rowContaining('Device write errors').querySelector('button');
start.focus();
await drain();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
start.dispatchEvent(enter);
await drain();
assert(enter.defaultPrevented && panel.hidden && w.__focusCalls === 0, 'the write-error press is accepted and waiting');
const originalId = start.getAttribute('data-issue-key');
w.vpnTestStatusPayload = `+vpn1166ProducerPayload(t, replacement)+`;
await w.vpnTickOnce();
const successorRow = rowContaining(w._('vpn_problem_route_queue_drops'));
assert.notStrictEqual(successorRow.querySelector('button').getAttribute('data-issue-key'), originalId,
    'the replacement is a different measurement on the same entity');
assert.strictEqual(panel.hidden, true, 'the status tick does not activate on its own');
const release = w.__releaseModule['diagnostics_page'];
delete w.__releaseModule['diagnostics_page'];
release();
w.__wrapFocusCounter();
const releaseSessions = w.__releaseModule['sessions'];
delete w.__releaseModule['sessions'];
releaseSessions();
await drain();
assert.strictEqual(w.__focusCalls, 0,
    'a different measurement on the same session must not inherit the accepted press');
assert.strictEqual(panel.hidden, true, 'and opens nothing');
const successor = rowContaining(w._('vpn_problem_route_queue_drops')).querySelector('button');
successor.focus();
successor.click();
await drain();
assert.strictEqual(w.__focusCalls, 1, 'a fresh press on the remaining measurement is accepted');
const tr = w.vpnFindSessionRow('S-1');
assert(tr && tr.classList.contains('row-expanded'), 'the successor press reveals the same session row');
const cell = tr.querySelector('[data-action="vpn-toggle-session"]');
assert.strictEqual(d.activeElement, cell, 'and leaves focus on its live action cell');
assert.deepStrictEqual(errors, []);
`, "VPN1166_R9_SAME_ENTITY_DIFF_MEASURE_OK")
}

// TestVPN1166R9EndpointSaveRefreshSharesTheStatusPublisher covers the second status
// publisher: the post-save refresh runs the SAME page tick, so it is fenced by the
// same monotonic token. A poll paused on its independent configuration request must
// not republish its older sample (or its older configuration value) after the save's
// refresh has already painted the newer one.
func TestVPN1166R9EndpointSaveRefreshSharesTheStatusPublisher(t *testing.T) {
	older := vpn1166P95Status(t, 105)
	newer := vpn1166P95Status(t, 95)
	vpn1166RequireCondition(t, older, "High forward write latency", "latency", "DEGRADED")
	vpn1166RequireCondition(t, newer, "Elevated forward write latency", "latency", "WARNING")
	runVPN1166ColdLoadScript(t, vpn1166ProducerPayload(t, older), `
addScript(fs.readFileSync('static/js/ui.js', 'utf8'));
w.API.request = async function () { return {}; };
const realGet = w.API.get;
let releaseOlderConfig, statusReads = 0, configReads = 0;
const olderConfig = new Promise(resolve => { releaseOlderConfig = resolve; });
w.API.get = function (ep) {
    if (ep === '/api/vpn/status') {
        statusReads++;
        return Promise.resolve(statusReads === 1 ? `+vpn1166ProducerPayload(t, older)+` : `+vpn1166ProducerPayload(t, newer)+`);
    }
    if (ep === '/api/vpn/config') {
        configReads++;
        return configReads === 1 ? olderConfig : Promise.resolve({ public_endpoint: '198.51.100.7:51820' });
    }
    return realGet.call(w.API, ep);
};
const paused = w.vpnTickOnce();
await drain();
assert.strictEqual(configReads, 1, 'the ordinary poll is paused on its own config request');

w.vpnPublicEndpointInput.value = '198.51.100.7:51820';
w.vpnSubmitEditEndpoint();
await drain();
assert(statusReads >= 2, 'the post-save refresh read a fresh status sample through the page tick');
assert(d.getElementById('vpn-diag-lat-percentiles').textContent.includes('95.0'),
    'the newer sample painted: ' + d.getElementById('vpn-diag-lat-percentiles').textContent);
assert(d.getElementById('vpn-public-endpoint').textContent.includes('198.51.100.7:51820'),
    'and the saved endpoint is shown: ' + d.getElementById('vpn-public-endpoint').textContent);

releaseOlderConfig({ public_endpoint: '' });
await paused;
await drain();
assert(d.getElementById('vpn-diag-lat-percentiles').textContent.includes('95.0'),
    'the released older completion cannot republish its stale health sample: ' +
    d.getElementById('vpn-diag-lat-percentiles').textContent);
assert(d.getElementById('vpn-public-endpoint').textContent.includes('198.51.100.7:51820'),
    'and cannot clobber the newer configuration value: ' + d.getElementById('vpn-public-endpoint').textContent);
assert.deepStrictEqual(errors, []);
`, "VPN1166_R9_ENDPOINT_SAVE_OK")
}
