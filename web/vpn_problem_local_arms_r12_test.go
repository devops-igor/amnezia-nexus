package web

// PR #1167 R12 non-publishing local arms.
//
// The p95, stall/write, both directional queues, injection and session/connection
// Inspect actions land inside this document and must not publish any URL, History
// or storage destination before or after their terminal DOM effect. The cold /
// unavailable / departure negative keeps a fresh boot inert without an explicit hash.

import (
	"fmt"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
)

func vpn1166R12ConnectionStatus(t *testing.T) vpn.Status {
	t.Helper()
	status := vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{}, vpn.DropCategoryBreakdown{})
	route := forwarder.RouteInfo{
		AssignedIP: "192.0.2.9", ConnectionID: "C-9", BackendTunnelID: 43,
		Stats: forwarder.RouteQueueStats{WriteErrorsRecent: 2},
	}
	problems := vpn.SynthesizeActionableProblems([]forwarder.RouteInfo{route}, nil)
	if len(problems) != 1 || problems[0].MessageKey != "vpn_problem_write_errors" || problems[0].ConnectionID != "C-9" || problems[0].SessionID != "" {
		t.Fatalf("expected the producer's connection-only write-error issue, got %+v", problems)
	}
	status.HealthAssessment = vpn.EvaluateForwarderHealth(true, true, status.QueuePressure, status.ForwardLatency,
		status.DropCategories, status.VirtualTUN, nil, status.RoutingConsistency,
		status.HandshakeFreshness, status.Backends, problems...)
	return status
}

func vpn1166R12LocalStatuses(t *testing.T) []struct {
	name, rowText, heading, extraJS, payload string
} {
	t.Helper()
	p95 := vpn1166P95Status(t, 220)
	stall := vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{
		OldestInFlightMS: 1200, StallsRecent: 3, Stalls: 5, StallsWindowSec: 30, P95HealthWindowSec: 60,
	}, vpn.DropCategoryBreakdown{})
	retQueue := vpn1166R9QueueSample(t, 8, 0)
	clientQueue := vpn1166R9QueueSample(t, 0, 4)
	injection := vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{P95HealthWindowSec: 60}, vpn.DropCategoryBreakdown{
		RatesAvailable: true, ReturnInjectionErrors: 9, ReturnTotalDrops: 9, TotalDrops: 9,
		ReturnDropRatePps: 14.1, TotalDropRatePps: 14.1,
		ReasonRates: map[string]float64{"return_injection_errors": 14.1},
	})
	vpn1166RequireCondition(t, p95, "High forward write latency", "latency", "DEGRADED")
	vpn1166RequireCondition(t, stall, "Device write stall", "latency", "CRITICAL")
	vpn1166RequireCondition(t, retQueue, "Active queue drops:", "drops", "DEGRADED")
	vpn1166RequireCondition(t, clientQueue, "Active client queue drops:", "drops", "DEGRADED")
	vpn1166RequireCondition(t, injection, "Return-path injection failures", "drops", "CRITICAL")
	return []struct {
		name, rowText, heading, extraJS, payload string
	}{
		{"P95", "High forward write latency", "vpn-traffic-performance-title",
			`assert(d.getElementById('vpn-diag-lat-percentiles').textContent.includes('220.0'), 'the percentile readout holds the measured value');`,
			vpn1166ProducerPayload(t, p95)},
		{"StallWrite", "Device write stall", "vpn-runtime-details-title",
			`assert(d.getElementById('vpn-diag-write-stalls-recent').textContent.includes('3 recent write stalls'), 'the stall readout holds the measured count');`,
			vpn1166ProducerPayload(t, stall)},
		{"ReturnQueue", "Active queue drops:", "vpn-routing-drops-title",
			`assert(d.getElementById('vpn-diag-drops-return').textContent.includes('8.00'), 'the return direction readout holds the measured rate');`,
			vpn1166ProducerPayload(t, retQueue)},
		{"ClientQueue", "Active client queue drops:", "vpn-routing-drops-title",
			`assert(d.getElementById('vpn-diag-drops-client').textContent.includes('4.00'), 'the client direction readout holds the measured rate');`,
			vpn1166ProducerPayload(t, clientQueue)},
		{"Injection", "Return-path injection failures", "vpn-routing-drops-title",
			`assert(d.getElementById('vpn-diag-drop-reasons').textContent.includes('14.10 pps'), 'the drop reasons readout holds the measured rate');`,
			vpn1166ProducerPayload(t, injection)},
	}
}

func TestVPN1166R12NonPublishingLocalArms(t *testing.T) {
	for _, arm := range vpn1166R12LocalStatuses(t) {
		arm := arm
		t.Run(arm.name, func(t *testing.T) {
			token := "R12_E_" + arm.name + "_OK"
			runVPNR12(t, vpnR12Options{
				URL: "/vpn", StatusJS: arm.payload, Token: token,
				Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 200; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const beforeHref = w.location.href;
const action = Array.from(d.querySelectorAll('#vpn-fwd-problem-list li')).find(li => li.textContent.includes(` + vpn1166JSString(arm.rowText) + `)).querySelector('button');
assert(action && w.isVisible(action), 'the Go-produced local condition renders its native action');
action.focus();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter); await drain();
assert(enter.defaultPrevented, 'the local action accepted Enter');
const s = w.r12Snap();
assert.strictEqual(s.href, beforeHref, 'a local landing changes no address ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 0, 'zero history writes before/after the local landing ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'zero storage writes before/after the local landing ' + JSON.stringify(s));
assert.strictEqual(d.getElementById('vpn-diagnostics').hidden, false, 'the matching detail section opened');
assert.strictEqual(d.activeElement.id, ` + vpn1166JSString(arm.heading) + `, 'focus landed on the matched heading');
assert(d.activeElement.isConnected && w.isVisible(d.activeElement), 'the focused heading is connected and visible');
assert(d.activeElement.getAttribute('tabindex') !== null, 'the focused heading is programmatically focusable');
` + arm.extraJS + `
await w.vpnTickOnce(); await drain();
const after = w.r12Snap();
assert.strictEqual(after.writes.length, 0, 'zero history writes after a later tick ' + JSON.stringify(after));
assert.strictEqual(after.storage.length, 0, 'zero storage writes after a later tick ' + JSON.stringify(after));
assert.strictEqual(d.activeElement.id, ` + vpn1166JSString(arm.heading) + `, 'the landed heading stays focused');
console.log(` + vpn1166JSString(token) + `);
`),
			})
		})
	}

	t.Run("Session", func(t *testing.T) {
		status := vpn1166ProducerPayload(t, vpn1166R10SessionStatus(t, "S-1"))
		runVPNR12(t, vpnR12Options{
			URL: "/vpn", StatusJS: status, Token: "R12_E_SESSION_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 220; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const beforeHref = w.location.href;
const action = Array.from(d.querySelectorAll('#vpn-fwd-problem-list button')).find(b => b.textContent === w._('vpn_issue_inspect_session'));
assert(action && w.isVisible(action), 'the produced session problem renders its Inspect session action');
action.focus();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter); await drain();
assert(enter.defaultPrevented, 'the session Inspect accepted Enter');
const s = w.r12Snap();
assert.strictEqual(s.href, beforeHref, 'session Inspect changes no address ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 0, 'session Inspect writes no history ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'session Inspect writes no storage ' + JSON.stringify(s));
assert.strictEqual(d.getElementById('vpn-diagnostics').hidden, true, 'session Inspect never opens Advanced Diagnostics');
const tr = w.vpnFindSessionRow('S-1');
assert(tr && tr.isConnected && w.isVisible(tr), 'the session row is live');
assert(tr.classList.contains('row-expanded'), 'the session drill-down opened');
const cell = tr.querySelector('[data-action="vpn-toggle-session"]');
assert(cell && cell.getAttribute('data-session-id') === 'S-1', 'the live cell names session S-1');
assert.strictEqual(d.activeElement, cell, 'focus landed on the session cell');
assert(cell.isConnected && w.isVisible(cell), 'the focused session cell is connected and visible');
await w.vpnTickOnce(); await drain();
const after = w.r12Snap();
assert.strictEqual(after.writes.length, 0, 'no history writes after a later tick');
assert.strictEqual(after.storage.length, 0, 'no storage writes after a later tick');
console.log('R12_E_SESSION_OK');
`),
		})
	})

	t.Run("Connection", func(t *testing.T) {
		connStatus := vpn1166R12ConnectionStatus(t)
		connPayload := vpn1166ProducerPayload(t, connStatus)
		prelude := `
const r12ConnGet = w.API.get;
w.API.get = function (ep) {
    if (ep === '/api/vpn/sessions') return Promise.resolve({ sessions: [{ session_id: 'S-CONN', connection_id: 'C-9', username: 'bob', status: 'connected' }] });
    return r12ConnGet(ep);
};
`
		runVPNR12(t, vpnR12Options{
			URL: "/vpn", ExtraPrelude: prelude, Token: "R12_E_CONNECTION_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 220; i++) await Promise.resolve(); }
await w.bootReady();
w.__vpnIntersect(w.diagnosticsSurface()); await drain();
assert(w.vpnFindSessionRow('S-CONN'), 'the sessions cache painted connection C-9 as session S-CONN before the status tick');
w.vpnTestStatusPayload = ` + connPayload + `;
await w.vpnTickOnce(); await drain();
w.r12Reset();
const beforeHref = w.location.href;
const action = Array.from(d.querySelectorAll('#vpn-fwd-problem-list button')).find(b => b.textContent === w._('vpn_issue_inspect_session'));
assert(action && w.isVisible(action), 'the produced connection problem renders its Inspect session action');
action.focus();
action.click(); await drain();
const s = w.r12Snap();
assert.strictEqual(s.href, beforeHref, 'connection Inspect changes no address ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 0, 'connection Inspect writes no history ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'connection Inspect writes no storage ' + JSON.stringify(s));
assert.strictEqual(d.getElementById('vpn-diagnostics').hidden, true, 'connection Inspect never opens Advanced Diagnostics');
const tr = w.vpnFindSessionRow('S-CONN');
assert(tr && tr.isConnected && w.isVisible(tr), 'the connection resolved uniquely to live session S-CONN');
assert(tr.classList.contains('row-expanded'), 'the session drill-down opened');
const cell = tr.querySelector('[data-action="vpn-toggle-session"]');
assert(cell && cell.getAttribute('data-session-id') === 'S-CONN', 'the live cell names session S-CONN, not connection C-9');
assert.notStrictEqual(cell.getAttribute('data-session-id'), 'C-9', 'connection and session ids stay distinct');
assert.strictEqual(d.activeElement, cell, 'focus landed on the resolved session cell');
assert(cell.isConnected && w.isVisible(cell), 'the focused session cell is connected and visible');
await w.vpnTickOnce(); await drain();
const after = w.r12Snap();
assert.strictEqual(after.writes.length, 0, 'no history writes after a later tick');
assert.strictEqual(after.storage.length, 0, 'no storage writes after a later tick');
console.log('R12_E_CONNECTION_OK');
`),
		})
	})
}

func TestVPN1166R12LocalArmsColdUnavailableDepartureInert(t *testing.T) {
	for _, mode := range []string{"unavailable", "refused"} {
		mode := mode
		t.Run(fmt.Sprintf("FreshBootInert_%s", mode), func(t *testing.T) {
			prelude := ""
			if mode == "refused" {
				prelude = r12RefusedStatusPrelude()
			} else {
				prelude = `
const r12BaseGet = w.API.get;
w.API.get = function (ep) { if (ep === '/api/vpn/status') return Promise.resolve({ forwarder_available: false }); return r12BaseGet(ep); };
`
			}
			token := "R12_E_NEG_" + mode + "_OK"
			runVPNR12(t, vpnR12Options{
				URL: "/vpn", ExtraPrelude: prelude, Token: token,
				Script: r12Script(`
const assert = require('assert'), d = w.document;
await w.bootReady();
const s = w.r12Snap();
assert.strictEqual(s.active, 'BODY', 'a fresh boot without an explicit hash focuses nothing ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 0, 'fresh boot writes no history ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'fresh boot writes no storage ' + JSON.stringify(s));
assert.strictEqual(d.getElementById('vpn-diagnostics').hidden, true, 'Advanced Diagnostics stays closed');
assert.strictEqual(d.getElementById('vpn-fwd-problems-empty').textContent, w._('vpn_problems_unavailable'), 'the unavailable line is shown without moving focus');
const beforeHref = w.location.href, beforeHist = w.history.length;
w.dispatchEvent(new w.Event('pagehide')); await w.vpnTickOnce();
const after = w.r12Snap();
assert.strictEqual(after.href, beforeHref, 'departure creates no destination');
assert.strictEqual(after.hist, beforeHist, 'departure keeps history length');
assert.strictEqual(after.writes.length, 0, 'departure writes no history');
assert.strictEqual(after.storage.length, 0, 'departure writes no storage');
assert.strictEqual(after.active, 'BODY', 'departure leaves focus inert');
console.log(` + vpn1166JSString(token) + `);
`),
			})
		})
	}
}
