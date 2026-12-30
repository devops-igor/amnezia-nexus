package web

// Connection-only Active problems Inspect delivery fixtures.
//
// A connection-only problem row carries a connection_id and no session_id. The
// sessions inventory can paint AFTER the administrator presses its Inspect
// action, so the session that owns the connection must be resolved from the
// CURRENT sessions response at delivery time rather than from the row built
// before the inventory loaded. These cases drive the real /vpn boot, template,
// Go-produced status payload, real controllers and the real completion-driven
// poll scheduler; only the fake clock and the sessions API response latencies
// are controlled. No owner is stubbed.

import (
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
)

// r15SessionsPrelude makes the sessions read controllable: a case can hold it
// open (pending), resolve it with a chosen list, or refuse it, and count the
// reads the real sessions stream issued. Every other endpoint keeps the shared
// fixture response.
const r15SessionsPrelude = `
const r15BaseGet = w.API.get;
w.r15SessionsGate = null;
w.r15SessionsOutcome = 'ok';
w.r15SessionsResponse = { sessions: [] };
w.r15SessionReads = 0;
w.API.get = function (ep) {
    if (ep !== '/api/vpn/sessions') return r15BaseGet(ep);
    w.r15SessionReads++;
    const gate = w.r15SessionsGate;
    function finish() {
        if (w.r15SessionsOutcome === 'refuse') return Promise.reject(new Error('sessions endpoint refused'));
        return Promise.resolve(w.r15SessionsResponse);
    }
    return gate ? Promise.resolve(gate).then(finish) : finish();
};
`

// vpn1166R15ConnectionStatus drives the real producer for one route that carries
// a connection id and no session id, so the Go producer emits a connection-only
// write-error problem.
func vpn1166R15ConnectionStatus(t *testing.T, connectionID string) vpn.Status {
	t.Helper()
	status := vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{}, vpn.DropCategoryBreakdown{})
	route := forwarder.RouteInfo{
		AssignedIP: "192.0.2.9", ConnectionID: connectionID, BackendTunnelID: 43,
		Stats: forwarder.RouteQueueStats{WriteErrorsRecent: 2},
	}
	problems := vpn.SynthesizeActionableProblems([]forwarder.RouteInfo{route}, nil)
	if len(problems) != 1 || problems[0].MessageKey != "vpn_problem_write_errors" || problems[0].ConnectionID != connectionID || problems[0].SessionID != "" {
		t.Fatalf("expected the producer's connection-only write-error issue for %s, got %+v", connectionID, problems)
	}
	status.HealthAssessment = vpn.EvaluateForwarderHealth(true, true, status.QueuePressure, status.ForwardLatency,
		status.DropCategories, status.VirtualTUN, nil, status.RoutingConsistency,
		status.HandshakeFreshness, status.Backends, problems...)
	return status
}

// vpn1166R15SessionConnectionStatus drives the real producer for one route that
// carries BOTH a session id and a connection id, so the row names its session
// directly.
func vpn1166R15SessionConnectionStatus(t *testing.T, sessionID, connectionID string) vpn.Status {
	t.Helper()
	status := vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{}, vpn.DropCategoryBreakdown{})
	route := forwarder.RouteInfo{
		SessionID: sessionID, ConnectionID: connectionID, AssignedIP: "192.0.2.9", BackendTunnelID: 43,
		Stats: forwarder.RouteQueueStats{WriteErrorsRecent: 2},
	}
	problems := vpn.SynthesizeActionableProblems([]forwarder.RouteInfo{route}, nil)
	if len(problems) != 1 || problems[0].SessionID != sessionID || problems[0].ConnectionID != connectionID {
		t.Fatalf("expected the producer's session write-error issue for %s/%s, got %+v", sessionID, connectionID, problems)
	}
	status.HealthAssessment = vpn.EvaluateForwarderHealth(true, true, status.QueuePressure, status.ForwardLatency,
		status.DropCategories, status.VirtualTUN, nil, status.RoutingConsistency,
		status.HandshakeFreshness, status.Backends, problems...)
	return status
}

// TestVPN1166R15ConnectionInspectResolvesAtDelivery holds the sessions read for
// the press while the connection-only row is current, then delivers the current
// sessions response after the press is accepted.
func TestVPN1166R15ConnectionInspectResolvesAtDelivery(t *testing.T) {
	status := vpn1166R15ConnectionStatus(t, "conn-1")
	payload := vpn1166ProducerPayload(t, status)

	arm := func(name, token, sessionsResponseJS, assertions string) {
		t.Helper()
		t.Run(name, func(t *testing.T) {
			runVPNR12(t, vpnR12Options{
				URL: "/vpn", StatusJS: payload, ExtraPrelude: r15SessionsPrelude, Token: token,
				Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 240; i++) await Promise.resolve(); }
function inspectAction() {
    const action = Array.from(d.querySelectorAll('#vpn-fwd-problem-list button')).find(b => b.textContent === w._('vpn_issue_inspect_session'));
    assert(action && w.isVisible(action), 'the Go-produced connection-only problem renders its Inspect session action');
    assert(action.closest('li').textContent.includes('Device write errors active'), 'the row is the producer connection-only write-error problem: ' + action.closest('li').textContent);
    return action;
}
await w.bootReady(); await drain();
const summary = d.getElementById('vpn-fwd-headline-summary');
const connRows = w.vpnIssueRows(w.vpnTestStatusPayload).filter(r => r.connectionId === 'conn-1');
assert.strictEqual(connRows.length, 1, 'PRE-CONDITION: one connection-only problem row is produced');
assert.strictEqual(connRows[0].sessionId, '', 'PRE-CONDITION: the row carries no session id');
assert.strictEqual(connRows[0].sessionTarget, '', 'PRE-CONDITION: the row was built before the sessions inventory loaded, so its press-time target is empty');
const realTarget = w.vpnFocusIssueTarget;
w.__r15Deliveries = 0;
w.vpnFocusIssueTarget = function (row) { w.__r15Deliveries++; return realTarget(row); };
w.r12Reset();
const action = inspectAction();
action.focus();
let releaseSessions;
w.r15SessionsGate = new Promise(function (resolve) { releaseSessions = resolve; });
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter);
await drain();
assert(enter.defaultPrevented, 'the press is accepted while the sessions inventory is still pending');
assert.strictEqual(w.r15SessionReads, 1, 'the accepted press started the real sessions read');
assert.strictEqual(w.__r15Deliveries, 0, 'nothing is delivered while the sessions read is pending');
assert.strictEqual(d.activeElement, action, 'focus stays on the action while the sessions read is pending');
assert(!summary.textContent.includes(w._('vpn_issue_entity_missing_session')), 'a pending sessions read announces no absence: ' + summary.textContent);
w.r15SessionsOutcome = 'ok';
w.r15SessionsResponse = ` + sessionsResponseJS + `;
w.r15SessionsGate = null;
releaseSessions();
await drain();
` + assertions),
			})
		})
	}

	arm("SessionsLoadAfterAcceptedPress", "R15_CONNECTION_DELIVERY_OK",
		`{ sessions: [{ session_id: 'S-R15', connection_id: 'conn-1', username: 'carol', connection_name: 'Office', status: 'connected' }] }`, `
assert.strictEqual(w.__r15Deliveries, 1, 'exactly one delivery at the current sessions paint');
const tr = w.vpnFindSessionRow('S-R15');
assert(tr && tr.isConnected && w.isVisible(tr), 'the session from the current sessions response is live');
const cell = tr.querySelector('[data-action="vpn-toggle-session"]');
assert(cell && cell.getAttribute('data-session-id') === 'S-R15', 'the live cell names the resolved session: ' + (cell && cell.getAttribute('data-session-id')));
assert.strictEqual(d.activeElement, cell, 'focus landed on the resolved session action cell, not ' + (d.activeElement && (d.activeElement.id || d.activeElement.tagName)));
assert(tr.classList.contains('row-expanded'), 'the resolved session drill-down opened');
assert.strictEqual(d.getElementById('vpn-diagnostics').hidden, true, 'session Inspect never opens Advanced Diagnostics');
assert.notStrictEqual(d.activeElement.id, 'vpn-troubleshooting-title', 'the missing-session destination was not taken');
assert(!summary.textContent.includes(w._('vpn_issue_entity_missing_session')), 'no missing-session announcement was made: ' + summary.textContent);
const snap = w.r12Snap();
assert.strictEqual(snap.scrolls.filter(s => s === 'vpn-troubleshooting-title').length, 0, 'the missing-session heading was never scrolled: ' + JSON.stringify(snap.scrolls));
assert.strictEqual(snap.writes.length, 0, 'session Inspect publishes no history destination: ' + JSON.stringify(snap.writes));
assert.strictEqual(snap.storage.length, 0, 'session Inspect writes no storage: ' + JSON.stringify(snap.storage));
await w.vpnLoadSessions();
w.vpnRenderSessionsFromCache();
await drain();
assert.strictEqual(w.__r15Deliveries, 1, 'a settled intent is never delivered a second time');
console.log('R15_CONNECTION_DELIVERY_OK');
`)

	arm("CurrentSessionsWithoutConnectionUsesMissingFallback", "R15_CONNECTION_MISSING_OK",
		`{ sessions: [{ session_id: 'S-OTHER', connection_id: 'conn-9', username: 'dave', connection_name: 'Home', status: 'connected' }] }`, `
assert.strictEqual(w.__r15Deliveries, 1, 'exactly one delivery once the current sessions response proves no match');
assert.strictEqual(d.activeElement.id, 'vpn-troubleshooting-title', 'the existing missing-session destination keeps focus');
assert(d.activeElement.getAttribute('tabindex') !== null, 'the destination heading is programmatically focusable');
assert.strictEqual(summary.textContent, w._('vpn_issue_entity_missing_session'), 'the existing named missing fallback is announced once: ' + summary.textContent);
assert.strictEqual(d.getElementById('vpn-diagnostics').hidden, true, 'the missing fallback never opens Advanced Diagnostics');
const other = w.vpnFindSessionRow('S-OTHER');
assert(other && other.isConnected, 'PRE-CONDITION: the unrelated session rendered');
assert(!other.classList.contains('row-expanded'), 'the unrelated session is not expanded');
assert.strictEqual(w.vpnFindSessionRow('conn-1'), null, 'the connection id never matches a session row');
const snap = w.r12Snap();
assert.strictEqual(snap.writes.length, 0, 'no history destination is published: ' + JSON.stringify(snap.writes));
assert.strictEqual(snap.storage.length, 0, 'no storage write: ' + JSON.stringify(snap.storage));
console.log('R15_CONNECTION_MISSING_OK');
`)

	arm("AmbiguousCurrentConnectionUsesMissingFallback", "R15_CONNECTION_AMBIGUOUS_OK",
		`{ sessions: [
    { session_id: 'S-A', connection_id: 'conn-1', username: 'erin', connection_name: 'Office', status: 'connected' },
    { session_id: 'S-B', connection_id: 'conn-1', username: 'frank', connection_name: 'Home', status: 'connected' }
] }`, `
assert.strictEqual(w.__r15Deliveries, 1, 'exactly one delivery for an ambiguous current connection');
assert.strictEqual(d.activeElement.id, 'vpn-troubleshooting-title', 'an ambiguous connection takes the existing missing-session destination');
assert.strictEqual(summary.textContent, w._('vpn_issue_entity_missing_session'), 'an ambiguous connection takes the existing named fallback: ' + summary.textContent);
const a = w.vpnFindSessionRow('S-A'), b = w.vpnFindSessionRow('S-B');
assert(a && b && a.isConnected && b.isConnected, 'PRE-CONDITION: both ambiguous candidate sessions rendered');
assert(!a.classList.contains('row-expanded'), 'candidate S-A was not opened');
assert(!b.classList.contains('row-expanded'), 'candidate S-B was not opened');
const aCell = a.querySelector('[data-action="vpn-toggle-session"]'), bCell = b.querySelector('[data-action="vpn-toggle-session"]');
assert(d.activeElement !== aCell && d.activeElement !== bCell, 'neither ambiguous candidate took focus');
assert.strictEqual(w.vpnFindSessionRow('conn-1'), null, 'the connection id is never used as a session id');
console.log('R15_CONNECTION_AMBIGUOUS_OK');
`)

	for _, hold := range []struct {
		name, outcome, sessionsResponseJS, token string
	}{
		{"RefusedSessionsReadHoldsPress", "refuse", `{ sessions: [] }`, "R15_CONNECTION_REFUSED_OK"},
		{"UnusableSessionsReadHoldsPress", "ok", `{ status: 'warming up' }`, "R15_CONNECTION_UNUSABLE_OK"},
	} {
		hold := hold
		t.Run(hold.name, func(t *testing.T) {
			runVPNR12(t, vpnR12Options{
				URL: "/vpn", StatusJS: payload, ExtraPrelude: r15SessionsPrelude, Token: hold.token,
				Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 240; i++) await Promise.resolve(); }
await w.bootReady(); await drain();
const summary = d.getElementById('vpn-fwd-headline-summary');
const realTarget = w.vpnFocusIssueTarget;
w.__r15Deliveries = 0;
w.vpnFocusIssueTarget = function (row) { w.__r15Deliveries++; return realTarget(row); };
w.r12Reset();
const action = Array.from(d.querySelectorAll('#vpn-fwd-problem-list button')).find(b => b.textContent === w._('vpn_issue_inspect_session'));
assert(action && w.isVisible(action), 'the Go-produced connection-only problem renders its Inspect session action');
action.focus();
let releaseSessions;
w.r15SessionsGate = new Promise(function (resolve) { releaseSessions = resolve; });
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter);
await drain();
assert(enter.defaultPrevented, 'the press is accepted while the sessions inventory is still pending');
assert.strictEqual(w.r15SessionReads, 1, 'the accepted press started the real sessions read');
assert.strictEqual(w.__r15Deliveries, 0, 'nothing is delivered while the sessions read is pending');
w.r15SessionsOutcome = ` + vpn1166JSString(hold.outcome) + `;
w.r15SessionsResponse = ` + hold.sessionsResponseJS + `;
w.r15SessionsGate = null;
releaseSessions();
await drain();
assert.strictEqual(w.__r15Deliveries, 0, 'a refused or unusable sessions read does not settle the press');
assert.strictEqual(d.activeElement, action, 'focus stays on the action, not the missing-session heading');
assert.notStrictEqual(d.activeElement.id, 'vpn-troubleshooting-title', 'a refused or unusable read never proves a session gone');
assert(!summary.textContent.includes(w._('vpn_issue_entity_missing_session')), 'a refused or unusable read never announces absence: ' + summary.textContent);
assert.strictEqual(w.vpnSessionsPaintedCurrent(), false, 'PRE-CONDITION: the refused or unusable read left no current painted sessions answer');
// The next successful read under the same press settles once on the resolved session.
w.r15SessionsOutcome = 'ok';
w.r15SessionsResponse = { sessions: [{ session_id: 'S-R15', connection_id: 'conn-1', username: 'carol', connection_name: 'Office', status: 'connected' }] };
await w.vpnLoadSessions();
w.vpnRenderSessionsFromCache();
await drain();
assert.strictEqual(w.__r15Deliveries, 1, 'the later successful read delivers the held press once');
const tr = w.vpnFindSessionRow('S-R15');
assert(tr && tr.isConnected && w.isVisible(tr), 'the session row is live');
const cell = tr.querySelector('[data-action="vpn-toggle-session"]');
assert(cell && d.activeElement === cell, 'focus lands on the resolved session action cell, not ' + (d.activeElement && (d.activeElement.id || d.activeElement.tagName)));
assert.strictEqual(cell.getAttribute('data-session-id'), 'S-R15', 'the resolved session id is used, not the connection id');
assert(tr.classList.contains('row-expanded'), 'the resolved session drill-down opened');
assert(!summary.textContent.includes(w._('vpn_issue_entity_missing_session')), 'no missing-session statement was made: ' + summary.textContent);
console.log(` + vpn1166JSString(hold.token) + `);
`),
			})
		})
	}
}

// TestVPN1166R15LoadedEntityInspectControls is the regression guard: a row that
// names its session id keeps it (even when its connection is ambiguous), and a
// connection-only row built with the sessions inventory already loaded behaves
// exactly as before.
func TestVPN1166R15LoadedEntityInspectControls(t *testing.T) {
	t.Run("SessionIDRowKeepsItsOwnSessionOverAmbiguousConnection", func(t *testing.T) {
		status := vpn1166R15SessionConnectionStatus(t, "S-1", "conn-1")
		payload := vpn1166ProducerPayload(t, status)
		runVPNR12(t, vpnR12Options{
			URL: "/vpn", ExtraPrelude: r15SessionsPrelude, Token: "R15_SESSION_ROW_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 240; i++) await Promise.resolve(); }
await w.bootReady();
w.r15SessionsResponse = { sessions: [
    { session_id: 'S-1', connection_id: 'conn-1', username: 'alice', connection_name: 'Office', status: 'connected' },
    { session_id: 'S-2', connection_id: 'conn-1', username: 'bob', connection_name: 'Office', status: 'connected' }
] };
w.__vpnIntersect(w.diagnosticsSurface());
await drain();
assert(w.vpnFindSessionRow('S-1') && w.vpnFindSessionRow('S-2'), 'PRE-CONDITION: the sessions inventory painted before the problem row');
const realTarget = w.vpnFocusIssueTarget;
w.__r15Deliveries = 0;
w.vpnFocusIssueTarget = function (row) { w.__r15Deliveries++; return realTarget(row); };
w.vpnTestStatusPayload = ` + payload + `;
await w.vpnTickOnce(); await drain();
const built = w.vpnIssueRows(w.vpnTestStatusPayload).filter(r => r.sessionId === 'S-1');
assert.strictEqual(built.length, 1, 'PRE-CONDITION: one row names session S-1');
assert.strictEqual(built[0].connectionId, 'conn-1', 'PRE-CONDITION: the same row also carries the ambiguous connection');
const action = Array.from(d.querySelectorAll('#vpn-fwd-problem-list button')).find(b => b.textContent === w._('vpn_issue_inspect_session'));
assert(action && w.isVisible(action), 'the session row renders its Inspect session action');
action.focus();
action.click();
await drain();
assert.strictEqual(w.__r15Deliveries, 1, 'the loaded session row is delivered once');
const tr = w.vpnFindSessionRow('S-1');
assert(tr && tr.classList.contains('row-expanded'), 'the named session row opened');
const cell = tr.querySelector('[data-action="vpn-toggle-session"]');
assert(cell && d.activeElement === cell, 'focus lands on the named session cell');
assert.strictEqual(cell.getAttribute('data-session-id'), 'S-1', 'the row session id wins over the ambiguous connection mapping');
assert(!w.vpnFindSessionRow('S-2').classList.contains('row-expanded'), 'the other session sharing the connection was not opened');
assert(!d.getElementById('vpn-fwd-headline-summary').textContent.includes(w._('vpn_issue_entity_missing_session')), 'no missing-session fallback was taken');
console.log('R15_SESSION_ROW_OK');
`),
		})
	})

	t.Run("ConnectionRowWithLoadedSessionsLandsOnResolvedSession", func(t *testing.T) {
		status := vpn1166R15ConnectionStatus(t, "conn-1")
		payload := vpn1166ProducerPayload(t, status)
		runVPNR12(t, vpnR12Options{
			URL: "/vpn", ExtraPrelude: r15SessionsPrelude, Token: "R15_CONNECTION_LOADED_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 240; i++) await Promise.resolve(); }
await w.bootReady();
w.r15SessionsResponse = { sessions: [{ session_id: 'S-CONN', connection_id: 'conn-1', username: 'carol', connection_name: 'Office', status: 'connected' }] };
w.__vpnIntersect(w.diagnosticsSurface());
await drain();
assert(w.vpnFindSessionRow('S-CONN'), 'PRE-CONDITION: the sessions inventory painted before the problem row');
const realTarget = w.vpnFocusIssueTarget;
w.__r15Deliveries = 0;
w.vpnFocusIssueTarget = function (row) { w.__r15Deliveries++; return realTarget(row); };
w.vpnTestStatusPayload = ` + payload + `;
await w.vpnTickOnce(); await drain();
const built = w.vpnIssueRows(w.vpnTestStatusPayload).filter(r => r.connectionId === 'conn-1');
assert.strictEqual(built.length, 1, 'PRE-CONDITION: one connection-only row is produced');
assert.strictEqual(built[0].sessionTarget, 'S-CONN', 'PRE-CONDITION: the loaded inventory already resolved the row target');
const action = Array.from(d.querySelectorAll('#vpn-fwd-problem-list button')).find(b => b.textContent === w._('vpn_issue_inspect_session'));
assert(action && w.isVisible(action), 'the connection row renders its Inspect session action');
action.focus();
action.click();
await drain();
assert.strictEqual(w.__r15Deliveries, 1, 'the already-resolved connection row is delivered once');
const tr = w.vpnFindSessionRow('S-CONN');
assert(tr && tr.classList.contains('row-expanded'), 'the resolved session drill-down opened');
const cell = tr.querySelector('[data-action="vpn-toggle-session"]');
assert(cell && d.activeElement === cell, 'focus lands on the resolved session cell');
assert.strictEqual(cell.getAttribute('data-session-id'), 'S-CONN', 'the live cell names session S-CONN, not connection conn-1');
assert(!d.getElementById('vpn-fwd-headline-summary').textContent.includes(w._('vpn_issue_entity_missing_session')), 'no missing-session fallback was taken');
console.log('R15_CONNECTION_LOADED_OK');
`),
		})
	})
}
