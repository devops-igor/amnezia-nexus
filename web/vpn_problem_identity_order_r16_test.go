package web

// Connection-only Active problems identity across a sessions paint.
//
// A connection-only problem row carries a connection_id and no session_id. Its
// authority key (the membership identity an accepted press is recorded under)
// must come only from the payload's EXPLICIT ids, so a sessions paint that
// resolves the connection to a live session cannot re-key the same problem. The
// resolved session stays a delivery-time lookup. These cases drive the real
// /vpn boot, template, Go-produced status payload, real controllers and the
// real completion-driven poll scheduler; only the fake clock and the
// status/config/sessions response latencies are controlled.

import (
	"testing"
)

// TestVPN1166R16HeldPressIdentityAcrossSessionsPaint is the first schedule: press
// accepted while sessions are pending, status becomes unavailable (the press is
// held), sessions paint a unique live session, then the IDENTICAL raw problem
// recovers. The accepted press must deliver exactly once onto the live session.
func TestVPN1166R16HeldPressIdentityAcrossSessionsPaint(t *testing.T) {
	status := vpn1166R15ConnectionStatus(t, "conn-1")
	payload := vpn1166ProducerPayload(t, status)

	runVPNR12(t, vpnR12Options{
		URL: "/vpn", StatusJS: payload, ExtraPrelude: r15SessionsPrelude, Token: "R16_HELD_RECOVERY_OK",
		Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 240; i++) await Promise.resolve(); }
await w.bootReady(); await drain();
const summary = d.getElementById('vpn-fwd-headline-summary');
const statusPayload = w.vpnTestStatusPayload;
const built = w.vpnIssueRows(statusPayload).filter(r => r.connectionId === 'conn-1');
assert.strictEqual(built.length, 1, 'PRE-CONDITION: one connection-only problem row is produced');
assert.strictEqual(built[0].sessionId, '', 'PRE-CONDITION: the row carries no session id');
assert.strictEqual(built[0].sessionTarget, '', 'PRE-CONDITION: the row was built before any sessions response');
const baseKey = w.vpnRowActivationKey(built[0]);
assert(baseKey.includes('|connection|conn-1'), 'PRE-CONDITION: the connection-only row is connection-scoped: ' + baseKey);

const realTarget = w.vpnFocusIssueTarget;
w.__r16Deliveries = 0;
w.vpnFocusIssueTarget = function (row) { w.__r16Deliveries++; return realTarget(row); };
w.r12Reset();

function action() {
    const btn = Array.from(d.querySelectorAll('#vpn-fwd-problem-list button')).find(b => b.textContent === w._('vpn_issue_inspect_session'));
    assert(btn && w.isVisible(btn), 'the Go-produced connection-only problem renders its Inspect session action');
    return btn;
}

let refuseStatus = false;
const baseGet = w.API.get;
w.API.get = function (ep) {
    if (ep === '/api/vpn/status' && refuseStatus) return Promise.reject(new Error('synthetic transient status failure'));
    return baseGet(ep);
};

// Press while the sessions inventory is still pending: accepted and held.
const pressBtn = action();
pressBtn.focus();
let releaseSessions;
w.r15SessionsGate = new Promise(function (resolve) { releaseSessions = resolve; });
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
pressBtn.dispatchEvent(enter);
await drain();
assert(enter.defaultPrevented, 'the press is accepted while the sessions inventory is pending');
assert.strictEqual(w.r15SessionReads, 1, 'the accepted press started the real sessions read');
assert.strictEqual(w.__r16Deliveries, 0, 'nothing is delivered while the sessions read is pending');
assert.strictEqual(d.activeElement, pressBtn, 'focus stays on the action while the sessions read is pending');

// Status becomes unavailable (refused read): the accepted press is held, not cancelled.
refuseStatus = true;
await w.vpnTickOnce(); await drain();
assert.strictEqual(d.getElementById('vpn-fwd-problems-empty').textContent, w._('vpn_problems_unavailable'), 'the refused status paints the unavailable line');
assert.strictEqual(w.__r16Deliveries, 0, 'unknown status holds the accepted press');
refuseStatus = false;

// The sessions response paints a unique live session for the connection.
w.r15SessionsOutcome = 'ok';
w.r15SessionsResponse = { sessions: [{ session_id: 'S-AUDIT', connection_id: 'conn-1', username: 'carol', connection_name: 'Office', status: 'connected' }] };
w.r15SessionsGate = null;
releaseSessions();
await drain();
function sessionRow() {
    const tr = w.vpnFindSessionRow('S-AUDIT');
    assert(tr && tr.isConnected && w.isVisible(tr), 'PRE-CONDITION: the current sessions response painted the unique session');
    return tr;
}
sessionRow();
assert.strictEqual(w.__r16Deliveries, 0, 'the sessions paint alone delivers nothing against unknown status');

// The identical raw problem recovers: the accepted press keeps the same identity and delivers once.
const recoveredRows = w.vpnIssueRows(statusPayload).filter(r => r.connectionId === 'conn-1');
assert.strictEqual(w.vpnRowActivationKey(recoveredRows[0]), baseKey, 'the sessions paint does not re-key the unchanged problem: ' + w.vpnRowActivationKey(recoveredRows[0]));
await w.vpnTickOnce(); await drain();
assert.strictEqual(w.__r16Deliveries, 1, 'the identical-problem recovery delivers the held press exactly once');
const row = sessionRow();
const cell = row.querySelector('[data-action="vpn-toggle-session"]');
assert(cell && cell.getAttribute('data-session-id') === 'S-AUDIT', 'the live cell names the resolved session');
assert.strictEqual(d.activeElement, cell, 'focus landed on the resolved session action cell, not ' + (d.activeElement && (d.activeElement.id || d.activeElement.tagName)));
assert(row.classList.contains('row-expanded'), 'the resolved session drill-down opened');
assert.strictEqual(d.getElementById('vpn-diagnostics').hidden, true, 'session Inspect never opens Advanced Diagnostics');
assert.notStrictEqual(d.activeElement.id, 'vpn-troubleshooting-title', 'the missing-session destination was not taken');
assert(!summary.textContent.includes(w._('vpn_issue_entity_missing_session')), 'no missing-session announcement was made: ' + summary.textContent);
const snap = w.r12Snap();
assert.strictEqual(snap.scrolls.filter(s => s === 'vpn-troubleshooting-title').length, 0, 'the missing-session heading was never scrolled: ' + JSON.stringify(snap.scrolls));
assert.strictEqual(snap.writes.length, 0, 'session Inspect publishes no history destination: ' + JSON.stringify(snap.writes));
assert.strictEqual(snap.storage.length, 0, 'session Inspect writes no storage: ' + JSON.stringify(snap.storage));

// No replay on a later identical tick; the drill-down stays open.
await w.vpnTickOnce(); await drain();
assert.strictEqual(w.__r16Deliveries, 1, 'a settled intent is never delivered a second time');
assert(sessionRow().classList.contains('row-expanded'), 'the drill-down stays open (ensure-open, not toggle)');
const after = w.r12Snap();
assert.strictEqual(after.writes.length, 0, 'no history write after a later tick: ' + JSON.stringify(after.writes));
assert.strictEqual(after.storage.length, 0, 'no storage write after a later tick: ' + JSON.stringify(after.storage));
console.log('R16_HELD_RECOVERY_OK');
`),
	})
}

// r16ConfigGatePrelude holds the boot's first /api/vpn/config read so sessions
// can paint between the status stage and the tick's render/commit.
const r16ConfigGatePrelude = `
const r16ConfigBaseGet = w.API.get;
w.r16ConfigGate = new Promise(function (resolve) { w.r16ResolveConfig = function () { resolve(); w.r16ConfigGate = null; }; });
w.r16ConfigReads = 0;
w.API.get = function (ep) {
    if (ep !== '/api/vpn/config') return r16ConfigBaseGet(ep);
    w.r16ConfigReads++;
    const gate = w.r16ConfigGate;
    return gate ? gate.then(function () { return {}; }) : Promise.resolve({});
};
`

// TestVPN1166R16StagedStatusCommitAcrossSessionsPaint is the second schedule: a
// usable status stages and awaits /api/vpn/config; sessions paints a unique
// live session in that gap; the fresh render and commit then disagree about the
// row's key, so the current enabled button's native press is refused. The
// press must be accepted and deliver once onto the live session.
func TestVPN1166R16StagedStatusCommitAcrossSessionsPaint(t *testing.T) {
	status := vpn1166R15ConnectionStatus(t, "conn-1")
	payload := vpn1166ProducerPayload(t, status)

	for _, press := range []struct {
		name, code, token string
	}{
		{"Enter", `
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter);
await drain();
assert(enter.defaultPrevented, 'the current enabled button accepts native Enter (no refusal)');`, "R16_STAGED_ENTER_OK"},
		{"Click", `
action.click();
await drain();`, "R16_STAGED_CLICK_OK"},
	} {
		press := press
		t.Run(press.name, func(t *testing.T) {
			runVPNR12(t, vpnR12Options{
				URL: "/vpn", StatusJS: payload, ExtraPrelude: r15SessionsPrelude + r16ConfigGatePrelude, Token: press.token,
				Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 240; i++) await Promise.resolve(); }
await w.bootReady(); await drain();
assert.strictEqual(w.vpnTestStatusReads, 1, 'PRE-CONDITION: the tick read the status');
assert.strictEqual(w.r16ConfigReads, 1, 'PRE-CONDITION: the tick is awaiting /api/vpn/config');
assert.strictEqual(d.querySelectorAll('#vpn-fwd-problem-list button').length, 0, 'PRE-CONDITION: no problem control rendered before the config answer');
const staged = w.vpnIssueRows(w.vpnTestStatusPayload).filter(r => r.connectionId === 'conn-1');
assert.strictEqual(staged.length, 1, 'PRE-CONDITION: one connection-only problem row is staged');
assert.strictEqual(staged[0].sessionTarget, '', 'PRE-CONDITION: the row was built before the sessions inventory loaded');

const realTarget = w.vpnFocusIssueTarget;
w.__r16Deliveries = 0;
w.vpnFocusIssueTarget = function (row) { w.__r16Deliveries++; return realTarget(row); };
w.r12Reset();

// Sessions paints during the config wait.
w.r15SessionsResponse = { sessions: [{ session_id: 'S-AUDIT', connection_id: 'conn-1', username: 'carol', connection_name: 'Office', status: 'connected' }] };
w.__vpnIntersect(w.diagnosticsSurface());
await drain();
const live = w.vpnFindSessionRow('S-AUDIT');
assert(live && live.isConnected && w.isVisible(live), 'PRE-CONDITION: sessions painted the unique live session during the config wait');
assert.strictEqual(w.__r16Deliveries, 0, 'nothing is delivered before the status paint commits');

// The config answer arrives: the tick renders the same status and commits its staged membership.
w.r16ResolveConfig();
await drain();
assert(w.vpnSessionsPaintedCurrent(), 'PRE-CONDITION: sessions is painted current before the press');
const fresh = w.vpnIssueRows(w.vpnTestStatusPayload).filter(r => r.connectionId === 'conn-1');
assert(fresh[0].sessionTarget === 'S-AUDIT', 'PRE-CONDITION: the live sessions cache now resolves the connection');
let action = Array.from(d.querySelectorAll('#vpn-fwd-problem-list button')).find(b => b.textContent === w._('vpn_issue_inspect_session'));
assert(action && w.isVisible(action) && !action.disabled, 'the freshly rendered connection-only action is enabled and visible');
action.focus();
await drain();
` + press.code + `
assert.strictEqual(w.__r16Deliveries, 1, 'the press delivers exactly once after the committed paint');
const afterPress = w.vpnIssueRows(w.vpnTestStatusPayload).filter(r => r.connectionId === 'conn-1');
assert(w.vpnRowActivationKey(afterPress[0]).includes('|connection|conn-1'), 'the connection-only row stays connection-scoped: ' + w.vpnRowActivationKey(afterPress[0]));
const row = w.vpnFindSessionRow('S-AUDIT');
assert(row && row.isConnected && w.isVisible(row), 'the resolved session row is live after the committed paint');
const cell = row.querySelector('[data-action="vpn-toggle-session"]');
assert(cell && cell.getAttribute('data-session-id') === 'S-AUDIT', 'the live cell names the resolved session');
assert.strictEqual(d.activeElement, cell, 'focus landed on the resolved session action cell, not ' + (d.activeElement && (d.activeElement.id || d.activeElement.tagName)));
assert(row.classList.contains('row-expanded'), 'the resolved session drill-down opened');
assert.strictEqual(d.getElementById('vpn-diagnostics').hidden, true, 'session Inspect never opens Advanced Diagnostics');
const summary = d.getElementById('vpn-fwd-headline-summary');
assert(!summary.textContent.includes(w._('vpn_issue_entity_missing_session')), 'no missing-session announcement was made: ' + summary.textContent);
const snap = w.r12Snap();
assert.strictEqual(snap.writes.length, 0, 'session Inspect publishes no history destination: ' + JSON.stringify(snap.writes));
assert.strictEqual(snap.storage.length, 0, 'session Inspect writes no storage: ' + JSON.stringify(snap.storage));
console.log(` + vpn1166JSString(press.token) + `);
`),
			})
		})
	}
}
