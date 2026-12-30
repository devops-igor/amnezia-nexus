package web

// Regressions for the Active problems activation owner.
//
// The owner carries one accepted activation from a problem row to the detail
// that answers it, recorded by STABLE IDENTITY (issue key plus destination kind
// and entity id) instead of by the pressed button node. These cases exercise the
// two production schedules that broke the row-local guard:
//
//   - an ordinary status tick replaces the same issue's row with a fresh node
//     while the deferred controllers are still loading (the press must still
//     deliver once on arrival, never to a vanished or different issue);
//   - diagnostics_page.js evaluates before sessions.js, and a session read can
//     still be in flight or be refused when the Inspect action is pressed (a
//     pending or refused read is not "this session is gone").
//
// They reuse the cold-load fixture from vpn_problem_cold_load_test.go: the real
// deferred controller sources are held behind the page boot's lazy-load seam and
// released through it, so the assertions run against the shipped sources.

import (
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

const vpn1166RefreshPressEnter = `
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter);
assert.strictEqual(enter.defaultPrevented, true, 'the accepted Enter is consumed');
`

const vpn1166RefreshPressSpace = `
const space = new w.KeyboardEvent('keydown', { key: ' ', bubbles: true, cancelable: true });
action.dispatchEvent(space);
assert.strictEqual(space.defaultPrevented, true, 'the accepted Space is consumed');
`

const vpn1166RefreshPressClick = `
const click = new w.MouseEvent('click', { bubbles: true, cancelable: true });
action.dispatchEvent(click);
assert.strictEqual(click.defaultPrevented, false, 'an accepted click keeps its default');
`

func vpn1166RefreshArmBody(press string) string {
	return `
const panel = d.getElementById('vpn-diagnostics');
const entry = d.getElementById('vpn-advanced-entry');
const owner = sectionOwnerOf('vpn-diag-lat-percentiles');
assert.strictEqual(owner, 'vpn-traffic-performance-title');
const originalStatus = JSON.parse(JSON.stringify(w.vpnTestStatusPayload));
const row = rowContaining('High forward write latency');
const action = row.querySelector('button');
const issueKey = row.getAttribute('data-issue-key');
assert(issueKey && action && !action.disabled, 'the produced condition offers an enabled action with a stable key');
action.focus();
await drain();
assert.deepStrictEqual(w.__loadRequests.slice().sort(), ['diagnostics_page', 'sessions'],
    'focus started the deferred controllers');
assert.strictEqual(d.activeElement, action, 'the action holds focus before the press');
` + press + `
await drain();
assert.strictEqual(panel.hidden, true, 'the activation waits for the controller');
assert.strictEqual(w.__focusCalls, 0, 'nothing activated before the controller arrived');
assert.deepStrictEqual(errors, [], 'the early press raised no error');

// The ordinary status tick repaints the identical issue as a fresh row node.
w.vpnTestStatusPayload = originalStatus;
await w.vpnTickOnce();
const refreshedRow = rowContaining('High forward write latency');
assert(refreshedRow !== row, 'the status tick replaced the row node');
assert.strictEqual(refreshedRow.getAttribute('data-issue-key'), issueKey,
    'the refreshed row is the same issue identity');
const refreshedAction = refreshedRow.querySelector('button');
assert.notStrictEqual(refreshedAction, action, 'the action node is a new element');
assert.strictEqual(action.isConnected, false, 'the pressed node was detached by the refresh');
assert.strictEqual(panel.hidden, true, 'the refresh alone must not activate');
assert.strictEqual(w.__focusCalls, 0, 'the refresh alone must not activate');

// Release the diagnostics controller: the accepted intent delivers once.
const releaseDiag = w.__releaseModule['diagnostics_page'];
assert.strictEqual(typeof releaseDiag, 'function', 'diagnostics controller is still held');
delete w.__releaseModule['diagnostics_page'];
releaseDiag();
w.__wrapFocusCounter();
await drain();
assert.strictEqual(w.__focusCalls, 1, 'exactly one activation delivered after the refresh');
assert.strictEqual(panel.hidden, false, 'the matching detail opened');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true', 'the owning disclosure reports expanded');
assert.strictEqual(d.activeElement.id, owner, 'focus landed on the heading that owns the percentile readout');
assert(w.isVisible(d.activeElement), 'the focused heading is visible');
assert(d.getElementById('vpn-diag-lat-percentiles').textContent.includes('220.0'),
    'the readout holds the measured value');
assert(refreshedAction.isConnected, 'the refreshed row stayed in place');
assert.deepStrictEqual(errors, []);
await drain();
assert.strictEqual(w.__focusCalls, 1, 'no duplicate activation followed');
`
}

func TestVPN1166ProblemActivationSurvivesStatusRefresh(t *testing.T) {
	p95 := vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{
		P95HealthMS: 220, P95HealthSamples: 40, P95HealthWindowSec: 60,
		StallsRecent: 0, StallsWindowSec: 30,
	}, vpn.DropCategoryBreakdown{})
	vpn1166RequireCondition(t, p95, "High forward write latency", "latency", "DEGRADED")
	payload := vpn1166ProducerPayload(t, p95)

	t.Run("EnterArm", func(t *testing.T) {
		runVPN1166ColdLoadScript(t, payload, vpn1166RefreshArmBody(vpn1166RefreshPressEnter), "VPN1166_OWNS_REFRESH_ENTER_OK")
	})
	t.Run("SpaceArm", func(t *testing.T) {
		runVPN1166ColdLoadScript(t, payload, vpn1166RefreshArmBody(vpn1166RefreshPressSpace), "VPN1166_OWNS_REFRESH_SPACE_OK")
	})
	t.Run("ClickArm", func(t *testing.T) {
		runVPN1166ColdLoadScript(t, payload, vpn1166RefreshArmBody(vpn1166RefreshPressClick), "VPN1166_OWNS_REFRESH_CLICK_OK")
	})
}

// TestVPN1166RemovedOrChangedIssueDropsAcceptedIntent is the inverse identity
// control: a refresh that removes the issue or replaces it with a different one
// must discard the accepted intent without activating anything, and a later
// explicit press must still work.
func TestVPN1166RemovedOrChangedIssueDropsAcceptedIntent(t *testing.T) {
	p95 := vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{
		P95HealthMS: 220, P95HealthSamples: 40, P95HealthWindowSec: 60,
		StallsRecent: 0, StallsWindowSec: 30,
	}, vpn.DropCategoryBreakdown{})
	vpn1166RequireCondition(t, p95, "High forward write latency", "latency", "DEGRADED")
	payload := vpn1166ProducerPayload(t, p95)

	t.Run("RemovedIssue", func(t *testing.T) {
		runVPN1166ColdLoadScript(t, payload, `
const panel = d.getElementById('vpn-diagnostics');
const entry = d.getElementById('vpn-advanced-entry');
const owner = sectionOwnerOf('vpn-diag-lat-percentiles');
const originalStatus = JSON.parse(JSON.stringify(w.vpnTestStatusPayload));
const row = rowContaining('High forward write latency');
const action = row.querySelector('button');
action.focus();
await drain();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter);
await drain();
assert.strictEqual(enter.defaultPrevented, true, 'the press was accepted while the controller loaded');
assert.strictEqual(w.__focusCalls, 0);
assert.strictEqual(panel.hidden, true);
assert.deepStrictEqual(errors, []);

// The refreshed status no longer carries the issue at all.
w.vpnTestStatusPayload = { forwarder_available: true, health_assessment: { status: 'HEALTHY', conditions: [] } };
await w.vpnTickOnce();
const list = d.getElementById('vpn-fwd-problem-list');
assert.strictEqual(list.children.length, 0, 'the refreshed status cleared the issue');
assert.strictEqual(list.hidden, true);

// The controller arrives afterwards: the vanished intent must be dropped.
const releaseDiag = w.__releaseModule['diagnostics_page'];
assert.strictEqual(typeof releaseDiag, 'function');
delete w.__releaseModule['diagnostics_page'];
releaseDiag();
w.__wrapFocusCounter();
await drain();
assert.strictEqual(w.__focusCalls, 0, 'the vanished issue must not activate');
assert.strictEqual(panel.hidden, true, 'nothing opened for a vanished issue');
assert.notStrictEqual(d.activeElement.id, owner, 'focus was not moved to the detail');
assert.deepStrictEqual(errors, []);

// A later explicit press on the re-reported issue still works.
w.vpnTestStatusPayload = originalStatus;
await w.vpnTickOnce();
const laterAction = rowContaining('High forward write latency').querySelector('button');
laterAction.focus();
const retry = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
laterAction.dispatchEvent(retry);
assert.strictEqual(retry.defaultPrevented, true, 'the later explicit press is accepted');
assert.strictEqual(w.__focusCalls, 1, 'the later explicit press activates the row');
assert.strictEqual(panel.hidden, false);
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true');
assert.strictEqual(d.activeElement.id, owner);
assert.deepStrictEqual(errors, []);
`, "VPN1166_OWNS_REMOVED_DROP_OK")
	})

	t.Run("ChangedIssueIdentity", func(t *testing.T) {
		runVPN1166ColdLoadScript(t, payload, `
const panel = d.getElementById('vpn-diagnostics');
const entry = d.getElementById('vpn-advanced-entry');
const owner = sectionOwnerOf('vpn-diag-lat-percentiles');
const stallOwner = sectionOwnerOf('vpn-diag-write-stalls-recent');
assert.notStrictEqual(owner, stallOwner);
const row = rowContaining('High forward write latency');
const issueKey = row.getAttribute('data-issue-key');
const action = row.querySelector('button');
action.focus();
await drain();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter);
await drain();
assert.strictEqual(enter.defaultPrevented, true, 'the press was accepted while the controller loaded');
assert.strictEqual(panel.hidden, true);

// The refreshed status replaces the issue with a different one (stall, not p95).
w.vpnTestStatusPayload = {
    forwarder_available: true,
    health_assessment: {
        status: 'DEGRADED',
        conditions: [{ severity: 'DEGRADED', category: 'latency', message: 'Device write stall: in-flight write blocked for 1200ms' }]
    }
};
await w.vpnTickOnce();
const stallRow = rowContaining('Device write stall');
assert.notStrictEqual(stallRow.getAttribute('data-issue-key'), issueKey,
    'the refreshed row is a different issue identity');

const releaseDiag = w.__releaseModule['diagnostics_page'];
delete w.__releaseModule['diagnostics_page'];
releaseDiag();
w.__wrapFocusCounter();
await drain();
assert.strictEqual(w.__focusCalls, 0, 'the replaced issue must not activate');
assert.strictEqual(panel.hidden, true);
assert.notStrictEqual(d.activeElement.id, owner, 'focus did not follow the vanished issue');
assert.deepStrictEqual(errors, []);

// Pressing the new issue explicitly works on its own destination.
const stallAction = stallRow.querySelector('button');
stallAction.focus();
const retry = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
stallAction.dispatchEvent(retry);
assert.strictEqual(retry.defaultPrevented, true);
assert.strictEqual(w.__focusCalls, 1, 'the explicit press on the new issue activates once');
assert.strictEqual(panel.hidden, false);
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true');
assert.strictEqual(d.activeElement.id, stallOwner, 'the new issue lands on its own owner');
assert.deepStrictEqual(errors, []);
`, "VPN1166_OWNS_CHANGED_DROP_OK")
	})
}

const vpn1166SessionPayload = `{"forwarder_available":true,"health_assessment":{"status":"CRITICAL","conditions":[{"severity":"CRITICAL","category":"routing","message":"Active session has no forwarder route","session_id":"S-1"}]}}`

// TestVPN1166ReversedModuleDeliverySessionInspect covers the reversed module
// schedule: diagnostics_page.js evaluates while sessions.js is still pending. A
// press on a session Inspect action is accepted and delivered once the sessions
// controller and its first successful read have arrived.
func TestVPN1166ReversedModuleDeliverySessionInspect(t *testing.T) {
	t.Run("SessionsArriveAfterDiagnostics", func(t *testing.T) {
		runVPN1166ColdLoadScript(t, vpn1166SessionPayload, `
const panel = d.getElementById('vpn-diagnostics');
const entry = d.getElementById('vpn-advanced-entry');
const row = rowContaining('Active session has no forwarder route');
const action = row.querySelector('button');
assert.strictEqual(action.textContent, w._('vpn_issue_inspect_session'), 'session label stays Inspect session');
action.focus();
await drain();
assert.deepStrictEqual(w.__loadRequests.slice().sort(), ['diagnostics_page', 'sessions'],
    'focus started the deferred controllers');

// Deliver diagnostics_page first; sessions stays pending.
const releaseDiag = w.__releaseModule['diagnostics_page'];
assert.strictEqual(typeof releaseDiag, 'function');
delete w.__releaseModule['diagnostics_page'];
releaseDiag();
w.__wrapFocusCounter();
await drain();
assert.strictEqual(typeof w.vpnFocusIssueTarget, 'function', 'the diagnostics controller evaluated first');
assert.strictEqual(w.vpnModuleRegistered('sessions'), false, 'sessions has not evaluated yet');

const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter);
await drain();
assert.strictEqual(enter.defaultPrevented, true, 'the accepted key is consumed');
assert.deepStrictEqual(errors, [], 'no ReferenceError while sessions is missing');
assert.strictEqual(w.__focusCalls, 0, 'nothing activates before the session read settles');
assert.strictEqual(panel.hidden, true);
assert.strictEqual(d.activeElement, action, 'focus stays on the button while sessions is pending');

// Deliver sessions: the first successful read contains S-1.
const releaseSessions = w.__releaseModule['sessions'];
assert.strictEqual(typeof releaseSessions, 'function');
delete w.__releaseModule['sessions'];
releaseSessions();
await drain();
assert.strictEqual(w.__focusCalls, 1, 'exactly one session activation on arrival');
const tr = w.vpnFindSessionRow('S-1');
assert(tr, 'the session row exists');
assert(tr.classList.contains('row-expanded'), 'the session drilldown is open');
const cell = tr.querySelector('[data-action="vpn-toggle-session"]');
assert(cell && d.activeElement === cell, 'focus landed on the affected session action cell');
assert.strictEqual(d.activeElement.getAttribute('data-session-id'), 'S-1');
assert.strictEqual(w.vpnSessionsFilterOnlyProblems, false, 'the filter stays cleared');
assert.strictEqual(panel.hidden, true, 'session Inspect never opens Advanced Diagnostics');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'false');
assert.deepStrictEqual(errors, []);

// A later successful refresh of the same session data must not re-deliver.
await w.vpnLoadSessions();
w.vpnRenderSessionsFromCache();
await drain();
assert.strictEqual(w.__focusCalls, 1, 'a settled intent is never delivered a second time');
`, "VPN1166_OWNS_REVERSED_OK")
	})

	t.Run("PendingReadThenSuccess", func(t *testing.T) {
		runVPN1166ColdLoadScript(t, vpn1166SessionPayload, `
const panel = d.getElementById('vpn-diagnostics');
const action = rowContaining('Active session has no forwarder route').querySelector('button');
action.focus();
await drain();
const releaseDiag = w.__releaseModule['diagnostics_page'];
delete w.__releaseModule['diagnostics_page'];
releaseDiag();
w.__wrapFocusCounter();
await drain();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter);
await drain();
assert.strictEqual(enter.defaultPrevented, true);
assert.deepStrictEqual(errors, []);

// Hold the first sessions read open so it is genuinely still pending.
let releaseRead;
w.vpnTestSessionsGate = new Promise(function (resolve) { releaseRead = resolve; });
const releaseSessions = w.__releaseModule['sessions'];
delete w.__releaseModule['sessions'];
releaseSessions();
await drain();
assert.strictEqual(w.__focusCalls, 0, 'a pending read is not treated as an absent session');
assert.strictEqual(d.activeElement, action, 'focus is not moved to the missing-session fallback');
assert.strictEqual(panel.hidden, true);
assert.deepStrictEqual(errors, []);

releaseRead();
w.vpnTestSessionsGate = null;
await drain();
assert.strictEqual(w.__focusCalls, 1, 'the read success delivers the session once');
const tr = w.vpnFindSessionRow('S-1');
assert(tr && tr.classList.contains('row-expanded'), 'the session row is revealed after the read succeeds');
const cell = tr.querySelector('[data-action="vpn-toggle-session"]');
assert(cell && d.activeElement === cell, 'focus lands on the revealed session action cell');
assert.strictEqual(panel.hidden, true);
assert.deepStrictEqual(errors, []);
await drain();
assert.strictEqual(w.__focusCalls, 1, 'no duplicate activation');
`, "VPN1166_OWNS_PENDING_READ_OK")
	})

	t.Run("RefusedReadIsNotAbsence", func(t *testing.T) {
		runVPN1166ColdLoadScript(t, vpn1166SessionPayload, `
const panel = d.getElementById('vpn-diagnostics');
const summary = d.getElementById('vpn-fwd-headline-summary');
const action = rowContaining('Active session has no forwarder route').querySelector('button');
const realGet = w.API.get;
let refuseNextSessionRead = true;
w.API.get = function (ep) {
    if (ep === '/api/vpn/sessions' && refuseNextSessionRead) {
        refuseNextSessionRead = false;
        return Promise.reject(new Error('sessions endpoint refused'));
    }
    return realGet.call(w.API, ep);
};
action.focus();
await drain();
const releaseDiag = w.__releaseModule['diagnostics_page'];
delete w.__releaseModule['diagnostics_page'];
releaseDiag();
w.__wrapFocusCounter();
await drain();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter);
await drain();
assert.strictEqual(enter.defaultPrevented, true);
const releaseSessions = w.__releaseModule['sessions'];
delete w.__releaseModule['sessions'];
releaseSessions();
await drain();
assert.strictEqual(w.__focusCalls, 0, 'a refused read is not treated as an absent session');
assert.strictEqual(panel.hidden, true);
assert.notStrictEqual(d.activeElement.id, 'vpn-troubleshooting-title',
    'focus is not moved to the missing-session heading');
assert(!summary || !summary.textContent.includes(w._('vpn_issue_entity_missing_session')),
    'no missing-session statement is made from a refused read');
assert.deepStrictEqual(errors, []);

// The next successful read (the poll's own read + render seam) settles it.
await w.vpnLoadSessions();
w.vpnRenderSessionsFromCache();
await drain();
assert.strictEqual(w.__focusCalls, 1, 'the later successful read delivers the session once');
const tr = w.vpnFindSessionRow('S-1');
assert(tr && tr.classList.contains('row-expanded'), 'the session row is revealed');
const cell = tr.querySelector('[data-action="vpn-toggle-session"]');
assert(cell && d.activeElement === cell, 'focus lands on the revealed session action cell');
assert.strictEqual(panel.hidden, true);
assert.deepStrictEqual(errors, []);
await drain();
assert.strictEqual(w.__focusCalls, 1, 'no duplicate activation');
`, "VPN1166_OWNS_REFUSED_READ_OK")
	})
}

// TestVPN1166GenuineAbsenceKeepsMissingFallback is the positive control for the
// settled-read rule: after a successful read that does not contain the session,
// the existing missing-entity explanation and heading are used.
func TestVPN1166GenuineAbsenceKeepsMissingFallback(t *testing.T) {
	payload := `{"forwarder_available":true,"health_assessment":{"status":"CRITICAL","conditions":[{"severity":"CRITICAL","category":"routing","message":"Active session has no forwarder route","session_id":"S-MISSING"}]}}`
	runVPN1166ColdLoadScript(t, payload, `
const panel = d.getElementById('vpn-diagnostics');
const action = rowContaining('Active session has no forwarder route').querySelector('button');
action.focus();
await drain();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter);
await drain();
assert.strictEqual(enter.defaultPrevented, true, 'the early press is accepted');
assert.strictEqual(panel.hidden, true);
w.__deliverDeferredSection();
w.__wrapFocusCounter();
await drain();
assert.strictEqual(w.__focusCalls, 1, 'the settled successful read delivered the inspection once');
const tr = w.vpnFindSessionRow('S-MISSING');
assert.strictEqual(tr, null, 'the session really is absent from the successful read');
assert.strictEqual(w.vpnFindSessionRow('S-1') !== null, true, 'the successful read carried another session');
assert.strictEqual(d.activeElement.id, 'vpn-troubleshooting-title', 'focus lands on the connection destination');
assert.strictEqual(d.getElementById('vpn-fwd-headline-summary').textContent,
    w._('vpn_issue_entity_missing_session'), 'the missing-session explanation is preserved');
assert.strictEqual(panel.hidden, true, 'session Inspect never opens Advanced Diagnostics');
assert.deepStrictEqual(errors, []);
`, "VPN1166_OWNS_ABSENCE_FALLBACK_OK")
}
