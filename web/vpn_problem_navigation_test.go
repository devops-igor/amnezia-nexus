package web

import (
	"strings"
	"testing"
)

// Inspect navigation regressions.
//
// Two defects were reported by the owner and reproduced in source:
//
//   - the backend match compared the problem's backend TUNNEL id (the payload's
//     backend_id, populated from the session/route tunnel id) against the row's
//     SERVER id, so a backend whose two ids differ could never be found;
//   - the no-entity fallback always landed on the sessions card heading, so a
//     backend-scoped global condition put the operator in the sessions table.
//
// The backend inventory is its own document now, so a backend Inspect is a
// cross-document handoff. These tests assert what the diagnostics side actually
// does — which id it carries, and where it goes — while the row-level reveal is
// asserted on the backends document (see the reveal tests). Each pair includes a
// control that must stay green so a fix cannot pass by swapping one wrong
// destination for another.

// navigationBindingPrelude records the handoff destination instead of driving a
// real navigation, so the decision is observable without leaving the document.
const navigationBindingPrelude = `
assert.strictEqual(typeof w.vpnFocusIssueTarget, 'function',
    'the JSDOM window must bind vpnFocusIssueTarget from the diagnostics controller');
w.__navDestinations = [];
// The stub records the FRAGMENT the real seam navigates to. On the merged page the
// inventory is a section of this document, so the destination is a local hash rather
// than a path on another document.
w.vpnNavigateToBackends = function (targetId) {
    w.__navDestinations.push('#' + targetId);
    if (targetId.startsWith('vpn-inspect-')) w.history.replaceState(null, '', '#vpn-inspect-' + targetId.slice('vpn-inspect-'.length));
};
function lastDestination() {
    return w.__navDestinations.length ? w.__navDestinations[w.__navDestinations.length - 1] : null;
}
`

// runVPNProblemNavigationScript requires the harness to execute, even locally.
// The shared fixture's optional dependency probe can skip before any assertion
// runs, leaving the enclosing test and package green.
func runVPNProblemNavigationScript(t *testing.T, assertions, wantToken string) {
	t.Helper()
	fixture := NewVPNTestFixtureForPage(t, "vpn_diagnostics")
	if fixture.NodePath == "" {
		t.Fatal("Inspect navigation tests require Node.js (see CONTRIBUTING.md)")
	}
	script := fixture.BuildJSDOMHarness(JSDOMHarnessOptions{ExtraJS: navigationBindingPrelude + assertions})
	out, err := execNodeScript(fixture.NodePath, script)
	if err != nil {
		t.Fatalf("navigation script failed: %v\nOutput:\n%s", err, out)
	}
	if strings.HasPrefix(string(out), "JSDOM_NOT_AVAILABLE:") {
		t.Fatalf("Inspect navigation tests require jsdom; install it and set NODE_PATH (see CONTRIBUTING.md):\n%s", out)
	}
	if !strings.HasSuffix("\n"+strings.TrimSpace(string(out)), "\n"+wantToken) {
		t.Fatalf("navigation script did not report %q\nOutput:\n%s", wantToken, out)
	}
}

// TestVPN955BackendInspectMatchesBackendIdentity proves the handoff carries the
// backend's TUNNEL id, never its server id. The ids are deliberately distinct: a
// test using equal ids would pass on the broken comparison.
func TestVPN955BackendInspectMatchesBackendIdentity(t *testing.T) {
	t.Run("DistinctTunnelAndServerIds", func(t *testing.T) {
		runVPNProblemNavigationScript(t, `
(() => {
const assert = require('assert');
const d = w.document;

// The diagnostics payload reports backend_id from the session/route tunnel id.
// These two backends sit on servers 7 and 8, so the two id spaces differ.
d.getElementById('vpn-advanced-entry').focus();
assert.strictEqual(d.activeElement.id, 'vpn-advanced-entry', 'focus starts on the diagnostics entry');

w.vpnRenderForwarderHealth({
    forwarder_available: true,
    health_assessment: {
        status: 'CRITICAL',
        actionable_problems: [{ severity: 'CRITICAL', message: 'Backend unhealthy', backend_id: 43, category: 'backend' }]
    }
});
assert.strictEqual(d.getElementById('vpn-diagnostics').hidden, true, 'diagnostics stayed closed');
assert.strictEqual(d.activeElement.id, 'vpn-advanced-entry', 'rendering alone must not move focus');
assert.deepStrictEqual(w.__navDestinations, [], 'rendering alone must not navigate');

const summary = d.getElementById('vpn-fwd-headline-summary');
const summaryBefore = summary ? summary.textContent : '';

d.getElementById('vpn-fwd-problem-list').children[0].children[1].click();

assert.strictEqual(w.vpnConsumeBackendHandoff(), '43', 'the handoff carries tunnel 43, not server 8');
assert(lastDestination().startsWith('#vpn-inspect-'), 'and it goes to its identified inventory arrival in this document');
assert.strictEqual(w.vpnConsumeBackendHandoff(), null, 'the one-shot slot is consumed exactly once');
assert.strictEqual(d.getElementById('vpn-diagnostics').hidden, true, 'Inspect never opens Advanced Diagnostics');
if (summary) {
    assert(!summary.textContent.includes('no longer in the current list'),
        'the diagnostics page makes no missing statement about a backend it cannot see');
    assert.strictEqual(summary.textContent, summaryBefore, 'a backend Inspect leaves the headline summary alone');
}
console.log('VPN955_R7_BACKEND_DISTINCT_IDS_OK');
})();
`, "VPN955_R7_BACKEND_DISTINCT_IDS_OK")
	})

	t.Run("EqualTunnelAndServerIdsCarryTheSameId", func(t *testing.T) {
		// Control: the behaviour that already worked must keep working.
		runVPNProblemNavigationScript(t, `
(() => {
const assert = require('assert');
const d = w.document;
w.vpnRenderForwarderHealth({
    forwarder_available: true,
    health_assessment: {
        status: 'CRITICAL',
        actionable_problems: [{ severity: 'CRITICAL', message: 'Backend unhealthy', backend_id: 9, category: 'backend' }]
    }
});
d.getElementById('vpn-fwd-problem-list').children[0].children[1].click();
assert.strictEqual(w.vpnConsumeBackendHandoff(), '9', 'a backend whose ids are equal still hands off its id');
assert(lastDestination().startsWith('#vpn-inspect-'), 'and reaches its identified inventory arrival');
console.log('VPN955_R7_BACKEND_EQUAL_IDS_OK');
})();
`, "VPN955_R7_BACKEND_EQUAL_IDS_OK")
	})

	t.Run("UnlistedBackendStillHandsOffRatherThanClaimingMissing", func(t *testing.T) {
		// The diagnostics document cannot know whether the backend exists: it holds no
		// inventory. It hands the id over and says nothing; the destination reports a
		// missing row only after its own successful read.
		runVPNProblemNavigationScript(t, `
(() => {
const assert = require('assert');
const d = w.document;
w.vpnRenderForwarderHealth({
    forwarder_available: true,
    health_assessment: {
        status: 'CRITICAL',
        actionable_problems: [{ severity: 'CRITICAL', message: 'Backend unhealthy', backend_id: 999, category: 'backend' }]
    }
});
d.getElementById('vpn-fwd-problem-list').children[0].children[1].click();
assert.strictEqual(w.vpnConsumeBackendHandoff(), '999', 'the unknown id is handed over for the destination to judge');
const summary = d.getElementById('vpn-fwd-headline-summary');
assert(summary && !summary.textContent.includes('no longer in the current list'),
    'the diagnostics page does not claim a backend is missing');
console.log('VPN955_R7_BACKEND_ABSENT_OK');
})();
`, "VPN955_R7_BACKEND_ABSENT_OK")
	})
}

// TestVPN955GlobalConditionDestinationIsCategoryAware proves the no-entity
// fallback routes by category: a backend-scoped global condition belongs on the
// backends document, while a non-backend global condition opens the Advanced
// Diagnostics section that reports its measurement and focuses that section. Both
// are asserted in one run so the fix cannot pass by repointing every global
// fallback at the backends page.
func TestVPN955GlobalConditionDestinationIsCategoryAware(t *testing.T) {
	runVPNProblemNavigationScript(t, `
(() => {
const assert = require('assert');
const d = w.document;
const entry = d.getElementById('vpn-advanced-entry');
const panel = d.getElementById('vpn-diagnostics');
const runtimeTitle = d.getElementById('vpn-runtime-details-title');
assert(runtimeTitle, 'the runtime detail heading exists in the template');

// 1. A backend-scoped global condition: no entity id, category backend. This is
// "No healthy backends available to route traffic" from the diagnostics engine.
entry.focus();
w.vpnRenderForwarderHealth({
    forwarder_available: true,
    health_assessment: {
        status: 'CRITICAL',
        conditions: [{ severity: 'CRITICAL', category: 'backend', message: 'No healthy backends available to route traffic' }]
    }
});
const list = d.getElementById('vpn-fwd-problem-list');
assert.strictEqual(list.children.length, 1, 'the global condition is listed once');
assert(list.children[0].textContent.includes('No healthy backends available'), 'and it carries the backend explanation');
list.children[0].children[1].click();
assert.strictEqual(lastDestination(), '#backends', 'a backend-scoped global condition lands on the inventory section in this document');
assert.strictEqual(w.vpnConsumeBackendHandoff(), null, 'with no entity id there is no one-shot handoff to replay');

// 2. A non-backend global engine condition: no entity id, but the condition is
// reported by the Runtime Details section, so Show details opens Advanced
// Diagnostics and lands on that section instead of the sessions heading.
w.vpnRenderForwarderHealth({
    forwarder_available: true,
    health_assessment: {
        status: 'CRITICAL',
        conditions: [{ severity: 'CRITICAL', category: 'engine', message: 'Forwarder dataplane is not active' }]
    }
});
const list2 = d.getElementById('vpn-fwd-problem-list');
assert.strictEqual(list2.children.length, 1, 'the second global condition is listed once');
assert(list2.children[0].textContent.includes('Forwarder dataplane is not active'), 'and it carries the engine explanation');
assert.strictEqual(panel.hidden, true, 'rendering the condition alone keeps Advanced Diagnostics closed');
list2.children[0].children[1].click();
assert.strictEqual(panel.hidden, false, 'Show details opens the panel that holds the matching detail');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true', 'the owning disclosure reports expanded');
assert.strictEqual(d.activeElement, runtimeTitle, 'focus lands on the runtime section that reports the condition');
assert.strictEqual(w.__navDestinations.length, 1, 'a global detail never navigates away from diagnostics');
console.log('VPN955_R7_GLOBAL_DESTINATION_OK');
})();
`, "VPN955_R7_GLOBAL_DESTINATION_OK")
}

// TestVPN955GlobalDestinationMappingIsAnAllowList proves the category routing is an
// explicit allow list rather than a default: known non-backend categories map to
// the detail section that reports them, and an unlisted category keeps the existing
// connection destination, so a future category cannot be silently pulled onto the
// backends card or an unrelated section by a fallback. The `latency` category is
// not decided by its name: it carries both the recent-window percentile and the
// write-stall counters, and each lands on the template section that owns the
// readout it reports.
func TestVPN955GlobalDestinationMappingIsAnAllowList(t *testing.T) {
	runVPNProblemNavigationScript(t, `
(() => {
const assert = require('assert');
const d = w.document;
assert.strictEqual(typeof w.vpnIssueDestinationHeading, 'function', 'the mapping is reachable from the page');
// Listed: the backend surface. The payload's category is compared case-insensitively
// because it arrives as a JSON string, but no trimming is claimed: nothing in the
// diagnostics payload pads a category.
['backend', 'BACKEND'].forEach(function (c) {
    assert.strictEqual(w.vpnIssueDestinationHeading(c), 'backends',
        'category ' + JSON.stringify(c) + ' resolves to the backends surface');
});
// Listed non-backend categories: the detail section that reports their measurement.
['routing', 'drops', 'queue_pressure', 'dataplane'].forEach(function (c) {
    assert.strictEqual(w.vpnIssueDestinationHeading(c), 'vpn-routing-drops-title',
        'category ' + JSON.stringify(c) + ' resolves to the routing and drops section');
});
['engine', 'peer_sync', 'virtual_tun'].forEach(function (c) {
    assert.strictEqual(w.vpnIssueDestinationHeading(c), 'vpn-runtime-details-title',
        'category ' + JSON.stringify(c) + ' resolves to the runtime details section');
});
// latency is one category over two distinct measurements rendered in two
// different sections, so its destination comes from the measurement the condition
// names rather than from the category alone. The expected heading is derived from
// the shipped template: the diagnostic section holding a readout names itself.
function ownerOfReadout(id) {
    const el = d.getElementById(id);
    assert(el, 'the template carries the readout ' + id);
    const section = el.closest('section.vpn-diag-section');
    assert(section, id + ' sits inside a diagnostic section');
    return section.getAttribute('aria-labelledby');
}
const p95Owner = ownerOfReadout('vpn-diag-lat-percentiles');
const stallOwner = ownerOfReadout('vpn-diag-write-stalls-recent');
assert.notStrictEqual(p95Owner, stallOwner, 'the two latency readouts are owned by different sections');
assert.strictEqual(p95Owner, 'vpn-traffic-performance-title');
assert.strictEqual(stallOwner, 'vpn-runtime-details-title');
[
    ['High forward write latency: p95 is 220.0ms over the last 60s', p95Owner],
    ['Elevated forward write latency: p95 is 60.0ms over the last 60s', p95Owner],
    ['Device write stall: in-flight write blocked for 1200ms', stallOwner],
    ['Slow in-flight write: in progress for 250ms', stallOwner],
    ['Active device write errors: 3.0 errors/sec detected', stallOwner],
    ['', stallOwner]
].forEach(function (c) {
    assert.strictEqual(w.vpnIssueDestinationHeading('latency', c[0]), c[1],
        'latency condition ' + JSON.stringify(c[0]) + ' lands on the section owning the readout it reports');
});
// Unlisted: everything else keeps the connection destination, including the empty
// and missing cases that reach the fallback with no category at all.
['sessions', '', undefined, null].forEach(function (c) {
    assert.strictEqual(w.vpnIssueDestinationHeading(c), 'vpn-troubleshooting-title',
        'category ' + JSON.stringify(c) + ' keeps the connection destination');
});
console.log('VPN955_R7_DESTINATION_MAPPING_OK');
})();
`, "VPN955_R7_DESTINATION_MAPPING_OK")
}

// TestVPN1166GlobalConditionShowDetailsRevealsDetailSection proves the owner's
// reported defect: a global drops condition with no entity id offers Show details,
// and the action reveals the matching Advanced Diagnostics section and moves focus
// to it, while initial render and polls never auto-expand the panel. It also keeps
// the negative direction (an unlisted category stays on the visible connection
// destination without opening diagnostics) and exercises Enter and Space.
func TestVPN1166GlobalConditionShowDetailsRevealsDetailSection(t *testing.T) {
	runVPNProblemNavigationScript(t, `
(() => {
const assert = require('assert');
const d = w.document;
const panel = d.getElementById('vpn-diagnostics');
const entry = d.getElementById('vpn-advanced-entry');
const routingTitle = d.getElementById('vpn-routing-drops-title');
const runtimeTitle = d.getElementById('vpn-runtime-details-title');
const sessionsTitle = d.getElementById('vpn-troubleshooting-title');
assert(routingTitle, 'the routing and drops heading exists in the template');
assert(runtimeTitle, 'the runtime details heading exists in the template');

entry.focus();
assert.strictEqual(d.activeElement, entry, 'focus starts on the diagnostics entry');

function renderDrops() {
    w.vpnRenderForwarderHealth({
        forwarder_available: true,
        health_assessment: {
            status: 'CRITICAL',
            conditions: [{
                severity: 'CRITICAL',
                category: 'drops',
                message: 'Return-path injection failures: 3.0 errors/sec; decrypted replies are being refused at the client ingress hop'
            }]
        }
    });
}

// 1. Initial render and a poll must not open the technical layout.
renderDrops();
assert.strictEqual(panel.hidden, true, 'initial critical condition must not auto-expand diagnostics');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'false', 'the disclosure stays collapsed');
assert.strictEqual(d.activeElement, entry, 'rendering alone must not move focus');
renderDrops();
assert.strictEqual(panel.hidden, true, 'a poll must not auto-expand diagnostics');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'false', 'the disclosure stays collapsed on poll');

const list = d.getElementById('vpn-fwd-problem-list');
assert.strictEqual(list.children.length, 1, 'the global drops condition is listed once');
assert(list.children[0].textContent.includes('Return-path injection failures'), 'the row names the condition');
const action = list.children[0].children[1];
assert.strictEqual(action.tagName, 'BUTTON', 'the action is a real button');
assert.strictEqual(action.type, 'button', 'the action does not submit a form');
assert.strictEqual(action.textContent, w._('vpn_issue_inspect'), 'the label is the existing Show details label');

// 2. Keyboard activation opens the matching section and focuses what opened.
action.focus();
assert.strictEqual(d.activeElement, action, 'the action is focusable');
action.dispatchEvent(new w.KeyboardEvent('keydown', {key: 'a', bubbles: true, cancelable: true}));
assert.strictEqual(panel.hidden, true, 'a non-activation key leaves diagnostics closed');
assert.strictEqual(d.activeElement, action, 'a non-activation key leaves focus on the action');
const enter = new w.KeyboardEvent('keydown', {key: 'Enter', bubbles: true, cancelable: true});
action.dispatchEvent(enter);
assert.strictEqual(enter.defaultPrevented, true, 'Enter activation is consumed once');
assert.strictEqual(panel.hidden, false, 'Show details opens Advanced Diagnostics');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true', 'the owning disclosure reports expanded');
assert.strictEqual(list.hidden, false, 'the Active problems list stays visible');
assert.strictEqual(list.children.length, 1, 'the Active problems row stays in place');
assert.strictEqual(d.getElementById('vpn-active-problems-card').hidden, false, 'the Active problems card stays visible');
assert.strictEqual(d.activeElement, routingTitle, 'focus lands on the routing and drops section heading');
assert.strictEqual(routingTitle.getAttribute('tabindex'), '-1', 'the landing heading is programmatically focusable');
assert(routingTitle.closest('#vpn-diagnostics') === panel, 'the focused detail lives inside the opened panel');

// 3. A second Show details on the already-open detail keeps it open and refocuses.
entry.focus();
list.children[0].children[1].click();
assert.strictEqual(panel.hidden, false, 'a second Show details keeps the panel open');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true');
assert.strictEqual(d.activeElement, routingTitle, 'a second Show details refocuses the same detail');

// 4. An engine condition opens the runtime section, through Space activation.
w.vpnSetDiagnosticsOpen(false);
w.vpnRenderForwarderHealth({
    forwarder_available: true,
    health_assessment: {
        status: 'CRITICAL',
        conditions: [{severity: 'CRITICAL', category: 'engine', message: 'Forwarder dataplane is not active'}]
    }
});
const engineAction = d.getElementById('vpn-fwd-problem-list').children[0].children[1];
engineAction.focus();
const space = new w.KeyboardEvent('keydown', {key: ' ', bubbles: true, cancelable: true});
engineAction.dispatchEvent(space);
assert.strictEqual(space.defaultPrevented, true, 'Space activation is consumed once');
assert.strictEqual(panel.hidden, false, 'Space opens the runtime detail section');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true');
assert.strictEqual(d.activeElement, runtimeTitle, 'focus lands on the runtime details heading');

// 5. An unlisted category with no matching detail section keeps the connection
// destination and does not open Advanced Diagnostics.
w.vpnSetDiagnosticsOpen(false);
w.vpnRenderForwarderHealth({
    forwarder_available: true,
    health_assessment: {
        status: 'WARNING',
        conditions: [{severity: 'WARNING', category: 'sessions', message: 'Stale upstream handshake'}]
    }
});
d.getElementById('vpn-fwd-problem-list').children[0].children[1].click();
assert.strictEqual(panel.hidden, true, 'an unmapped category does not open an unrelated technical panel');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'false');
assert.strictEqual(d.activeElement, sessionsTitle, 'an unmapped category keeps the visible connection destination');
console.log('VPN1166_GLOBAL_DETAILS_OK');
})();
`, "VPN1166_GLOBAL_DETAILS_OK")
}

// TestVPN1166MixedProblemControlsRemainIntact proves the global-condition fix did
// not take over the other Active problems controls: in one mixed list a session row
// still reveals its own drill-down and focuses its action cell, and a backend row
// still hands its tunnel id to the backends destination, with neither opening
// Advanced Diagnostics. The global drops row in the same list opens only the
// matching detail section.
func TestVPN1166MixedProblemControlsRemainIntact(t *testing.T) {
	runVPNProblemNavigationScript(t, `
(() => {
const assert = require('assert');
const d = w.document;
const panel = d.getElementById('vpn-diagnostics');
const entry = d.getElementById('vpn-advanced-entry');
const routingTitle = d.getElementById('vpn-routing-drops-title');

w.vpnLastSessions = { sessions: [{ session_id: 'S-1166', username: 'alice', status: 'active' }] };
w.renderSessions(w.vpnLastSessions.sessions);

entry.focus();
w.vpnRenderForwarderHealth({
    forwarder_available: true,
    health_assessment: {
        status: 'CRITICAL',
        conditions: [
            {severity: 'CRITICAL', category: 'drops', message: 'Return-path injection failures: 3.0 errors/sec'},
            {severity: 'CRITICAL', category: 'routing', message: 'Active session has no forwarder route', session_id: 'S-1166'},
            {severity: 'CRITICAL', category: 'backend', message: 'Backend unhealthy', backend_id: 43}
        ]
    }
});
assert.strictEqual(panel.hidden, true, 'the mixed problem set does not auto-expand diagnostics');
const list = d.getElementById('vpn-fwd-problem-list');
assert.strictEqual(list.children.length, 3, 'all three conditions are listed');
function rowContaining(text) {
    const rows = Array.from(list.children);
    const row = rows.find(function (candidate) { return candidate.textContent.includes(text); });
    assert(row, 'expected a row containing ' + text);
    return row;
}

// 1. Inspect session still reveals its own drill-down and never opens diagnostics.
const sessionAction = rowContaining('Active session has no forwarder route').children[1];
assert.strictEqual(sessionAction.textContent, w._('vpn_issue_inspect_session'), 'session label stays Inspect session');
sessionAction.click();
const tr = w.vpnFindSessionRow('S-1166');
assert(tr, 'the session row exists after Inspect');
assert(tr.classList.contains('row-expanded'), 'Inspect session reveals the matching drill-down');
const cell = tr.querySelector('[data-action="vpn-toggle-session"]');
assert.strictEqual(d.activeElement, cell, 'Inspect session focuses the affected session action cell');
assert.strictEqual(panel.hidden, true, 'Inspect session must not open Advanced Diagnostics');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'false');

// 2. Backend Inspect still hands off its tunnel id once and never opens diagnostics.
const backendAction = rowContaining('Backend unhealthy').children[1];
assert.strictEqual(backendAction.textContent, w._('vpn_issue_inspect'), 'backend keeps the existing label');
backendAction.click();
assert.strictEqual(w.vpnConsumeBackendHandoff(), '43', 'the backend handoff still carries tunnel 43');
assert.strictEqual(w.__navDestinations.length, 1, 'the backend control navigates once');
assert.strictEqual(panel.hidden, true, 'backend Inspect must not open Advanced Diagnostics');

// 3. The global drops row opens the matching detail section.
const dropsAction = rowContaining('Return-path injection failures').children[1];
dropsAction.focus();
dropsAction.click();
assert.strictEqual(panel.hidden, false, 'the global drops row opens the detail section');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true');
assert.strictEqual(d.activeElement, routingTitle, 'focus lands on the routing and drops heading');
assert.strictEqual(w.__navDestinations.length, 1, 'the global detail does not add a navigation');
console.log('VPN1166_MIXED_CONTROLS_OK');
})();
`, "VPN1166_MIXED_CONTROLS_OK")
}
