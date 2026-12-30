package web

// PR #1167 R14 overlapping inventory freshness fixtures.
//
// A newer completed inventory read - even one that refused or returned an
// unusable shape - owns the inventory outcome: an older in-flight usable response
// must not repaint the rows or reinstate the usable paint the status-commit hook
// could settle an Inspect from. These cases drive the real /vpn boot, template,
// Go-produced status payload, real delete listener and native problem press, the
// real completion-driven poll scheduler and the shipped controllers; only the
// fake clock and API response latencies are controlled. No owner is stubbed.

import (
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

func TestVPN1166R14OverlappingInventoryFreshness(t *testing.T) {
	for _, arm := range []struct{ name, newer string }{
		{"NewerDeleteRefreshRefusedLateOlderSuccess", "refused"},
		{"NewerDeleteRefreshUnusableLateOlderSuccess", "unusable"},
		{"NewerDeleteRefreshConfirmsAbsence", "usable"},
	} {
		arm := arm
		t.Run(arm.name, func(t *testing.T) {
			out := runVPNR12(t, vpnR12Options{
				URL: "/vpn?source=r14", StatusJS: vpn1166R12BackendStatus(t, vpn.ForwardLatencyDiagnostics{}),
				HoldBackends: true, Token: "R14_OVERLAP_OK",
				Script: r12Script(`
const assert = require('assert'), d = w.document;
const newer = ` + vpn1166JSString(arm.newer) + `;
const heading = d.getElementById('backends');
const announcement = d.getElementById('vpn-backends-announcement');
const missing = w._('vpn_issue_entity_missing_backend');
async function drain() { for (let i = 0; i < 180; i++) await Promise.resolve(); }
try {
    await w.bootReady();
    const mount = w.vpnMountSection('backends'); await drain();
    assert.strictEqual(typeof R12ReleaseBackends, 'function', 'warm inventory starts via real mount');
    R12ReleaseBackends(); await mount; await drain();
    const initialRow = w.backendRow('43');
    assert(initialRow && initialRow.isConnected && w.isVisible(initialRow));
    const button = initialRow.querySelector('[data-action="vpn-delete-backend"][data-server-id="3"]');
    assert(button && w.isVisible(button), 'real delete button refers to server 3, not tunnel 43');
    const before = w.r12Snap(); w.r12Reset();
    const realGet = w.API.get, reads = [], trace = [];
    const beforeDelete = JSON.parse(JSON.stringify(w.backendsPayload()));
    const afterDelete = {backends: beforeDelete.backends.filter(t => String(t.id) !== '43')};
    assert(beforeDelete.backends.some(t => String(t.id) === '43'));
    assert(afterDelete.backends.length > 0, 'successful absence is not an empty or malformed inventory');
    let releaseDelete, releaseConfig, stage = false, removed = false;
    w.API.post = function (ep) {
        assert.strictEqual(ep, '/api/vpn/backends/3/delete');
        trace.push('delete:request');
        return new Promise(resolve => { releaseDelete = () => { removed = true; trace.push('delete:success'); resolve({}); }; });
    };
    w.API.get = function (ep) {
        if (ep === '/api/vpn/config' && stage) {
            trace.push('status:match-staged');
            return new Promise(resolve => { releaseConfig = () => { trace.push('status:release'); resolve({}); }; });
        }
        if (ep !== '/api/vpn/backends') return realGet(ep);
        const seq = reads.length + 1;
        trace.push('inventory:' + seq + ':start:' + (removed ? 'after-delete' : 'before-delete'));
        return new Promise((resolve, reject) => reads.push({resolve, reject, snapshot: removed ? afterDelete : beforeDelete}));
    };
    button.click(); await drain();
    assert.strictEqual(typeof releaseDelete, 'function', 'real button started the already-confirmed delete');
` + r12PressBackendJS + `
    assert.strictEqual(reads.length, 1, 'accepted warm Inspect started its own read A');
    assert.strictEqual(reads[0].snapshot, beforeDelete);
    stage = true;
    const tick = w.vpnTickOnce(); await drain();
    assert.strictEqual(typeof releaseConfig, 'function', 'matching status staged while config waits');
    releaseDelete(); await drain();
    assert.strictEqual(reads.length, 2, 'real delete continuation started the newer read B');
    assert.strictEqual(reads[1].snapshot, afterDelete);
    trace.push('inventory:2:' + newer);
    if (newer === 'refused') reads[1].reject(new Error('offline fixture: refresh connection reset'));
    else if (newer === 'unusable') reads[1].resolve({status: 'unavailable'});
    else reads[1].resolve(reads[1].snapshot);
    await drain();
    assert.strictEqual(w.r12Writes.length, 0, 'neither newer outcome completes while status is staged');
    assert(!announcement.textContent.includes(missing), 'stale-inventory notice is allowed, entity absence is not');
    if (newer !== 'usable') assert(d.getElementById('vpnBackendsStaleBanner'), 'B refusal is visibly processed before A');
    else assert(!w.backendRow('43'), 'B successfully painted absence before A');
    const staleRowBeforeA = w.backendRow('43');
    const staleBannerBeforeA = d.getElementById('vpnBackendsStaleBanner');
    trace.push('inventory:1:late-success');
    reads[0].resolve(reads[0].snapshot); await drain();
    const preCommit = w.r12Snap();
    assert.strictEqual(preCommit.writes.length, 0, 'late paint still cannot land before status commit');
    assert.strictEqual(preCommit.storage.length, 0);
    assert.strictEqual(preCommit.scrolls.length, 0);
    assert.notStrictEqual(preCommit.active, '3');
    stage = false; releaseConfig(); await tick; await drain();
    const committed = w.r12Snap();
    const old = w.backendRow('43');
    const oldCell = old && old.querySelector('[data-backend-name="3"]');
    const commitStaleBanner = d.getElementById('vpnBackendsStaleBanner');
    const afterCommit = {snap: committed, oldRowPresent: !!old, focusedDeletedTunnel: !!oldCell && d.activeElement === oldCell, announced: announcement.textContent, staleBanner: !!commitStaleBanner};
    // Next ordinary inventory poll (not an auditor call to vpnLoadBackends) proves
    // absence after the deletion. Capture whether it can still finish the grant.
    fakeClock.tick(5010); await drain();
    assert.strictEqual(reads.length, 3, 'existing polling owner started recovery read C');
    reads[2].resolve(reads[2].snapshot); await drain();
    const recovered = {snap: w.r12Snap(), rowPresent: !!w.backendRow('43'), focusIsHeading: d.activeElement === heading, announced: announcement.textContent};
    const observed = JSON.stringify({newer, trace, preCommit, afterCommit, recovered});
    if (newer === 'usable') {
        assert.strictEqual(afterCommit.oldRowPresent, false, 'A must not overwrite B success: ' + observed);
        assert.strictEqual(committed.active, 'backends', 'authoritative absence lands on its named heading: ' + observed);
        assert.strictEqual(afterCommit.announced, missing);
        assert.strictEqual(committed.writes.length, 1);
        assert.strictEqual(committed.writes[0].active, 'backends');
    } else {
        assert.strictEqual(committed.href, before.href, 'A started before the newer failed refresh; committing status must not publish the deleted tunnel as a completed Inspect: ' + observed);
        assert.strictEqual(committed.writes.length, 0, observed);
        assert.strictEqual(committed.scrolls.length, 0, observed);
        assert.strictEqual(afterCommit.focusedDeletedTunnel, false, observed);
        assert(!afterCommit.announced.includes(missing), observed);
        assert.strictEqual(old, staleRowBeforeA, 'the fenced older success did not repaint the stale rows: ' + observed);
        assert.strictEqual(commitStaleBanner, staleBannerBeforeA, 'the fenced older success did not clear the newer failure marker: ' + observed);
    }
    assert.strictEqual(recovered.rowPresent, false, observed);
    assert.strictEqual(recovered.focusIsHeading, true, observed);
    assert.strictEqual(recovered.announced, missing, observed);
    assert.strictEqual(recovered.snap.writes.length, 1, observed);
    assert.strictEqual(recovered.snap.writes[0].active, 'backends', observed);
    assert.strictEqual(recovered.snap.storage.length, 0, observed);
    console.log('R14_OVERLAP_OK ' + observed);
} finally { w.close(); }
`),
			})
			t.Log(out)
		})
	}
}

// A newer failed refresh fences the older in-flight response but keeps the
// accepted press alive: the next authoritative successful inventory read still
// settles exactly once, on the live tunnel cell, publishing after focus.
func TestVPN1166R14LaterUsableReadSettlesLiveCell(t *testing.T) {
	payload := vpn1166R12BackendStatus(t, vpn.ForwardLatencyDiagnostics{})
	for _, arm := range []struct{ name, newer string }{
		{"NewerRefreshRefusedThenLaterSuccess", "refused"},
		{"NewerRefreshUnusableThenLaterSuccess", "unusable"},
	} {
		arm := arm
		t.Run(arm.name, func(t *testing.T) {
			out := runVPNR12(t, vpnR12Options{
				URL: "/vpn?source=r14", StatusJS: payload, HoldBackends: true,
				Token: "R14_LATER_SUCCESS_OK",
				Script: r12Script(`
const assert = require('assert'), d = w.document;
const newer = ` + vpn1166JSString(arm.newer) + `;
const heading = d.getElementById('backends');
const announcement = d.getElementById('vpn-backends-announcement');
const missing = w._('vpn_issue_entity_missing_backend');
async function drain() { for (let i = 0; i < 180; i++) await Promise.resolve(); }
try {
    await w.bootReady();
    const mount = w.vpnMountSection('backends'); await drain();
    assert.strictEqual(typeof R12ReleaseBackends, 'function', 'warm inventory starts via real mount');
    R12ReleaseBackends(); await mount; await drain();
    const initialRow = w.backendRow('43');
    assert(initialRow && initialRow.isConnected && w.isVisible(initialRow));
    const before = w.r12Snap(); w.r12Reset();
    const realGet = w.API.get, reads = [], trace = [];
    const snapshot = JSON.parse(JSON.stringify(w.backendsPayload()));
    assert(snapshot.backends.some(t => String(t.id) === '43'), 'the live inventory still lists tunnel 43');
    let releaseConfig = null, stage = false;
    w.API.get = function (ep) {
        if (ep === '/api/vpn/config' && stage) {
            trace.push('status:match-staged');
            return new Promise(resolve => { releaseConfig = () => { trace.push('status:release'); resolve({}); }; });
        }
        if (ep !== '/api/vpn/backends') return realGet(ep);
        const seq = reads.length + 1;
        trace.push('inventory:' + seq + ':start');
        return new Promise((resolve, reject) => reads.push({resolve, reject, snapshot: snapshot}));
    };
` + r12PressBackendJS + `
    assert.strictEqual(reads.length, 1, 'accepted warm Inspect started its own read A');
    stage = true;
    const tick = w.vpnTickOnce(); await drain();
    assert.strictEqual(typeof releaseConfig, 'function', 'matching status staged while config waits');
    const refresh = w.vpnLoadBackends(); await drain();
    assert.strictEqual(reads.length, 2, 'the newer refresh started read B');
    trace.push('inventory:2:' + newer);
    if (newer === 'refused') reads[1].reject(new Error('offline fixture: refresh connection reset'));
    else reads[1].resolve({status: 'unavailable'});
    await refresh; await drain();
    assert(d.getElementById('vpnBackendsStaleBanner'), 'the newer failure is visibly processed');
    const staleRowBeforeA = w.backendRow('43');
    const staleBannerBeforeA = d.getElementById('vpnBackendsStaleBanner');
    trace.push('inventory:1:late-success');
    reads[0].resolve(reads[0].snapshot); await drain();
    let preCommit = w.r12Snap();
    assert.strictEqual(preCommit.writes.length, 0, 'the fenced older success lands nothing before commit ' + JSON.stringify(preCommit));
    assert.strictEqual(preCommit.storage.length, 0);
    assert.strictEqual(preCommit.scrolls.length, 0);
    assert.notStrictEqual(preCommit.active, '3');
    stage = false; releaseConfig(); await tick; await drain();
    let committed = w.r12Snap();
    assert.strictEqual(committed.href, before.href, 'the matching commit does not settle from the fenced older read: ' + JSON.stringify(committed));
    assert.strictEqual(committed.writes.length, 0, 'no publication from the fenced older read');
    assert.strictEqual(committed.scrolls.length, 0, 'no scroll from the fenced older read');
    assert.notStrictEqual(committed.active, '3', 'the fenced older read does not focus the live cell');
    assert(!announcement.textContent.includes(missing), 'nothing was proved absent: ' + JSON.stringify(announcement.textContent));
    assert.strictEqual(w.backendRow('43'), staleRowBeforeA, 'the fenced older success did not repaint the stale rows');
    assert.strictEqual(d.getElementById('vpnBackendsStaleBanner'), staleBannerBeforeA, 'the fenced older success did not clear the newer failure marker');
    fakeClock.tick(5010); await drain();
    assert.strictEqual(reads.length, 3, 'the existing polling owner started the next authoritative read C');
    reads[2].resolve(reads[2].snapshot); await drain();
    const landed = w.r12Snap();
    const liveRow = w.backendRow('43');
    const liveCell = liveRow && liveRow.querySelector('[data-backend-name="3"]');
    assert(liveCell && liveCell.isConnected && w.isVisible(liveCell), 'the later authoritative read painted the live cell');
    assert.strictEqual(d.activeElement, liveCell, 'the still-live grant settles once on the live tunnel cell: ' + JSON.stringify(landed));
    assert.strictEqual(w.r12Count(landed.scrolls, 'tunnel:43'), 1, 'exactly one terminal scroll ' + JSON.stringify(landed.scrolls));
    assert.strictEqual(landed.writes.length, 1, 'one canonical bookmark after focus ' + JSON.stringify(landed));
    assert.strictEqual(landed.writes[0].kind, 'push', 'the canonical publication is a push');
    assert(landed.writes[0].url.endsWith('/vpn?source=r14#backends'), 'the canonical URL keeps the path/query and appends #backends: ' + landed.writes[0].url);
    assert.strictEqual(landed.writes[0].url.indexOf('vpn-inspect-'), -1, 'no transient nonce fragment was written');
    assert.strictEqual(landed.writes[0].active, '3', 'the bookmark follows the live cell focus: ' + JSON.stringify(landed.writes[0]));
    assert.strictEqual(landed.storage.length, 0, 'zero storage writes');
    assert.strictEqual(landed.hash, '#backends', 'the canonical fragment is current');
    assert(!announcement.textContent.includes(missing), 'a present row never announces the missing-entity result: ' + JSON.stringify(announcement.textContent));
    fakeClock.tick(5010); await drain();
    assert.strictEqual(reads.length, 4, 'the poll owner started the following ordinary read');
    reads[3].resolve(reads[3].snapshot); await drain();
    const after = w.r12Snap();
    assert.strictEqual(w.r12Count(after.scrolls, 'tunnel:43'), 1, 'no second landing on a later read ' + JSON.stringify(after.scrolls));
    assert.strictEqual(after.writes.length, 1, 'no second publication on a later read ' + JSON.stringify(after.writes));
    assert.strictEqual(d.activeElement.getAttribute('data-backend-name'), '3', 'the live cell stays the terminal target');
    console.log('R14_LATER_SUCCESS_OK ' + JSON.stringify({trace, scrolls: after.scrolls, writes: after.writes, active: after.active, href: after.href}));
} finally { w.close(); }
`),
			})
			t.Log(out)
		})
	}
}
