package web

// PR #1167 R12 backend entity Inspect publication, authority transfer and residual
// layers. A new Active-problems Inspect transfers a typed page-local grant to the
// inventory owner; it writes no storage slot and no nonce fragment, publishes the
// canonical Backends bookmark only after the live terminal DOM effect, and holds or
// cancels under the same press/status/arrival authority as every other problem action.

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

const r12BackendSelectorJS = `Array.from(d.querySelectorAll('#vpn-fwd-problem-list li')).find(li => li.textContent.includes(w._('vpn_problem_route_queue_drops'))).querySelector('button')`

const r12PressBackendJS = `const action = ` + r12BackendSelectorJS + `;
assert(action && w.isVisible(action), 'the Go-produced backend problem renders its native action');
action.focus();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter);
await drain();
assert(enter.defaultPrevented, 'the backend problem action accepted Enter');`

func vpn1166R12BackendStatus(t *testing.T, latency vpn.ForwardLatencyDiagnostics) string {
	t.Helper()
	return vpn1166ProducerPayload(t, vpn1166R9BoundaryStatus(t, latency))
}

func TestVPN1166R12BackendColdInspect(t *testing.T) {
	payload := vpn1166R12BackendStatus(t, vpn.ForwardLatencyDiagnostics{})

	t.Run("ColdSuccessDeliversOnceAndPublishesOnlyAfterFocus", func(t *testing.T) {
		runVPNR12(t, vpnR12Options{
			URL: "/vpn", StatusJS: payload, HoldBackends: true, Token: "R12_D_COLD_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 180; i++) await Promise.resolve(); }
await w.bootReady();
const beforeHref = w.location.href, beforeHist = w.history.length;
w.r12Reset();
` + r12PressBackendJS + `
assert.strictEqual(typeof R12ReleaseBackends, 'function', 'the press prepared the deferred inventory controller');
let s = w.r12Snap();
assert.strictEqual(s.writes.length, 0, 'no history write before the terminal effect ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'no storage write before the terminal effect ' + JSON.stringify(s));
assert.strictEqual(s.href, beforeHref, 'the address is unchanged before the terminal effect ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'no Backends heading focus ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0, 'no tunnel reveal before paint ' + JSON.stringify(s));
R12ReleaseBackends(); await drain();
s = w.r12Snap();
assert.strictEqual(s.writes.length, 1, 'one canonical entry after completion ' + JSON.stringify(s));
assert.strictEqual(s.writes[0].kind, 'push', 'canonical publication is a push');
assert(s.writes[0].url.endsWith('/vpn#backends'), 'canonical URL preserves path and appends #backends: ' + s.writes[0].url);
assert.strictEqual(s.writes[0].url.indexOf('vpn-inspect-'), -1, 'no transient nonce fragment was ever written');
assert.strictEqual(s.writes[0].active, '3', 'bookmark written after the live cell took focus: ' + JSON.stringify(s.writes[0]));
assert.strictEqual(s.writes.filter(x => x.kind === 'replace').length, 0, 'no replaceState is used for a problem Inspect');
assert.strictEqual(s.storage.length, 0, 'no storage slot write on the problem Inspect ' + JSON.stringify(s));
assert.strictEqual(s.hist, beforeHist + 1, 'one history entry was added');
const row = w.backendRow('43');
assert(row && row.isConnected && w.isVisible(row), 'tunnel 43 is painted');
const liveCell = row.querySelector('[data-backend-name]');
assert.strictEqual(liveCell.getAttribute('data-backend-name'), '3', 'tunnel 43 is server 3');
assert.strictEqual(d.activeElement, liveCell, 'focus landed on the connected visible live cell');
assert(liveCell.isConnected && w.isVisible(liveCell), 'the focused cell is connected and visible');
assert.strictEqual(s.active, '3', 'snapshot activeElement is the live cell');
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 1, 'one reveal scroll for the cell ' + JSON.stringify(s));
assert.strictEqual(d.getElementById('vpn-backends-announcement').textContent, '', 'a present row announces nothing');
await w.vpnTickOnce(); await drain();
await w.vpnLoadBackends(); await drain();
s = w.r12Snap();
assert.strictEqual(s.writes.length, 1, 'no later poll/read repeats the landing or bookmark ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'still zero storage writes');
assert.strictEqual(d.activeElement.getAttribute('data-backend-name'), '3', 'the live cell remains the terminal target');
console.log('R12_D_COLD_OK');
`),
		})
	})

	t.Run("AssetAndInventoryHeldDeliverOnce", func(t *testing.T) {
		runVPNR12(t, vpnR12Options{
			URL: "/vpn", StatusJS: payload, HoldBackends: true, Token: "R12_D_BOTH_HELD_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 180; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const realGet = w.API.get;
let releaseInventory = null, inventoryReads = 0, inventoryDone = 0;
w.API.get = function (ep) {
    if (ep !== '/api/vpn/backends') return realGet(ep);
    inventoryReads++;
    return new Promise(function (resolve) { releaseInventory = function () { inventoryDone++; resolve(w.backendsPayload()); }; });
};
` + r12PressBackendJS + `
assert.strictEqual(typeof R12ReleaseBackends, 'function', 'the press prepared the deferred inventory controller');
assert.strictEqual(inventoryReads, 0, 'no inventory read before the module arrives');
R12ReleaseBackends(); await drain();
assert(inventoryReads >= 1, 'the released controller started a held inventory read');
assert.strictEqual(inventoryDone, 0, 'the inventory response is still held');
let s = w.r12Snap();
assert.strictEqual(s.writes.length, 0, 'no destination written while the inventory is held ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'no storage write while the inventory is held ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0, 'no tunnel scroll before paint ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'no heading focus before paint ' + JSON.stringify(s));
assert(typeof releaseInventory === 'function', 'the inventory gate is installed');
releaseInventory(); await drain();
assert(inventoryDone >= 1, 'the held response completed');
s = w.r12Snap();
assert.strictEqual(s.writes.length, 1, 'one canonical entry after the terminal effect ' + JSON.stringify(s));
assert.strictEqual(s.writes[0].active, '3', 'the bookmark follows the live cell focus');
assert.strictEqual(s.storage.length, 0, 'zero storage writes');
assert.strictEqual(d.activeElement.getAttribute('data-backend-name'), '3', 'live cell focused');
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 1, 'one reveal scroll');
console.log('R12_D_BOTH_HELD_OK');
`),
		})
	})
}

func TestVPN1166R12BackendDepartureAndRetry(t *testing.T) {
	payload := vpn1166R12BackendStatus(t, vpn.ForwardLatencyDiagnostics{})

	t.Run("RefusalDepartureFreshBootInertWithActualURLAndStorage", func(t *testing.T) {
		firstScript := r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 180; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const beforeHref = w.location.href, beforeHist = w.history.length;
` + r12PressBackendJS + `
assert.strictEqual(typeof R12ReleaseBackends, 'function');
const realGet = w.API.get;
w.API.get = function (ep) { if (ep === '/api/vpn/status') return Promise.reject(new Error('status refused')); return realGet(ep); };
await w.vpnTickOnce(); await drain();
assert.strictEqual(d.getElementById('vpn-fwd-problems-empty').textContent, w._('vpn_problems_unavailable'));
let s = w.r12Snap();
assert.strictEqual(s.writes.length, 0, 'refused status writes no destination ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'refused status writes no storage ' + JSON.stringify(s));
assert.strictEqual(s.href, beforeHref, 'address unchanged while refused');
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0);
w.dispatchEvent(new w.Event('pagehide')); await drain();
R12ReleaseBackends(); await drain();
s = w.r12Snap();
assert.strictEqual(s.writes.length, 0, 'a post-departure inventory success publishes nothing ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'a post-departure inventory success writes no storage ' + JSON.stringify(s));
assert.strictEqual(s.hist, beforeHist, 'history length unchanged');
assert.strictEqual(s.href, beforeHref, 'outgoing address unchanged');
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'no heading focus after departure ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0, 'no tunnel focus/scroll after departure ' + JSON.stringify(s));
assert.strictEqual(d.getElementById('vpn-backends-announcement').textContent, '', 'no missing announcement after departure');
const stored = {};
for (let i = 0; i < w.sessionStorage.length; i++) { const k = w.sessionStorage.key(i); stored[k] = w.sessionStorage.getItem(k); }
assert.deepStrictEqual(stored, { 'unrelated.keep': 'v' }, 'the problem Inspect writes no storage slot and preserves unrelated storage');
console.log('R12_D_OUT ' + JSON.stringify({ href: w.location.href, storage: stored }));
console.log('R12_D_FIRST_OK');
`)
		firstOut := runVPNR12(t, vpnR12Options{
			URL: "/vpn", StatusJS: payload, SeedStorage: map[string]string{"unrelated.keep": "v"}, HoldBackends: true,
			Script: firstScript, Token: "R12_D_FIRST_OK",
		})
		const marker = "R12_D_OUT "
		idx := strings.Index(firstOut, marker)
		if idx < 0 {
			t.Fatalf("first document did not report its outgoing URL/storage:\n%s", firstOut)
		}
		line := firstOut[idx+len(marker):]
		if nl := strings.IndexByte(line, '\n'); nl >= 0 {
			line = line[:nl]
		}
		var captured struct {
			Href    string            `json:"href"`
			Storage map[string]string `json:"storage"`
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(line)), &captured); err != nil {
			t.Fatalf("decode outgoing document: %v\n%s", err, firstOut)
		}
		if captured.Href == "" || len(captured.Storage) != 1 {
			t.Fatalf("unexpected outgoing document: %+v", captured)
		}
		secondScript := r12Script(`
const assert = require('assert'), d = w.document;
await w.bootReady();
const s = w.r12Snap();
console.log('R12_D_SECOND_DOC ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'fresh boot focuses no Backends heading ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0, 'fresh boot focuses/scrolls no tunnel cell ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 0, 'fresh boot writes no history ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'fresh boot writes no storage ' + JSON.stringify(s));
assert.notStrictEqual(s.active, 'backends', 'focus stays off Backends ' + JSON.stringify(s));
assert.strictEqual(s.active, 'BODY', 'focus stays on the body ' + JSON.stringify(s));
assert.strictEqual(d.getElementById('vpn-backends-announcement').textContent, '', 'no missing announcement on fresh boot');
assert.strictEqual(w.sessionStorage.getItem('unrelated.keep'), 'v', 'same-tab unrelated storage is preserved');
assert(w.vpnTableInstance === null || w.vpnTableInstance === undefined || w.vpnTableInstance.currentStatusFilter === 'all', 'no filter change on fresh boot');
console.log('R12_D_SECOND_OK');
`)
		runVPNR12(t, vpnR12Options{
			URL:          captured.Href,
			StatusJS:     payload,
			ExtraPrelude: r12RefusedStatusPrelude(),
			SeedStorage:  captured.Storage,
			Script:       secondScript,
			Token:        "R12_D_SECOND_OK",
			Context:      firstOut,
		})
	})

	t.Run("RefusedRetryOnSameArrivalLandsOnce", func(t *testing.T) {
		runVPNR12(t, vpnR12Options{
			URL: "/vpn", StatusJS: payload, Token: "R12_D_RETRY_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 180; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const realGet = w.API.get;
let refuse = true;
w.API.get = function (ep) {
    if (ep === '/api/vpn/backends' && refuse) { refuse = false; return Promise.reject(new Error('inventory refused')); }
    return realGet(ep);
};
` + r12PressBackendJS + `
await drain();
let s = w.r12Snap();
assert.strictEqual(d.getElementById('vpn-backends-announcement').textContent, '', 'a refusal is not absence');
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'a refusal focuses no heading ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0, 'a refusal reveals no row ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 0, 'a refusal writes no destination ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'a refusal writes no storage ' + JSON.stringify(s));
await w.vpnLoadBackends(); await drain();
s = w.r12Snap();
assert.strictEqual(d.activeElement.getAttribute('data-backend-name'), '3', 'the same-arrival retry focuses the live cell');
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 1, 'one reveal scroll on the retry');
assert.strictEqual(s.writes.length, 1, 'one canonical entry after the retry lands ' + JSON.stringify(s));
assert.strictEqual(s.writes[0].kind, 'push');
assert.strictEqual(s.writes[0].active, '3', 'the bookmark follows the live cell');
assert.strictEqual(s.storage.length, 0, 'zero storage writes');
console.log('R12_D_RETRY_OK');
`),
		})
	})

	t.Run("UnusableResponseHoldsUntilUsablePaint", func(t *testing.T) {
		runVPNR12(t, vpnR12Options{
			URL: "/vpn", StatusJS: payload, Token: "R12_D_UNUSABLE_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 180; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const realGet = w.API.get;
let first = true;
w.API.get = function (ep) {
    if (ep === '/api/vpn/backends' && first) { first = false; return Promise.resolve({ status: 'warming up' }); }
    return realGet(ep);
};
` + r12PressBackendJS + `
await drain();
let s = w.r12Snap();
assert.strictEqual(d.getElementById('vpn-backends-announcement').textContent, '', 'an unusable response proves nothing');
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'unusable focuses nothing ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0, 'unusable reveals nothing ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 0, 'unusable writes no destination ' + JSON.stringify(s));
await w.vpnLoadBackends(); await drain();
s = w.r12Snap();
assert.strictEqual(d.activeElement.getAttribute('data-backend-name'), '3', 'the next usable paint delivers once');
assert.strictEqual(s.writes.length, 1, 'one canonical entry after usable paint ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'zero storage writes');
console.log('R12_D_UNUSABLE_OK');
`),
		})
	})
}

func TestVPN1166R12BackendMissingAndWarmReveal(t *testing.T) {
	payload := vpn1166R12BackendStatus(t, vpn.ForwardLatencyDiagnostics{})

	t.Run("ExplicitEmptyInventoryAnnouncesAndPublishesAfterFocus", func(t *testing.T) {
		runVPNR12(t, vpnR12Options{
			URL: "/vpn", StatusJS: payload, Token: "R12_D_MISSING_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 180; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const realGet = w.API.get;
w.API.get = function (ep) { if (ep === '/api/vpn/backends') return Promise.resolve({ backends: [] }); return realGet(ep); };
` + r12PressBackendJS + `
await drain();
const s = w.r12Snap();
const region = d.getElementById('vpn-backends-announcement');
assert(region.textContent.includes('no longer'), 'a validated empty inventory announces the named backend is gone: ' + JSON.stringify(region.textContent));
assert.strictEqual(d.activeElement.id, 'backends', 'the missing outcome focuses the heading');
assert.strictEqual(w.r12Count(s.focus, 'backends'), 1, 'one heading focus ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'backends'), 1, 'one heading scroll ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 1, 'one canonical entry after the terminal missing outcome ' + JSON.stringify(s));
assert.strictEqual(s.writes[0].kind, 'push');
assert.strictEqual(s.writes[0].active, 'backends', 'bookmark written after heading focus');
assert.strictEqual(s.storage.length, 0, 'zero storage writes');
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0, 'no row scroll for a missing entity');
console.log('R12_D_MISSING_OK');
`),
		})
	})

	t.Run("ReloadAfterEntityCompletionHeadingOnly", func(t *testing.T) {
		runVPNR12(t, vpnR12Options{
			URL: "/vpn#backends", StatusJS: payload, Token: "R12_D_RELOAD_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 180; i++) await Promise.resolve(); }
await w.bootReady(); await drain();
const s = w.r12Snap();
assert.strictEqual(d.activeElement.id, 'backends', 'a completed entity bookmark reloads as the Backends heading');
assert.strictEqual(w.r12Count(s.focus, 'backends'), 1, 'one heading focus ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'backends'), 1, 'one heading scroll ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0, 'no re-Inspect scroll to the tunnel cell ' + JSON.stringify(s));
assert(!s.focus.includes('3'), 'no cell focus on reload ' + JSON.stringify(s));
assert.strictEqual(d.getElementById('vpn-backends-announcement').textContent, '', 'no missing announcement on reload');
assert.strictEqual(s.writes.length, 0, 'reload writes no history ' + JSON.stringify(s));
assert.strictEqual(s.storage.filter(op => op.indexOf('set:') === 0).length, 0, 'reload writes no storage slot ' + JSON.stringify(s));
assert.strictEqual(w.sessionStorage.getItem('vpn.backend-inspect.tunnel'), null, 'no Inspect slot is left behind');
assert(w.backendRow('43') && w.backendRow('43').isConnected, 'ordinary inventory still paints');
console.log('R12_D_RELOAD_OK');
`),
		})
	})

	t.Run("WarmSuccessRevealsThroughFilterSearchAndPage", func(t *testing.T) {
		runVPNR12(t, vpnR12Options{
			URL: "/vpn", StatusJS: payload, Token: "R12_D_WARM_FILTER_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 180; i++) await Promise.resolve(); }
await w.bootReady();
w.__vpnIntersect(w.backendsSurface()); await drain();
assert(w.vpnTableInstance, 'the inventory table exists before the Inspect');
const tr = w.backendRow('43');
assert(tr && tr.isConnected, 'PRE-CONDITION: tunnel 43 is painted');
w.vpnTableInstance.setFilter('degraded');
w.vpnTableInstance.searchInputEl.value = 'nomatch-43';
w.vpnTableInstance.searchInputEl.dispatchEvent(new w.Event('input', { bubbles: true }));
w.vpnTableInstance.goToPage(2);
await drain();
assert.strictEqual(w.vpnTableInstance.currentStatusFilter, 'degraded', 'PRE-CONDITION: status filter hides the active row');
assert.strictEqual(tr.style.display, 'none', 'PRE-CONDITION: the row is hidden before Inspect');
w.r12Reset();
` + r12PressBackendJS + `
await drain();
const s = w.r12Snap();
const liveTr = w.backendRow('43');
assert(liveTr && liveTr.isConnected && w.isVisible(liveTr), 'the warm Inspect revealed the row');
assert.strictEqual(w.vpnTableInstance.currentStatusFilter, 'all', 'the conflicting filter was cleared');
assert.strictEqual(w.vpnTableInstance.searchInputEl.value, '', 'the conflicting search was cleared');
const cell = liveTr.querySelector('[data-backend-name]');
assert.strictEqual(d.activeElement, cell, 'focus landed on the live name cell after reveal');
assert.strictEqual(cell.getAttribute('data-backend-name'), '3', 'tunnel 43 keeps its server identity');
assert.strictEqual(s.writes.length, 1, 'one canonical bookmark after the reveal ' + JSON.stringify(s));
assert.strictEqual(s.writes[0].active, '3', 'the bookmark follows the live cell');
assert.strictEqual(s.storage.length, 0, 'zero storage writes');
console.log('R12_D_WARM_FILTER_OK');
`),
		})
	})
}

func TestVPN1166R12BackendResidualAuthority(t *testing.T) {
	payload := vpn1166R12BackendStatus(t, vpn.ForwardLatencyDiagnostics{})

	t.Run("StaleRowIntakeAfterStagedOmissionInstallsNoPress", func(t *testing.T) {
		runVPNR12(t, vpnR12Options{
			URL: "/vpn", StatusJS: payload, HoldBackends: true, Token: "R12_D_STALE_ROW_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 180; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const beforeHref = w.location.href, beforeHist = w.history.length;
const oldButton = ` + r12BackendSelectorJS + `;
const healthy = { forwarder_available: true, health_assessment: { status: 'HEALTHY', conditions: [] } };
const realGet = w.API.get;
let releaseConfig = null, holdConfig = true, statusMode = 'healthy';
w.API.get = function (ep) {
    if (ep === '/api/vpn/status' && statusMode === 'healthy') return Promise.resolve(healthy);
    if (ep === '/api/vpn/config' && holdConfig) return new Promise(function (resolve) { releaseConfig = function () { resolve({}); }; });
    return realGet(ep);
};
const staging = w.vpnTickOnce(); await drain();
assert(oldButton && oldButton.isConnected && w.isVisible(oldButton), 'the old row is still visible while the omission paint is held');
oldButton.focus();
const stale = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
oldButton.dispatchEvent(stale); await drain();
assert.strictEqual(stale.defaultPrevented, false, 'a stale-row press after a staged omission is not accepted');
let s = w.r12Snap();
assert.strictEqual(s.writes.length, 0, 'stale-row intake publishes nothing ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'stale-row intake writes no storage ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'stale-row intake focuses no heading ' + JSON.stringify(s));
// A newer matching status supersedes before the held omission paint:
holdConfig = false; statusMode = 'payload';
await w.vpnTickOnce(); await drain();
// release the held omission tick; it is superseded
if (releaseConfig) releaseConfig();
await staging; await drain();
assert.strictEqual(R12ReleaseBackends, null, 'the stale-row intake never prepared the inventory controller');
s = w.r12Snap();
assert.strictEqual(s.writes.length, 0, 'the matching paint grants no press that was never installed ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'no storage writes ' + JSON.stringify(s));
assert.strictEqual(s.href, beforeHref, 'address unchanged');
assert.strictEqual(s.hist, beforeHist, 'history length unchanged');
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'no heading focus ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0, 'no tunnel focus/scroll ' + JSON.stringify(s));
assert(!s.focus.includes('3'), 'no tunnel cell focus ' + JSON.stringify(s));
// Positive control: a fresh press on the live matching row still delivers.
const fresh = ` + r12BackendSelectorJS + `;
assert(fresh && fresh.isConnected && w.isVisible(fresh), 'the matching paint shows a fresh control');
fresh.focus(); fresh.click(); await drain();
assert.strictEqual(typeof R12ReleaseBackends, 'function', 'the fresh press prepared the deferred inventory controller');
R12ReleaseBackends(); await drain();
s = w.r12Snap();
assert.strictEqual(d.activeElement.getAttribute('data-backend-name'), '3', 'a fresh press on the matching row delivers once');
assert.strictEqual(s.writes.length, 1, 'the fresh press publishes the canonical bookmark once ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'still zero storage writes');
console.log('R12_D_STALE_ROW_OK');
`),
		})
	})

	t.Run("OmissionStickinessPaintedThenReappearance", func(t *testing.T) {
		runVPNR12(t, vpnR12Options{
			URL: "/vpn", StatusJS: payload, HoldBackends: true, Token: "R12_D_OMISSION_PAINTED_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 180; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const realGet = w.API.get;
let releaseInventory = null;
w.API.get = function (ep) {
    if (ep !== '/api/vpn/backends') return realGet(ep);
    return new Promise(function (resolve) { releaseInventory = function () { resolve(w.backendsPayload()); }; });
};
` + r12PressBackendJS + `
R12ReleaseBackends(); await drain();
assert(typeof releaseInventory === 'function', 'the inventory read is held');
const healthy = { forwarder_available: true, health_assessment: { status: 'HEALTHY', conditions: [] } };
w.vpnTestStatusPayload = healthy;
await w.vpnTickOnce(); await drain();
w.vpnTestStatusPayload = ` + payload + `;
await w.vpnTickOnce(); await drain();
releaseInventory(); await drain();
let s = w.r12Snap();
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'no heading focus ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0, 'no tunnel reveal ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 0, 'no destination write ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'no storage write ' + JSON.stringify(s));
assert.strictEqual(d.getElementById('vpn-backends-announcement').textContent, '', 'reappearance never revives the transfer');
w.API.get = realGet;
await w.vpnLoadBackends(); await drain();
s = w.r12Snap();
assert.strictEqual(s.writes.length, 0, 'a later read after reappearance never revives it ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0, 'and never scrolls the row');
console.log('R12_D_OMISSION_PAINTED_OK');
`),
		})
	})

	t.Run("OmissionStickinessStagedWhileTransferPending", func(t *testing.T) {
		runVPNR12(t, vpnR12Options{
			URL: "/vpn", StatusJS: payload, HoldBackends: true, Token: "R12_D_OMISSION_STAGED_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 180; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const realGet = w.API.get;
let releaseInventory = null, releaseConfig = null, holdConfig = false, statusMode = 'matching';
w.API.get = function (ep) {
    if (ep === '/api/vpn/backends') return new Promise(function (resolve) { releaseInventory = function () { resolve(w.backendsPayload()); }; });
    if (ep === '/api/vpn/status' && statusMode === 'healthy') return Promise.resolve({ forwarder_available: true, health_assessment: { status: 'HEALTHY', conditions: [] } });
    if (ep === '/api/vpn/config' && holdConfig) return new Promise(function (resolve) { releaseConfig = function () { resolve({}); }; });
    return realGet(ep);
};
` + r12PressBackendJS + `
R12ReleaseBackends(); await drain();
assert(typeof releaseInventory === 'function', 'the inventory read is held');
holdConfig = true; statusMode = 'healthy';
const staging = w.vpnTickOnce(); await drain();
assert(typeof releaseConfig === 'function', 'the omission paint is held while the inventory read is unresolved');
releaseInventory(); await drain();
let s = w.r12Snap();
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'a staged omission cancels before paint ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0, 'no tunnel reveal ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 0, 'no destination write ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'no storage write ' + JSON.stringify(s));
holdConfig = false; statusMode = 'matching';
if (releaseConfig) releaseConfig();
await staging; await drain();
await w.vpnTickOnce(); await drain();
s = w.r12Snap();
assert.strictEqual(s.writes.length, 0, 'reappearance after a staged omission never revives it ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0, 'still no row reveal');
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'still no heading focus');
console.log('R12_D_OMISSION_STAGED_OK');
`),
		})
	})

	t.Run("OldAssetHeldTransferNewerPress", func(t *testing.T) {
		both := vpn1166R12BackendStatus(t, vpn.ForwardLatencyDiagnostics{P95HealthMS: 220, P95HealthSamples: 40, P95HealthWindowSec: 60, StallsWindowSec: 30})
		runVPNR12(t, vpnR12Options{
			URL: "/vpn", StatusJS: both, HoldBackends: true, Token: "R12_D_OLD_TRANSFER_NEWER_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 180; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const beforeHref = w.location.href, beforeHist = w.history.length;
` + r12PressBackendJS + `
assert.strictEqual(typeof R12ReleaseBackends, 'function');
const p95 = Array.from(d.querySelectorAll('#vpn-fwd-problem-list li')).find(li => li.textContent.includes('High forward write latency')).querySelector('button');
p95.focus(); p95.click(); await drain();
assert.strictEqual(d.activeElement.id, 'vpn-traffic-performance-title', 'the newer p95 press landed on its own detail');
R12ReleaseBackends(); await drain();
const s = w.r12Snap();
assert.strictEqual(s.writes.length, 0, 'neither press publishes a destination ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'neither press writes storage ' + JSON.stringify(s));
assert.strictEqual(s.href, beforeHref, 'address unchanged ' + JSON.stringify(s));
assert.strictEqual(s.hist, beforeHist, 'history unchanged');
assert.strictEqual(d.activeElement.id, 'vpn-traffic-performance-title', 'the older transfer never steals the newer focus');
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0, 'no tunnel reveal ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'no heading focus ' + JSON.stringify(s));
assert.strictEqual(d.getElementById('vpn-backends-announcement').textContent, '', 'no announcement');
console.log('R12_D_OLD_TRANSFER_NEWER_OK');
`),
		})
	})

	t.Run("OldAssetHeldTransferDeparturePersistedRestore", func(t *testing.T) {
		runVPNR12(t, vpnR12Options{
			URL: "/vpn", StatusJS: payload, HoldBackends: true, Token: "R12_D_OLD_TRANSFER_LEAVE_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 180; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const beforeHref = w.location.href, beforeHist = w.history.length;
` + r12PressBackendJS + `
assert.strictEqual(typeof R12ReleaseBackends, 'function');
w.dispatchEvent(new w.Event('pagehide')); await drain();
const persisted = new w.Event('pageshow');
Object.defineProperty(persisted, 'persisted', { value: true });
w.dispatchEvent(persisted); await drain();
R12ReleaseBackends(); await drain();
const s = w.r12Snap();
assert.strictEqual(s.writes.length, 0, 'pagehide/persisted restore publishes nothing ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'and writes no storage ' + JSON.stringify(s));
assert.strictEqual(s.href, beforeHref, 'address unchanged');
assert.strictEqual(s.hist, beforeHist, 'history unchanged');
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0, 'the restored document never scrolls the obsolete tunnel ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'and never focuses the heading ' + JSON.stringify(s));
assert(!s.focus.includes('3'), 'and never focuses the tunnel cell ' + JSON.stringify(s));
assert.strictEqual(d.getElementById('vpn-backends-announcement').textContent, '', 'and announces nothing');
console.log('R12_D_OLD_TRANSFER_LEAVE_OK');
`),
		})
	})

	t.Run("PendingFleetClearedByPersistedRestoreWithoutOwner", func(t *testing.T) {
		latency := vpn.ForwardLatencyDiagnostics{P95HealthMS: 220, P95HealthSamples: 40, P95HealthWindowSec: 60, StallsWindowSec: 30}
		fleetStatus := vpn1166ProducerPayload(t, vpn1166R10FailedFleetStatus(t, latency))
		runVPNR12(t, vpnR12Options{
			URL: "/vpn", StatusJS: fleetStatus, HoldBackends: true, Token: "R12_D_FLEET_PERSISTED_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 180; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const beforeHref = w.location.href, beforeHist = w.history.length;
` + r12PressFleetJS + `
assert.strictEqual(typeof R12ReleaseBackends, 'function');
w.dispatchEvent(new w.Event('pagehide')); await drain();
const persisted = new w.Event('pageshow');
Object.defineProperty(persisted, 'persisted', { value: true });
w.dispatchEvent(persisted); await drain();
R12ReleaseBackends(); await drain();
w.vpnTestStatusPayload = ` + fleetStatus + `;
await w.vpnTickOnce(); await drain();
const s = w.r12Snap();
assert.strictEqual(s.writes.length, 0, 'persisted restore clears the held press without a destination ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'no storage writes ' + JSON.stringify(s));
assert.strictEqual(s.href, beforeHref, 'address unchanged');
assert.strictEqual(s.hist, beforeHist, 'history unchanged');
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'no heading focus ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'backends'), 0, 'no heading scroll ' + JSON.stringify(s));
console.log('R12_D_FLEET_PERSISTED_OK');
`),
		})
	})
}
