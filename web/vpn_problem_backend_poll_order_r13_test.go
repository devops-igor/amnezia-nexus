package web

// PR #1167 R13 backend Inspect liveness fixtures.
//
// An accepted backend Inspect must settle once both prerequisites are current,
// whichever stream paints last. These cases drive the real /vpn boot, template,
// Go-produced status payload, real controllers and the real completion-driven
// poll scheduler; only the current fake clock and API response latencies are
// controlled. No owner is stubbed.

import (
	"strconv"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

func r13DelayArrayJS(ms []int) string {
	parts := make([]string, len(ms))
	for i, v := range ms {
		parts[i] = strconv.Itoa(v)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func TestVPN1166R13BackendInspectPollOrder(t *testing.T) {
	payload := vpn1166R12BackendStatus(t, vpn.ForwardLatencyDiagnostics{})
	for _, arm := range []struct {
		name   string
		delays []int
	}{
		// status (80 ms) + config (170 ms) commit before the inventory response:
		// the status-first positive control.
		{"StatusCommitFirstLandsOnce", []int{375}},
		// The inventory response lands inside the staged status window every
		// cycle, so the status commit is the stream that arrives second.
		{"InventoryPaintFirstOnEachCycle", []int{250}},
		// Same inventory-first schedule with a 230-275 ms response jitter, so some
		// cycles are inventory-first and some status-first.
		{"InventoryPaintFirstWithResponseJitter", []int{230, 275, 235, 265, 245}},
	} {
		arm := arm
		t.Run(arm.name, func(t *testing.T) {
			runVPNR12(t, vpnR12Options{
				URL: "/vpn?source=r13", StatusJS: payload, HoldBackends: true,
				Token: "R13_POLL_ORDER_OK",
				Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 120; i++) await Promise.resolve(); }
async function until(ms) {
    while (fakeClock.now < ms) { fakeClock.tick(Math.min(5, ms - fakeClock.now)); await drain(); }
}
await w.bootReady(); await drain();
const start = fakeClock.now;
assert.strictEqual(typeof R12ReleaseBackends, 'object', 'no Backends activation before the press');
w.Date.now = () => fakeClock.now;
const realGet = w.API.get, events = [];
const backendsDelays = ` + r13DelayArrayJS(arm.delays) + `;
let reads = 0;
const delayedSample = (kind, ms, make) => new Promise(resolve => fakeClock.setTimeout(() => {
    events.push([kind, fakeClock.now - start]); resolve(make());
}, ms));
w.API.get = function (ep) {
    if (ep === '/api/vpn/status') return delayedSample('status', 80, () => JSON.parse(JSON.stringify(w.vpnTestStatusPayload)));
    if (ep === '/api/vpn/config') return delayedSample('config', 170, () => ({}));
    if (ep === '/api/vpn/backends') return delayedSample('inventory', backendsDelays[reads++ % backendsDelays.length], () => w.backendsPayload());
    return realGet(ep);
};
await until(start + 4900);
w.r12Reset();
const beforePress = w.r12Snap();
` + r12PressBackendJS + `
assert.strictEqual(typeof R12ReleaseBackends, 'function', 'the accepted press started the real deferred controller');
R12ReleaseBackends(); await drain();
await until(start + 5200);
let s = w.r12Snap();
assert.strictEqual(s.href, beforePress.href, 'the address is unchanged before any destination effect ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 0, 'no history write before the effect ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'no storage write before the effect ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0, 'no tunnel 43 scroll before the effect ' + JSON.stringify(s));
assert(!s.focus.includes('3'), 'no live-cell focus before the effect ' + JSON.stringify(s));
await until(start + 64200); // before the original press expiry at start + 64900 ms
s = w.r12Snap();
const beforeExpiry = s;
const row = w.backendRow('43');
const live = row && row.querySelector('[data-backend-name="3"]');
assert(live && live.isConnected && w.isVisible(live), 'the successful inventory painted the target in its tunnel/server namespaces');
assert(` + r12BackendSelectorJS + `, 'the exact original incident remains in the committed render');
assert(events.filter(x => x[0] === 'status').length >= 11, 'the real status stream repeatedly painted: ' + JSON.stringify(events));
assert(events.filter(x => x[0] === 'config').length >= 11, 'the real status stream repeatedly committed: ' + JSON.stringify(events));
assert(events.filter(x => x[0] === 'inventory').length >= 11, 'the real inventory stream repeatedly painted: ' + JSON.stringify(events));
assert.strictEqual(d.activeElement, live, 'the connected visible activeElement is the live tunnel 43 cell');
assert(live.isConnected && w.isVisible(live), 'the focused cell is connected and visible');
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 1, 'exactly one scroll to the tunnel 43 cell ' + JSON.stringify(s.scrolls));
assert.strictEqual(s.writes.length, 1, 'one canonical publication after the terminal effect ' + JSON.stringify(s));
assert.strictEqual(s.writes[0].kind, 'push', 'the canonical publication is a push');
assert(s.writes[0].url.endsWith('/vpn?source=r13#backends'), 'the canonical URL keeps the path/query and appends #backends: ' + s.writes[0].url);
assert.strictEqual(s.writes[0].url.indexOf('vpn-inspect-'), -1, 'no transient nonce fragment was written');
assert.strictEqual(s.writes[0].active, '3', 'the bookmark was written after the live cell took focus: ' + JSON.stringify(s.writes[0]));
assert.strictEqual(s.writes.filter(x => x.kind === 'replace').length, 0, 'no replaceState for a problem Inspect');
assert.strictEqual(s.storage.length, 0, 'never persist the grant ' + JSON.stringify(s.storage));
assert.strictEqual(s.hist, beforePress.hist + 1, 'one history entry was added');
assert.strictEqual(s.hash, '#backends', 'the canonical fragment is current');
assert.strictEqual(s.active, '3', 'the snapshot activeElement is the live cell');
assert.strictEqual(d.getElementById('vpn-backends-announcement').textContent, '', 'a present row announces nothing');
console.log('R13_LANDED ' + JSON.stringify({events: events.length, statuses: events.filter(x => x[0] === 'status').length, inventories: events.filter(x => x[0] === 'inventory').length}));
await until(start + 68200); // after the original press expiry
const after = w.r12Snap();
const stillLive = w.backendRow('43') && w.backendRow('43').querySelector('[data-backend-name="3"]');
assert(stillLive && stillLive.isConnected && w.isVisible(stillLive), 'the live target stays painted after expiry');
assert.strictEqual(d.activeElement, stillLive, 'focus stays on the live target after expiry');
assert.strictEqual(after.scrolls.length, beforeExpiry.scrolls.length, 'no scroll after expiry ' + JSON.stringify(after.scrolls));
assert.strictEqual(after.writes.length, 1, 'no further publication after expiry ' + JSON.stringify(after.writes));
assert.strictEqual(after.storage.length, 0, 'no storage write after expiry ' + JSON.stringify(after.storage));
assert.strictEqual(after.href, beforeExpiry.href, 'the address is unchanged after expiry');
assert.strictEqual(after.active, '3', 'focus remains on the live cell after expiry');
assert(after.focus.slice(beforeExpiry.focus.length).every(x => x === '3'), 'no focus moved elsewhere after expiry: ' + JSON.stringify(after.focus));
console.log('R13_EXPIRED ' + JSON.stringify({writes: after.writes.length, scrolls: after.scrolls.length, active: after.active, href: after.href}));
console.log('R13_POLL_ORDER_OK');
`),
			})
		})
	}
}

// A later refused or unusable read between a usable paint and the matching status
// commit invalidates that paint: the commit must not settle from stale inventory.
func TestVPN1166R13InventoryFirstRefusedAndUnusablePaintDoNotSettle(t *testing.T) {
	payload := vpn1166R12BackendStatus(t, vpn.ForwardLatencyDiagnostics{})
	for _, arm := range []struct {
		name    string
		outcome string
	}{
		{"RefusedReadAfterUsablePaint", "pending[1].reject(new Error('inventory refused'))"},
		{"UnusableReadAfterUsablePaint", "pending[1].resolve({ status: 'warming up' })"},
	} {
		arm := arm
		t.Run(arm.name, func(t *testing.T) {
			runVPNR12(t, vpnR12Options{
				URL: "/vpn?source=r13", StatusJS: payload, HoldBackends: true,
				Token: "R13_STALE_PAINT_OK",
				Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 180; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const realGet = w.API.get;
let configHeld = false, releaseConfig = null, gated = false;
const pending = [];
w.API.get = function (ep) {
    if (ep === '/api/vpn/config' && configHeld) return new Promise(function (resolve) { releaseConfig = function () { resolve({}); }; });
    if (ep === '/api/vpn/backends' && gated) return new Promise(function (resolve, reject) { pending.push({ resolve: resolve, reject: reject }); });
    return realGet(ep);
};
` + r12PressBackendJS + `
assert.strictEqual(typeof R12ReleaseBackends, 'function', 'the press prepared the deferred inventory controller');
configHeld = true; gated = true;
const staging = w.vpnTickOnce(); await drain();
assert(typeof releaseConfig === 'function', 'the matching status sample is staged while config is held');
R12ReleaseBackends(); await drain();
assert.strictEqual(pending.length, 1, 'the accepted Inspect started the real inventory read');
pending[0].resolve(w.backendsPayload()); await drain();
let s = w.r12Snap();
assert(w.backendRow('43') && w.backendRow('43').isConnected && w.isVisible(w.backendRow('43')), 'PRE-CONDITION: the usable inventory painted while the status was staged');
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0, 'a usable paint under a staged status settles nothing ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 0, 'no history write before the commit ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'no storage write before the commit ' + JSON.stringify(s));
assert(!s.focus.includes('3') && s.active !== '3', 'no live-cell focus before the commit ' + JSON.stringify(s));
const second = w.vpnLoadBackends(); await drain();
assert.strictEqual(pending.length, 2, 'the next inventory read is in flight');
` + arm.outcome + `;
await second; await drain();
configHeld = false;
releaseConfig(); await staging; await drain();
s = w.r12Snap();
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 0, 'the status commit does not settle from a refused or unusable read ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 0, 'no publication from a refused or unusable read ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'no storage write from a refused or unusable read ' + JSON.stringify(s));
assert(!s.focus.includes('3') && s.active !== '3', 'no live-cell focus from a refused or unusable read ' + JSON.stringify(s));
assert.strictEqual(d.activeElement.id, '', 'focus is not moved to a heading either');
const announced = d.getElementById('vpn-backends-announcement').textContent;
assert(announced.indexOf(w._('vpn_issue_entity_missing_backend')) === -1 && announced.toLowerCase().indexOf('no longer') === -1, 'a refused or unusable read proves nothing about the entity: ' + JSON.stringify(announced));
const third = w.vpnLoadBackends(); await drain();
assert.strictEqual(pending.length, 3, 'the next usable read is in flight');
pending[2].resolve(w.backendsPayload()); await third; await drain();
s = w.r12Snap();
const liveTr = w.backendRow('43');
const liveCell = liveTr && liveTr.querySelector('[data-backend-name="3"]');
assert(liveCell && liveCell.isConnected && w.isVisible(liveCell), 'the next usable paint painted the live cell');
assert.strictEqual(d.activeElement, liveCell, 'the still-live grant settles on the next usable paint');
assert.strictEqual(w.r12Count(s.scrolls, 'tunnel:43'), 1, 'one terminal scroll ' + JSON.stringify(s.scrolls));
assert.strictEqual(s.writes.length, 1, 'one canonical bookmark after focus ' + JSON.stringify(s));
assert.strictEqual(s.writes[0].kind, 'push', 'the canonical publication is a push');
assert.strictEqual(s.writes[0].active, '3', 'the bookmark follows the live cell focus');
assert.strictEqual(s.storage.length, 0, 'zero storage writes');
console.log('R13_STALE_PAINT_OK');
`),
			})
		})
	}
}
