package web

// PR #1167 R12 fleet publication fixtures.
//
// A pending Active-problems action publishes nothing (URL, History, storage) before
// its terminal effect. These cases drive the real /vpn boot, template, Go-produced
// fleet payload, native Enter/Space controls and the held deferred inventory
// controller, and instrument history writes, storage writes, focusin and scrolls.

import (
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

func r12Script(body string) string {
	return "(async () => {\n" + body + "\n})().catch(e => { console.error(e && e.stack || e); process.exit(1); });\n"
}

const r12PressFleetJS = `const fleet = Array.from(d.querySelectorAll('#vpn-fwd-problem-list li')).find(li => li.textContent.includes('No healthy backends available')).querySelector('button');
assert(fleet && w.isVisible(fleet), 'the Go-produced fleet condition renders its native action');
fleet.focus();
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
fleet.dispatchEvent(enter);
await drain();
assert(enter.defaultPrevented, 'the native fleet action accepted Enter');`

func r12RefusedStatusPrelude() string {
	return `
const r12BaseGet = w.API.get;
w.API.get = function (ep) { if (ep === '/api/vpn/status') return Promise.reject(new Error('status refused')); return r12BaseGet(ep); };
`
}

func vpn1166R12FleetStatus(t *testing.T) (matching, clear, both string) {
	t.Helper()
	latency := vpn.ForwardLatencyDiagnostics{P95HealthMS: 220, P95HealthSamples: 40, P95HealthWindowSec: 60, StallsWindowSec: 30}
	failed := vpn1166R10FailedFleetStatus(t, latency)
	recovered := vpn1166ProducerStatus(latency, vpn.DropCategoryBreakdown{})
	vpn1166RequireCondition(t, failed, "No healthy backends available", "backend", "CRITICAL")
	vpn1166RequireCondition(t, failed, "High forward write latency", "latency", "DEGRADED")
	vpn1166RequireCondition(t, recovered, "High forward write latency", "latency", "DEGRADED")
	return vpn1166ProducerPayload(t, failed), vpn1166ProducerPayload(t, recovered), vpn1166ProducerPayload(t, failed)
}

func TestVPN1166R12FleetDepartureGate(t *testing.T) {
	matching, _, _ := vpn1166R12FleetStatus(t)
	firstScript := r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 140; i++) await Promise.resolve(); }
await w.bootReady();
w.r12Reset();
const beforeHref = w.location.href, beforeHist = w.history.length;
` + r12PressFleetJS + `
assert.strictEqual(typeof R12ReleaseBackends, 'function', 'the press prepared the deferred inventory controller');
const realGet = w.API.get;
w.API.get = function (ep) { if (ep === '/api/vpn/status') return Promise.reject(new Error('status refused')); return realGet(ep); };
function clean(label) {
    const s = w.r12Snap();
    assert.strictEqual(s.href, beforeHref, label + ': href unchanged ' + JSON.stringify(s));
    assert.strictEqual(s.hist, beforeHist, label + ': history length unchanged ' + JSON.stringify(s));
    assert.strictEqual(s.writes.length, 0, label + ': zero history writes ' + JSON.stringify(s));
    assert.strictEqual(s.storage.length, 0, label + ': zero storage writes ' + JSON.stringify(s));
    assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, label + ': no Backends focus ' + JSON.stringify(s));
    assert.strictEqual(w.r12Count(s.scrolls, 'backends'), 0, label + ': no Backends scroll ' + JSON.stringify(s));
    assert.notStrictEqual(s.active, 'backends', label + ': active stays off Backends ' + JSON.stringify(s));
    return s;
}
const atPress = clean('at press');
await w.vpnTickOnce(); await drain();
assert.strictEqual(d.getElementById('vpn-fwd-problems-empty').textContent, w._('vpn_problems_unavailable'), 'the refused status paints the unavailable line');
const waiting = clean('while waiting on refused status');
w.dispatchEvent(new w.Event('pagehide')); await drain();
clean('after pagehide');
R12ReleaseBackends(); await drain();
const afterLeave = clean('after the held controller arrives post-departure');
console.log('R12_A_FIRST_DOC ' + JSON.stringify({ beforeHref, beforeHist, atPress, waiting, afterLeave }));
console.log('R12_A_FIRST_OK');
`)
	firstOut := runVPNR12(t, vpnR12Options{
		URL:          "/vpn?probe=1#overview",
		StatusJS:     matching,
		HoldBackends: true,
		Script:       firstScript,
		Token:        "R12_A_FIRST_OK",
	})
	if !strings.Contains(firstOut, "https://review.invalid/vpn?probe=1#overview") {
		t.Fatalf("the first document did not include its starting query/hash:\n%s", firstOut)
	}
	secondScript := r12Script(`
const assert = require('assert'), d = w.document;
await w.bootReady();
const s = w.r12Snap();
console.log('R12_A_SECOND_DOC ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'fresh boot at the outgoing URL focuses no Backends heading ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'backends'), 0, 'fresh boot at the outgoing URL scrolls no Backends heading ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 0, 'fresh boot publishes no destination ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'fresh boot writes no storage ' + JSON.stringify(s));
assert.notStrictEqual(s.active, 'backends', 'fresh boot leaves focus off Backends ' + JSON.stringify(s));
assert.strictEqual(d.activeElement.id, 'overview', 'the ordinary non-Backends query/hash target still lands normally');
assert.strictEqual(d.getElementById('vpn-fwd-problems-empty').textContent, w._('vpn_problems_unavailable'), 'the refused status paints the unavailable line');
console.log('R12_A_SECOND_OK');
`)
	runVPNR12(t, vpnR12Options{
		URL:          "/vpn?probe=1#overview",
		ExtraPrelude: r12RefusedStatusPrelude(),
		Script:       secondScript,
		Token:        "R12_A_SECOND_OK",
		Context:      firstOut,
	})
}

func TestVPN1166R12FleetPositives(t *testing.T) {
	matching, _, _ := vpn1166R12FleetStatus(t)

	t.Run("NoPressReloadInert", func(t *testing.T) {
		runVPNR12(t, vpnR12Options{
			URL:          "/vpn",
			ExtraPrelude: r12RefusedStatusPrelude(),
			Token:        "R12_B_NO_PRESS_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
await w.bootReady();
const s = w.r12Snap();
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'no-press reload focuses no heading ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'backends'), 0, 'no-press reload scrolls nothing ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 0, 'no-press reload writes no history ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'no-press reload writes no storage ' + JSON.stringify(s));
assert.strictEqual(s.active, 'BODY', 'focus stays on the document body ' + JSON.stringify(s));
assert.strictEqual(d.getElementById('vpn-fwd-problems-empty').textContent, w._('vpn_problems_unavailable'));
console.log('R12_B_NO_PRESS_OK');
`),
		})
	})

	t.Run("GenuineDirectBackendsDuringRefusalLandsOnce", func(t *testing.T) {
		runVPNR12(t, vpnR12Options{
			URL:          "/vpn#backends",
			ExtraPrelude: r12RefusedStatusPrelude(),
			Token:        "R12_B_DIRECT_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
await w.bootReady();
const s = w.r12Snap();
assert.strictEqual(d.activeElement.id, 'backends', 'the explicit bookmark lands on the heading ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.focus, 'backends'), 1, 'exactly one heading focus ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'backends'), 1, 'exactly one heading scroll ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 0, 'an ordinary bookmark landing writes no history ' + JSON.stringify(s));
assert.strictEqual(s.storage.filter(op => op.indexOf('set:') === 0).length, 0, 'an ordinary bookmark landing writes no storage slot ' + JSON.stringify(s));
assert.strictEqual(w.sessionStorage.getItem('vpn.backend-inspect.tunnel'), null, 'no Inspect slot is left behind');
assert.strictEqual(d.getElementById('vpn-fwd-problems-empty').textContent, w._('vpn_problems_unavailable'), 'refused health does not disable ordinary navigation');
console.log('R12_B_DIRECT_OK');
`),
		})
	})

	t.Run("RailDuringRefusalIndependentOfStatus", func(t *testing.T) {
		runVPNR12(t, vpnR12Options{
			URL:          "/vpn",
			ExtraPrelude: r12RefusedStatusPrelude(),
			Token:        "R12_B_RAIL_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 100; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const rail = d.querySelector('#vpnSubnav a[href="#backends"]');
assert(rail, 'the ordinary rail link exists');
rail.focus(); rail.click(); await drain();
const s = w.r12Snap();
assert.strictEqual(s.writes.length, 1, 'the rail pushes exactly one ordinary entry ' + JSON.stringify(s));
assert.strictEqual(s.writes[0].kind, 'push', 'the rail entry is a push');
assert(s.writes[0].url.endsWith('#backends'), 'the rail publishes its own destination: ' + s.writes[0].url);
assert.strictEqual(s.storage.filter(op => op.indexOf('set:') === 0).length, 0, 'the rail writes no storage slot ' + JSON.stringify(s));
assert.strictEqual(w.sessionStorage.getItem('vpn.backend-inspect.tunnel'), null, 'no Inspect slot is left behind');
assert.strictEqual(d.activeElement.id, 'backends', 'the rail lands on the Backends heading');
assert.strictEqual(w.r12Count(s.focus, 'backends'), 1, 'exactly one heading focus ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'backends'), 1, 'exactly one heading scroll ' + JSON.stringify(s));
assert.strictEqual(d.getElementById('vpn-fwd-problems-empty').textContent, w._('vpn_problems_unavailable'));
console.log('R12_B_RAIL_OK');
`),
		})
	})

	t.Run("CompletedFleetPressFromBareUrlPublishesOnce", func(t *testing.T) {
		runVPNR12(t, vpnR12Options{
			URL:          "/vpn",
			StatusJS:     matching,
			HoldBackends: true,
			Token:        "R12_B_COMPLETED_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 140; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const beforeHref = w.location.href, beforeHist = w.history.length;
` + r12PressFleetJS + `
assert.strictEqual(typeof R12ReleaseBackends, 'function', 'the press prepared the deferred inventory controller');
let s = w.r12Snap();
assert.strictEqual(s.href, beforeHref, 'no early href write at press ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 0, 'no early history writes at press ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'no early storage writes at press ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'no early heading focus ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'backends'), 0, 'no early heading scroll ' + JSON.stringify(s));
R12ReleaseBackends(); await drain();
s = w.r12Snap();
assert.strictEqual(s.writes.length, 1, 'one canonical entry after the completed landing ' + JSON.stringify(s));
assert.strictEqual(s.writes[0].kind, 'push', 'the canonical entry is a push');
assert(s.writes[0].url.endsWith('/vpn#backends'), 'the canonical entry preserves path and adds #backends: ' + s.writes[0].url);
assert.strictEqual(s.writes[0].active, 'backends', 'the bookmark is written after the heading took focus: ' + JSON.stringify(s.writes[0]));
assert.strictEqual(s.hist, beforeHist + 1, 'exactly one history entry was added');
assert.strictEqual(w.r12Count(s.focus, 'backends'), 1, 'exactly one heading focus ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'backends'), 1, 'exactly one heading scroll ' + JSON.stringify(s));
assert.strictEqual(s.active, 'backends', 'the heading holds focus');
assert(s.href.endsWith('/vpn#backends'), 'the address is the canonical bookmark: ' + s.href);
assert.strictEqual(s.storage.length, 0, 'no storage writes ' + JSON.stringify(s));
await w.vpnTickOnce(); await drain();
s = w.r12Snap();
assert.strictEqual(s.writes.length, 1, 'a later matching tick does not repeat the entry');
assert.strictEqual(w.r12Count(s.focus, 'backends'), 1, 'and does not repeat the landing');
const again = ` + r12FleetButtonSelectorJS + `;
assert(again && w.isVisible(again), 'the fleet condition remains actionable');
again.focus();
const repeat = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
again.dispatchEvent(repeat); await drain();
s = w.r12Snap();
assert.strictEqual(s.writes.length, 1, 're-pressing on the already canonical hash stacks no new entry ' + JSON.stringify(s));
assert.strictEqual(s.hist, beforeHist + 1, 'history length stays one entry longer');
assert.strictEqual(w.r12Count(s.focus, 'backends'), 2, 'the repeat press lands on the heading again');
assert.strictEqual(w.r12Count(s.scrolls, 'backends'), 2, 'and scrolls it once more');
assert.strictEqual(s.storage.length, 0, 'still no storage writes');
console.log('R12_B_COMPLETED_OK');
`),
		})
	})

	t.Run("ReloadOnCompletedBookmarkLandsOnceDuringRefusal", func(t *testing.T) {
		runVPNR12(t, vpnR12Options{
			URL:          "/vpn#backends",
			ExtraPrelude: r12RefusedStatusPrelude(),
			Token:        "R12_B_RELOAD_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
await w.bootReady();
const s = w.r12Snap();
assert.strictEqual(d.activeElement.id, 'backends', 'the completed bookmark lands on the heading once');
assert.strictEqual(w.r12Count(s.focus, 'backends'), 1, 'one focus ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'backends'), 1, 'one scroll ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 0, 'reloading the canonical bookmark writes nothing ' + JSON.stringify(s));
assert.strictEqual(s.storage.filter(op => op.indexOf('set:') === 0).length, 0, 'reloading writes no storage slot ' + JSON.stringify(s));
assert.strictEqual(w.sessionStorage.getItem('vpn.backend-inspect.tunnel'), null, 'no Inspect slot is left behind');
console.log('R12_B_RELOAD_OK');
`),
		})
	})
}

const r12FleetButtonSelectorJS = `Array.from(d.querySelectorAll('#vpn-fwd-problem-list li')).find(li => li.textContent.includes('No healthy backends available')).querySelector('button')`

func TestVPN1166R12FleetCancelPathsPublishNothing(t *testing.T) {
	matching, clear, both := vpn1166R12FleetStatus(t)
	prefix := `const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 140; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const beforeHref = w.location.href, beforeHist = w.history.length;
`
	press := r12PressFleetJS
	assertClean := `
function assertClean(label) {
    const s = w.r12Snap();
    assert.strictEqual(s.href, beforeHref, label + ': href unchanged ' + JSON.stringify(s));
    assert.strictEqual(s.hist, beforeHist, label + ': history length unchanged ' + JSON.stringify(s));
    assert.strictEqual(s.writes.length, 0, label + ': zero history writes ' + JSON.stringify(s));
    assert.strictEqual(s.storage.length, 0, label + ': zero storage writes ' + JSON.stringify(s));
    assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, label + ': no Backends focus ' + JSON.stringify(s));
    assert.strictEqual(w.r12Count(s.scrolls, 'backends'), 0, label + ': no Backends scroll ' + JSON.stringify(s));
    assert.notStrictEqual(s.active, 'backends', label + ': active stays off Backends ' + JSON.stringify(s));
}`

	cases := []struct {
		name   string
		status string
		body   string
	}{
		{
			name: "OmissionPublishesNothing", status: matching,
			body: press + `
assert.strictEqual(typeof R12ReleaseBackends, 'function');
w.vpnTestStatusPayload = ` + clear + `;
await w.vpnTickOnce(); await drain();
R12ReleaseBackends(); await drain();
` + assertClean + `
assertClean('after authoritative omission');
console.log('R12_B_CANCEL_OMISSION_OK');`,
		},
		{
			name: "ExpiryPublishesNothing", status: matching,
			body: press + `
assert.strictEqual(typeof R12ReleaseBackends, 'function');
const pressTime = w.Date.now();
w.Date.now = function () { return pressTime + 61000; };
w.vpnTestStatusPayload = ` + matching + `;
await w.vpnTickOnce(); await drain();
R12ReleaseBackends(); await drain();
` + assertClean + `
assertClean('after expiry');
console.log('R12_B_CANCEL_EXPIRY_OK');`,
		},
		{
			name: "NewerPressPublishesNothing", status: both,
			body: press + `
assert.strictEqual(typeof R12ReleaseBackends, 'function');
const p95 = Array.from(d.querySelectorAll('#vpn-fwd-problem-list li')).find(li => li.textContent.includes('High forward write latency')).querySelector('button');
p95.focus(); p95.click(); await drain();
assert.strictEqual(d.activeElement.id, 'vpn-traffic-performance-title', 'the newer p95 press landed on its own detail');
R12ReleaseBackends(); await drain();
` + assertClean + `
assertClean('after a newer accepted press');
assert.strictEqual(d.activeElement.id, 'vpn-traffic-performance-title', 'the revoked fleet press never steals the newer focus');
console.log('R12_B_CANCEL_NEWER_OK');`,
		},
		{
			name: "NavigationPublishesOnlyItsOwnEntry", status: matching,
			body: press + `
assert.strictEqual(typeof R12ReleaseBackends, 'function');
const rail = d.querySelector('#vpnSubnav a[href="#overview"]');
assert(rail, 'the ordinary Overview rail link exists');
rail.focus(); rail.click(); await drain();
R12ReleaseBackends(); await drain();
const s = w.r12Snap();
assert.strictEqual(s.writes.length, 1, 'only the explicit rail entry was written ' + JSON.stringify(s));
assert.strictEqual(s.writes[0].kind, 'push');
assert(s.writes[0].url.endsWith('#overview'), 'the rail entry names its destination: ' + s.writes[0].url);
assert.strictEqual(s.storage.length, 0, 'zero storage writes ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'no Backends focus ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'backends'), 0, 'no Backends scroll ' + JSON.stringify(s));
assert.strictEqual(s.active, 'overview', 'the explicit Overview landing keeps focus');
assert(s.href.endsWith('#overview'), 'the explicit destination stays: ' + s.href);
console.log('R12_B_CANCEL_NAV_OK');`,
		},
		{
			name: "PagehidePublishesNothing", status: matching,
			body: press + `
assert.strictEqual(typeof R12ReleaseBackends, 'function');
w.dispatchEvent(new w.Event('pagehide')); await drain();
R12ReleaseBackends(); await drain();
w.vpnTestStatusPayload = ` + matching + `;
await w.vpnTickOnce(); await drain();
` + assertClean + `
assertClean('after pagehide');
console.log('R12_B_CANCEL_PAGEHIDE_OK');`,
		},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			token := "R12_B_CANCEL_" + strings.ToUpper(strings.TrimPrefix(tc.name, "OmissionPublishesNothing"))
			if tc.name == "OmissionPublishesNothing" {
				token = "R12_B_CANCEL_OMISSION_OK"
			} else if tc.name == "ExpiryPublishesNothing" {
				token = "R12_B_CANCEL_EXPIRY_OK"
			} else if tc.name == "NewerPressPublishesNothing" {
				token = "R12_B_CANCEL_NEWER_OK"
			} else if tc.name == "NavigationPublishesOnlyItsOwnEntry" {
				token = "R12_B_CANCEL_NAV_OK"
			} else if tc.name == "PagehidePublishesNothing" {
				token = "R12_B_CANCEL_PAGEHIDE_OK"
			}
			runVPNR12(t, vpnR12Options{
				URL: "/vpn", StatusJS: tc.status, HoldBackends: true,
				Script: r12Script(prefix + tc.body), Token: token,
			})
		})
	}
}

func TestVPN1166R12NewerLocationWinsAtFence(t *testing.T) {
	matching, _, _ := vpn1166R12FleetStatus(t)
	type locCase struct {
		name, url, newURL, activeAfterRelease, activeAfterListener string
		expectedFocusAfterListener                                 int
		expectPanelOpen                                            bool
	}
	cases := []locCase{
		{name: "RecognizedHash", url: "/vpn", newURL: "/vpn#vpn-traffic-performance", activeAfterRelease: "", activeAfterListener: "vpn-traffic-performance-title", expectedFocusAfterListener: 1, expectPanelOpen: true},
		{name: "UnrecognizedHash", url: "/vpn", newURL: "/vpn#this-id-is-unknown", activeAfterRelease: "", activeAfterListener: "", expectedFocusAfterListener: 0, expectPanelOpen: false},
		{name: "EmptyHash", url: "/vpn#overview", newURL: "/vpn", activeAfterRelease: "", activeAfterListener: "", expectedFocusAfterListener: 0, expectPanelOpen: false},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			token := "R12_C_" + strings.ToUpper(tc.name) + "_OK"
			panelExpected := "true"
			if tc.expectPanelOpen {
				panelExpected = "false"
			}
			script := r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 160; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
` + r12PressFleetJS + `
assert.strictEqual(typeof R12ReleaseBackends, 'function', 'the press prepared the deferred inventory controller');
assert.strictEqual(w.r12Writes.length, 0, 'the accepted press published nothing before any address change ' + JSON.stringify(w.r12Snap()));
// The user's newer location is already visible to the document before any listener runs.
w.history.replaceState(null, '', ` + vpn1166JSString(tc.newURL) + `);
const setupWrites = w.r12Writes.length;
assert.strictEqual(setupWrites, 1, 'PRE-CONDITION: the simulated address change is recorded');
R12ReleaseBackends(); await drain();
let s = w.r12Snap();
assert.strictEqual(s.writes.length, setupWrites, 'the obsolete press writes no destination after the address moved ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'no obsolete Backends focus ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'backends'), 0, 'no obsolete Backends scroll ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'no storage writes ' + JSON.stringify(s));
assert.strictEqual(s.href, 'https://review.invalid` + tc.newURL + `', 'the user address is not overwritten: ' + s.href);
const focusAfterOld = w.r12Focus.length, scrollsAfterOld = w.r12Scrolls.length;
// The normal history handler now owns the newer destination.
w.dispatchEvent(new w.Event('popstate')); await drain();
s = w.r12Snap();
assert.strictEqual(s.writes.length, setupWrites, 'the ordinary handler writes no destination ' + JSON.stringify(s));
assert.strictEqual(s.storage.length, 0, 'and writes no storage ' + JSON.stringify(s));
const expectedFocus = ` + vpn1166JSString(tc.activeAfterListener) + `;
if (expectedFocus) {
    assert.strictEqual(d.activeElement.id, expectedFocus, 'the normal handler lands on its own destination ' + JSON.stringify(s));
    assert.strictEqual(w.r12Focus.length, focusAfterOld + 1, 'exactly one focus for the newer destination ' + JSON.stringify(s));
    assert.strictEqual(w.r12Scrolls.length, scrollsAfterOld + 1, 'exactly one scroll for the newer destination ' + JSON.stringify(s));
    assert.strictEqual(d.getElementById('vpn-diagnostics').hidden, ` + panelExpected + `, 'the newer destination owns its disclosures');
} else {
    assert.strictEqual(w.r12Focus.length, focusAfterOld, 'an unknown/empty destination focuses nothing ' + JSON.stringify(s));
    assert.strictEqual(w.r12Scrolls.length, scrollsAfterOld, 'an unknown/empty destination scrolls nothing ' + JSON.stringify(s));
    assert.notStrictEqual(s.active, 'backends', 'and never focuses Backends ' + JSON.stringify(s));
}
console.log(` + vpn1166JSString(token) + `);
`)
			runVPNR12(t, vpnR12Options{
				URL: tc.url, StatusJS: matching, HoldBackends: true,
				Script: script, Token: token,
			})
		})
	}
}

func TestVPN1166R12OlderRailArrivalSuperseded(t *testing.T) {
	_, _, both := vpn1166R12FleetStatus(t)

	t.Run("OlderRailThenNewerP95", func(t *testing.T) {
		runVPNR12(t, vpnR12Options{
			URL: "/vpn", StatusJS: both, HoldBackends: true, Token: "R12_C_RAIL_P95_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 160; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const rail = d.querySelector('#vpnSubnav a[href="#backends"]');
assert(rail, 'the ordinary rail link exists');
rail.focus(); rail.click(); await drain();
assert.strictEqual(typeof R12ReleaseBackends, 'function', 'the rail requested the held inventory controller');
assert.strictEqual(w.r12Writes.length, 1, 'the rail pushed its ordinary entry');
const p95 = Array.from(d.querySelectorAll('#vpn-fwd-problem-list li')).find(li => li.textContent.includes('High forward write latency')).querySelector('button');
assert(p95 && w.isVisible(p95), 'the p95 action is available');
p95.focus(); p95.click(); await drain();
assert.strictEqual(d.activeElement.id, 'vpn-traffic-performance-title', 'the newer p95 landed on its own detail');
assert.strictEqual(d.getElementById('vpn-diagnostics').hidden, false, 'its panel opened');
assert.strictEqual(w.r12Count(w.r12Focus.map(x => x.id), 'backends'), 0, 'the older rail has not focused Backends yet');
R12ReleaseBackends(); await drain();
const s = w.r12Snap();
assert.strictEqual(s.active, 'vpn-traffic-performance-title', 'the older rail arrival never steals the newer focus ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.focus, 'backends'), 0, 'no Backends focus ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'backends'), 0, 'no Backends scroll ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 1, 'the rail URL remains the only ordinary entry ' + JSON.stringify(s));
assert.strictEqual(s.hash, '#backends', 'the explicit rail URL stays legitimate');
assert.strictEqual(s.storage.length, 0, 'no storage writes');
console.log('R12_C_RAIL_P95_OK');
`),
		})
	})

	t.Run("InverseNewerRailAfterP95", func(t *testing.T) {
		runVPNR12(t, vpnR12Options{
			URL: "/vpn", StatusJS: both, Token: "R12_C_P95_RAIL_OK",
			Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 140; i++) await Promise.resolve(); }
await w.bootReady(); w.r12Reset();
const p95 = Array.from(d.querySelectorAll('#vpn-fwd-problem-list li')).find(li => li.textContent.includes('High forward write latency')).querySelector('button');
p95.focus(); p95.click(); await drain();
assert.strictEqual(d.activeElement.id, 'vpn-traffic-performance-title', 'the p95 press lands on its own detail');
assert.strictEqual(w.r12Writes.length, 0, 'a global detail action writes no history');
const rail = d.querySelector('#vpnSubnav a[href="#backends"]');
rail.focus(); rail.click(); await drain();
const s = w.r12Snap();
assert.strictEqual(s.active, 'backends', 'the newer explicit rail lands on Backends');
assert.strictEqual(w.r12Count(s.focus, 'backends'), 1, 'one Backends focus ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'backends'), 1, 'one Backends scroll ' + JSON.stringify(s));
assert.strictEqual(s.writes.length, 1, 'only the newer rail wrote a destination ' + JSON.stringify(s));
assert.strictEqual(s.writes[0].kind, 'push');
assert.strictEqual(s.storage.filter(op => op.indexOf('set:') === 0).length, 0, 'no storage slot write ' + JSON.stringify(s));
assert.strictEqual(w.sessionStorage.getItem('vpn.backend-inspect.tunnel'), null, 'no Inspect slot is left behind');
console.log('R12_C_P95_RAIL_OK');
`),
		})
	})
}

func TestVPN1166R12SameUrlTraversalStillOneArrival(t *testing.T) {
	runVPNR12(t, vpnR12Options{
		URL: "/vpn", Token: "R12_C_TRAVERSAL_OK",
		Script: r12Script(`
const assert = require('assert'), d = w.document;
async function drain() { for (let i = 0; i < 140; i++) await Promise.resolve(); }
await w.bootReady();
w.history.replaceState(null, '', '/vpn#vpn-traffic-performance');
w.r12Reset();
const oldURL = w.location.href;
w.dispatchEvent(new w.Event('popstate'));
w.dispatchEvent(new w.HashChangeEvent('hashchange', { oldURL, newURL: w.location.href }));
await drain();
const s = w.r12Snap();
assert.strictEqual(s.writes.length, 0, 'a traversal writes nothing ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.focus, 'vpn-traffic-performance-title'), 1, 'paired popstate/hashchange lands once ' + JSON.stringify(s));
assert.strictEqual(w.r12Count(s.scrolls, 'vpn-traffic-performance-title'), 1, 'one scroll for one traversal ' + JSON.stringify(s));
assert.strictEqual(d.activeElement.id, 'vpn-traffic-performance-title', 'the landing reached the fragment destination');
console.log('R12_C_TRAVERSAL_OK');
`),
	})
}
