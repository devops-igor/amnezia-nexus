package web

// Regressions for semantic activation identity and unknown-status handling in
// the Active problems activation owner.
//
// The accepted press must survive two ordinary status-stream schedules that are
// not removals of the condition:
//
//   - the same still-active recent-window p95 measurement crosses a severity
//     boundary (DEGRADED 105 ms -> WARNING 95 ms), so the producer rewrites the
//     message, the badge and the presentation key while it is still the same
//     p95 condition on the same detail heading;
//   - one refused status read renders health unavailable (rows unknown). That is
//     not evidence the condition ended, so the intent is held, delivers nothing
//     against unknown data, and resolves on the next authoritative sample.
//
// Everything runs against the real evaluator output, the shipped template and
// controllers, and the cold-load fixture from vpn_problem_cold_load_test.go.

import (
	"fmt"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

func vpn1166P95Status(t *testing.T, ms float64) vpn.Status {
	t.Helper()
	return vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{
		P95HealthMS: ms, P95HealthSamples: 40, P95HealthWindowSec: 60,
		StallsRecent: 0, StallsWindowSec: 30,
	}, vpn.DropCategoryBreakdown{})
}

func vpn1166PressEnterScript() string {
	return `
const panel = d.getElementById('vpn-diagnostics');
const entry = d.getElementById('vpn-advanced-entry');
const owner = sectionOwnerOf('vpn-diag-lat-percentiles');
const row = rowContaining('High forward write latency');
const action = row.querySelector('button');
const originalKey = row.getAttribute('data-issue-key');
assert(originalKey && action && !action.disabled, 'the condition offers an enabled action');
action.focus();
await drain();
assert.deepStrictEqual(w.__loadRequests.slice().sort(), ['diagnostics_page', 'sessions'],
    'focus started the deferred controllers');
const enter = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
action.dispatchEvent(enter);
await drain();
assert.strictEqual(enter.defaultPrevented, true, 'the first Enter is accepted while the controller is pending');
assert.strictEqual(panel.hidden, true, 'the activation waits for the controller');
assert.strictEqual(w.__focusCalls, 0, 'nothing delivered while the controller is pending');
assert.deepStrictEqual(errors, []);
`
}

// TestVPN1166ActivationIdentitySurvivesSeverityTransition drives two real
// evaluator samples across the DEGRADED->WARNING boundary for the same active
// p95 measurement. The first Enter is accepted before the deferred diagnostics
// controller evaluates; the severity change in between may not cancel it.
func TestVPN1166ActivationIdentitySurvivesSeverityTransition(t *testing.T) {
	high := vpn1166P95Status(t, 105)
	warning := vpn1166P95Status(t, 95)
	vpn1166RequireCondition(t, high, "High forward write latency", "latency", "DEGRADED")
	vpn1166RequireCondition(t, warning, "Elevated forward write latency", "latency", "WARNING")

	body := vpn1166PressEnterScript() + `
// Second real evaluator sample: same p95 condition, now WARNING at 95 ms. Its
// wording, badge and presentation key all change.
w.vpnTestStatusPayload = ` + vpn1166ProducerPayload(t, warning) + `;
await w.vpnTickOnce();
const changedRow = rowContaining('Elevated forward write latency');
const changedAction = changedRow.querySelector('button');
assert.notStrictEqual(changedRow, row, 'the status tick repainted the row');
assert.notStrictEqual(changedRow.getAttribute('data-issue-key'), originalKey,
    'the presentation key changed across the severity boundary');
assert(changedAction && !changedAction.disabled, 'the same condition still offers its action');
assert.strictEqual(panel.hidden, true, 'the status tick does not activate on its own');
assert.strictEqual(w.__focusCalls, 0, 'the status tick delivers nothing by itself');

const releaseDiag = w.__releaseModule['diagnostics_page'];
assert.strictEqual(typeof releaseDiag, 'function', 'the diagnostics controller is still held');
delete w.__releaseModule['diagnostics_page'];
releaseDiag();
w.__wrapFocusCounter();
await drain();
assert.strictEqual(w.__focusCalls, 1, 'exactly one activation delivered for the accepted first Enter');
assert.strictEqual(panel.hidden, false, 'the matching detail opened');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true', 'the owning disclosure reports expanded');
assert.strictEqual(d.activeElement.id, owner, 'focus landed on the heading that owns the percentile readout');
assert.strictEqual(d.activeElement.getAttribute('tabindex'), '-1', 'the landing heading is focusable');
assert(w.isVisible(d.activeElement), 'the focused heading is visible');
const readout = d.getElementById('vpn-diag-lat-percentiles');
assert(w.isVisible(readout), 'the measured readout is revealed');
assert(readout.textContent.includes('95.0'), 'the readout holds the new measured value: ' + readout.textContent);
assert(!readout.textContent.includes('105.0'), 'the readout is not the stale measurement');
assert.deepStrictEqual(errors, []);
await drain();
assert.strictEqual(w.__focusCalls, 1, 'no duplicate activation followed');
`
	runVPN1166ColdLoadScript(t, vpn1166ProducerPayload(t, high), body, "VPN1166_IDENTITY_SEVERITY_OK")
}

// TestVPN1166ActivationHoldsAcrossUnavailableStatus covers one refused status
// read (health unavailable, rows unknown) followed by an authoritative sample
// confirming the same active p95.
func TestVPN1166ActivationHoldsAcrossUnavailableStatus(t *testing.T) {
	status := vpn1166P95Status(t, 220)
	vpn1166RequireCondition(t, status, "High forward write latency", "latency", "DEGRADED")
	payload := vpn1166ProducerPayload(t, status)

	body := vpn1166PressEnterScript() + `
// One refused status read: health renders as unavailable (unknown), not healthy.
const realGet = w.API.get;
let refuseNextStatus = true;
w.API.get = function (ep) {
    if (ep === '/api/vpn/status' && refuseNextStatus) {
        refuseNextStatus = false;
        return Promise.reject(new Error('synthetic transient status failure'));
    }
    return realGet.call(w.API, ep);
};
await w.vpnTickOnce();
const list = d.getElementById('vpn-fwd-problem-list');
assert.strictEqual(list.children.length, 0, 'unavailable render clears the displayed rows');
assert.strictEqual(d.getElementById('vpn-fwd-problems-empty').textContent,
    w._('vpn_problems_unavailable'), 'health is rendered unavailable');
assert.strictEqual(panel.hidden, true, 'unknown status opens nothing');
assert.strictEqual(w.__focusCalls, 0, 'no delivery against unknown status');

// The controller arrives while the status is unknown: nothing may be delivered.
const releaseDiag = w.__releaseModule['diagnostics_page'];
assert.strictEqual(typeof releaseDiag, 'function');
delete w.__releaseModule['diagnostics_page'];
releaseDiag();
w.__wrapFocusCounter();
await drain();
assert.strictEqual(w.__focusCalls, 0, 'no delivery while health is unknown');
assert.strictEqual(panel.hidden, true, 'unknown status holds the accepted intent');
assert.notStrictEqual(d.activeElement.id, owner, 'focus did not move to the detail against unknown data');
assert.deepStrictEqual(errors, []);

// The next authoritative sample confirms the same active p95 (original key).
w.vpnTestStatusPayload = ` + payload + `;
await w.vpnTickOnce();
await drain();
assert.strictEqual(w.__focusCalls, 1, 'the authoritative sample delivers the held intent exactly once');
assert.strictEqual(panel.hidden, false, 'the detail opened on the authoritative sample');
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true');
assert.strictEqual(d.activeElement.id, owner, 'focus landed on the real heading once the controller was ready');
assert(w.isVisible(d.activeElement), 'the focused heading is visible');
assert(d.getElementById('vpn-diag-lat-percentiles').textContent.includes('220.0'),
    'the readout holds the measured value');
assert.strictEqual(rowContaining('High forward write latency').getAttribute('data-issue-key'),
    originalKey, 'the same condition reports its original presentation key');
await drain();
assert.strictEqual(w.__focusCalls, 1, 'no duplicate activation followed');
`
	runVPN1166ColdLoadScript(t, payload, body, "VPN1166_IDENTITY_UNKNOWN_OK")
}

// TestVPN1166ActivationRateOnlyUpdateLands is the positive control for the
// identity change: a rate-only update at the SAME severity still lands.
func TestVPN1166ActivationRateOnlyUpdateLands(t *testing.T) {
	first := vpn1166P95Status(t, 105)
	changed := vpn1166P95Status(t, 110)
	vpn1166RequireCondition(t, first, "High forward write latency", "latency", "DEGRADED")
	vpn1166RequireCondition(t, changed, "High forward write latency", "latency", "DEGRADED")

	body := vpn1166PressEnterScript() + `
w.vpnTestStatusPayload = ` + vpn1166ProducerPayload(t, changed) + `;
await w.vpnTickOnce();
assert.strictEqual(rowContaining('High forward write latency').getAttribute('data-issue-key'), originalKey,
    'a same-severity rate update keeps the presentation key');
assert.strictEqual(panel.hidden, true, 'the status tick does not activate');

const releaseDiag = w.__releaseModule['diagnostics_page'];
assert.strictEqual(typeof releaseDiag, 'function');
delete w.__releaseModule['diagnostics_page'];
releaseDiag();
w.__wrapFocusCounter();
await drain();
assert.strictEqual(w.__focusCalls, 1, 'the accepted Enter landed once');
assert.strictEqual(panel.hidden, false);
assert.strictEqual(entry.getAttribute('aria-expanded'), 'true');
assert.strictEqual(d.activeElement.id, owner, 'focus landed on the percentile owner');
assert(w.isVisible(d.activeElement));
assert(d.getElementById('vpn-diag-lat-percentiles').textContent.includes('110.0'),
    'the readout holds the updated measured value');
assert.deepStrictEqual(errors, []);
await drain();
assert.strictEqual(w.__focusCalls, 1, 'no duplicate activation followed');
`
	runVPN1166ColdLoadScript(t, vpn1166ProducerPayload(t, first), body, "VPN1166_IDENTITY_RATE_OK")
}

// TestVPN1166ActivationIntentLifetime pins the bounded lifetime: an intent
// still within it lands on arrival, and one past it expires without landing,
// while a later explicit press still works.
func TestVPN1166ActivationIntentLifetime(t *testing.T) {
	status := vpn1166P95Status(t, 220)
	vpn1166RequireCondition(t, status, "High forward write latency", "latency", "DEGRADED")
	payload := vpn1166ProducerPayload(t, status)

	lifetimeBody := func(elapsedMS int, lands bool) string {
		drive := vpn1166PressEnterScript() + fmt.Sprintf(`
// Window clock seam: the accepted intent records the window's Date.now() when pressed.
const baseNow = w.Date.now();
w.Date.now = function () { return baseNow + %d; };

const releaseDiag = w.__releaseModule['diagnostics_page'];
assert.strictEqual(typeof releaseDiag, 'function');
delete w.__releaseModule['diagnostics_page'];
releaseDiag();
w.__wrapFocusCounter();
await drain();
`, elapsedMS)
		if lands {
			return drive + `
assert.strictEqual(w.__focusCalls, 1, 'the within-lifetime intent lands exactly once');
assert.strictEqual(panel.hidden, false, 'the within-lifetime intent opens the detail');
assert.strictEqual(d.activeElement.id, owner, 'the within-lifetime landing reaches the owner heading');
assert(w.isVisible(d.activeElement));
assert(d.getElementById('vpn-diag-lat-percentiles').textContent.includes('220.0'));
assert.deepStrictEqual(errors, []);
await drain();
assert.strictEqual(w.__focusCalls, 1, 'no duplicate activation followed');
`
		}
		return drive + `
assert.strictEqual(w.__focusCalls, 0, 'the expired intent does not land');
assert.strictEqual(panel.hidden, true, 'the expired intent leaves the detail closed');
assert.notStrictEqual(d.activeElement.id, owner, 'the expired intent did not move focus');
assert.deepStrictEqual(errors, []);

const laterAction = rowContaining('High forward write latency').querySelector('button');
assert(laterAction && laterAction.isConnected, 'the row remains actionable');
laterAction.focus();
const retry = new w.KeyboardEvent('keydown', { key: 'Enter', bubbles: true, cancelable: true });
laterAction.dispatchEvent(retry);
await drain();
assert.strictEqual(retry.defaultPrevented, true, 'the later explicit press is accepted');
assert.strictEqual(w.__focusCalls, 1, 'the later explicit press lands once');
assert.strictEqual(panel.hidden, false, 'the later explicit press opens the detail');
assert.strictEqual(d.activeElement.id, owner, 'the later explicit press reaches the owner heading');
assert.deepStrictEqual(errors, []);
`
	}

	t.Run("WithinLifetimeLands", func(t *testing.T) {
		runVPN1166ColdLoadScript(t, payload, lifetimeBody(59000, true), "VPN1166_IDENTITY_LIFETIME_OK")
	})
	t.Run("ExpiredDropsExplicitPressWorks", func(t *testing.T) {
		runVPN1166ColdLoadScript(t, payload, lifetimeBody(61000, false), "VPN1166_IDENTITY_LIFETIME_OK")
	})
}
