package web

// Landing regressions for a recent-window forward-write p95 health condition.
//
// The `latency` category is not one measurement. A running forwarder that
// completes slow writes inside the recent window (nonzero sample count, p95 over
// the degraded threshold) produces a global `latency` condition with no write
// stall in flight; the evaluator also reports the in-flight and recent write
// stalls under the same category. The percentile readout belongs to Traffic &
// Performance (#vpn-diag-lat-percentiles) and the stall counters belong to
// Runtime Details (#vpn-diag-write-stalls-recent), so a category-only mapping
// sent the percentile condition to a section that reports zero stalls.
//
// Every case here drives the REAL evaluator and the production status JSON
// through the shipped template and controllers. The expected heading is read
// from the template that owns the measured readout, so the assertion is the
// owner rule rather than a second copy of a literal.

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

// vpn1166ProducerStatus seeds one healthy topology and lets
// EvaluateForwarderHealth classify the sample, so the regression exercises the
// condition the shipped evaluator emits.
func vpn1166ProducerStatus(latency vpn.ForwardLatencyDiagnostics, drops vpn.DropCategoryBreakdown) vpn.Status {
	status := vpn.Status{
		ForwarderAvailable: true,
		ListenerRunning:    true,
		EngineRunning:      true,
		QueuePressure:      vpn.QueuePressureDiagnostics{Capacity: 1000, Occupancy: 5, UtilizationPct: 0.5},
		ForwardLatency:     latency,
		DropCategories:     drops,
		VirtualTUN: vpn.VirtualTUNDiagnostics{
			UpstreamToNexus: vpn.VirtualTUNDirectionalHealth{Capacity: 1000, Occupancy: 1},
			NexusToUpstream: vpn.VirtualTUNDirectionalHealth{Capacity: 1000, Occupancy: 1},
		},
		RoutingConsistency: vpn.RoutingConsistencyDiagnostics{IsConsistent: true},
		HandshakeFreshness: vpn.HandshakeFreshnessDiagnostics{TotalPeers: 3},
		Backends:           vpn.BackendsDiagnostics{HealthyCount: 1, TotalCount: 1},
	}
	status.HealthAssessment = vpn.EvaluateForwarderHealth(
		true, true,
		status.QueuePressure, status.ForwardLatency, status.DropCategories,
		status.VirtualTUN, nil, status.RoutingConsistency,
		status.HandshakeFreshness, status.Backends,
	)
	return status
}

// vpn1166RequireCondition fails unless the real evaluator emitted the named
// condition, with the category and severity the landing depends on.
func vpn1166RequireCondition(t *testing.T, status vpn.Status, messageContains, category, severity string) {
	t.Helper()
	for _, c := range status.HealthAssessment.Conditions {
		if !strings.Contains(c.Message, messageContains) {
			continue
		}
		if c.Category != category || c.Severity != severity {
			t.Fatalf("evaluator emitted %q as category=%q severity=%q, want category=%q severity=%q",
				c.Message, c.Category, c.Severity, category, severity)
		}
		return
	}
	t.Fatalf("production evaluator did not emit a condition containing %q; got %+v",
		messageContains, status.HealthAssessment.Conditions)
}

// runVPN1166ProducerLandingScript renders the shipped VPN diagnostics page and
// runs the assertions against the production status payload.
func runVPN1166ProducerLandingScript(t *testing.T, status vpn.Status, assertions, wantToken string) {
	t.Helper()
	payload, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal production status: %v", err)
	}
	fixture := NewVPNTestFixtureForPage(t, "vpn_diagnostics")
	if fixture.NodePath == "" {
		t.Fatal("recent-p95 landing tests require Node.js (see CONTRIBUTING.md)")
	}
	script := fixture.BuildJSDOMHarness(JSDOMHarnessOptions{ExtraJS: navigationBindingPrelude + fmt.Sprintf(`
(() => {
const assert = require('assert');
const d = w.document;
const payload = %s;

// The authoritative owner rule, read from the shipped template: the diagnostic
// section that holds a readout names itself through aria-labelledby.
function sectionOwnerOf(readoutId) {
    const readout = d.getElementById(readoutId);
    assert(readout, 'the shipped template carries the readout ' + readoutId);
    const section = readout.closest('section.vpn-diag-section');
    assert(section, readoutId + ' sits inside a diagnostic section');
    return section.getAttribute('aria-labelledby');
}
function rowContaining(text) {
    const rows = Array.from(d.querySelectorAll('#vpn-fwd-problem-list li'));
    const row = rows.find(function (candidate) { return candidate.textContent.includes(text); });
    assert(row, 'expected a problem row containing ' + text);
    return row;
}

w.vpnRenderForwarderHealth(payload);
assert.strictEqual(d.getElementById('vpn-diagnostics').hidden, true,
    'rendering the condition must not auto-expand Advanced Diagnostics');

%s
console.log(%q);
})();
`, payload, assertions, wantToken)})
	out, err := execNodeScript(fixture.NodePath, script)
	if err != nil {
		t.Fatalf("producer landing script failed: %v\nOutput:\n%s", err, out)
	}
	if strings.HasPrefix(string(out), "JSDOM_NOT_AVAILABLE:") {
		t.Fatalf("recent-p95 landing tests require jsdom; install it and set NODE_PATH (see CONTRIBUTING.md):\n%s", out)
	}
	if !strings.HasSuffix("\n"+strings.TrimSpace(string(out)), "\n"+wantToken) {
		t.Fatalf("producer landing script did not report %q\nOutput:\n%s", wantToken, out)
	}
}

// TestVPN1166RecentP95ConditionLandsOnPercentileOwner is the reported defect: a
// slow-write p95 in the current window with no stall anywhere produces a DEGRADED
// global latency condition, and Show details must land on the section whose
// measured readout is the percentile.
func TestVPN1166RecentP95ConditionLandsOnPercentileOwner(t *testing.T) {
	status := vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{
		P95HealthMS: 220, P95HealthSamples: 40, P95HealthWindowSec: 60,
		StallsRecent: 0, Stalls: 0, StallsWindowSec: 30,
	}, vpn.DropCategoryBreakdown{})
	vpn1166RequireCondition(t, status, "High forward write latency", "latency", "DEGRADED")
	for _, c := range status.HealthAssessment.Conditions {
		if strings.Contains(c.Message, "stall") || strings.Contains(c.Message, "in-flight") {
			t.Fatalf("the p95 sample must carry no stall condition, got %q", c.Message)
		}
	}

	runVPN1166ProducerLandingScript(t, status, `
const p95Owner = sectionOwnerOf('vpn-diag-lat-percentiles');
const stallOwner = sectionOwnerOf('vpn-diag-write-stalls-recent');
assert.notStrictEqual(p95Owner, stallOwner,
    'the percentile and the stall counters are owned by different sections');

const action = rowContaining('High forward write latency').querySelector('button');
assert(action && !action.disabled, 'the condition offers a native enabled Show details action');
action.focus();
action.click();

assert.strictEqual(d.getElementById('vpn-diagnostics').hidden, false, 'Show details opens Advanced Diagnostics');
assert.strictEqual(d.getElementById('vpn-advanced-entry').getAttribute('aria-expanded'), 'true');

const readout = d.getElementById('vpn-diag-lat-percentiles');
assert(readout.textContent.includes('220.0'),
    'the recent-window p95 readout is populated: ' + readout.textContent);
assert(readout.textContent.includes('1m'),
    'the readout states its sample window: ' + readout.textContent);
for (let p = readout; p; p = p.parentElement) {
    assert(!p.hidden, 'the populated percentile is revealed, not inside a hidden ancestor');
}
assert.strictEqual(d.activeElement.id, p95Owner,
    'focus lands on the heading that owns the measured percentile');
assert.strictEqual(d.activeElement.id, 'vpn-traffic-performance-title',
    'the percentile owner is Traffic & Performance');
assert(d.getElementById('vpn-diag-write-stalls-recent').textContent.includes('0 recent write stalls'),
    'the section this action used to open reports zero stalls for this sample');
assert.strictEqual(w.__navDestinations.length, 0, 'a global detail never navigates away from diagnostics');
`, "VPN1166_RECENT_P95_OK")
}

// TestVPN1166StallConditionKeepsRuntimeLanding is the discrimination control: the
// in-flight write stall shares the `latency` category and must keep landing on the
// section that owns the stall counters, so the percentile fix cannot swallow it.
func TestVPN1166StallConditionKeepsRuntimeLanding(t *testing.T) {
	status := vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{
		OldestInFlightMS: 1200,
		StallsRecent:     3, Stalls: 5, StallsWindowSec: 30,
		P95HealthWindowSec: 60,
	}, vpn.DropCategoryBreakdown{})
	vpn1166RequireCondition(t, status, "Device write stall", "latency", "CRITICAL")

	runVPN1166ProducerLandingScript(t, status, `
const stallOwner = sectionOwnerOf('vpn-diag-write-stalls-recent');
rowContaining('Device write stall').querySelector('button').click();
assert.strictEqual(d.getElementById('vpn-diagnostics').hidden, false, 'Show details opens Advanced Diagnostics');
const stalls = d.getElementById('vpn-diag-write-stalls-recent');
assert(stalls.textContent.includes('3 recent write stalls'),
    'the recent-stall readout is populated: ' + stalls.textContent);
assert.strictEqual(d.activeElement.id, stallOwner,
    'a stall condition keeps the heading that owns the stall counters');
assert.strictEqual(d.activeElement.id, 'vpn-runtime-details-title',
    'the stall owner is Runtime Details');
`, "VPN1166_STALL_LANDING_OK")
}

// TestVPN1166MixedLatencySampleRoutesEachConditionToItsOwnOwner proves the
// destination is decided per condition, not per status: one sample emits both the
// percentile condition and a slow in-flight write, and each row lands on the
// section that owns the number it reports.
func TestVPN1166MixedLatencySampleRoutesEachConditionToItsOwnOwner(t *testing.T) {
	status := vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{
		P95HealthMS: 220, P95HealthSamples: 40, P95HealthWindowSec: 60,
		OldestInFlightMS: 250,
		StallsRecent:     2, Stalls: 4, StallsWindowSec: 30,
	}, vpn.DropCategoryBreakdown{})
	vpn1166RequireCondition(t, status, "High forward write latency", "latency", "DEGRADED")
	vpn1166RequireCondition(t, status, "Slow in-flight write", "latency", "WARNING")

	runVPN1166ProducerLandingScript(t, status, `
const p95Owner = sectionOwnerOf('vpn-diag-lat-percentiles');
const stallOwner = sectionOwnerOf('vpn-diag-write-stalls-recent');
assert.notStrictEqual(p95Owner, stallOwner);

rowContaining('High forward write latency').querySelector('button').click();
assert.strictEqual(d.activeElement.id, p95Owner,
    'the percentile row lands on the section owning the percentile readout');
assert(d.getElementById('vpn-diag-lat-percentiles').textContent.includes('220.0'),
    'and that readout holds the measured value');

rowContaining('Slow in-flight write').querySelector('button').click();
assert.strictEqual(d.activeElement.id, stallOwner,
    'the stall row in the same sample lands on the section owning the stall counters');
assert(d.getElementById('vpn-diag-write-stalls-recent').textContent.includes('2 recent write stalls'),
    'and that readout holds the measured stall count');
`, "VPN1166_MIXED_LATENCY_OK")
}

// TestVPN1166ProducedDropConditionKeepsItsOwner is the positive control through the
// same producer path: the reported return-path injection condition still lands on
// the section whose readout shows the measured loss rate.
func TestVPN1166ProducedDropConditionKeepsItsOwner(t *testing.T) {
	status := vpn1166ProducerStatus(vpn.ForwardLatencyDiagnostics{P95HealthWindowSec: 60}, vpn.DropCategoryBreakdown{
		RatesAvailable:        true,
		ReturnInjectionErrors: 9,
		ReturnTotalDrops:      9,
		TotalDrops:            9,
		ReturnDropRatePps:     14.1,
		TotalDropRatePps:      14.1,
		ReasonRates:           map[string]float64{"return_injection_errors": 14.1},
	})
	vpn1166RequireCondition(t, status, "Return-path injection failures", "drops", "CRITICAL")

	runVPN1166ProducerLandingScript(t, status, `
const dropsOwner = sectionOwnerOf('vpn-diag-drop-reasons');
rowContaining('Return-path injection failures').querySelector('button').click();
assert.strictEqual(d.getElementById('vpn-diagnostics').hidden, false, 'Show details opens Advanced Diagnostics');
const readout = d.getElementById('vpn-diag-drop-reasons');
assert(readout.textContent.includes('14.10 pps'),
    'the measured loss rate appears in the reasons readout: ' + readout.textContent);
assert.strictEqual(d.activeElement.id, dropsOwner,
    'the drop condition lands on the section owning its measured readout');
assert.strictEqual(d.activeElement.id, 'vpn-routing-drops-title');
`, "VPN1166_INJECTION_CONTROL_OK")
}
