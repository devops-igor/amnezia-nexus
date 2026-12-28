package web

import (
	"strings"
	"testing"
)

// The listener surfaces must distinguish an unavailable observation from a
// confirmed stopped listener, and both labels must exist in every locale.

func TestVPNPageOverviewListenerStateSeparatesUnavailableFromStopped(t *testing.T) {
	fixture := NewVPNTestFixtureForPage(t, "vpn")
	fixture.RequireJSDOM()

	testScript := fixture.BuildJSDOMHarness(JSDOMHarnessOptions{
		ExtraJS: `
(async () => {
    const assert = require('assert');
    w.Telemetry = { formatBytes: () => '0 B' };

    const badge = w.document.getElementById('vpn-listener-badge');
    const render = async (statusPayload, failStatus) => {
        w.API = {
            get: async (ep) => {
                if (ep === '/api/vpn/status') {
                    if (failStatus) throw new Error('status unavailable');
                    return statusPayload;
                }
                if (ep === '/api/vpn/config') return {};
                return {};
            }
        };
        await w.vpnLoadOverview();
        return badge.textContent;
    };

    // Unavailable telemetry: never the confirmed stopped label.
    let text = await render({ listener_state: 'unavailable', listener_running: false });
    assert.ok(text.includes(w._('vpn_diag_peer_sync_unavailable')), 'unavailable listener label: ' + text);
    assert.ok(!text.includes(w._('vpn_stopped')), 'unavailable telemetry must not render stopped: ' + text);
    assert.ok(!badge.className.includes('badge-success'), 'unavailable listener is not an active badge: ' + badge.className);

    // A failed status read has no listener evidence at all: also unavailable.
    text = await render(null, true);
    assert.ok(text.includes(w._('vpn_diag_peer_sync_unavailable')), 'failed status read renders unavailable: ' + text);
    assert.ok(!text.includes(w._('vpn_stopped')), 'failed status read must not render stopped: ' + text);

    // Confirmed stopped is still reported as stopped.
    text = await render({ listener_state: 'stopped', listener_running: false });
    assert.ok(text.includes(w._('vpn_stopped')), 'confirmed stopped listener label: ' + text);
    assert.ok(!text.includes(w._('vpn_diag_peer_sync_unavailable')), 'stopped listener is not unavailable: ' + text);

    // Confirmed running is still reported as running.
    text = await render({ listener_state: 'running', listener_running: true });
    assert.ok(text.includes(w._('vpn_running')), 'confirmed running listener label: ' + text);
    assert.ok(badge.className.includes('badge-success'), 'running listener keeps the active badge');

    // Legacy payload without an explicit state keeps the boolean contract.
    text = await render({ listener_running: false });
    assert.ok(text.includes(w._('vpn_stopped')), 'legacy payload without state maps to stopped: ' + text);

    console.log('PASS_OVERVIEW_LISTENER_STATE');
})().catch(e => { console.error(e); process.exit(1); });
`,
	})

	out := fixture.RunJSDOM(testScript)
	if !strings.Contains(out, "PASS_OVERVIEW_LISTENER_STATE") {
		t.Fatalf("expected PASS_OVERVIEW_LISTENER_STATE, got:\n%s", out)
	}
}

func TestVPNPageDiagnosticsListenerStateSeparatesUnavailableFromStopped(t *testing.T) {
	fixture := NewVPNTestFixtureForPage(t, "vpn_diagnostics")
	fixture.RequireJSDOM()

	testScript := fixture.BuildJSDOMHarness(JSDOMHarnessOptions{
		ExtraJS: `
(async () => {
    const assert = require('assert');
    const payload = (listenerState, listenerRunning) => ({
        forwarder_available: true,
        listener_state: listenerState,
        listener_running: listenerRunning,
        health_assessment: { status: 'HEALTHY', conditions: [] },
        virtual_tun: {
            upstream_to_nexus: { occupancy: 0, capacity: 100 },
            nexus_to_upstream: { occupancy: 0, capacity: 100 }
        },
        drop_categories: { rates_available: false, total_drops: 0 },
        routing_consistency: { is_consistent: true, active_sessions_count: 0, active_routes_count: 0, return_owners_count: 0 },
        rates: { available: false },
        historical_series: { window_15m: [] },
        backends: { eligibility_known: true, healthy_count: 0, enabled_count: 0, total_count: 0, disabled_count: 0, backends: [] },
        problem_routes: [],
        all_routes: []
    });
    const engine = w.document.getElementById('vpn-diag-engine-status');

    w.vpnRenderForwarderHealth(payload('unavailable', false));
    assert.ok(engine.textContent.includes('amneziawg-go (' + w._('vpn_diag_peer_sync_unavailable') + ')'), 'unavailable engine state: ' + engine.textContent);
    assert.ok(!engine.textContent.includes(w._('vpn_diag_state_stopped')), 'unavailable telemetry must not render stopped: ' + engine.textContent);

    w.vpnRenderForwarderHealth(payload('stopped', false));
    assert.ok(engine.textContent.includes('amneziawg-go (' + w._('vpn_diag_state_stopped') + ')'), 'stopped engine state: ' + engine.textContent);
    assert.ok(!engine.textContent.includes(w._('vpn_diag_peer_sync_unavailable')), 'stopped listener is not unavailable: ' + engine.textContent);

    w.vpnRenderForwarderHealth(payload('running', true));
    assert.ok(engine.textContent.includes('amneziawg-go (' + w._('vpn_diag_state_active') + ')'), 'running engine state: ' + engine.textContent);

    // Legacy payload without listener_state keeps the boolean contract.
    w.vpnRenderForwarderHealth(payload(undefined, false));
    assert.ok(engine.textContent.includes('amneziawg-go (' + w._('vpn_diag_state_stopped') + ')'), 'legacy payload without state maps to stopped: ' + engine.textContent);

    console.log('PASS_DIAGNOSTICS_LISTENER_STATE');
})().catch(e => { console.error(e); process.exit(1); });
`,
	})

	out := fixture.RunJSDOM(testScript)
	if !strings.Contains(out, "PASS_DIAGNOSTICS_LISTENER_STATE") {
		t.Fatalf("expected PASS_DIAGNOSTICS_LISTENER_STATE, got:\n%s", out)
	}
}

func TestVPNListenerUnavailableLabelsTranslatedInAllLocales(t *testing.T) {
	distinct := []struct{ newKey, otherKey string }{
		{"vpn_diag_peer_sync_unavailable", "vpn_stopped"},
		{"vpn_diag_peer_sync_unavailable", "vpn_running"},
		{"vpn_diag_peer_sync_unavailable", "vpn_diag_state_stopped"},
		{"vpn_diag_peer_sync_unavailable", "vpn_diag_state_active"},
	}
	for _, lang := range []string{"en", "ru", "fa", "fr", "zh"} {
		dict := vpnDiagnosticsLocale(t, lang)
		for _, pair := range distinct {
			value := strings.TrimSpace(dict[pair.newKey])
			if value == "" {
				t.Fatalf("%s: missing/empty %s", lang, pair.newKey)
			}
			if value == strings.TrimSpace(dict[pair.otherKey]) {
				t.Fatalf("%s: %s (%q) must differ from %s (%q)",
					lang, pair.newKey, value, pair.otherKey, dict[pair.otherKey])
			}
		}
	}
}
