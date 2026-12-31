package web

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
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

// vpnHandlerFallbackStatusJSON encodes the status payload the handler returns
// when no fresh shared sample exists: forwarder_available false with the
// explicit unavailable listener state. It mirrors the fallback struct the
// status handler builds so the tick regression consumes the real wire shape.
func vpnHandlerFallbackStatusJSON(t *testing.T) string {
	t.Helper()
	status := &vpn.Status{
		SchemaVersion:      vpn.VPNStatusSchemaVersion,
		ConfiguredEngine:   vpn.ClientAWGEngineUpstream,
		ActiveEngine:       "none",
		ReturnRouteOwner:   "none",
		ListenerRunning:    false,
		ListenerState:      vpn.ListenerStateUnavailable,
		EngineRunning:      false,
		ActiveTunnels:      0,
		ConnectedSessions:  0,
		ForwarderAvailable: false,
	}
	body, err := json.Marshal(status)
	if err != nil {
		t.Fatalf("marshal fallback status: %v", err)
	}
	if !strings.Contains(string(body), `"listener_state":"unavailable"`) ||
		!strings.Contains(string(body), `"forwarder_available":false`) {
		t.Fatalf("fallback status JSON lost the failed-poll contract: %s", body)
	}
	return string(body)
}

// The Advanced Diagnostics engine row renders the listener classification
// independently of the forwarder availability gate, on the real page tick, in
// every locale: the handler's failed-poll fallback and a rejected fetch both
// state the localized unavailable listener instead of a dash, while a known
// stopped or running listener stays explicit.
func TestVPNPageTickListenerStateIndependentOfForwarderInAllLocales(t *testing.T) {
	fallbackJSON := vpnHandlerFallbackStatusJSON(t)
	for _, lang := range []string{"en", "ru", "fa", "fr", "zh"} {
		t.Run(lang, func(t *testing.T) {
			fixture := NewVPNTestFixtureForPage(t, "vpn")
			fixture.RequireJSDOM()

			script := fixture.BuildJSDOMHarness(JSDOMHarnessOptions{
				Language:             lang,
				IncludeFakeClock:     true,
				IncludeRealTelemetry: true,
				PreludeJS:            vpnFixturesJS + vpnBootReadyJS,
				ExtraJS: fmt.Sprintf(`
(async () => {
    const assert = require('assert');
    const d = w.document;
    const fallback = %s;
    const healthy = {
        forwarder_available: true,
        listener_state: 'running',
        listener_running: true,
        health_assessment: { status: 'HEALTHY', conditions: [] },
        virtual_tun: {
            upstream_to_nexus: { occupancy: 0, capacity: 100 },
            nexus_to_upstream: { occupancy: 0, capacity: 100 }
        },
        drop_categories: { rates_available: false, total_drops: 0, reason_rates: {} },
        routing_consistency: { is_consistent: true },
        rates: { available: false },
        historical_series: { window_15m: [] },
        backends: { eligibility_known: true, healthy_count: 0, enabled_count: 0, total_count: 0, disabled_count: 0, backends: [] },
        problem_routes: [],
        all_routes: []
    };
    let payload = healthy;
    let fail = false;
    w.API.get = async (ep) => {
        if (ep === '/api/vpn/status') {
            if (fail) throw new Error('status unavailable');
            return payload;
        }
        if (ep === '/api/vpn/config') return {};
        if (ep === '/api/vpn/sessions') return { sessions: [] };
        if (ep === '/api/vpn/backends') return { backends: [] };
        if (ep === '/api/servers') return [];
        return {};
    };
    const engine = d.getElementById('vpn-diag-engine-status');
    const badge = d.getElementById('vpn-listener-badge');
    const unavailableListener = w._('vpn_diag_peer_sync_unavailable');
    const unavailableVt = w._('vpn_diag_loss_unavailable');
    const unavailableEngine = 'amneziawg-go (' + unavailableListener + ') \u2022 VirtualTUN: ' + unavailableVt;

    await w.bootReady();

    // The handler's failed-poll fallback JSON arrives on the real tick.
    payload = fallback;
    await w.vpnTickOnce();
    assert.strictEqual(engine.textContent, unavailableEngine,
        'fallback engine row: ' + engine.textContent);
    assert.ok(!engine.textContent.includes(w._('vpn_diag_state_stopped')),
        'fallback engine row must not render stopped: ' + engine.textContent);
    assert.ok(badge.textContent.includes(unavailableListener),
        'fallback overview badge agrees: ' + badge.textContent);
    assert.ok(!badge.textContent.includes(w._('vpn_stopped')),
        'fallback overview badge must not render stopped: ' + badge.textContent);

    // A rejected fetch carries no payload at all: still the translated unavailable state.
    fail = true;
    await w.vpnTickOnce();
    assert.strictEqual(engine.textContent, unavailableEngine,
        'rejected fetch engine row: ' + engine.textContent);
    assert.ok(!engine.textContent.includes(w._('vpn_diag_state_stopped')),
        'rejected fetch engine row must not render stopped: ' + engine.textContent);
    assert.ok(badge.textContent.includes(unavailableListener),
        'rejected fetch overview badge: ' + badge.textContent);

    // A known stopped listener stays explicit even when the forwarder gate is closed.
    fail = false;
    payload = Object.assign({}, fallback, { listener_state: 'stopped' });
    await w.vpnTickOnce();
    assert.strictEqual(engine.textContent,
        'amneziawg-go (' + w._('vpn_diag_state_stopped') + ') \u2022 VirtualTUN: ' + unavailableVt,
        'stopped listener under unavailable forwarder: ' + engine.textContent);

    // Controls with the forwarder available: stopped, running, and a healthy
    // listener that could not be observed.
    payload = Object.assign({}, healthy, { listener_state: 'stopped', listener_running: false });
    await w.vpnTickOnce();
    assert.strictEqual(engine.textContent,
        'amneziawg-go (' + w._('vpn_diag_state_stopped') + ') \u2022 VirtualTUN: ' + w._('vpn_fwd_healthy'),
        'stopped control: ' + engine.textContent);

    payload = Object.assign({}, healthy, { listener_state: 'running', listener_running: true });
    await w.vpnTickOnce();
    assert.strictEqual(engine.textContent,
        'amneziawg-go (' + w._('vpn_diag_state_active') + ') \u2022 VirtualTUN: ' + w._('vpn_fwd_healthy'),
        'running control: ' + engine.textContent);

    payload = Object.assign({}, healthy, { listener_state: 'unavailable', listener_running: false });
    await w.vpnTickOnce();
    assert.strictEqual(engine.textContent,
        'amneziawg-go (' + w._('vpn_diag_peer_sync_unavailable') + ') \u2022 VirtualTUN: ' + w._('vpn_fwd_healthy'),
        'unavailable listener with forwarder present control: ' + engine.textContent);

    console.log('PASS_TICK_LISTENER_INDEPENDENCE_' + %q);
})().catch(e => { console.error(e); process.exit(1); });
`, fallbackJSON, lang),
			})

			out := fixture.RunJSDOM(script)
			want := "PASS_TICK_LISTENER_INDEPENDENCE_" + lang
			if !strings.Contains(out, want) {
				t.Fatalf("expected %s, got:\n%s", want, out)
			}
		})
	}
}
