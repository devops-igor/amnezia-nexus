package web

// The overview consumes a successful status response while optional
// public-address discovery is still pending. The listener badge maps
// listener_running=true to Running (never Stopped), and the endpoint row keeps
// its honest placeholder instead of a fabricated address.

import (
	"strings"
	"testing"
)

func TestVPNPageOverviewPendingEndpointKeepsListenerRunning(t *testing.T) {
	fixture := NewVPNTestFixtureForPage(t, "vpn")
	fixture.RequireJSDOM()

	testScript := fixture.BuildJSDOMHarness(JSDOMHarnessOptions{
		ExtraJS: `
(async () => {
    const assert = require('assert');
    w.Telemetry = { formatBytes: (n) => n + ' B' };
    w.API = {
        get: async (ep) => {
            if (ep === '/api/vpn/status') {
                return {
                    status_schema_version: 2,
                    listener_running: true,
                    engine_running: true,
                    forwarder_available: true,
                    connected_sessions: 2
                };
            }
            if (ep === '/api/vpn/config') {
                return { public_endpoint: '', listen_port: 51820, subnet_cidr: '10.100.0.0/16' };
            }
            return {};
        }
    };

    await w.vpnLoadOverview();

    const badge = w.document.getElementById('vpn-listener-badge');
    assert.ok(badge.className.includes('badge-success'), 'listener badge stays available: ' + badge.textContent);
    assert.ok(badge.textContent.includes('Running'), 'listener renders Running, not Stopped: ' + badge.textContent);
    assert.ok(!badge.textContent.includes('Stopped'), 'known listener must not render Stopped: ' + badge.textContent);

    const ep = w.document.getElementById('vpn-public-endpoint');
    assert.ok(ep.textContent.trim().length > 0, 'endpoint row renders an honest placeholder');
    assert.ok(!ep.textContent.includes('127.0.0.1'), 'pending endpoint is not rendered as auto-detected loopback: ' + ep.textContent);

    assert.strictEqual(w.document.getElementById('vpn-sessions').textContent, '2', 'known session count still renders');
    console.log('PASS_OVERVIEW_PENDING_ENDPOINT');
})().catch(e => { console.error(e); process.exit(1); });
`,
	})

	out := fixture.RunJSDOM(testScript)
	if !strings.Contains(out, "PASS_OVERVIEW_PENDING_ENDPOINT") {
		t.Fatalf("expected PASS_OVERVIEW_PENDING_ENDPOINT, got:\n%s", out)
	}
}
