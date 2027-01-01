package web

// DOM regression for the native per-address report and the retained legacy
// tunneled scope: both scopes still render their candidates as flat rows with
// the compatibility badge, the panel no longer renders per-address evidence
// lines, and the legacy tunneled scope stays selectable when compatible.

import "testing"

func TestVlessSniScanDialogPerAddressObservationsAndLegacyInverse(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    w.openInstallModal('vless');
    const nativeReport = {
        outcome: 'measured',
        scope: 'deployment_host_native',
        scanned_at: freshAt(0),
        server_ip: '198.51.100.1',
        results: [{
            domain: 'mixed.example.net',
            status: 'ok',
            rtt_ms: 12,
            country: 'US',
            asn: 714,
            negotiation_measured: true,
            tls13: true,
            x25519: true,
            curve: 'X25519',
            alpn: 'h2',
            alpn_h2: true,
            cert_valid: true,
            passed_geo_filter: true,
            sample_count: 3,
            reason: 'country match (US)',
            addresses: [
                {
                    address: '2600::9', family: 'ipv6', origin: 'deployment_host',
                    measured_at: freshAt(0), status: 'ok', attempts: 1,
                    connect_ms: 5, tls_ms: 7, negotiation_measured: true,
                    tls13: true, curve: 'X25519', x25519: true, alpn: 'h2',
                    alpn_h2: true, cert_valid: true,
                },
                {
                    address: '11.0.0.1', family: 'ipv4', origin: 'deployment_host',
                    measured_at: freshAt(0), status: 'ok', attempts: 1,
                    connect_ms: 0, tls_ms: 0, negotiation_measured: true,
                    tls13: true, curve: 'X25519', x25519: true, alpn: 'h2',
                    alpn_h2: true, cert_valid: true,
                },
                {
                    address: '11.0.0.2', family: 'ipv4', origin: 'deployment_host',
                    measured_at: freshAt(0), status: 'connect_failed', attempts: 1,
                    reason: 'tcp dial failed',
                },
            ],
        }],
    };
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, nativeReport)); };
    await w.scanRealitySNI();

    assert.strictEqual(region.dataset.state, 'complete', 'the native report completes');
    const row = rowFor('mixed.example.net');
    assert(row, 'the native candidate is listed');
    assert.strictEqual(row.dataset.resultClass, 'compatible', 'the native candidate is compatible');
    assert.strictEqual(row.querySelector('.badge').textContent, 'Compatible');
    // The per-address observations are diagnostic data only: neither the
    // address lines nor the measurement origin label are rendered any more.
    assert.strictEqual(d.getElementById('vlessScanMeta'), null, 'no measurement origin block is rendered');
    assert.strictEqual(row.querySelectorAll('.sni-scan-address').length, 0, 'no per-address line is rendered');
    assert.strictEqual(row.children.length, 1, 'the flat row holds only its head line');
    for (const removed of ['2600::9', '11.0.0.1', '11.0.0.2', 'connect ', 'tls ', 'tcp dial failed', 'Duration', 'Probe attempts']) {
        assert.strictEqual(row.textContent.indexOf(removed), -1,
            'the row must not render the removed per-address evidence ' + JSON.stringify(removed));
    }
    assert.strictEqual(useButtons().length, 1, 'the compatible native candidate is offered for selection');

    resetScan();
    w.openInstallModal('vless');
    const legacyReport = {
        outcome: 'measured',
        scope: 'ssh_tunneled_proximity',
        scanned_at: freshAt(0),
        server_ip: '198.51.100.1',
        results: [{
            domain: 'legacy.example.net',
            status: 'ok',
            rtt_ms: 99,
            country: 'US',
            asn: 714,
            negotiation_measured: true,
            tls13: true,
            x25519: true,
            curve: 'X25519',
            alpn: 'h2',
            alpn_h2: true,
            passed_geo_filter: true,
            sample_count: 1,
            reason: 'country match (US)',
        }],
    };
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, legacyReport)); };
    await w.scanRealitySNI();

    assert.strictEqual(region.dataset.state, 'complete', 'the legacy scope remains selectable when compatible');
    assert.strictEqual(d.body.textContent.indexOf('Measured natively on the deployment host'), -1,
        'legacy tunneled evidence is never described as a native deployment-host measurement');
    assert.strictEqual(d.body.textContent.indexOf('Measured from the panel host'), -1,
        'the panel-origin label is no longer displayed at all');
    const legacyRow = rowFor('legacy.example.net');
    assert(legacyRow, 'the legacy candidate is listed');
    assert.strictEqual(legacyRow.querySelectorAll('.sni-scan-address').length, 0,
        'a legacy payload without per-address observations renders no address lines');
    assert.strictEqual(legacyRow.textContent.indexOf('Duration: 99 ms'), -1,
        'the legacy aggregate duration is no longer displayed as row evidence');
    assert.strictEqual(useButtons().length, 1, 'legacy selection still works mechanically');
    useButtons()[0].click();
    assert.strictEqual(input.value, 'legacy.example.net', 'the legacy candidate can still be chosen explicitly');

    console.log('VLESS_SNI_PER_ADDRESS_LEGACY_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_PER_ADDRESS_LEGACY_PASS")
}
