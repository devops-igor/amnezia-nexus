package web

// Browser coverage for the native deployment-host scan payload: the current
// scope and the added per-address native observations render through the
// unchanged dialog, stay selectable when compatible, and show the native
// origin label rather than any panel fallback.

import "testing"

func TestVlessSniScanDialogShowsNativeDeploymentEvidence(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    w.openInstallModal('vless');
    const report = {
        outcome: 'measured',
        scope: 'deployment_host_native',
        scanned_at: freshAt(0),
        server_ip: '198.51.100.1',
        server_country: 'US',
        server_asn: 714,
        results: [{
            domain: 'native.example.net',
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
            passed_geo_filter: true,
            sample_count: 2,
            reason: 'country match (US)',
            addresses: [
                {
                    address: '2600::9', family: 'ipv6', origin: 'deployment_host',
                    measured_at: freshAt(0), status: 'ok',
                    connect_ms: 5, tls_ms: 7, negotiation_measured: true,
                    tls13: true, curve: 'X25519', x25519: true, alpn: 'h2',
                    alpn_h2: true, cert_valid: true, attempts: 1,
                },
                {
                    address: '11.0.0.1', family: 'ipv4', origin: 'deployment_host',
                    measured_at: freshAt(0), status: 'ok',
                    connect_ms: 2, tls_ms: 3, negotiation_measured: true,
                    tls13: true, curve: 'X25519', x25519: true, alpn: 'h2',
                    alpn_h2: true, cert_valid: true, attempts: 1,
                },
            ],
        }],
    };
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, report)); };
    await w.scanRealitySNI();

    assert.strictEqual(region.dataset.state, 'complete', 'a native deployment-host scan is complete');
    assert(metaEl.textContent.indexOf('Measured natively on the deployment host') !== -1,
        'the native deployment-host origin label is shown');
    assert.strictEqual(metaEl.textContent.indexOf('SSH transport overhead'), -1,
        'native observations must not claim tunnel overhead');
    assert.strictEqual(metaEl.textContent.indexOf('Measured from the panel host') , -1,
        'a native observation is not panel evidence');
    const row = rowFor('native.example.net');
    assert(row, 'the native candidate is listed');
    assert.strictEqual(row.dataset.resultClass, 'compatible', 'the native candidate is compatible');
    assert(row.textContent.indexOf('Duration: 12 ms') !== -1, 'the native total duration is rendered');
    assert(row.textContent.indexOf('Probe attempts: 2') !== -1, 'the native attempt count is rendered');
    assert.strictEqual(useButtons().length, 1, 'the compatible native candidate is offered for selection');
    useButtons()[0].click();
    assert.strictEqual(input.value, 'native.example.net', 'an explicit click selects the native candidate');

    console.log('VLESS_SNI_NATIVE_EVIDENCE_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_NATIVE_EVIDENCE_PASS")
}
