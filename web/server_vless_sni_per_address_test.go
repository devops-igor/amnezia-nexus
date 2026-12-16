package web

// DOM regression for the native per-address observations and the retained
// legacy tunneled scope: the dialog must render each address's own measured
// outcome (including an observed 0 ms distinct from an absent duration) and
// must never describe legacy tunneled evidence with the native origin label.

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
    assert(metaEl.textContent.indexOf('Measured natively on the deployment host') !== -1,
        'the native scope label is shown for native evidence');
    const row = rowFor('mixed.example.net');
    assert(row, 'the native candidate is listed');
    const addressEls = Array.from(row.querySelectorAll('.sni-scan-address'));
    assert.strictEqual(addressEls.length, 3, 'every per-address observation is rendered');
    const byAddress = {};
    addressEls.forEach(function(el) { byAddress[el.dataset.address] = el; });
    assert(byAddress['2600::9'], 'the IPv6 observation has its own line');
    assert(byAddress['2600::9'].textContent.indexOf('2600::9 (ipv6)') !== -1,
        'the IPv6 line names its address and family');
    assert(byAddress['2600::9'].textContent.indexOf('connect 5 ms') !== -1,
        'the IPv6 line shows its native connect duration');
    assert(byAddress['2600::9'].textContent.indexOf('tls 7 ms') !== -1,
        'the IPv6 line shows its native TLS duration');
    assert(byAddress['11.0.0.1'], 'the zero-duration observation has its own line');
    assert(byAddress['11.0.0.1'].textContent.indexOf('connect 0 ms') !== -1,
        'an observed 0 ms connect duration stays visible');
    assert(byAddress['11.0.0.1'].textContent.indexOf('tls 0 ms') !== -1,
        'an observed 0 ms TLS duration stays visible');
    assert(byAddress['11.0.0.1'].textContent.indexOf('Not measured') === -1,
        'an observed 0 ms is not rendered as absent');
    assert(byAddress['11.0.0.2'], 'the failed observation has its own line');
    assert(byAddress['11.0.0.2'].textContent.indexOf('connect Not measured') !== -1,
        'an absent connect duration is rendered as not measured');
    assert(byAddress['11.0.0.2'].textContent.indexOf('tls Not measured') !== -1,
        'an absent TLS duration is rendered as not measured');
    assert(byAddress['11.0.0.2'].textContent.indexOf('tcp dial failed') !== -1,
        'the per-address failure reason is rendered');
    assert(byAddress['11.0.0.2'].textContent.indexOf('0 ms') === -1,
        'an absent duration must not borrow another address zero value');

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
    assert.strictEqual(metaEl.textContent.indexOf('Measured natively on the deployment host'), -1,
        'legacy tunneled evidence must not be described as native deployment-host measurement');
    assert(metaEl.textContent.indexOf('Measured from the panel host, not the deployment host') !== -1,
        'legacy tunneled evidence carries the truthful panel-origin label');
    const legacyRow = rowFor('legacy.example.net');
    assert(legacyRow, 'the legacy candidate is listed');
    assert.strictEqual(legacyRow.querySelectorAll('.sni-scan-address').length, 0,
        'a legacy payload without per-address observations renders no address lines');
    assert(legacyRow.textContent.indexOf('Duration: 99 ms') !== -1,
        'the legacy aggregate duration remains visible as before');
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
