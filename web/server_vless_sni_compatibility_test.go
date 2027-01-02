package web

// Browser coverage for the compatibility classification the deployment dialog
// presents: one class label per candidate, the certificate failure kind beside
// it, the descriptive PQ and chain-length attributes, the profile the scan
// validated, and the evidence the install request carries.

import (
	"fmt"
	"strings"
	"testing"
)

func TestVlessSniCompatibilityClassPresentation(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    w.openInstallModal('vless');
    input.value = 'gateway.icloud.com';
    const results = [
        okResult('modern-ok.example.net', {
            compatibility: 'compatible',
            engine_profile: 'modern_pq',
            pq_capable: true,
            cert_chain_bytes: 3456,
        }),
        {
            domain: 'cert-failed.example.net',
            status: 'tls_failed',
            compatibility: 'certificate_failure',
            cert_failure_kind: 'hostname',
            sample_count: 1,
            reason: 'tls handshake failed: certificate verification failed',
        },
        {
            domain: 'alpn-failed.example.net',
            status: 'tls_failed',
            compatibility: 'protocol_incompatible',
            negotiation_measured: true,
            tls13: true,
            x25519: true,
            curve: 'X25519',
            alpn: 'http/1.1',
            alpn_h2: false,
            sample_count: 1,
            reason: 'negotiated ALPN "http/1.1" instead of h2',
        },
        {
            domain: 'timed-out.example.net',
            status: 'tls_failed',
            compatibility: 'transport_failure',
            sample_count: 1,
            reason: 'tls handshake timed out',
        },
        {
            domain: 'unknown.example.net',
            status: 'tls_failed',
            compatibility: 'unknown_capability',
            negotiation_measured: true,
            curve_inconclusive: true,
            sample_count: 2,
            reason: 'X25519 retry inconclusive: tls handshake failed',
        },
    ];
    const report = sshReport(results);
    report.engine_profile = 'modern_pq';
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, report)); };
    await w.scanRealitySNI();

    assert.strictEqual(region.dataset.state, 'partial', 'a mixed scan is the partial state');
    assert.strictEqual(d.getElementById('vlessScanMeta'), null, 'the report metadata block is gone');
    assert.strictEqual(rows().length, 5, 'every tested candidate must be listed');

    const okRow = rowFor('modern-ok.example.net');
    assert.strictEqual(okRow.dataset.resultClass, 'compatible', 'the compatible row is compatible');
    assert.strictEqual(okRow.querySelector('.badge').textContent, 'Compatible', 'the compatible row carries the compatible badge');
    assert.strictEqual(okRow.children.length, 1, 'the flat row holds only its head line');
    for (const removedText of ['Compatibility:', 'Post-quantum capable', 'Certificate chain:', 'Validated profile']) {
        assert.strictEqual(okRow.textContent.indexOf(removedText), -1,
            'the row must not render the removed evidence ' + JSON.stringify(removedText));
    }

    const certRow = rowFor('cert-failed.example.net');
    assert.strictEqual(certRow.dataset.resultClass, 'rejected', 'a certificate failure is a conclusive rejection');
    assert.strictEqual(certRow.querySelector('.badge').textContent, 'Rejected', 'the certificate failure carries the rejected badge');
    assert.strictEqual(certRow.textContent.indexOf('Certificate failure'), -1,
        'the removed class line is no longer rendered: ' + certRow.textContent);

    const protocolRow = rowFor('alpn-failed.example.net');
    assert.strictEqual(protocolRow.dataset.resultClass, 'rejected', 'a measured protocol incompatibility is rejected');
    assert.strictEqual(protocolRow.querySelector('.badge').textContent, 'Rejected');
    assert.strictEqual(protocolRow.textContent.indexOf('Protocol incompatible'), -1,
        'the removed class line is no longer rendered: ' + protocolRow.textContent);

    const transportRow = rowFor('timed-out.example.net');
    assert.strictEqual(transportRow.dataset.resultClass, 'inconclusive', 'a handshake timeout is not a rejection');
    assert.strictEqual(transportRow.querySelector('.badge').textContent, 'Inconclusive', 'the transport failure is inconclusive');
    assert.strictEqual(transportRow.textContent.indexOf('Transport failure'), -1,
        'the removed class line is no longer rendered: ' + transportRow.textContent);
    assert.strictEqual(transportRow.textContent.indexOf('Rejected'), -1, 'a transport failure must not be labelled rejected');

    const unknownRow = rowFor('unknown.example.net');
    assert.strictEqual(unknownRow.dataset.resultClass, 'inconclusive', 'unknown capability is never a rejection');
    assert.strictEqual(unknownRow.querySelector('.badge').textContent, 'Inconclusive');
    assert.strictEqual(unknownRow.textContent.indexOf('Unknown capability'), -1,
        'the removed class line is no longer rendered: ' + unknownRow.textContent);
    assert.strictEqual(unknownRow.textContent.indexOf('Rejected'), -1, 'unknown capability must not be labelled rejected');

    // Only the compatible candidate may be chosen.
    const buttons = useButtons();
    assert.strictEqual(buttons.length, 1, 'only the compatible candidate offers selection');
    assert.strictEqual(buttons[0].dataset.sniSelect, 'modern-ok.example.net', 'the compatible candidate is offered');

    const installCalls = [];
    pendingImpl = function(url, options) {
        if (url.indexOf('/install') !== -1) {
            installCalls.push(JSON.parse(options.body));
            return Promise.resolve(jsonResponse(200, { status: 'ok', log: [] }));
        }
        throw new Error('unexpected request ' + url);
    };
    buttons[0].click();
    const evidence = w.vlessSniSelectedEvidence();
    assert(evidence, 'selecting the compatible candidate must produce evidence');
    assert.strictEqual(evidence.compatibility, 'compatible', 'the evidence records the derived compatibility class');
    assert.strictEqual(evidence.engine_profile, 'modern_pq', 'the evidence records the validated profile');
    assert.strictEqual(evidence.cert_chain_bytes, 3456, 'the evidence carries the measured chain length');
    assert.strictEqual(evidence.pq_capable, true, 'the evidence carries the descriptive PQ observation');

    await w.installProtocol();
    assert.strictEqual(installCalls.length, 1, 'the chosen candidate posts one install request');
    const sent = installCalls[0].vless_options.scan_evidence;
    assert(sent, 'the install request carries the scan evidence');
    for (const key of ['domain', 'resolved_ips', 'scanned_at', 'scope', 'status', 'tls13', 'x25519',
                       'alpn_h2', 'negotiation_measured', 'compatibility', 'engine_profile',
                       'cert_chain_bytes', 'pq_capable']) {
        assert(Object.prototype.hasOwnProperty.call(sent, key), 'scan evidence must carry the wire key ' + key);
    }
    assert.strictEqual(sent.compatibility, 'compatible', 'the wire compatibility matches the row');
    assert.strictEqual(sent.engine_profile, 'modern_pq', 'the wire engine_profile matches the row');
    assert.strictEqual(sent.cert_chain_bytes, 3456, 'the wire chain length matches the row');
    assert.strictEqual(sent.pq_capable, true, 'the wire PQ observation matches the row');

    console.log('VLESS_SNI_COMPATIBILITY_CLASS_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_COMPATIBILITY_CLASS_PASS")
}

// TestVlessSniMissingChainClassIsNotSelectable proves a row the backend marks
// unknown_capability because a required measurement (certificate chain size)
// is absent renders as inconclusive with its reason and offers no selection.
func TestVlessSniMissingChainClassIsNotSelectable(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    w.openInstallModal('vless');
    input.value = 'gateway.icloud.com';
    const results = [
        okResult('measured-chain.example.net', {
            compatibility: 'compatible',
            engine_profile: 'legacy',
            cert_chain_bytes: 1200,
        }),
        {
            domain: 'unmeasured-chain.example.net',
            status: 'measurement_unavailable',
            compatibility: 'unknown_capability',
            negotiation_measured: true,
            tls13: true,
            x25519: true,
            alpn: 'h2',
            alpn_h2: true,
            sample_count: 1,
            reason: 'presented certificate chain size was not measured; the legacy profile handshake budget cannot be verified',
        },
    ];
    const report = sshReport(results);
    report.engine_profile = 'legacy';
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, report)); };
    await w.scanRealitySNI();

    const unmeasuredRow = rowFor('unmeasured-chain.example.net');
    assert.strictEqual(unmeasuredRow.dataset.resultClass, 'inconclusive', 'missing required evidence is inconclusive, never compatible');
    assert.strictEqual(unmeasuredRow.querySelector('.badge').textContent, 'Inconclusive');
    assert.strictEqual(unmeasuredRow.textContent.indexOf('certificate chain size was not measured'), -1,
        'the per-candidate reason is no longer displayed as row evidence: ' + unmeasuredRow.textContent);
    assert.strictEqual(unmeasuredRow.querySelectorAll('.sni-scan-item-meta').length, 0,
        'no evidence line is rendered for the unmeasured candidate');
    assert.strictEqual(unmeasuredRow.textContent.indexOf('Rejected'), -1, 'missing evidence must not be labelled rejected');
    const buttons = useButtons();
    assert.strictEqual(buttons.length, 1, 'only the measured compatible candidate offers selection');
    assert.strictEqual(buttons[0].dataset.sniSelect, 'measured-chain.example.net', 'the compatible candidate is the only selectable one');
    console.log('VLESS_SNI_MISSING_CHAIN_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_MISSING_CHAIN_PASS")
}

// TestVlessSniUnobservedGroupPresentationAndEvidence proves a modern_pq row
// whose accepted group the deployment stack could not name renders that
// observation as unknown (not a measured X25519 negative) and carries the
// explicit unobserved-group flag into the install evidence.
func TestVlessSniUnobservedGroupPresentationAndEvidence(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    w.openInstallModal('vless');
    input.value = 'gateway.icloud.com';
    const report = sshReport([okResult('unobserved-group.example.net', {
        compatibility: 'compatible',
        engine_profile: 'modern_pq',
        x25519: false,
        group_unobserved: true,
        sample_count: 2,
    })]);
    report.engine_profile = 'modern_pq';
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, report)); };
    await w.scanRealitySNI();

    const row = rowFor('unobserved-group.example.net');
    assert(row, 'the compatible candidate must be listed');
    assert.strictEqual(row.dataset.resultClass, 'compatible', 'an unobserved accepted group stays compatible');
    assert.strictEqual(row.querySelector('.badge').textContent, 'Compatible');
    assert.strictEqual(row.textContent.indexOf('X25519'), -1, 'no negotiation evidence line is rendered: ' + row.textContent);
    assert.strictEqual(row.textContent.indexOf('Post-quantum capable'), -1, 'no PQ claim is fabricated from an unobserved group');

    useButtons()[0].click();
    const evidence = w.vlessSniSelectedEvidence();
    assert(evidence, 'selecting the compatible candidate produces evidence');
    assert.strictEqual(evidence.x25519, false, 'no classical claim travels');
    assert.strictEqual(evidence.group_unobserved, true, 'the unobserved accepted group travels with the evidence');
    assert.strictEqual(evidence.engine_profile, 'modern_pq', 'the validated profile travels with the evidence');
    console.log('VLESS_SNI_UNOBSERVED_GROUP_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_UNOBSERVED_GROUP_PASS")
}

// A row without a derived compatibility class (evidence from an older panel)
// still classifies from its status, so the dialog keeps working unchanged.
func TestVlessSniCompatibilityClassFallsBackToStatus(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    input.value = 'gateway.icloud.com';
    const results = [
        okResult('legacy-ok.example.net'),
        {
            domain: 'legacy-alpn-failed.example.net',
            status: 'tls_failed',
            negotiation_measured: true,
            tls13: true,
            x25519: true,
            alpn: 'http/1.1',
            alpn_h2: false,
            sample_count: 1,
            reason: 'requires ALPN h2 negotiation',
        },
        {
            // A legacy report row carrying the retired geographic status: it
            // was never a measured rejection and must not render as one.
            domain: 'legacy-geo.example.net',
            status: 'rejected_geo_mismatch',
            reason: 'server country=US, candidate country=NL',
        },
    ];
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, sshReport(results))); };
    await w.scanRealitySNI();

    assert.strictEqual(rowFor('legacy-ok.example.net').dataset.resultClass, 'compatible', 'the ok status still selects');
    assert.strictEqual(rowFor('legacy-alpn-failed.example.net').dataset.resultClass, 'rejected',
        'a measured rejection without a class field still reads rejected');
    assert.strictEqual(rowFor('legacy-alpn-failed.example.net').textContent.indexOf('Compatibility:'), -1,
        'a row without a derived class renders no class line');
    assert.strictEqual(rowFor('legacy-geo.example.net').dataset.resultClass, 'inconclusive',
        'the retired geographic status must not be presented as a rejection');
    assert.strictEqual(rowFor('legacy-geo.example.net').textContent.indexOf('Rejected'), -1,
        'a geographic status must not carry a rejection label');
    assert.strictEqual(useButtons().length, 1, 'only the compatible candidate is offered');
    console.log('VLESS_SNI_COMPATIBILITY_FALLBACK_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_COMPATIBILITY_FALLBACK_PASS")
}

// TestVlessSniEvidenceWireKeysMatchModel pins the evidence keys the dialog
// sends against the Go model's JSON tags, so a renamed field cannot silently
// drop the operator's evidence at the server boundary. Optional measurements
// (pq_capable, cert_chain_bytes) are absent when the scan did not observe
// them and are pinned in the class presentation test when it did.
func TestVlessSniEvidenceWireKeysMatchModel(t *testing.T) {
	expected := []string{
		"domain", "resolved_ips", "scanned_at", "scope", "status", "tls13", "x25519",
		"alpn_h2", "negotiation_measured", "compatibility", "engine_profile",
		"cert_chain_bytes", "measured_at", "expires_at", "observation_count",
		"success_count", "success_rate", "median_ms", "min_ms", "max_ms",
	}
	runVlessSniScript(t, fmt.Sprintf(`
(async () => {
    resetScan();
    w.openInstallModal('vless');
    input.value = 'gateway.icloud.com';
    const report = sshReport([okResult('wire.example.net', {
        compatibility: 'compatible',
        engine_profile: 'legacy',
        cert_chain_bytes: 1200,
        measured_at: freshAt(0),
        expires_at: freshAt(300000),
        observation_count: 3,
        success_count: 2,
        success_rate: 2/3,
        median_ms: 20,
        min_ms: 10,
        max_ms: 30,
    })]);
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, report)); };
    await w.scanRealitySNI();
    useButtons()[0].click();
    const evidence = w.vlessSniSelectedEvidence();
    const keys = Object.keys(evidence).sort();
    const expected = %s;
    for (const key of expected) {
        assert(keys.indexOf(key) !== -1, 'evidence must send the wire key ' + key + ', got ' + keys.join(','));
    }
    assert.strictEqual(evidence.pq_capable, undefined, 'an unmeasured PQ capability sends no value');
    console.log('VLESS_SNI_WIRE_KEYS_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, `["`+strings.Join(expected, `","`)+`"]`), "VLESS_SNI_WIRE_KEYS_PASS")
}
