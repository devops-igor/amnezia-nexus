package web

import "testing"

func TestVlessSniScanDialogUsesExplicitOutcomes(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    const rejected = {
        domain: 'rejected.example.net',
        status: 'tls_failed',
        negotiation_measured: true,
        reason: 'requires h2',
    };
    const inconclusive = {
        domain: 'unmeasured.example.net',
        status: 'tls_failed',
        reason: 'tcp dial failed',
    };
    const good = okResult('eligible.example.net');
    const cases = [
        ['failed', 'error', [], 0, 'Error'],
        ['failed', 'inconclusive', [inconclusive], 0, '0 compatible, 0 rejected, 1 inconclusive'],
        ['no-compatible-target', 'all_rejected', [rejected], 0, '0 compatible, 1 rejected, 0 inconclusive'],
        ['unavailable', 'unavailable', [], 0, 'No measurement'],
        ['partial', 'partial', [good, rejected, inconclusive], 1, '1 compatible, 1 rejected, 1 inconclusive'],
        ['measured', 'complete', [good], 1, ''],
    ];
    for (const [outcome, state, results, offers, text] of cases) {
        resetScan();
        input.value = 'typed.example.com';
        pendingImpl = () => Promise.resolve(jsonResponse(200, { ...sshReport(results), outcome }));
        await w.scanRealitySNI();
        assert.strictEqual(region.dataset.state, state, 'wrong state for ' + outcome);
        if (text) {
            assert(statusEl.textContent.includes(text), 'wrong label for ' + outcome + ': ' + statusEl.textContent);
        } else {
            assert.strictEqual(statusEl.textContent, '', 'the complete result carries no duplicate counts sentence');
        }
        assert.strictEqual(useButtons().length, offers, 'wrong selection ability for ' + outcome);
        assert.strictEqual(input.value, 'typed.example.com', 'the scan must not replace the target');
    }
    assert(!toasts.some(toast => toast.type === 'success'), 'scan outcome must not raise a success toast');
    console.log('VLESS_SNI_OUTCOMES_PASS');
    w.close();
})().catch(err => { console.error(err); process.exitCode = 1; });
`, "VLESS_SNI_OUTCOMES_PASS")
}

// TestVlessSniScanDialogMixedOutcomesDistinguishInconclusive proves a report
// holding compatible, rejected and inconclusive candidates counts and labels
// each class separately, while only the compatible candidate stays selectable.
func TestVlessSniScanDialogMixedOutcomesDistinguishInconclusive(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    w.openInstallModal('vless');
    input.value = 'typed.example.com';
    const report = {
        ...sshReport([
            okResult('compatible.example.net'),
            {
                domain: 'rejected.example.net',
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
                domain: 'timeout.example.net',
                status: 'tls_failed',
                sample_count: 1,
                reason: 'tcp dial failed',
            },
        ]),
        outcome: 'partial',
    };
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, report)); };
    await w.scanRealitySNI();

    assert.strictEqual(region.dataset.state, 'partial', 'a mixed compatible, rejected and inconclusive report is partial');
    assert(statusEl.textContent.indexOf('1 compatible, 1 rejected, 1 inconclusive') !== -1,
        'the summary must count compatible, rejected and inconclusive separately: ' + statusEl.textContent);
    assert(statusEl.textContent.indexOf('MISSING:') === -1, 'every mixed summary key must resolve');

    const compatible = rowFor('compatible.example.net');
    const rejected = rowFor('rejected.example.net');
    const inconclusive = rowFor('timeout.example.net');
    assert(compatible && rejected && inconclusive, 'every candidate class must be listed');
    assert.strictEqual(compatible.dataset.resultClass, 'compatible', 'the ok candidate is compatible');
    assert.strictEqual(rejected.dataset.resultClass, 'rejected', 'a measured TLS rejection is rejected');
    assert.strictEqual(inconclusive.dataset.resultClass, 'inconclusive', 'a timed-out failure is inconclusive');
    assert.strictEqual(compatible.querySelector('.badge').textContent, 'Compatible', 'compatible badge');
    assert.strictEqual(rejected.querySelector('.badge').textContent, 'Rejected', 'rejected badge');
    assert.strictEqual(inconclusive.querySelector('.badge').textContent, 'Inconclusive', 'inconclusive badge');
    assert.strictEqual(inconclusive.textContent.indexOf('Rejected'), -1,
        'an inconclusive row must not be labelled rejected');
    assert(inconclusive.querySelector('.badge').className.indexOf('badge-danger') === -1,
        'an inconclusive row must not carry the rejection danger badge');
    assert.strictEqual(inconclusive.querySelectorAll('.sni-scan-item-meta').length, 0,
        'the measurement failure evidence is no longer rendered on the row');
    assert.strictEqual(inconclusive.textContent.indexOf('tcp dial failed'), -1);
    assert.strictEqual(inconclusive.textContent.indexOf('TLS 1.3'), -1);

    assert.strictEqual(useButtons().length, 1, 'only the compatible candidate may be offered for selection');
    assert.strictEqual(useButtons()[0].dataset.sniSelect, 'compatible.example.net', 'the compatible candidate is offered');
    assert.strictEqual(rejected.querySelector('button[data-sni-select]'), null, 'a rejected candidate stays unselectable');
    assert.strictEqual(inconclusive.querySelector('button[data-sni-select]'), null, 'an inconclusive candidate stays unselectable');

    useButtons()[0].click();
    assert.strictEqual(input.value, 'compatible.example.net', 'an explicit click on the compatible candidate applies it');

    console.log('VLESS_SNI_MIXED_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_MIXED_PASS")
}

// TestVlessSniScanDialogAllInconclusiveIsNotRejected proves a scan whose every
// candidate failed without a conclusive negotiation shows the inconclusive
// state, counts each row as inconclusive, and offers no selection.
func TestVlessSniScanDialogAllInconclusiveIsNotRejected(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    w.openInstallModal('vless');
    input.value = 'typed.example.com';
    const report = {
        ...sshReport([
            {
                domain: 'dial-timeout.example.net',
                status: 'tls_failed',
                sample_count: 1,
                reason: 'tcp dial failed',
            },
            {
                domain: 'curve-retry.example.net',
                status: 'tls_failed',
                negotiation_measured: true,
                tls13: true,
                x25519: false,
                alpn: 'h2',
                alpn_h2: true,
                curve_inconclusive: true,
                sample_count: 2,
                reason: 'X25519 retry inconclusive',
            },
            {
                domain: 'dns-temporary.example.net',
                status: 'dns_failed',
                reason: 'temporary DNS failure',
            },
        ]),
        outcome: 'failed',
    };
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, report)); };
    await w.scanRealitySNI();

    assert.strictEqual(region.dataset.state, 'inconclusive', 'a scan with no conclusive candidate is the inconclusive state');
    assert(statusEl.textContent.indexOf('0 compatible, 0 rejected, 3 inconclusive') !== -1,
        'the summary must count every candidate as inconclusive: ' + statusEl.textContent);
    assert(statusEl.textContent.indexOf('No candidate was conclusively measured') !== -1,
        'the inconclusive state must say nothing was conclusively measured');
    assert(statusEl.textContent.indexOf('MISSING:') === -1, 'every inconclusive message key must resolve');

    assert.strictEqual(rows().length, 3, 'all inconclusive candidates stay listed');
    for (const domain of ['dial-timeout.example.net', 'curve-retry.example.net', 'dns-temporary.example.net']) {
        const row = rowFor(domain);
        assert(row, domain + ' must be listed');
        assert.strictEqual(row.dataset.resultClass, 'inconclusive', domain + ' must be classified inconclusive');
        assert.strictEqual(row.querySelector('.badge').textContent, 'Inconclusive', domain + ' must carry the inconclusive badge');
        assert.strictEqual(row.textContent.indexOf('Rejected'), -1, domain + ' must not be labelled rejected');
        assert.strictEqual(row.querySelector('button[data-sni-select]'), null, domain + ' must not be selectable');
    }
    assert.strictEqual(useButtons().length, 0, 'an all-inconclusive scan offers no selection');
    assert(d.getElementById('vlessScanRetryBtn'), 'an all-inconclusive scan offers a retry');
    assert.strictEqual(input.value, 'typed.example.com', 'an all-inconclusive scan preserves the target');

    // An all-inconclusive report from an older panel without an explicit outcome
    // still resolves to the same state and classification.
    resetScan();
    input.value = 'typed.example.com';
    pendingImpl = function() {
        return Promise.resolve(jsonResponse(200, sshReport([
            { domain: 'legacy-timeout.example.net', status: 'tls_failed', reason: 'tcp dial failed' },
            { domain: 'legacy-dns.example.net', status: 'dns_failed', reason: 'DNS resolution failed' },
        ])));
    };
    await w.scanRealitySNI();
    assert.strictEqual(region.dataset.state, 'inconclusive', 'legacy all-inconclusive evidence is the inconclusive state');
    assert(statusEl.textContent.indexOf('0 compatible, 0 rejected, 2 inconclusive') !== -1,
        'legacy all-inconclusive evidence must count every candidate as inconclusive');

    console.log('VLESS_SNI_ALL_INCONCLUSIVE_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_ALL_INCONCLUSIVE_PASS")
}
