package web

// Browser/JSDOM coverage for the zero-evidence whole-budget cutoff result
// shape: the producer reports outcome=failed with reason
// scan_deadline_exceeded and only zero-positive diagnostic rows. The shipped
// dialog must render the failed-with-rows inconclusive state and counts, with
// retry available and no selection path for the cut-short evidence.

import "testing"

func TestVlessSniDeadlineFailedWithRowsRendersInconclusiveWithoutSelection(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    w.openInstallModal('vless');
    const report = sshReport([
        {
            domain: 'terminal.example.net',
            resolved_ips: ['2600::9'],
            status: 'tls_failed',
            compatibility: 'unknown_capability',
            partial: true,
            recommended: false,
            observation_count: 1,
            success_count: 0,
            sample_count: 1,
            negotiation_measured: false,
            reason: 'tcp dial failed',
            addresses: [
                {
                    address: '2600::9',
                    family: 'ipv6',
                    origin: 'deployment_host',
                    status: 'tls_failed',
                    attempts: 1,
                    reason: 'tcp dial failed',
                },
            ],
        },
        {
            domain: 'cutoff.example.net',
            resolved_ips: ['2600::9'],
            status: 'canceled',
            compatibility: 'unknown_capability',
            partial: true,
            recommended: false,
            observation_count: 1,
            success_count: 0,
            sample_count: 1,
            negotiation_measured: false,
            reason: 'measurement canceled',
            addresses: [
                {
                    address: '2600::9',
                    family: 'ipv6',
                    origin: 'deployment_host',
                    status: 'canceled',
                    attempts: 1,
                    reason: 'measurement canceled',
                },
            ],
        },
    ]);
    report.outcome = 'failed';
    report.reason = 'scan_deadline_exceeded';
    pendingImpl = function(url) {
        if (url.indexOf('/reality/scan-sni') !== -1) {
            return Promise.resolve(jsonResponse(200, report));
        }
        throw new Error('unexpected request ' + url);
    };

    await w.scanRealitySNI();

    assert.strictEqual(region.dataset.state, 'inconclusive',
        'a zero-evidence whole-budget cutoff renders the failed-with-rows inconclusive state');
    assert(statusEl.textContent.indexOf('0 compatible, 0 rejected, 2 inconclusive') !== -1,
        'both zero-positive rows count as inconclusive: ' + statusEl.textContent);
    assert(statusEl.textContent.indexOf('Warning') === -1,
        'the partial warning must not be shown for a failed scan: ' + statusEl.textContent);
    assert(statusEl.textContent.indexOf('MISSING:') === -1, 'every inconclusive message key must resolve');
    for (const domain of ['terminal.example.net', 'cutoff.example.net']) {
        const row = rowFor(domain);
        assert(row, domain + ' stays visible as diagnostic evidence');
        assert.strictEqual(row.dataset.resultClass, 'inconclusive', domain + ' must be classified inconclusive');
        assert.strictEqual(row.dataset.partial, 'true', domain + ' must expose the partial marker');
        assert.strictEqual(row.dataset.successCount, '0', domain + ' must show zero positive samples');
        assert.strictEqual(row.querySelector('button[data-sni-select]'), null, domain + ' must offer no Use action');
    }
    assert.strictEqual(useButtons().length, 0, 'no candidate is selectable from the cutoff report');
    assert.strictEqual(w.selectVlessSniCandidate('cutoff.example.net'), false,
        'direct selection of a cut-short row is refused');
    assert(input.value === 'gateway.icloud.com', 'the scan never writes the target field automatically');
    const retry = d.getElementById('vlessScanRetryBtn');
    assert(retry && retry.textContent.length > 0, 'the inconclusive state offers the retry control');

    console.log('VLESS_SNI_DEADLINE_FAILED_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_DEADLINE_FAILED_PASS")
}
