package web

// Browser/JSDOM coverage for the native whole-scan deadline result shape: the
// producer emits outcome=partial with reason scan_deadline_exceeded and one
// canceled/unknown_capability/partial row. The shipped dialog must render the
// partial state, warning counts and inconclusive row, with retry available and
// no selection path for the cut-short evidence.

import "testing"

func TestVlessSniDeadlinePartialReportRendersInconclusiveWithoutSelection(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    w.openInstallModal('vless');
    const report = sshReport([
        {
            domain: 'deadline.example.net',
            resolved_ips: ['2600::9'],
            status: 'canceled',
            compatibility: 'unknown_capability',
            partial: true,
            recommended: false,
            observation_count: 2,
            success_count: 1,
            success_rate: 0.5,
            sample_count: 2,
            median_ms: 12,
            min_ms: 12,
            max_ms: 12,
            negotiation_measured: false,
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
    report.outcome = 'partial';
    report.reason = 'scan_deadline_exceeded';
    pendingImpl = function(url) {
        if (url.indexOf('/reality/scan-sni') !== -1) {
            return Promise.resolve(jsonResponse(200, report));
        }
        throw new Error('unexpected request ' + url);
    };

    await w.scanRealitySNI();

    assert.strictEqual(region.dataset.state, 'partial', 'the deadline report renders the partial state');
    const deadlineRow = rowFor('deadline.example.net');
    assert(deadlineRow, 'the cut-short row stays visible as diagnostic evidence');
    assert.strictEqual(deadlineRow.dataset.resultClass, 'inconclusive',
        'canceled/unknown_capability evidence is inconclusive, never compatible');
    assert.strictEqual(deadlineRow.dataset.partial, 'true', 'the partial marker is exposed on the row');
    assert.strictEqual(deadlineRow.dataset.observationCount, '2', 'the issued observation count is shown');
    assert.strictEqual(deadlineRow.dataset.successCount, '1', 'the settled positive count is shown');
    assert.strictEqual(deadlineRow.dataset.successRate, '0.5', 'the issued-interruption success rate is shown');
    assert(statusEl.textContent.indexOf('Warning') !== -1,
        'the partial warning prefix is rendered: ' + statusEl.textContent);
    assert(statusEl.textContent.indexOf('0 compatible, 0 rejected, 1 inconclusive') !== -1,
        'the summary counts the cut-short row as inconclusive only: ' + statusEl.textContent);
    assert(statusEl.textContent.indexOf('MISSING:') === -1, 'every partial message key must resolve');
    assert.strictEqual(deadlineRow.querySelector('button[data-sni-select]'), null,
        'the cut-short row offers no Use action');
    assert.strictEqual(useButtons().length, 0, 'no candidate is selectable from the deadline report');
    assert.strictEqual(w.selectVlessSniCandidate('deadline.example.net'), false,
        'direct selection of the cut-short row is refused');
    assert(input.value === 'gateway.icloud.com', 'the scan never writes the target field automatically');
    const retry = d.getElementById('vlessScanRetryBtn');
    assert(retry && retry.textContent.length > 0, 'the partial state offers the retry control');

    console.log('VLESS_SNI_DEADLINE_PARTIAL_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_DEADLINE_PARTIAL_PASS")
}
