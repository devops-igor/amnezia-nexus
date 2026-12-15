package web

import "testing"

func TestVlessSniScanDialogUsesExplicitOutcomes(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    const bad = { domain: 'rejected.example.net', status: 'tls_failed' };
    const good = okResult('eligible.example.net');
    const cases = [
        ['failed', 'error', [bad], 0, 'Error'],
        ['no-compatible-target', 'all_rejected', [bad], 0, '0 compatible'],
        ['unavailable', 'unavailable', [], 0, 'No measurement'],
        ['partial', 'partial', [good, bad], 1, '1 compatible'],
        ['measured', 'complete', [good], 1, '1 compatible'],
    ];
    for (const [outcome, state, results, offers, text] of cases) {
        resetScan();
        input.value = 'typed.example.com';
        pendingImpl = () => Promise.resolve(jsonResponse(200, { ...sshReport(results), outcome }));
        await w.scanRealitySNI();
        assert.strictEqual(region.dataset.state, state, 'wrong state for ' + outcome);
        assert(statusEl.textContent.includes(text), 'wrong label for ' + outcome);
        assert.strictEqual(useButtons().length, offers, 'wrong selection ability for ' + outcome);
        assert.strictEqual(input.value, 'typed.example.com', 'the scan must not replace the target');
    }
    assert(!toasts.some(toast => toast.type === 'success'), 'scan outcome must not raise a success toast');
    console.log('VLESS_SNI_OUTCOMES_PASS');
    w.close();
})().catch(err => { console.error(err); process.exitCode = 1; });
`, "VLESS_SNI_OUTCOMES_PASS")
}
