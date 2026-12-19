package web

import (
	"testing"
)

// TestVlessSniEvidenceRankingPresentation proves the dialog presents the
// bounded observation median when present, marks the recommended candidate,
// and refuses selection of partial or stale evidence while still showing it.
func TestVlessSniEvidenceRankingPresentation(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    w.openInstallModal('vless');
    const measuredAt = freshAt(0);
    const expiresAt = freshAt(300000);
    const report = sshReport([
        okResult('ranked-first.example.net', {
            compatibility: 'compatible', recommended: true, cached: true,
            median_ms: 25, min_ms: 10, max_ms: 30,
            observation_count: 3, success_count: 3, success_rate: 1,
            sample_count: 3, measured_at: measuredAt, expires_at: expiresAt,
        }),
        okResult('ranked-second.example.net', {
            compatibility: 'compatible', recommended: false,
            median_ms: 5, min_ms: 5, max_ms: 5,
            observation_count: 3, success_count: 2, success_rate: 2/3,
            sample_count: 3, measured_at: measuredAt, expires_at: expiresAt,
        }),
        okResult('partial-series.example.net', {
            compatibility: 'compatible', partial: true, median_ms: 9, observation_count: 1,
        }),
        okResult('stale-cache.example.net', {
            compatibility: 'compatible', stale: true, cached: true, median_ms: 8, observation_count: 3,
        }),
        { domain: 'incompatible.example.net', status: 'tls_failed', compatibility: 'protocol_incompatible', reason: 'requires TLS 1.3' },
    ]);
    report.cached = true;
    const installCalls = [];
    pendingImpl = function(url, options) {
        if (url.indexOf('/reality/scan-sni') !== -1) {
            return Promise.resolve(jsonResponse(200, report));
        }
        if (url.indexOf('/install') !== -1) {
            installCalls.push(JSON.parse(options.body));
            return Promise.resolve(jsonResponse(200, { status: 'ok' }));
        }
        throw new Error('unexpected request ' + url);
    };

    await w.scanRealitySNI();

    const first = rowFor('ranked-first.example.net');
    const second = rowFor('ranked-second.example.net');
    const partial = rowFor('partial-series.example.net');
    const stale = rowFor('stale-cache.example.net');
    const incompatible = rowFor('incompatible.example.net');
    assert(first && second && partial && stale && incompatible, 'every candidate must remain visible');
    assert.strictEqual(first.dataset.recommended, 'true', 'the recommended row is marked');
    assert.strictEqual(first.dataset.observationCount, '3', 'the row exposes its observation count');
    assert.strictEqual(first.dataset.successCount, '3', 'the row exposes its success count');
    assert.strictEqual(first.dataset.successRate, '1', 'the row exposes its success rate');
    assert.strictEqual(second.dataset.recommended, 'false', 'a non-recommended row is not marked');
    assert.strictEqual(first.dataset.cached, 'true', 'cached state is marked on the row');
    assert.strictEqual(stale.dataset.stale, 'true', 'stale state is marked on the row');
    assert.strictEqual(partial.dataset.partial, 'true', 'partial state is marked on the row');
    assert(first.textContent.indexOf('Duration: 25 ms') !== -1, 'the bounded observation median is shown, not the old rtt_ms fallback');
    assert(first.textContent.indexOf('Duration: 14 ms') === -1,
        'the single-sample rtt fallback is not shown when a median exists');
    assert(second.textContent.indexOf('Duration: 5 ms') !== -1, 'a fast lower-rate row still shows its median');
    assert(first.textContent.indexOf('Probe attempts: 3') !== -1, 'the bounded observation attempts stay visible');

    assert.strictEqual(useButtons().length, 2, 'only fresh complete compatible rows offer selection');
    assert.strictEqual(partial.querySelector('button[data-sni-select]'), null, 'partial evidence offers no selection');
    assert.strictEqual(stale.querySelector('button[data-sni-select]'), null, 'stale cave evidence offers no selection');
    assert.strictEqual(w.selectVlessSniCandidate('partial-series.example.net'), false, 'direct selection of partial evidence is refused');
    assert.strictEqual(w.selectVlessSniCandidate('stale-cache.example.net'), false, 'direct selection of stale evidence is refused');

    useButtons()[0].click();
    assert.strictEqual(input.value, 'ranked-first.example.net', 'clicking selects the recommended candidate');
    const evidence = w.vlessSniSelectedEvidence();
    assert(evidence, 'a fresh complete candidate produces evidence');
    assert.strictEqual(evidence.median_ms, 25, 'the evidence carries the observation median');
    assert.strictEqual(evidence.min_ms, 10, 'the evidence carries the observed minimum');
    assert.strictEqual(evidence.max_ms, 30, 'the evidence carries the observed maximum');
    assert.strictEqual(evidence.observation_count, 3, 'the evidence carries the observation count');
    assert.strictEqual(evidence.success_count, 3, 'the evidence carries the success count');
    assert.strictEqual(evidence.success_rate, 1, 'the evidence carries the success rate');
    assert.strictEqual(evidence.measured_at, measuredAt, 'the evidence carries the measurement timestamp');
    assert.strictEqual(evidence.expires_at, expiresAt, 'the evidence carries the bounded expiry');
    assert.strictEqual(evidence.partial, undefined, 'complete evidence carries no partial marker');

    await w.installProtocol();
    assert.strictEqual(installCalls.length, 1, 'the selected candidate installs once');
    const sent = installCalls[0].vless_options.scan_evidence;
    assert.strictEqual(sent.median_ms, 25, 'the install request carries the median');
    assert.strictEqual(sent.observation_count, 3, 'the install request carries the observation count');
    assert.strictEqual(sent.expires_at, expiresAt, 'the install request carries the expiry for revalidation');
    assert.strictEqual(sent.compatibility, 'compatible', 'the install request carries the compatibility class');

    console.log('VLESS_SNI_EVIDENCE_RANKING_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_EVIDENCE_RANKING_PASS")
}

// TestVlessSniCutShortReportRendersPartialInconclusive proves a cut-short scan
// report renders as partial, does not count its retained positive sample as a
// fully validated compatible row in the summary, and offers no selection.
func TestVlessSniCutShortReportRendersPartialInconclusive(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    w.openInstallModal('vless');
    const report = sshReport([
        okResult('complete.example.net', {
            compatibility: 'compatible', recommended: false,
            median_ms: 12, observation_count: 3, success_count: 3, success_rate: 1, sample_count: 3,
        }),
        okResult('cut-short.example.net', {
            compatibility: 'compatible', partial: true,
            median_ms: 7, observation_count: 2, success_count: 1, success_rate: 0.5, sample_count: 2,
        }),
    ]);
    report.outcome = 'partial';
    pendingImpl = function(url) {
        if (url.indexOf('/reality/scan-sni') !== -1) {
            return Promise.resolve(jsonResponse(200, report));
        }
        throw new Error('unexpected request ' + url);
    };

    await w.scanRealitySNI();

    assert.strictEqual(region.dataset.state, 'partial', 'a cut-short report is partial, never complete');
    const complete = rowFor('complete.example.net');
    const cut = rowFor('cut-short.example.net');
    assert(complete && cut, 'both rows must remain visible');
    assert.strictEqual(complete.dataset.resultClass, 'compatible', 'a complete compatible row stays compatible');
    assert.strictEqual(cut.dataset.resultClass, 'inconclusive', 'a cut-short row is inconclusive even with a retained positive sample');
    assert.strictEqual(cut.dataset.partial, 'true', 'the partial marker stays exposed');
    assert.strictEqual(cut.querySelector('button[data-sni-select]'), null, 'the cut-short row offers no selection');
    assert.strictEqual(useButtons().length, 1, 'only the complete compatible row offers selection');
    assert(statusEl.textContent.indexOf('1 compatible, 0 rejected, 1 inconclusive') !== -1,
        'the success summary must not count the cut-short row as compatible: ' + statusEl.textContent);
    assert.strictEqual(w.selectVlessSniCandidate('cut-short.example.net'), false,
        'direct selection of cut-short evidence is refused');

    console.log('VLESS_SNI_CUT_SHORT_PARTIAL_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_CUT_SHORT_PARTIAL_PASS")
}

// TestVlessSniStaleCachedReportIsNotSelectable proves a cached report whose
// evidence has expired is rendered stale and offers no selection.
func TestVlessSniStaleCachedReportIsNotSelectable(t *testing.T) {
	runVlessSniScript(t, `
(async () => {
    resetScan();
    w.openInstallModal('vless');
    const report = sshReport([
        okResult('expired-cache.example.net', {
            compatibility: 'compatible', recommended: false, cached: true, stale: true,
            median_ms: 12, observation_count: 3, success_count: 3, success_rate: 1,
        }),
    ]);
    report.cached = true;
    report.stale = true;
    report.outcome = 'partial';
    pendingImpl = function() { return Promise.resolve(jsonResponse(200, report)); };

    await w.scanRealitySNI();
    assert.strictEqual(region.dataset.state, 'stale', 'a stale cached report must render the stale state');
    assert.strictEqual(useButtons().length, 0, 'stale cached evidence offers no selection');
    assert.strictEqual(w.selectVlessSniCandidate('expired-cache.example.net'), false, 'stale cached evidence cannot be selected');
    assert(rowFor('expired-cache.example.net').dataset.stale === 'true', 'the stale row is marked');

    console.log('VLESS_SNI_STALE_CACHE_PASS');
    process.exit(0);
})().catch(function(err) {
    console.error((err && err.stack) || err);
    process.exit(1);
});
`, "VLESS_SNI_STALE_CACHE_PASS")
}
