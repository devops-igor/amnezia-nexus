package web

// Compact Find Best SNIs result panel coverage: the default ready view keeps
// only the outcome, recommended targets and explicit action visible; technical
// evidence survives behind closed native Details disclosures and in-place
// selection preserves focus and disclosure state.

import "testing"

func TestSNICompactResultPanelDefaultViewAndDetailsRetention(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  function hiddenByAncestor(el) {
    for (let node = el; node && node.nodeType === 1; node = node.parentElement) {
      if (node.hasAttribute('hidden')) return true;
    }
    return false;
  }
  function visibleRetries() {
    return ['vlessSniRetryBtn', 'vlessScanRetryBtn'].filter(function(id) {
      const el = $(id);
      return !!el && !hiddenByAncestor(el);
    });
  }

  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  const panelDetails = $('vlessSniDetails');
  assert(opener && panel && panelDetails, 'the compact panel markup must be rendered');
  assert.strictEqual(panel.hidden, true, 'the panel starts hidden');
  assert.strictEqual(fetchCalls.length, 0, 'no request happens before the click');

  let resolveBatch = null;
  let lastBatch = null;
  const hosts = ['ok-one.example', 'fail.example', 'ok-two.example'];
  responder = function(entry) {
    if (entry.method === 'GET' && entry.url === '/api/servers/42/reality/sni-workflow') {
      return jsonResponse(200, workflowState({ snapshot: baseSnapshot({ stale: true }) }));
    }
    if (entry.method === 'POST' && entry.url === '/api/servers/42/reality/auto-scan') {
      assert.deepStrictEqual(entry.body, { new_run: true }, 'the first batch starts a server-issued run');
      lastBatch = batchWith(
        hosts,
        [
          okResult('ok-one.example', {
            pq_capable: true,
            addresses: [{ address: '11.0.0.1', family: 'ipv4', status: 'ok', connect_ms: 5, tls_ms: 7, reason: 'edge sample' }],
            reason: 'country match (ru)'
          }),
          failedResult('fail.example', 'tls_failed', { compatibility: 'transport_failure', reason: 'tcp dial failed' }),
          okResult('ok-two.example')
        ],
        [{ hostname: 'fail.example', reason: 'unreachable', detail: 'tcp dial failed' }],
        ['ok-one.example', 'ok-two.example'],
        { attempted: ['fail.example', 'ok-one.example', 'ok-two.example'], exhausted: true, snapshot: baseSnapshot({ stale: true }) }
      );
      lastBatch.report.warning = 'panel warning';
      return new Promise(function(resolve) {
        resolveBatch = function() { resolve(jsonResponse(200, lastBatch)); };
      });
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };

  opener.click();
  await until(function() { return typeof resolveBatch === 'function'; }, 'the auto batch was requested');
  assert.strictEqual(panel.hidden, false, 'the click opens the panel');
  assert.strictEqual(opener.getAttribute('aria-expanded'), 'true');
  assert.strictEqual(panel.dataset.state, 'loading');
  assert.strictEqual(panel.getAttribute('aria-busy'), 'true');
  assert.strictEqual(panelDetails.hidden, true, 'panel Details stays hidden while loading');
  assert.strictEqual(panelDetails.open, false, 'panel Details is closed while loading');
  assert.strictEqual($('vlessSniPanelStatus').textContent,
    tr('sni_auto_progress', { country: 'ru', batch: 1, max_batches: 10, checked: 0, max_candidates: 0 }),
    'loading keeps one progress status line');
  assert.strictEqual($('vlessSniScanBlock').hidden, true, 'results stay hidden while loading');
  assert.strictEqual($('vlessScanStatus').textContent, '', 'no result status is written before settle');
  assert.strictEqual($('vlessScanResults').children.length, 0, 'no candidate is visible while loading');
  assert.strictEqual($('vlessSniBatchLog').children.length, 0, 'no failure row has landed yet');
  assert.strictEqual($('vlessSniContext').hidden, false, 'the compact context line appears once returned');
  assert.strictEqual($('vlessSniCountryValue').textContent, 'ru');
  assert.strictEqual($('vlessSniSnapshotCompact').hidden, false, 'the compact freshness line appears once returned');
  assert.strictEqual($('vlessSniSnapshotMonth').textContent, '202611');
  assert.strictEqual($('vlessSniSnapshotFreshness').dataset.freshness, 'stale');
  assert.strictEqual($('vlessSniReferenceNotice').hidden, false, 'the reference notice is populated for the details disclosure');
  assert.strictEqual(panelDetails.contains($('vlessSniReferenceNotice')), true, 'the reference notice lives inside panel Details');
  assert.strictEqual(panelDetails.contains($('vlessSniSnapshotSection')), true, 'snapshot provenance lives inside panel Details');
  assert.strictEqual(visibleRetries().length, 0, 'no Retry is offered while loading');

  resolveBatch();
  await until(function() { return panel.dataset.state === 'ready'; }, 'the run found two recommendations');

  assert.strictEqual(panel.getAttribute('aria-busy'), 'false');
  const found = tr('sni_auto_found', { count: 2, checked: 3 });
  assert.strictEqual($('vlessSniPanelStatus').textContent, found, 'one outcome line states the outcome and explicit choice');
  assert.strictEqual($('vlessScanStatus').textContent, '', 'the complete result does not repeat the counts sentence');
  const panelText = panel.textContent;
  assert.strictEqual((panelText.match(/nothing is applied automatically/g) || []).length, 1,
    'the compact result carries exactly one no-auto-apply statement');
  assert.strictEqual((panelText.match(/2 compatible, 0 rejected, 0 inconclusive/g) || []).length, 0,
    'the complete counts sentence is never rendered');
  assert.strictEqual($('vlessSniContext').hidden, false);
  assert.strictEqual($('vlessSniCountryValue').textContent, 'ru');
  assert.strictEqual($('vlessSniSnapshotCompact').hidden, false);
  assert.strictEqual($('vlessSniSnapshotMonth').textContent, '202611');
  assert.strictEqual($('vlessSniSnapshotFreshness').textContent, tr('sni_catalog_freshness_stale'));
  assert.strictEqual($('vlessSniRecommendedHeading').textContent, tr('sni_auto_recommended_heading'));

  const rows = $('vlessScanResults').querySelectorAll('li.sni-scan-item');
  assert.strictEqual(rows.length, 2, 'both recommended targets are listed in server order');
  assert.strictEqual(rows[0].dataset.domain, 'ok-one.example');
  assert.strictEqual(rows[1].dataset.domain, 'ok-two.example');
  assert.strictEqual(rows[0].dataset.recommended, 'true');
  assert.strictEqual(rows[0].dataset.selected, 'false');
  for (const row of Array.from(rows)) {
    const head = row.querySelector('.sni-scan-item-head');
    assert(head, 'each compact row has a head');
    assert.strictEqual(head.querySelector('strong').textContent, row.dataset.domain);
    assert.strictEqual(head.querySelector('.badge').textContent, tr('sni_scan_status_compatible'));
    assert.strictEqual(head.querySelector('.sni-scan-recommended'), null, 'no redundant recommended badge is rendered');
    assert.strictEqual(head.querySelector('button[data-sni-select]').textContent, tr('sni_scan_use_button'));
    assert.strictEqual(head.querySelector('.sni-scan-item-meta'), null, 'technical evidence is not in the compact head');
    const disclosure = row.querySelector('details.sni-candidate-details');
    assert(disclosure, 'each candidate has an evidence Details disclosure');
    assert.strictEqual(disclosure.open, false, 'candidate Details starts closed');
    const summary = disclosure.querySelector('summary');
    assert(summary, 'candidate Details has a native summary control');
    assert.strictEqual(summary.textContent, tr('sni_details_toggle'));
    const describedBy = summary.getAttribute('aria-describedby');
    const domainEl = describedBy ? d.getElementById(describedBy) : null;
    assert(domainEl && domainEl.textContent === row.dataset.domain, 'the candidate summary is described by its domain');
    const evidence = disclosure.querySelector('.sni-candidate-details-body');
    assert(evidence, 'candidate evidence is mounted');
    assert.strictEqual(disclosure.contains(evidence.querySelector('.sni-scan-item-meta')), true);
  }

  const rowOne = rows[0];
  const evidenceOne = rowOne.querySelector('details.sni-candidate-details').textContent;
  const ms = ' ' + tr('vpn_unit_ms');
  assert(evidenceOne.indexOf(tr('vpn_diag_duration') + ': 5' + ms) !== -1, 'observed duration retained');
  assert(evidenceOne.indexOf(tr('sni_scan_probes_row', { count: '3' })) !== -1, 'probe count retained');
  assert(evidenceOne.indexOf('ru · AS64512') !== -1, 'country and ASN retained');
  assert(evidenceOne.indexOf('TLS 1.3 ✓') !== -1, 'TLS check retained');
  assert(evidenceOne.indexOf('X25519 ✓') !== -1, 'X25519 check retained');
  assert(evidenceOne.indexOf('ALPN h2 ✓') !== -1, 'ALPN check retained');
  assert(evidenceOne.indexOf('curve X25519') !== -1, 'curve retained');
  assert(evidenceOne.indexOf(tr('sni_scan_class_label', { value: tr('sni_scan_status_compatible') })) !== -1,
    'compatibility class retained');
  assert(evidenceOne.indexOf(tr('sni_scan_pq_capable')) !== -1, 'PQ capability retained');
  assert(evidenceOne.indexOf(tr('sni_scan_cert_chain', { bytes: 1200 })) !== -1, 'certificate chain bytes retained');
  const durationLine = Array.from(rowOne.querySelectorAll('.sni-scan-item-meta')).find(function(el) {
    return el.textContent.indexOf(tr('vpn_diag_duration') + ':') === 0;
  });
  assert(durationLine, 'the localized duration/probe line is mounted');
  assert.strictEqual(durationLine.getAttribute('dir'), null,
    'the localized duration/probe line keeps the document direction in an LTR locale');
  const durationValues = Array.from(durationLine.querySelectorAll('span[dir="ltr"]')).map(function(el) { return el.textContent; });
  assert.deepStrictEqual(durationValues, ['5' + ms, '3', 'ru · AS64512'],
    'only the technical values are isolated in the localized duration/probe line');
  const addressLine = rowOne.querySelector('.sni-scan-address');
  assert(addressLine, 'per-IP observation retained');
  assert.strictEqual(addressLine.textContent,
    '11.0.0.1 (ipv4) · ok · connect 5' + ms + ' · tls 7' + ms + ' · edge sample');
  assert.strictEqual(addressLine.dataset.address, '11.0.0.1');
  assert.strictEqual(addressLine.dataset.status, 'ok');
  assert(evidenceOne.indexOf('country match (ru)') !== -1, 'candidate reason retained');

  assert.strictEqual(panelDetails.hidden, false, 'panel Details is shown on settle because diagnostics exist');
  assert.strictEqual(panelDetails.open, false, 'panel Details starts closed');
  const panelSummary = panelDetails.querySelector('summary');
  assert.strictEqual(panelSummary.textContent, tr('sni_details_toggle'));
  assert.strictEqual(panelSummary.getAttribute('aria-describedby'), 'vlessSniPanelTitle');
  const failure = $('vlessSniBatchLog').querySelector('li.sni-auto-failure[data-domain="fail.example"]');
  assert(failure, 'the failure row is retained');
  assert.strictEqual(panelDetails.contains(failure), true, 'failure rows live inside panel Details');
  assert.strictEqual(failure.dataset.reason, 'unreachable');
  assert.strictEqual(failure.querySelector('.badge').textContent, tr('sni_auto_reason_unreachable'));
  assert(failure.textContent.indexOf('tcp dial failed') !== -1, 'the raw failure detail is retained');
  assert.strictEqual($('vlessSniFailureSummary').textContent,
    tr('sni_auto_checked_counts', { checked: 3, reasons: tr('sni_auto_reason_unreachable') + ': 1' }));
  assert.strictEqual(panelDetails.contains($('vlessSniSnapshotSection')), true);
  assert.strictEqual($('vlessSniSnapshotSource').textContent,
    'https://example.invalid/data/country/ru/202611.csv.gz');
  assert.strictEqual($('vlessSniSnapshotImported').getAttribute('datetime'), '2026-11-05T00:00:00Z');
  assert.strictEqual($('vlessSniSnapshotImported').textContent.indexOf('Imported '), 0);
  assert.strictEqual($('vlessSniAttribution').textContent, 'Chrome UX Report');
  assert.strictEqual($('vlessSniStaleNotice').hidden, false);
  assert.strictEqual(panelDetails.contains($('vlessSniStaleNotice')), true);
  assert.strictEqual($('vlessSniReferenceNotice').hidden, false);
  assert.strictEqual($('vlessSniReferenceNotice').textContent, tr('sni_catalog_reference_notice'));

  const metaEl = $('vlessScanMeta');
  assert.strictEqual(panelDetails.contains(metaEl), true, 'report metadata lives in panel Details');
  assert(metaEl.textContent.indexOf(tr('sni_scan_origin_tunnel')) !== -1, 'measurement origin retained');
  assert(metaEl.textContent.indexOf(tr('policy_client_field_evaluated') + ':') !== -1, 'sampled-at label retained');
  const timeEl = metaEl.querySelector('time');
  assert(timeEl && timeEl.getAttribute('datetime') === lastBatch.report.scanned_at, 'sampled timestamp retained');
  assert(metaEl.textContent.indexOf(tr('gigahost_status_address') + ': 127.0.0.1') !== -1, 'address retained');
  assert(metaEl.textContent.indexOf(tr('sni_scan_geo_note')) !== -1, 'geo note retained');
  assert(metaEl.textContent.indexOf(tr('sni_scan_profile_label', { value: 'legacy' })) !== -1, 'profile retained');
  assert(metaEl.textContent.indexOf(tr('vpn_fwd_warning') + ': panel warning') !== -1, 'warning retained');

  const catalogLink = panel.querySelector('a.sni-workflow-catalog-link');
  assert(catalogLink && catalogLink.getAttribute('href') === '/sni-catalog');
  assert.strictEqual(catalogLink.textContent, tr('nav_sni_catalog'));
  assert.strictEqual(panelDetails.contains(catalogLink), false, 'the catalog link sits outside panel Details');
  assert(panelDetails.compareDocumentPosition(catalogLink) & w.Node.DOCUMENT_POSITION_FOLLOWING,
    'the catalog link is a quiet footer after Details');
  assert.strictEqual(hiddenByAncestor(catalogLink), false, 'the catalog link stays reachable');

  assert.strictEqual(visibleRetries().length, 1, 'exactly one Retry is visible in the ready result');
  assert.strictEqual(visibleRetries()[0], 'vlessScanRetryBtn', 'the result Retry is the single visible one');
  assert.strictEqual($('vlessSniActions').hidden, true, 'the panel Retry row stays hidden while results are ready');
  assert($('vlessScanResults').compareDocumentPosition($('vlessScanActions')) & w.Node.DOCUMENT_POSITION_FOLLOWING,
    'the result Retry follows the recommended target list');

  const rowOneButton = rowOne.querySelector('button[data-sni-select]');
  const rowOneDisclosure = rowOne.querySelector('details.sni-candidate-details');
  const rowOneSummary = rowOneDisclosure.querySelector('summary');
  rowOneDisclosure.open = true;
  panelDetails.open = true;
  rowOneButton.focus();
  assert.strictEqual(d.activeElement, rowOneButton);
  const callsBeforeSelection = fetchCalls.length;
  rowOneButton.click();
  assert.strictEqual($('installVlessSni').value, 'ok-one.example', 'an explicit click writes the target input');
  assert.strictEqual(rowOne.dataset.selected, 'true');
  assert.strictEqual(rows[1].dataset.selected, 'false');
  assert.strictEqual(rowOneButton.getAttribute('aria-pressed'), 'true');
  assert.strictEqual(rows[1].querySelector('button[data-sni-select]').getAttribute('aria-pressed'), 'false');
  assert.strictEqual(d.activeElement, rowOneButton, 'selection keeps focus on the clicked control');
  assert.strictEqual(rowOne.querySelector('details.sni-candidate-details'), rowOneDisclosure, 'selection does not replace the candidate row');
  assert.strictEqual(rowOneDisclosure.querySelector('summary'), rowOneSummary, 'selection does not replace the candidate summary');
  assert.strictEqual(rowOneDisclosure.open, true, 'selection keeps candidate Details open');
  assert.strictEqual(panelDetails.open, true, 'selection keeps panel Details open');
  assert.strictEqual($('vlessScanStatus').textContent,
    tr('sni_scan_selected_announcement', { domain: 'ok-one.example' }),
    'selection is announced by the result live region');
  assert.strictEqual($('vlessSniPanelStatus').textContent, found, 'selection leaves the outcome line unchanged');
  assert.strictEqual(fetchCalls.length, callsBeforeSelection, 'selection never dispatches a request');

  const input = $('installVlessSni');
  input.value = 'manual.example.com';
  input.focus();
  input.dispatchEvent(new w.Event('input', { bubbles: true }));
  assert.strictEqual(rowOne.dataset.selected, 'false', 'manual editing clears the row selection');
  assert.strictEqual(rowOneButton.getAttribute('aria-pressed'), 'false', 'manual editing unpresses the control');
  assert.strictEqual(input.value, 'manual.example.com', 'the manually typed value is preserved');
  assert.strictEqual(d.activeElement, input, 'manual editing keeps focus in the input');
  assert.strictEqual(rowOneDisclosure.open, true, 'manual editing keeps candidate Details open');
  assert.strictEqual(panelDetails.open, true, 'manual editing keeps panel Details open');
  assert.strictEqual($('vlessScanStatus').textContent, '', 'manual editing clears the selection announcement');
  assert.strictEqual(fetchCalls.length, callsBeforeSelection, 'manual editing never dispatches a request');

  console.log('COMPACT_READY_DETAILS_PASS');
  process.exit(0);
})().catch(function(err) { console.error((err && err.stack) || err); process.exit(1); });
`, "COMPACT_READY_DETAILS_PASS")
}

func TestSNICompactResultPanelResetsDetailsPerRunAndRetryFocus(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  function hiddenByAncestor(el) {
    for (let node = el; node && node.nodeType === 1; node = node.parentElement) {
      if (node.hasAttribute('hidden')) return true;
    }
    return false;
  }
  function visibleRetries() {
    return ['vlessSniRetryBtn', 'vlessScanRetryBtn'].filter(function(id) {
      const el = $(id);
      return !!el && !hiddenByAncestor(el);
    });
  }

  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  const panelDetails = $('vlessSniDetails');

  const exhaustedFirst = batchWith(
    ['first-fail.example', 'second-fail.example'],
    [
      failedResult('first-fail.example', 'dns_failed', { reason: 'DNS lookup failed' }),
      failedResult('second-fail.example', 'dns_failed', { reason: 'multi-region CDN' })
    ],
    [
      { hostname: 'first-fail.example', reason: 'dns', detail: 'DNS lookup failed' },
      { hostname: 'second-fail.example', reason: 'cdn', detail: 'multi-region CDN' }
    ],
    [],
    { attempted: ['first-fail.example', 'second-fail.example'], exhausted: true }
  );
  const readySecond = batchWith(
    ['retry-fail.example', 'recovered.example'],
    [
      failedResult('retry-fail.example', 'tls_failed', { compatibility: 'transport_failure' }),
      okResult('recovered.example')
    ],
    [{ hostname: 'retry-fail.example', reason: 'unreachable', detail: 'tcp dial failed' }],
    ['recovered.example'],
    { attempted: ['recovered.example', 'retry-fail.example'], remaining: 0 }
  );
  const exhaustedThird = batchWith(
    ['third-fail.example'],
    [failedResult('third-fail.example', 'dns_failed', { reason: 'DNS lookup failed' })],
    [{ hostname: 'third-fail.example', reason: 'dns', detail: 'DNS lookup failed' }],
    [],
    { attempted: ['third-fail.example'], exhausted: true }
  );
  const payloads = [exhaustedFirst, readySecond, exhaustedThird];
  let postCount = 0;
  const pendingResolvers = [];
  responder = function(entry) {
    if (entry.method === 'GET' && entry.url === '/api/servers/42/reality/sni-workflow') {
      return jsonResponse(200, workflowState({}));
    }
    if (entry.method === 'POST' && entry.url === '/api/servers/42/reality/auto-scan') {
      postCount += 1;
      assert.deepStrictEqual(entry.body, { new_run: true }, 'every retry starts a fresh server-issued run');
      if (postCount === 1) return jsonResponse(200, payloads[0]);
      const index = Math.min(postCount - 1, payloads.length - 1);
      return new Promise(function(resolve) {
        pendingResolvers.push(function() { resolve(jsonResponse(200, payloads[index])); });
      });
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };

  opener.click();
  await until(function() { return panel.dataset.state === 'exhausted'; }, 'the first run exhausted');
  assert.strictEqual($('vlessSniPanelStatus').textContent,
    tr('sni_auto_exhausted', { checked: 2, batches: 1 }));
  assert.strictEqual(panelDetails.hidden, false, 'exhaustion exposes panel Details');
  assert.strictEqual(panelDetails.open, false, 'panel Details is collapsed on settle');
  assert.strictEqual($('vlessSniScanBlock').hidden, true, 'exhaustion shows no recommended block');
  assert.strictEqual($('vlessScanResults').querySelectorAll('li.sni-scan-item').length, 0);
  assert.strictEqual(visibleRetries().length, 1, 'exhaustion offers exactly one visible Retry');
  assert.strictEqual(visibleRetries()[0], 'vlessSniRetryBtn');
  assert(panelDetails.contains($('vlessSniBatchLog').querySelector('li[data-domain="first-fail.example"]')),
    'exhausted failure rows live inside panel Details');
  assert.strictEqual($('vlessSniReferenceNotice').hidden, false);

  panelDetails.open = true;
  const panelRetry = $('vlessSniRetryBtn');
  panelRetry.focus();
  assert.strictEqual(d.activeElement, panelRetry);
  panelRetry.click();
  await until(function() { return pendingResolvers.length >= 1; }, 'the retry requested a fresh batch');
  assert.strictEqual(panel.dataset.state, 'loading');
  assert.strictEqual(panelDetails.hidden, true, 'panel Details hides while the new run loads');
  assert.strictEqual(panelDetails.open, false, 'panel Details resets closed for the new run');
  assert.strictEqual(d.activeElement, $('vlessSniPanelTitle'),
    'a Retry trigger hidden by the reset moves focus to the panel title');
  assert.strictEqual(visibleRetries().length, 0, 'no Retry is visible while loading');
  assert.strictEqual($('vlessSniBatchLog').children.length, 0, 'the previous run failure rows are cleared');
  assert.strictEqual($('vlessScanResults').children.length, 0);

  pendingResolvers.shift()();
  await until(function() { return panel.dataset.state === 'ready'; }, 'the retry found a recommendation');
  assert.strictEqual(panelDetails.hidden, false, 'the new run diagnostics expose panel Details');
  assert.strictEqual(panelDetails.open, false, 'panel Details ends closed on the new run');
  assert.strictEqual($('vlessSniBatchLog').querySelector('li[data-domain="first-fail.example"]'), null,
    'the previous run failure rows are gone');
  assert($('vlessSniBatchLog').querySelector('li[data-domain="retry-fail.example"]'),
    'the new run failure row is shown');
  const freshRows = $('vlessScanResults').querySelectorAll('li.sni-scan-item');
  assert.strictEqual(freshRows.length, 1);
  assert.strictEqual(freshRows[0].dataset.domain, 'recovered.example');
  assert.strictEqual(freshRows[0].querySelector('details.sni-candidate-details').open, false,
    'candidate Details starts closed on the new run');
  panelDetails.open = true;

  const resultRetry = $('vlessScanRetryBtn');
  assert(resultRetry, 'the ready result offers its own Retry');
  assert.strictEqual(visibleRetries().length, 1, 'the ready result shows exactly one Retry');
  resultRetry.focus();
  assert.strictEqual(d.activeElement, resultRetry);
  resultRetry.click();
  await until(function() { return pendingResolvers.length >= 1; }, 'the result Retry requested a fresh batch');
  assert.strictEqual(panel.dataset.state, 'loading');
  assert.strictEqual(panelDetails.hidden, true, 'panel Details hides for the fresh run');
  assert.strictEqual(panelDetails.open, false, 'panel Details resets closed after the result Retry');
  assert.strictEqual(d.activeElement, $('vlessSniPanelTitle'),
    'a hidden result Retry trigger moves focus to the panel title');
  assert.strictEqual($('vlessScanResults').children.length, 0, 'the prior recommended rows are cleared');

  pendingResolvers.shift()();
  await until(function() { return panel.dataset.state === 'exhausted'; }, 'the third run exhausted');
  assert.strictEqual(panelDetails.hidden, false);
  assert.strictEqual(panelDetails.open, false, 'the third run panel Details ends closed');
  assert($('vlessSniBatchLog').querySelector('li[data-domain="third-fail.example"]'),
    'the third run failure row is shown');
  assert.strictEqual($('vlessSniBatchLog').querySelector('li[data-domain="retry-fail.example"]'), null,
    'the second run failure row is gone');

  console.log('COMPACT_RESET_RETRY_PASS');
  process.exit(0);
})().catch(function(err) { console.error((err && err.stack) || err); process.exit(1); });
`, "COMPACT_RESET_RETRY_PASS")
}

func TestSNICompactResultPanelBlockedStatesAndNoDeadControls(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  function hiddenByAncestor(el) {
    for (let node = el; node && node.nodeType === 1; node = node.parentElement) {
      if (node.hasAttribute('hidden')) return true;
    }
    return false;
  }
  function visibleRetries() {
    return ['vlessSniRetryBtn', 'vlessScanRetryBtn'].filter(function(id) {
      const el = $(id);
      return !!el && !hiddenByAncestor(el);
    });
  }
  async function runAndWait(opener, panel, wanted) {
    opener.click();
    await until(function() { return panel.dataset.state === wanted; }, 'the run settled as ' + wanted);
  }

  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  const panelDetails = $('vlessSniDetails');
  const errorNode = $('vlessSniError');
  let mode = 'unknown';
  responder = function(entry) {
    if (entry.method === 'GET' && entry.url === '/api/servers/42/reality/sni-workflow') {
      if (mode === 'unknown') {
        return jsonResponse(200, workflowState({ country: '', snapshot: null, refresh_enabled: false }));
      }
      if (mode === 'loadfail') return jsonResponse(500, { error: 'database_error', detail: 'db closed' });
      if (mode === 'disabled') return jsonResponse(200, workflowState({ snapshot: null }));
      return jsonResponse(200, workflowState({}));
    }
    if (entry.method === 'POST' && entry.url === '/api/servers/42/reality/auto-scan') {
      if (mode === 'disabled') {
        return jsonResponse(403, {
          error: 'sni_catalog_disabled',
          detail: 'the owner must set SNI_CATALOG_REFRESH_ENABLED before this source is used'
        });
      }
      if (mode === 'busy') return jsonResponse(200, baseBatch({ blocked: true, blocked_reason: 'scan_busy' }));
      if (mode === 'limit') {
        return jsonResponse(429, {
          error: 'sni_auto_run_limit',
          detail: '5 automatic runs are already retained for this server'
        });
      }
      throw new Error('unexpected auto-scan in mode ' + mode);
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };

  // Unknown country: alert and compact unknown country line only; no dead
  // Details disclosure, no Retry, no snapshot or results.
  mode = 'unknown';
  await runAndWait(opener, panel, 'blocked');
  assert.strictEqual(errorNode.hidden, false);
  assert.strictEqual(errorNode.getAttribute('role'), 'alert');
  assert.strictEqual(errorNode.textContent, tr('sni_auto_country_unknown'));
  assert.strictEqual(panelDetails.contains(errorNode), false, 'the error is never placed inside Details');
  assert.strictEqual(panelDetails.hidden, true, 'an empty panel Details is hidden');
  assert.strictEqual(panelDetails.open, false);
  assert.strictEqual($('vlessSniActions').hidden, true, 'unknown country offers no Retry');
  assert.strictEqual(visibleRetries().length, 0);
  assert.strictEqual($('vlessSniContext').hidden, false);
  assert.strictEqual($('vlessSniCountryUnknown').hidden, false);
  assert.strictEqual($('vlessSniCountryValue').hidden, true);
  assert.strictEqual($('vlessSniSnapshotCompact').hidden, true);
  assert.strictEqual($('vlessSniReferenceNotice').hidden, true);
  assert.strictEqual($('vlessSniScanBlock').hidden, true);
  assert.strictEqual($('vlessScanResults').children.length, 0);
  const catalog = panel.querySelector('a.sni-workflow-catalog-link');
  assert(catalog && hiddenByAncestor(catalog) === false, 'the catalog link stays reachable in the blocked state');
  assert.strictEqual(panelDetails.contains(catalog), false);

  // Disabled refresh gate: the switch is named once in a <code> literal, no
  // Retry, and Details carries only the reference notice when that is its only
  // content (never an empty disclosure).
  resetPanel();
  mode = 'disabled';
  await runAndWait(opener, panel, 'blocked');
  assert.strictEqual(errorNode.hidden, false);
  assert(errorNode.textContent.indexOf(tr('sni_server_refresh_disabled')) === 0);
  assert(errorNode.textContent.indexOf('the owner must set SNI_CATALOG_REFRESH_ENABLED before this source is used') !== -1);
  const codeNodes = errorNode.querySelectorAll('code');
  assert.strictEqual(codeNodes.length, 1, 'the switch identifier is isolated in one code node');
  assert.strictEqual(codeNodes[0].textContent, 'SNI_CATALOG_REFRESH_ENABLED');
  assert.strictEqual(panelDetails.contains(errorNode), false);
  assert.strictEqual($('vlessSniActions').hidden, true);
  assert.strictEqual(visibleRetries().length, 0);
  assert.strictEqual($('vlessSniScanBlock').hidden, true);
  assert.strictEqual($('vlessSniBatchSection').hidden, true);
  assert.strictEqual($('vlessSniSnapshotSection').hidden, true);
  assert.strictEqual($('vlessScanMeta').childNodes.length, 0);
  assert.strictEqual($('vlessSniReferenceNotice').hidden, false);
  assert.strictEqual(panelDetails.hidden, false, 'panel Details is shown only because the reference notice is content');
  assert.strictEqual(panelDetails.open, false);
  assert.strictEqual(panelDetails.contains($('vlessSniReferenceNotice')), true);

  // A load failure before any context arrives leaves no content, so the
  // Details summary is hidden rather than a dead control.
  resetPanel();
  mode = 'loadfail';
  await runAndWait(opener, panel, 'error');
  assert.strictEqual(errorNode.hidden, false);
  assert.strictEqual(errorNode.textContent, tr('sni_server_panel_load_failed') + ': db closed');
  assert.strictEqual(panelDetails.contains(errorNode), false);
  assert.strictEqual(panelDetails.hidden, true, 'no content means no Details summary after a load failure');
  assert.strictEqual($('vlessSniContext').hidden, true);
  assert.strictEqual($('vlessSniActions').hidden, false);
  assert.strictEqual(visibleRetries().length, 1, 'a load failure offers exactly one Retry');
  assert.strictEqual(visibleRetries()[0], 'vlessSniRetryBtn');
  assert.strictEqual($('vlessSniScanBlock').hidden, true);
  assert.strictEqual($('vlessScanResults').children.length, 0);

  // Scan busy: visible alert and one Retry; any loaded context/details stay
  // collapsed and the error stays outside Details.
  resetPanel();
  mode = 'busy';
  await runAndWait(opener, panel, 'blocked');
  assert.strictEqual(errorNode.textContent, tr('sni_auto_scan_busy'));
  assert.strictEqual(panelDetails.contains(errorNode), false);
  assert.strictEqual($('vlessSniActions').hidden, false);
  assert.strictEqual(visibleRetries().length, 1, 'the busy state shows exactly one Retry');
  assert.strictEqual(visibleRetries()[0], 'vlessSniRetryBtn');
  assert.strictEqual($('vlessSniScanBlock').hidden, true);
  assert.strictEqual($('vlessScanResults').children.length, 0);
  assert.strictEqual(panelDetails.open, false);

  // Run limit: typed refusal copy with server detail, one Retry, and no stale
  // results presented as current.
  resetPanel();
  mode = 'limit';
  await runAndWait(opener, panel, 'error');
  assert.strictEqual(errorNode.textContent,
    tr('sni_auto_run_limit') + ': 5 automatic runs are already retained for this server');
  assert.strictEqual(panelDetails.contains(errorNode), false);
  assert.strictEqual($('vlessSniActions').hidden, false);
  assert.strictEqual(visibleRetries().length, 1, 'the run-limit refusal shows exactly one Retry');
  assert.strictEqual($('vlessSniScanBlock').hidden, true);
  assert.strictEqual($('vlessScanResults').children.length, 0);
  assert.strictEqual(panelDetails.open, false);

  console.log('COMPACT_BLOCKED_PASS');
  process.exit(0);
})().catch(function(err) { console.error((err && err.stack) || err); process.exit(1); });
`, "COMPACT_BLOCKED_PASS")
}

func TestSNICompactResultPanelDetailsToggleTranslations(t *testing.T) {
	dictionaries := hostingLocaleDictionaries(t)
	want := map[string]string{
		"en": "Details",
		"ru": "Подробности",
		"fr": "Détails",
		"zh": "详情",
		"fa": "جزئیات",
	}
	for locale, expected := range want {
		if got := dictionaries[locale]["sni_details_toggle"]; got != expected {
			t.Errorf("%s.json sni_details_toggle = %q, want %q", locale, got, expected)
		}
	}
}
