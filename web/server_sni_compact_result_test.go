package web

// Compact Find Best SNIs result panel coverage (#1191): the default ready view
// keeps only the outcome, recommended targets and explicit action visible, the
// automatic run shows the existing loading label without any stale progress or
// batch counter, results are one flat list, and the panel's single Details
// disclosure holds attribution, the stale-snapshot notice and (only when the run
// is exhausted with failures) the failure breakdown.

import "testing"

func TestSNICompactResultPanelDefaultViewAndSingleDetails(t *testing.T) {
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
  responder = function(entry) {
    if (entry.method === 'GET' && entry.url === '/api/servers/42/reality/sni-workflow') {
      return jsonResponse(200, workflowState({ snapshot: baseSnapshot({ stale: true }) }));
    }
    if (entry.method === 'POST' && entry.url === '/api/servers/42/reality/auto-scan') {
      assert.deepStrictEqual(entry.body, { new_run: true }, 'the first batch starts a server-issued run');
      const batch = batchWith(
        ['ok-one.example', 'fail.example', 'ok-two.example'],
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
      batch.report.warning = 'panel warning';
      return new Promise(function(resolve) {
        resolveBatch = function() { resolve(jsonResponse(200, batch)); };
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
  const row = panel.querySelector('.sni-workflow-status-row');
  assert(row, 'the loading panel renders the status row');
  assert.strictEqual(row.parentElement, panel, 'the status row is a direct child of the panel');
  assert.strictEqual(row.children.length, 2, 'the status row holds only the spinner and the status');
  const spinner = row.querySelector(':scope > .loading-spinner');
  assert(spinner, 'the status row holds the decorative spinner');
  assert.strictEqual(row.children[0], spinner, 'the spinner is the row inline-start item');
  assert.strictEqual(row.children[1], $('vlessSniPanelStatus'), 'the status paragraph follows the spinner');
  assert.strictEqual(panel.querySelectorAll('.loading-spinner').length, 1, 'the panel carries exactly one spinner');
  assert.strictEqual(spinner.tagName, 'SPAN');
  assert.strictEqual(spinner.className, 'loading-spinner');
  assert.strictEqual(spinner.getAttribute('aria-hidden'), 'true');
  for (const attr of ['role', 'aria-live', 'aria-label', 'title', 'tabindex']) {
    assert.strictEqual(spinner.getAttribute(attr), null, 'the decorative spinner carries no ' + attr);
  }
  assert.strictEqual(spinner.textContent, '', 'the spinner carries no text');
  assert.strictEqual(spinner.contains($('vlessSniPanelStatus')), false, 'the live region is not inside the spinner');
  assert.strictEqual($('vlessSniPanelStatus').contains(spinner), false, 'the spinner is outside the live region');
  assert.strictEqual(panel.querySelectorAll('[role="status"]').length, 2, 'only the two existing live regions exist');
  assert.strictEqual(panel.textContent.split(tr('policy_panel_loading')).length - 1, 1,
    'the loading label appears exactly once in the panel text');
  assert.strictEqual(panelDetails.open, false, 'panel Details is closed while loading');
  assert.strictEqual($('vlessSniPanelStatus').textContent, tr('policy_panel_loading'),
    'the whole run shows the existing loading label and no progress counter');
  assert.strictEqual($('vlessSniScanBlock').hidden, true, 'results stay hidden while loading');
  assert.strictEqual($('vlessScanStatus').textContent, '', 'no result status is written before settle');
  assert.strictEqual($('vlessScanResults').children.length, 0, 'no candidate is visible while loading');
  assert.strictEqual($('vlessSniFailureSummary').hidden, true, 'no failure breakdown is built during the run');
  assert.strictEqual($('vlessSniFailureSummary').textContent, '', 'no failure summary lands during the run');
  assert.strictEqual($('vlessSniBatchLog'), null, 'no per-batch log element exists');
  assert.strictEqual($('vlessSniBatchSection'), null, 'no per-batch section exists');
  const loadingText = panel.textContent;
  for (const stale of ['Searching', 'CrUX candidates', 'batch 1 of 10', 'checked 0 of 0', 'Batch 1']) {
    assert.strictEqual(loadingText.indexOf(stale), -1,
      'the loading state must not show the removed progress text ' + JSON.stringify(stale));
  }
  assert.strictEqual($('vlessSniContext').hidden, false, 'the compact context line appears once returned');
  assert.strictEqual($('vlessSniCountryValue').textContent, 'ru');
  assert.strictEqual($('vlessSniSnapshotCompact').hidden, false, 'the compact freshness line appears once returned');
  assert.strictEqual($('vlessSniSnapshotMonth').textContent, '202611');
  assert.strictEqual($('vlessSniSnapshotFreshness').dataset.freshness, 'stale');
  assert.strictEqual(visibleRetries().length, 0, 'no Retry is offered while loading');

  resolveBatch();
  await until(function() { return panel.dataset.state === 'ready'; }, 'the run found two recommendations');

  assert.strictEqual(panel.getAttribute('aria-busy'), 'false');
  const found = tr('sni_auto_found', { count: 2, checked: 3 });
  assert.strictEqual($('vlessSniPanelStatus').textContent, found, 'one outcome line states the outcome and explicit choice');
  assert.strictEqual(panel.querySelector('.sni-workflow-status-row > .loading-spinner'), spinner,
    'the settled panel keeps the same single spinner node');
  assert.strictEqual(panel.querySelectorAll('.loading-spinner').length, 1, 'settle does not add another spinner');
  assert.strictEqual(spinner.getAttribute('aria-hidden'), 'true');
  assert.strictEqual($('vlessScanStatus').textContent, '', 'the complete result does not repeat the counts sentence');
  const panelText = panel.textContent;
  assert.strictEqual((panelText.match(/nothing is applied automatically/g) || []).length, 1,
    'the compact result carries exactly one no-auto-apply statement');
  assert.strictEqual((panelText.match(/2 compatible, 0 rejected, 0 inconclusive/g) || []).length, 0,
    'the complete counts sentence is never rendered');
  assert.strictEqual($('vlessSniContext').hidden, false);
  assert.strictEqual($('vlessSniCountryValue').textContent, 'ru');
  assert.strictEqual($('vlessSniSnapshotMonth').textContent, '202611');
  assert.strictEqual($('vlessSniSnapshotFreshness').textContent, tr('sni_catalog_freshness_stale'));
  assert.strictEqual($('vlessSniRecommendedHeading').textContent, tr('sni_auto_recommended_heading'));

  // One flat list: rows are plain list items whose only child is the head line.
  const rows = $('vlessScanResults').querySelectorAll('li.sni-scan-item');
  assert.strictEqual(rows.length, 2, 'both recommended targets are listed in server order');
  assert.strictEqual(rows[0].dataset.domain, 'ok-one.example');
  assert.strictEqual(rows[1].dataset.domain, 'ok-two.example');
  assert.strictEqual(rows[0].dataset.recommended, 'true');
  assert.strictEqual(rows[0].dataset.selected, 'false');
  assert.strictEqual(panel.querySelectorAll('table').length, 0, 'no table exists in the results');
  assert.strictEqual(panel.querySelectorAll('details').length, 1, 'the panel Details is the only disclosure');
  assert.strictEqual(panel.querySelectorAll('ul ul').length, 0, 'no nested list exists in the results');
  for (const row of Array.from(rows)) {
    assert.strictEqual(row.children.length, 1, 'a flat row holds one head line and nothing else');
    const head = row.querySelector('.sni-scan-item-head');
    assert(head, 'each compact row has a head');
    assert.strictEqual(head.querySelector('strong').textContent, row.dataset.domain);
    assert.strictEqual(head.querySelector('.badge').textContent, tr('sni_scan_status_compatible'));
    assert.strictEqual(head.querySelector('.sni-scan-recommended'), null, 'no redundant recommended badge is rendered');
    assert.strictEqual(head.querySelector('button[data-sni-select]').textContent, tr('sni_scan_use_button'));
    assert.strictEqual(row.querySelector('details'), null, 'no per-candidate Details exists');
    assert.strictEqual(row.querySelector('.sni-candidate-details'), null);
    assert.strictEqual(row.querySelector('.sni-scan-item-meta'), null, 'no evidence line is in the compact row');
    assert.strictEqual(row.querySelector('.sni-scan-address'), null, 'no per-address line is rendered');
    assert.strictEqual(row.querySelector('.sni-scan-item-reason'), null, 'no candidate reason is rendered');
    for (const evidence of ['Duration', 'Probe attempts', 'TLS 1.3', 'Certificate chain', 'Post-quantum', 'country match', '11.0.0.1']) {
      assert.strictEqual(row.textContent.indexOf(evidence), -1,
        'the row must not render the removed evidence ' + JSON.stringify(evidence));
    }
  }

  // One panel Details: attribution + stale notice only in the ready state.
  const detailPanes = panel.querySelectorAll('details');
  assert.strictEqual(detailPanes[0], panelDetails);
  assert.strictEqual(panelDetails.hidden, false, 'panel Details is shown on settle because the snapshot is known');
  assert.strictEqual(panelDetails.open, false, 'panel Details starts closed');
  const panelSummary = panelDetails.querySelector('summary');
  assert.strictEqual(panelSummary.id, 'vlessSniDetailsSummary');
  assert.strictEqual(panelSummary.textContent, tr('sni_details_toggle'));
  assert.strictEqual(panelSummary.getAttribute('aria-describedby'), 'vlessSniPanelTitle');
  assert.strictEqual($('vlessSniFailureSummary').hidden, true, 'ready state carries no failure breakdown');
  assert.strictEqual($('vlessSniFailureSummary').textContent, '');
  assert.strictEqual($('vlessSniFailureSummary').getAttribute('role'), null, 'the failure breakdown is not a live region');
  assert.strictEqual($('vlessSniFailureSummary').getAttribute('aria-live'), null);
  assert.strictEqual($('vlessSniAttributionLine').hidden, false, 'attribution is shown whenever the snapshot is known');
  assert.strictEqual($('vlessSniAttribution').textContent, 'Chrome UX Report');
  assert.strictEqual($('vlessSniAttribution').getAttribute('dir'), 'auto');
  assert.strictEqual($('vlessSniStaleNotice').hidden, false, 'a stale snapshot says so inside Details');
  assert.strictEqual($('vlessSniAttributionLine').parentNode, $('vlessSniDetailsBody'));
  assert.strictEqual($('vlessSniStaleNotice').parentNode, $('vlessSniDetailsBody'));
  assert.strictEqual($('vlessSniFailureSummary').parentNode, $('vlessSniDetailsBody'));
  const detailLines = Array.from($('vlessSniDetailsBody').children);
  assert.strictEqual(detailLines.length, 3, 'the Details body holds only its three plain lines');
  for (const line of detailLines) {
    assert.strictEqual(line.tagName, 'P', 'every Details body line is a plain paragraph');
  }
  assert.strictEqual(panelDetails.querySelectorAll('section, h4, ul, table').length, 0,
    'Details carries no nested section, heading, list or table');
  for (const removed of ['vlessSniBatchSection', 'vlessSniBatchLog', 'vlessSniSnapshotSection',
                         'vlessSniSnapshotSource', 'vlessSniSnapshotImported', 'vlessSniReferenceNotice',
                         'vlessScanMeta']) {
    assert.strictEqual($(removed), null, 'the removed element #' + removed + ' must not exist');
  }
  for (const removedText of [tr('sni_catalog_col_provenance'), tr('sni_catalog_imported_fmt', { value: 'x' }),
                             'Measured natively', 'Validated profile', 'Address: 127.0.0.1',
                             'Country and ASN are descriptive metadata', 'panel warning',
                             'tcp dial failed', '202611.csv.gz', 'example.invalid']) {
    assert.strictEqual(panelText.indexOf(removedText), -1,
      'the panel must not render the removed metadata ' + JSON.stringify(removedText));
  }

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

  const rowOne = rows[0];
  const rowOneButton = rowOne.querySelector('button[data-sni-select]');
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
  assert.strictEqual(panelDetails.open, true, 'manual editing keeps panel Details open');
  assert.strictEqual($('vlessScanStatus').textContent, '', 'manual editing clears the selection announcement');
  assert.strictEqual(fetchCalls.length, callsBeforeSelection, 'manual editing never dispatches a request');

  console.log('COMPACT_READY_DETAILS_PASS');
  process.exit(0);
})().catch(function(err) { console.error((err && err.stack) || err); process.exit(1); });
`, "COMPACT_READY_DETAILS_PASS")
}

func TestSNICompactResultPanelLoadingStatusAndExhaustedDetails(t *testing.T) {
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

  const firstBatch = batchWith(
    ['first-fail.example'],
    [failedResult('first-fail.example', 'dns_failed', { reason: 'DNS lookup failed' })],
    [{ hostname: 'first-fail.example', reason: 'dns', detail: 'DNS lookup failed' }],
    [],
    { attempted: ['first-fail.example'], exhausted: false, remaining: 1, snapshot: baseSnapshot({ stale: false }) }
  );
  const exhaustedSecond = batchWith(
    ['second-fail.example'],
    [failedResult('second-fail.example', 'dns_failed', { reason: 'multi-region CDN' })],
    [{ hostname: 'second-fail.example', reason: 'cdn', detail: 'multi-region CDN' }],
    [],
    { attempted: ['first-fail.example', 'second-fail.example'], exhausted: true, remaining: 0, snapshot: baseSnapshot({ stale: false }) }
  );
  const readyThird = batchWith(
    ['retry-fail.example', 'recovered.example'],
    [
      failedResult('retry-fail.example', 'tls_failed', { compatibility: 'transport_failure' }),
      okResult('recovered.example')
    ],
    [{ hostname: 'retry-fail.example', reason: 'unreachable', detail: 'tcp dial failed' }],
    ['recovered.example'],
    { attempted: ['recovered.example', 'retry-fail.example'], remaining: 0, snapshot: baseSnapshot({ stale: false }) }
  );
  const payloads = [firstBatch, exhaustedSecond, readyThird];
  let postCount = 0;
  const pendingResolvers = [];
  responder = function(entry) {
    if (entry.method === 'GET' && entry.url === '/api/servers/42/reality/sni-workflow') {
      return jsonResponse(200, workflowState({ snapshot: baseSnapshot({ stale: false }) }));
    }
    if (entry.method === 'POST' && entry.url === '/api/servers/42/reality/auto-scan') {
      postCount += 1;
      const index = postCount - 1;
      if (index > 0 && index !== 2) {
        assert.deepStrictEqual(entry.body, { run_id: 'run-1' }, 'a continuation names the server-issued run');
      } else {
        assert.deepStrictEqual(entry.body, { new_run: true }, 'a fresh run starts without naming a previous run');
      }
      return new Promise(function(resolve) {
        pendingResolvers.push(function() { resolve(jsonResponse(200, payloads[index])); });
      });
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };

  opener.click();
  await until(function() { return pendingResolvers.length >= 1; }, 'the first batch was requested');
  // Mid-run after the first checked batch: the status line stays the existing
  // loading label — no progress counter, no batch count, no failure DOM — and
  // Details stays hidden until settle.
  pendingResolvers.shift()();
  await until(function() { return pendingResolvers.length >= 1; }, 'the second batch was requested');
  assert.strictEqual(panel.dataset.state, 'loading');
  assert.strictEqual(panel.getAttribute('aria-busy'), 'true');
  const row = panel.querySelector('.sni-workflow-status-row');
  assert(row, 'the running panel keeps the status row');
  assert.strictEqual(row.children.length, 2);
  const spinner = row.querySelector(':scope > .loading-spinner');
  assert(spinner, 'the running panel keeps its decorative spinner');
  assert.strictEqual(row.children[0], spinner);
  assert.strictEqual(row.children[1], $('vlessSniPanelStatus'));
  assert.strictEqual(panel.querySelectorAll('.loading-spinner').length, 1);
  assert.strictEqual(spinner.getAttribute('aria-hidden'), 'true');
  assert.strictEqual(spinner.textContent, '');
  for (const attr of ['role', 'aria-live', 'aria-label', 'title', 'tabindex']) {
    assert.strictEqual(spinner.getAttribute(attr), null, 'the decorative spinner carries no ' + attr);
  }
  assert.strictEqual($('vlessSniPanelStatus').textContent, tr('policy_panel_loading'),
    'the loading label stays the single status line across batches');
  assert.strictEqual(panelDetails.hidden, true, 'Details stays hidden while the run continues');
  assert.strictEqual($('vlessSniFailureSummary').hidden, true, 'no failure breakdown is built mid-run');
  assert.strictEqual($('vlessSniFailureSummary').textContent, '');
  assert.strictEqual($('vlessSniBatchLog'), null, 'no per-batch log element exists');
  const midRunText = panel.textContent;
  for (const stale of ['Searching', 'CrUX candidates', 'batch 2 of 10', 'checked 1 of']) {
    assert.strictEqual(midRunText.indexOf(stale), -1,
      'mid-run state must not show the removed progress text ' + JSON.stringify(stale));
  }

  pendingResolvers.shift()();
  await until(function() { return panel.dataset.state === 'exhausted'; }, 'the run exhausted its candidates');
  assert.strictEqual(panel.getAttribute('aria-busy'), 'false');
  assert.strictEqual(panel.querySelectorAll('.loading-spinner').length, 1, 'exhaustion keeps the single spinner node');
  assert.strictEqual(panel.querySelector('.sni-workflow-status-row > .loading-spinner'), spinner);
  assert.strictEqual(panel.querySelectorAll('[role="status"]').length, 2, 'exhaustion adds no live region');
  assert.strictEqual(spinner.textContent, '', 'the hidden spinner carries no text');
  assert.strictEqual($('vlessSniPanelStatus').textContent,
    tr('sni_auto_exhausted', { checked: 2, batches: 2 }));
  assert.strictEqual(panelDetails.hidden, false, 'exhaustion exposes panel Details');
  assert.strictEqual(panelDetails.open, false, 'panel Details is collapsed on settle');
  assert.strictEqual($('vlessSniScanBlock').hidden, true, 'exhaustion shows no recommended block');
  assert.strictEqual($('vlessScanResults').querySelectorAll('li.sni-scan-item').length, 0);
  assert.strictEqual(visibleRetries().length, 1, 'exhaustion offers exactly one visible Retry');
  assert.strictEqual(visibleRetries()[0], 'vlessSniRetryBtn');
  const failure = $('vlessSniFailureSummary');
  assert.strictEqual(failure.hidden, false, 'exhaustion with failures shows the breakdown inside Details');
  assert.strictEqual(failure.textContent, tr('sni_auto_checked_counts', {
    checked: 2,
    reasons: tr('sni_auto_reason_dns') + ': 1 · ' + tr('sni_auto_reason_cdn') + ': 1'
  }));
  assert.strictEqual(panelDetails.contains(failure), true, 'the failure breakdown lives inside panel Details');
  assert.strictEqual(failure.getAttribute('role'), null, 'the breakdown is not a second live region');
  assert.strictEqual($('vlessSniAttribution').textContent, 'Chrome UX Report');
  assert.strictEqual($('vlessSniStaleNotice').hidden, true, 'a current snapshot shows no stale notice');
  const detailText = panelDetails.textContent;
  assert.strictEqual(detailText.indexOf('DNS resolution failed'), -1, 'raw per-candidate failure details are gone');
  assert.strictEqual(detailText.indexOf('multi-region CDN'), -1, 'raw per-candidate failure details are gone');
  assert.strictEqual(panelDetails.querySelectorAll('li').length, 0, 'no per-candidate failure row exists');
  assert.strictEqual(panel.querySelectorAll('ul ul').length, 0);
  const detailLines = Array.from($('vlessSniDetailsBody').children);
  assert.strictEqual(detailLines.length, 3);
  assert.strictEqual(detailLines[1], $('vlessSniAttributionLine'));
  assert.strictEqual(detailLines[0], failure, 'the breakdown is the first Details line');

  panelDetails.open = true;
  const panelRetry = $('vlessSniRetryBtn');
  panelRetry.focus();
  assert.strictEqual(d.activeElement, panelRetry);
  panelRetry.click();
  await until(function() { return pendingResolvers.length >= 1; }, 'the retry requested a fresh batch');
  assert.strictEqual(panel.dataset.state, 'loading');
  assert.strictEqual(panel.getAttribute('aria-busy'), 'true', 'Retry returns to busy');
  assert.strictEqual($('vlessSniPanelStatus').textContent, tr('policy_panel_loading'),
    'the new run returns to the existing loading label');
  assert.strictEqual(panel.querySelectorAll('.sni-workflow-status-row').length, 1);
  assert.strictEqual(panel.querySelector('.sni-workflow-status-row > .loading-spinner'), spinner,
    'Retry reuses the same single spinner node');
  assert.strictEqual(panelDetails.hidden, true, 'panel Details hides while the new run loads');
  assert.strictEqual(panelDetails.open, false, 'panel Details resets closed for the new run');
  assert.strictEqual(d.activeElement, $('vlessSniPanelTitle'),
    'a Retry trigger hidden by the reset moves focus to the panel title');
  assert.strictEqual(visibleRetries().length, 0, 'no Retry is visible while loading');
  assert.strictEqual(failure.textContent, '', 'the previous run failure breakdown is cleared');
  assert.strictEqual(failure.hidden, true);
  assert.strictEqual($('vlessScanResults').children.length, 0);

  pendingResolvers.shift()();
  await until(function() { return panel.dataset.state === 'ready'; }, 'the retry found a recommendation');
  assert.strictEqual(panel.getAttribute('aria-busy'), 'false');
  assert.strictEqual(panel.querySelectorAll('.loading-spinner').length, 1,
    'the ready result keeps exactly one spinner node');
  assert.strictEqual(panelDetails.hidden, false, 'the fresh snapshot keeps panel Details available');
  assert.strictEqual(panelDetails.open, false, 'panel Details ends closed on the new run');
  assert.strictEqual(failure.hidden, true, 'a ready run carries no failure breakdown');
  assert.strictEqual(failure.textContent, '');
  assert.strictEqual($('vlessSniAttribution').textContent, 'Chrome UX Report');
  assert.strictEqual($('vlessSniStaleNotice').hidden, true);
  const freshRows = $('vlessScanResults').querySelectorAll('li.sni-scan-item');
  assert.strictEqual(freshRows.length, 1);
  assert.strictEqual(freshRows[0].dataset.domain, 'recovered.example');
  assert.strictEqual(freshRows[0].querySelectorAll('details').length, 0, 'no candidate Details is rebuilt');

  console.log('COMPACT_EXHAUSTED_PASS');
  process.exit(0);
})().catch(function(err) { console.error((err && err.stack) || err); process.exit(1); });
`, "COMPACT_EXHAUSTED_PASS")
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
  function assertSettledSpinner(panel, state) {
    assert.strictEqual(panel.getAttribute('aria-busy'), 'false', state + ': a settled panel is not busy');
    assert.strictEqual(panel.querySelectorAll('.loading-spinner').length, 1,
      state + ': the single decorative spinner stays in the markup');
    assert.strictEqual(panel.querySelector('.sni-workflow-status-row > .loading-spinner').textContent, '',
      state + ': the hidden spinner carries no text');
    assert.strictEqual(panel.querySelectorAll('.sni-workflow-status-row').length, 1,
      state + ': an empty settled status keeps the single status row mounted');
    assert.strictEqual($('vlessSniPanelStatus').textContent, '',
      state + ': a blocked or error settle leaves the status paragraph empty so the row collapses');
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
  assertSettledSpinner(panel, 'unknown country');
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
  assert.strictEqual($('vlessSniScanBlock').hidden, true);
  assert.strictEqual($('vlessScanResults').children.length, 0);
  assert.strictEqual($('vlessSniAttributionLine').hidden, true);
  const catalog = panel.querySelector('a.sni-workflow-catalog-link');
  assert(catalog && hiddenByAncestor(catalog) === false, 'the catalog link stays reachable in the blocked state');
  assert.strictEqual(panelDetails.contains(catalog), false);

  // Disabled refresh gate without a snapshot: the switch is named once in a
  // <code> literal, no Retry, and Details stays hidden because it has no content.
  resetPanel();
  mode = 'disabled';
  await runAndWait(opener, panel, 'blocked');
  assertSettledSpinner(panel, 'disabled refresh gate');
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
  assert.strictEqual($('vlessSniFailureSummary').hidden, true);
  assert.strictEqual($('vlessSniAttribution').textContent, '');
  assert.strictEqual(panelDetails.hidden, true, 'with no snapshot the panel Details is hidden rather than dead');
  assert.strictEqual(panelDetails.open, false);

  // A load failure before any context arrives leaves no content, so the
  // Details summary is hidden rather than a dead control.
  resetPanel();
  mode = 'loadfail';
  await runAndWait(opener, panel, 'error');
  assertSettledSpinner(panel, 'load failure');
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

  // Scan busy on a known snapshot: visible alert, one Retry, and Details holds
  // the snapshot attribution only (collapsed, never an error message).
  resetPanel();
  mode = 'busy';
  await runAndWait(opener, panel, 'blocked');
  assertSettledSpinner(panel, 'scan busy');
  assert.strictEqual(errorNode.textContent, tr('sni_auto_scan_busy'));
  assert.strictEqual(panelDetails.contains(errorNode), false);
  assert.strictEqual($('vlessSniActions').hidden, false);
  assert.strictEqual(visibleRetries().length, 1, 'the busy state shows exactly one Retry');
  assert.strictEqual(visibleRetries()[0], 'vlessSniRetryBtn');
  assert.strictEqual($('vlessSniScanBlock').hidden, true);
  assert.strictEqual($('vlessScanResults').children.length, 0);
  assert.strictEqual(panelDetails.hidden, false, 'a known snapshot keeps the attribution inside closed Details');
  assert.strictEqual(panelDetails.open, false);
  assert.strictEqual($('vlessSniAttribution').textContent, 'Chrome UX Report');
  assert.strictEqual($('vlessSniStaleNotice').hidden, true);
  assert.strictEqual($('vlessSniFailureSummary').hidden, true, 'a blocked run carries no failure breakdown');
  assert.strictEqual($('vlessSniStaleNotice').parentNode, $('vlessSniDetailsBody'));

  // Run limit: typed refusal copy with server detail, one Retry, and no stale
  // results presented as current.
  resetPanel();
  mode = 'limit';
  await runAndWait(opener, panel, 'error');
  assertSettledSpinner(panel, 'run limit');
  assert.strictEqual(errorNode.textContent,
    tr('sni_auto_run_limit') + ': 5 automatic runs are already retained for this server');
  assert.strictEqual(panelDetails.contains(errorNode), false);
  assert.strictEqual($('vlessSniActions').hidden, false);
  assert.strictEqual(visibleRetries().length, 1, 'the run-limit refusal shows exactly one Retry');
  assert.strictEqual($('vlessSniScanBlock').hidden, true);
  assert.strictEqual($('vlessScanResults').children.length, 0);
  assert.strictEqual(panelDetails.open, false);
  assert.strictEqual($('vlessSniFailureSummary').hidden, true);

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
