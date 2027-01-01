package web

// Regression coverage for the compact result panel: the automatic workflow
// must not present its positive outcome line for a derived non-selectable
// report, technical evidence keeps an explicit LTR base in RTL locales while
// localized prose stays in the page direction, and the page-local shell and
// catalog contrast rules stay scoped to this server page.

import (
	"strings"
	"testing"
)

func TestSNICompactResultPanelNonSelectableDerivedStateSuppressesFoundLine(t *testing.T) {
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

  const stale = batchWith(
    ['stale-candidate.example', 'fail-stale.example'],
    [
      okResult('stale-candidate.example'),
      failedResult('fail-stale.example', 'tls_failed', { compatibility: 'transport_failure', reason: 'tcp dial failed' })
    ],
    [{ hostname: 'fail-stale.example', reason: 'unreachable', detail: 'tcp dial failed' }],
    ['stale-candidate.example'],
    { exhausted: true }
  );
  stale.report.scanned_at = '2026-12-01T00:00:00Z';
  const unavailable = batchWith(
    ['panel-scope.example'],
    [okResult('panel-scope.example')],
    [],
    ['panel-scope.example'],
    { exhausted: true }
  );
  unavailable.report.scope = 'panel_side_proximity';
  const fresh = batchWith(
    ['fresh.example'],
    [okResult('fresh.example')],
    [],
    ['fresh.example'],
    { exhausted: true }
  );

  let mode = 'stale';
  responder = function(entry) {
    if (entry.method === 'GET' && entry.url === '/api/servers/42/reality/sni-workflow') {
      return jsonResponse(200, workflowState({}));
    }
    if (entry.method === 'POST' && entry.url === '/api/servers/42/reality/auto-scan') {
      return jsonResponse(200, mode === 'stale' ? stale : (mode === 'unavailable' ? unavailable : fresh));
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };

  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  const panelDetails = $('vlessSniDetails');

  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'the stale answer settled as ready');

  assert.strictEqual(panel.dataset.state, 'ready');
  assert.strictEqual($('vlessSniPanelStatus').textContent, '',
    'a non-selectable derived report must not show the positive found line');
  assert.strictEqual($('vlessScanRegion').dataset.state, 'stale',
    'the renderer derives the stale dialog state from the composed report');
  assert.strictEqual($('vlessScanStatus').textContent, tr('sni_scan_state_stale'),
    'the derived state message is the single visible status');
  assert.strictEqual($('vlessSniPanel').textContent.indexOf(tr('sni_auto_found', { count: 1, checked: 2 })), -1,
    'stale evidence never repeats the choose-a-target outcome copy');
  const rows = $('vlessScanResults').querySelectorAll('li.sni-scan-item');
  assert.strictEqual(rows.length, 1, 'the retained stale candidate stays visible as evidence');
  assert.strictEqual(rows[0].dataset.domain, 'stale-candidate.example');
  assert.strictEqual(rows[0].dataset.resultClass, 'compatible');
  assert.strictEqual(rows[0].querySelector('.sni-scan-item-head .badge').textContent, tr('sni_scan_status_compatible'));
  assert.strictEqual(rows[0].querySelector('button[data-sni-select]'), null,
    'a stale candidate offers no Use this target action');
  assert.deepStrictEqual(visibleRetries(), ['vlessScanRetryBtn'],
    'the stale result keeps its single result Retry');
  assert.strictEqual(panelDetails.hidden, false, 'retained diagnostics keep the panel Details available');
  assert.strictEqual(panelDetails.open, false, 'panel Details remains closed by default');
  assert.strictEqual(hiddenByAncestor(panel.querySelector('a.sni-workflow-catalog-link')), false);

  resetPanel();
  mode = 'unavailable';
  await until(function() { return panel.dataset.state === 'closed'; }, 'the modal reset closes the panel');
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'the unavailable-origin answer settled as ready');
  assert.strictEqual($('vlessSniPanelStatus').textContent, '',
    'a non-selectable origin report must not show the positive found line');
  assert.strictEqual($('vlessScanRegion').dataset.state, 'unavailable',
    'the panel-side origin derives the unavailable dialog state');
  assert.strictEqual($('vlessScanStatus').textContent, tr('sni_scan_state_unavailable'),
    'the unavailable state message is the single visible status');
  const unavailableRows = $('vlessScanResults').querySelectorAll('li.sni-scan-item');
  assert.strictEqual(unavailableRows.length, 1);
  assert.strictEqual(unavailableRows[0].querySelectorAll('button[data-sni-select]').length, 0,
    'a panel-side origin report offers no Use this target action');

  resetPanel();
  mode = 'fresh';
  await until(function() { return panel.dataset.state === 'closed'; }, 'the second modal reset closes the panel');
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'the fresh answer settled as ready');

  assert.strictEqual($('vlessSniPanelStatus').textContent,
    tr('sni_auto_found', { count: 1, checked: 1 }),
    'a selectable complete report keeps the positive outcome line');
  assert.strictEqual($('vlessSniPanelStatus').textContent.indexOf('Recommended targets found') !== -1, true);
  assert.strictEqual($('vlessScanStatus').textContent, '', 'the complete result keeps its hidden scan status');
  assert.strictEqual($('vlessScanRegion').dataset.state, 'complete');
  const freshRows = $('vlessScanResults').querySelectorAll('li.sni-scan-item');
  assert.strictEqual(freshRows.length, 1);
  assert.strictEqual(freshRows[0].querySelectorAll('button[data-sni-select]').length, 1,
    'the fresh compatible candidate keeps its explicit Use this target action');

  console.log('COMPACT_NONSELECTABLE_PASS');
  process.exit(0);
})().catch(function(err) { console.error((err && err.stack) || err); process.exit(1); });
`, "COMPACT_NONSELECTABLE_PASS")
}

func TestSNICompactResultPanelRtlProseStaysRtlAndValuesIsolate(t *testing.T) {
	runSNIWorkflowScriptForLocale(t, "fa", `
(async () => {
  const rowsReport = batchWith(
    ['ok-one.example', 'long-target.example'],
    [
      okResult('ok-one.example', {
        reason: 'country match (ru)',
        addresses: [{ address: '11.0.0.1', family: 'ipv4', status: 'ok', connect_ms: 5, tls_ms: 7 }]
      }),
      okResult('long-target.example', { pq_capable: false, cert_chain_bytes: 2345 })
    ],
    [],
    ['ok-one.example', 'long-target.example'],
    { exhausted: false, snapshot: baseSnapshot({ stale: true }) }
  );
  rowsReport.report.warning = 'panel warning';
  const exhaustedReport = batchWith(
    ['fail-one.example'],
    [failedResult('fail-one.example', 'dns_failed', { reason: 'DNS lookup failed' })],
    [{ hostname: 'fail-one.example', reason: 'dns', detail: 'DNS lookup failed' }],
    [],
    { attempted: ['fail-one.example'], exhausted: true, snapshot: baseSnapshot({ stale: true }) }
  );
  const bodies = [rowsReport, exhaustedReport];

  responder = function(entry) {
    if (entry.method === 'GET' && entry.url === '/api/servers/42/reality/sni-workflow') {
      return jsonResponse(200, workflowState({ snapshot: baseSnapshot({ stale: true }) }));
    }
    if (entry.method === 'POST' && entry.url === '/api/servers/42/reality/auto-scan') {
      return jsonResponse(200, bodies.shift());
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };

  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'the RTL run settled as ready');

  assert.strictEqual(d.documentElement.getAttribute('dir'), 'rtl');
  assert.strictEqual(d.documentElement.getAttribute('lang'), 'fa');

  const rows = Array.from(panel.querySelectorAll('#vlessScanResults li.sni-scan-item'));
  assert.strictEqual(rows.length, 2, 'both candidates are mounted');
  assert.strictEqual(rows[0].querySelector('strong').textContent, 'ok-one.example');
  assert.strictEqual(rows[0].querySelector('strong').getAttribute('dir'), null,
    'the hostname keeps the document direction; the stylesheet isolates it');
  assert.strictEqual(rows[0].querySelector('.badge').textContent, tr('sni_scan_status_compatible'));
  assert(rows[0].querySelector('button[data-sni-select]'), 'the compatible row offers its explicit action');
  assert.strictEqual(rows[0].querySelectorAll('.sni-scan-item-meta').length, 0,
    'no technical evidence line is mounted in RTL either');

  // Localized prose stays in the RTL document direction.
  const panelStatus = $('vlessSniPanelStatus');
  assert.strictEqual(panelStatus.getAttribute('dir'), null, 'localized prose does not get an LTR override');
  assert.strictEqual(panelStatus.textContent, tr('sni_auto_found', { count: 2, checked: 2 }));
  assert.strictEqual($('vlessSniPanelTitle').getAttribute('dir'), null);
  assert.strictEqual($('vlessSniDetailsSummary').getAttribute('dir'), null);
  assert.strictEqual(panel.querySelectorAll('.sni-candidate-details-summary').length, 0,
    'no candidate Details summary exists in RTL either');

  // Isolated technical values keep their own direction.
  assert.strictEqual($('vlessSniCountryValue').getAttribute('dir'), 'ltr');
  assert.strictEqual($('vlessSniCountryValue').textContent, 'ru');
  assert.strictEqual($('vlessSniSnapshotMonth').getAttribute('dir'), 'ltr');
  assert.strictEqual($('vlessSniSnapshotMonth').textContent, '202611');
  assert.strictEqual($('vlessSniAttribution').getAttribute('dir'), 'auto',
    'the attribution keeps auto direction for mixed-language source names');
  assert.strictEqual($('vlessSniAttribution').textContent, 'Chrome UX Report');
  const stale = $('vlessSniStaleNotice');
  assert.strictEqual(stale.hidden, false, 'the stale notice is shown inside Details');
  assert.strictEqual(stale.getAttribute('dir'), null, 'the localized stale notice stays in the RTL direction');
  assert.strictEqual(stale.textContent, tr('sni_catalog_stale_notice'));
  assert.strictEqual(stale.querySelectorAll('span[dir]').length, 0, 'localized prose carries no direction override');

  // The exhausted breakdown is localized prose in the document direction with
  // its counts written into the sentence, not direction-overridden fragments.
  resetPanel();
  await until(function() { return panel.dataset.state === 'closed'; }, 'the modal reset closes the panel');
  opener.click();
  await until(function() { return panel.dataset.state === 'exhausted'; }, 'the RTL exhausted run settled');
  const failure = $('vlessSniFailureSummary');
  assert.strictEqual(failure.hidden, false);
  assert.strictEqual(failure.getAttribute('dir'), null, 'the localized breakdown keeps the RTL direction');
  assert.strictEqual(failure.textContent,
    tr('sni_auto_checked_counts', { checked: 1, reasons: tr('sni_auto_reason_dns') + ': 1' }));
  assert.strictEqual(failure.querySelectorAll('span[dir]').length, 0,
    'the counts stay inside the localized sentence without direction overrides');
  assert.strictEqual($('vlessSniDetails').contains(failure), true);
  assert.strictEqual($('vlessSniStaleNotice').hidden, false);

  console.log('RTL_EVIDENCE_PASS');
  process.exit(0);
})().catch(function(err) { console.error((err && err.stack) || err); process.exit(1); });
`, "RTL_EVIDENCE_PASS")
}

func TestSNICompactResultPanelAgedOutUseClearsPositiveOutcome(t *testing.T) {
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

  const panel = $('vlessSniPanel');
  const input = $('installVlessSni');
  const domain = 'aged-candidate.example';
  const t0 = Date.now();
  w.Date.now = function() { return t0; };
  let runs = 0;
  responder = function(entry) {
    if (entry.method === 'GET' && entry.url === '/api/servers/42/reality/sni-workflow') {
      return jsonResponse(200, workflowState({}));
    }
    if (entry.method === 'POST' && entry.url === '/api/servers/42/reality/auto-scan') {
      runs += 1;
      assert.deepStrictEqual(entry.body, { new_run: true });
      const fresh = batchWith([domain], [okResult(domain)], [], [domain], { exhausted: true });
      fresh.run_id = 'run-' + runs;
      fresh.report.scanned_at = new Date(w.Date.now()).toISOString();
      return jsonResponse(200, fresh);
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };

  $('vlessScanBtn').click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'the fresh automatic report settled as ready');
  const found = tr('sni_auto_found', { count: 1, checked: 1 });
  assert.strictEqual($('vlessSniPanelStatus').textContent, found, 'a fresh selectable report shows the positive outcome');
  assert.strictEqual($('vlessScanRegion').dataset.state, 'complete');
  assert.strictEqual($('vlessScanStatus').textContent, '');
  const use = panel.querySelector('button[data-sni-select]');
  assert(use && use.textContent === tr('sni_scan_use_button'), 'the fresh report offers the explicit Use control');
  assert.strictEqual(fetchCalls.length, 2, 'the initial run issues exactly one GET and one batch POST');
  const preservedInput = input.value;
  const preservedRows = $('vlessScanResults').querySelectorAll('li.sni-scan-item').length;
  assert.strictEqual(preservedRows, 1);
  assert.strictEqual(w.vlessSniTargetConfirmed(), false);

  // Age the displayed report past the ten-minute freshness window, then click
  // the still-mounted Use control. The click must reclassify as stale and the
  // automatic positive outcome line must retire with the removed control.
  w.Date.now = function() { return t0 + 10 * 60 * 1000 + 1; };
  use.focus();
  assert.strictEqual(d.activeElement, use);
  use.click();

  assert.strictEqual($('vlessScanRegion').dataset.state, 'stale');
  assert.strictEqual($('vlessSniPanelStatus').textContent, '',
    'the aged-out automatic outcome must stop inviting a target choice');
  assert.strictEqual($('vlessScanStatus').textContent, tr('sni_scan_state_stale'),
    'the exact stale warning is the single visible status');
  const panelText = panel.textContent;
  assert.strictEqual(panelText.indexOf(found), -1, 'the positive found outcome line is gone');
  assert.strictEqual(panelText.indexOf('Choose a target explicitly'), -1,
    'no status tells the operator to choose a target that is no longer offered');
  assert.strictEqual(panelText.split(tr('sni_scan_state_stale')).length - 1, 1,
    'exactly one stale warning is rendered');
  assert.strictEqual(panel.querySelectorAll('button[data-sni-select]').length, 0,
    'zero Use controls remain after the stale reclassification');
  const staleRows = $('vlessScanResults').querySelectorAll('li.sni-scan-item');
  assert.strictEqual(staleRows.length, 1, 'the retained evidence row stays visible');
  assert.strictEqual(staleRows[0].dataset.selected, 'false', 'no stale row is marked selected');
  assert.deepStrictEqual(visibleRetries(), ['vlessScanRetryBtn'],
    'one result Retry remains and no panel Retry appears');
  assert.strictEqual($('vlessSniActions').hidden, true);
  assert.strictEqual(d.activeElement.id, 'vlessSniPanelTitle', 'focus falls back to the panel title');
  assert.strictEqual(input.value, preservedInput, 'the manual/prefilled input is unchanged');
  assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'the refused click grants no consent');
  assert.deepStrictEqual(fetchCalls.map(function(entry) { return entry.method + ' ' + entry.url; }), [
    'GET /api/servers/42/reality/sni-workflow',
    'POST /api/servers/42/reality/auto-scan'
  ], 'the stale click writes nothing and sends no extra refusal or install request');
  assert.strictEqual(fetchCalls.length, 2);

  console.log('COMPACT_AGED_USE_PASS');
  process.exit(0);
})().catch(function(err) { console.error((err && err.stack) || err); process.exit(1); });
`, "COMPACT_AGED_USE_PASS")
}

func TestSNICompactResultPanelPageLocalScopeGuards(t *testing.T) {
	head := renderServerSniBlock(t, true, "head_extra")
	content := renderServerSniBlock(t, true, "content")

	// F2: the catalog link gets its own page-local accessible color and a
	// visible hover/focus state without changing shared anchor styling.
	for _, want := range []string{
		"#vlessSniPanel .sni-workflow-catalog-link { overflow-wrap: anywhere; color: var(--text-secondary); }",
		"#vlessSniPanel .sni-workflow-catalog-link:hover,",
		"#vlessSniPanel .sni-workflow-catalog-link:focus-visible { color: var(--text-primary); text-decoration: underline; }",
		".sni-scan-item + .sni-scan-item { border-block-start: 1px solid var(--border-color); }",
		".sni-scan-item[data-selected=\"true\"] { border-inline-start-color: var(--accent); }",
		"#vlessSniPanel .sni-workflow-failure-summary { margin: 0; color: var(--text-secondary); overflow-wrap: anywhere; }",
	} {
		if !strings.Contains(head, want) {
			t.Errorf("server page local style missing rule %q", want)
		}
	}
	for _, removed := range []string{".sni-scan-item-meta", ".sni-auto-batch", ".sni-auto-failure", ".sni-candidate-details"} {
		if strings.Contains(head, removed) {
			t.Errorf("server page local style still carries the removed selector %q", removed)
		}
	}
	if strings.Contains(head, "\n    a {") || strings.Contains(head, "\n    a:hover {") {
		t.Error("server page local style must not redefine shared anchor styling")
	}

	// F3: narrow-width rules are scoped to this server page's own header
	// actions and mobile bottom bar, with the markup hooks they target.
	for _, want := range []string{
		`id="serverInfoCard"`,
		`id="serverInfoActions"`,
	} {
		if !strings.Contains(content, want) {
			t.Errorf("server page header action row is missing %s", want)
		}
	}
	for _, want := range []string{
		"#serverInfoCard #serverInfoActions { flex-wrap: wrap; min-inline-size: 0; max-inline-size: 100%; }",
		"#serverInfoCard #serverStats { flex-wrap: wrap; min-inline-size: 0; max-inline-size: 100%; }",
		"#serverInfoCard #serverStats .stat-pill { white-space: normal; overflow-wrap: anywhere; max-inline-size: 100%; }",
		"#serverInfoCard #checkBtn { white-space: normal; max-inline-size: 100%; }",
		".mobile-bottom-bar .bottom-bar-link { min-inline-size: 0; padding-inline: 4px; }",
	} {
		if !strings.Contains(head, want) {
			t.Errorf("server page local style missing narrow-width wrapping rule %q", want)
		}
	}
}
