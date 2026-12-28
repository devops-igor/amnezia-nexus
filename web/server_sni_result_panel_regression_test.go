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

func TestSNICompactResultPanelRtlTechnicalEvidenceUsesLtrWhileProseStaysRtl(t *testing.T) {
	runSNIWorkflowScriptForLocale(t, "fa", `
(async () => {
  const report = batchWith(
    ['ok-one.example', 'long-target.example'],
    [
      okResult('ok-one.example', {
        reason: 'country match (ru)',
        addresses: [
          { address: '11.0.0.1', family: 'ipv4', status: 'ok', connect_ms: 5, tls_ms: 7, reason: 'edge sample' },
          { address: '2001:db8::2', family: 'ipv6', status: 'ok', connect_ms: 10, tls_ms: 11, reason: 'v6 edge' }
        ]
      }),
      okResult('long-target.example', { pq_capable: false, cert_chain_bytes: 2345 })
    ],
    [],
    ['ok-one.example', 'long-target.example'],
    { exhausted: true }
  );
  report.report.warning = 'panel warning';

  responder = function(entry) {
    if (entry.method === 'GET' && entry.url === '/api/servers/42/reality/sni-workflow') {
      return jsonResponse(200, workflowState({}));
    }
    if (entry.method === 'POST' && entry.url === '/api/servers/42/reality/auto-scan') {
      return jsonResponse(200, report);
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };

  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'the RTL run settled as ready');

  assert.strictEqual(d.documentElement.getAttribute('dir'), 'rtl');
  assert.strictEqual(d.documentElement.getAttribute('lang'), 'fa');

  const ms = ' ' + tr('vpn_unit_ms');
  const rows = Array.from(panel.querySelectorAll('#vlessScanResults li.sni-scan-item'));
  assert.strictEqual(rows.length, 2, 'both candidates are mounted');
  const rowOne = rows[0];
  const rowTwo = rows[1];
  function findMeta(row, prefix) {
    return Array.from(row.querySelectorAll('.sni-scan-item-meta')).find(function(el) {
      return el.textContent.indexOf(prefix) === 0;
    });
  }

  // Localized duration/probe line: RTL prose with isolated technical values.
  const durationOne = findMeta(rowOne, tr('vpn_diag_duration') + ':');
  assert(durationOne, 'the duration/probe evidence line is mounted');
  assert.strictEqual(durationOne.getAttribute('dir'), null,
    'the localized duration/probe line keeps the RTL document direction');
  const durationText = '5' + ms;
  assert.strictEqual(durationOne.textContent,
    tr('vpn_diag_duration') + ': ' + durationText + ' · ' +
    tr('sni_scan_probes_row', { count: 3 }) + ' · ru · AS64512',
    'the localized duration/probe line retains its exact text');
  const durationValues = Array.from(durationOne.querySelectorAll('span[dir="ltr"]')).map(function(el) { return el.textContent; });
  assert.deepStrictEqual(durationValues, [durationText, '3', 'ru · AS64512'],
    'duration value+unit, probe count and country/ASN are isolated LTR in reading order');
  assert.strictEqual(durationOne.childNodes[0].nodeType, 3,
    'the localized duration label stays plain RTL prose');
  assert.strictEqual(durationOne.childNodes[0].textContent, tr('vpn_diag_duration') + ': ');
  assert.strictEqual(durationOne.childNodes[1].getAttribute('dir'), 'ltr',
    'the measured duration value follows its label as an isolated group');
  assert.strictEqual(durationOne.childNodes[1].textContent, durationText,
    'the duration number and its unit stay adjacent inside one isolated group');
  const probeCount = Array.from(durationOne.querySelectorAll('span[dir="ltr"]')).find(function(el) {
    return el.textContent === '3';
  });
  const probesPrefix = tr('sni_scan_probes_row').split('{count}')[0];
  assert(probeCount && probeCount.previousSibling && probeCount.previousSibling.nodeType === 3 &&
    probeCount.previousSibling.textContent.indexOf(probesPrefix) !== -1,
    'the localized probe label stays RTL prose beside the isolated count');

  // Pure technical negotiation and reason lines keep an explicit LTR base.
  const compatLines = rows.map(function(row) { return findMeta(row, 'TLS 1.3 '); });
  compatLines.forEach(function(el) {
    assert(el, 'each candidate keeps a negotiation line');
    assert.strictEqual(el.getAttribute('dir'), 'ltr', 'the technical negotiation line is explicitly LTR');
    assert.strictEqual(el.querySelectorAll('span[dir="ltr"]').length, 0,
      'the technical negotiation line needs no per-value isolation');
  });
  const reasonOne = rowOne.querySelector('.sni-scan-item-reason');
  assert(reasonOne, 'the server reason is retained');
  assert.strictEqual(reasonOne.getAttribute('dir'), 'ltr',
    'the technical country-match reason is explicitly LTR');
  assert.strictEqual(reasonOne.textContent, 'country match (ru)');

  // Localized compatibility class prose stays in the RTL direction.
  const classOne = rowOne.querySelector('.sni-scan-class');
  assert(classOne, 'the compatibility class line is mounted');
  assert.strictEqual(classOne.getAttribute('dir'), null,
    'the localized compatibility class line keeps the RTL document direction');
  assert.strictEqual(classOne.textContent,
    tr('sni_scan_class_label', { value: tr('sni_scan_status_compatible') }));
  assert.strictEqual(classOne.querySelectorAll('span[dir]').length, 0,
    'localized class prose carries no direction override');

  // Localized PQ/certificate sentence stays RTL with only its byte count isolated.
  const attributesOne = rowOne.querySelector('.sni-scan-attributes');
  assert(attributesOne, 'the certificate/PQ evidence line is mounted');
  assert.strictEqual(attributesOne.getAttribute('dir'), null,
    'the localized certificate/PQ line keeps the RTL document direction');
  assert.strictEqual(attributesOne.textContent, tr('sni_scan_cert_chain', { bytes: 1200 }));
  const certValueOne = attributesOne.querySelector('span[dir="ltr"]');
  assert(certValueOne && certValueOne.textContent === '1200',
    'the certificate byte count is isolated LTR');
  const certParts = tr('sni_scan_cert_chain').split('{bytes}');
  assert.strictEqual(certValueOne.previousSibling.textContent, certParts[0],
    'the localized certificate-chain label stays RTL prose before the isolated count');
  assert.strictEqual(certValueOne.nextSibling.textContent, certParts[1],
    'the localized byte-unit word stays RTL prose after the isolated count');
  const attributesTwo = rowTwo.querySelector('.sni-scan-attributes');
  assert(attributesTwo, 'the second candidate keeps its PQ/certificate evidence');
  assert.strictEqual(attributesTwo.getAttribute('dir'), null);
  assert.strictEqual(attributesTwo.textContent,
    tr('sni_scan_pq_not_capable') + ' · ' + tr('sni_scan_cert_chain', { bytes: 2345 }));
  const attributesTwoValues = Array.from(attributesTwo.querySelectorAll('span[dir="ltr"]')).map(function(el) { return el.textContent; });
  assert.deepStrictEqual(attributesTwoValues, ['2345'],
    'only the certificate byte count is isolated in the localized PQ/certificate line');

  // Per-IP address/status/timing lines remain pure technical LTR evidence.
  const addresses = panel.querySelectorAll('#vlessScanResults .sni-scan-address');
  assert.strictEqual(addresses.length, 2, 'every per-IP observation keeps its own line');
  addresses.forEach(function(el) {
    assert.strictEqual(el.getAttribute('dir'), 'ltr', 'per-IP address/status/timing line is explicitly LTR');
  });
  assert.strictEqual(addresses[1].textContent,
    '2001:db8::2 (ipv6) · ok · connect 10 ' + tr('vpn_unit_ms') + ' · tls 11 ' + tr('vpn_unit_ms') + ' · v6 edge');
  assert.strictEqual(addresses[1].dataset.address, '2001:db8::2');
  assert.strictEqual(addresses[1].dataset.status, 'ok');

  const panelStatus = $('vlessSniPanelStatus');
  assert.strictEqual(panelStatus.getAttribute('dir'), null, 'localized prose does not get an LTR override');
  assert.strictEqual($('vlessSniPanelTitle').getAttribute('dir'), null);
  assert.strictEqual($('vlessSniDetailsSummary').getAttribute('dir'), null);
  const candidateSummaries = panel.querySelectorAll('.sni-candidate-details-summary');
  assert(candidateSummaries.length > 0);
  candidateSummaries.forEach(function(el) {
    assert.strictEqual(el.getAttribute('dir'), null, 'candidate Details summary stays in the RTL document direction');
  });

  const metaTime = d.querySelector('#vlessScanMeta time');
  assert(metaTime && metaTime.getAttribute('dir') === 'ltr', 'the sampled-at time value is isolated LTR');
  const isolated = Array.from(panel.querySelectorAll('#vlessScanMeta .sni-scan-meta-item span[dir="ltr"]'));
  const isolatedText = isolated.map(function(el) { return el.textContent; });
  assert(isolatedText.indexOf('127.0.0.1') !== -1, 'the server address value is isolated LTR inside its localized label');
  assert(isolatedText.indexOf('legacy') !== -1, 'the validated engine profile value is isolated LTR');
  const metaItems = Array.from(panel.querySelectorAll('#vlessScanMeta .sni-scan-meta-item'));
  const originItem = metaItems.find(function(el) { return el.textContent.indexOf(tr('sni_scan_origin_tunnel')) !== -1; });
  assert(originItem, 'localized origin prose is retained');
  assert.strictEqual(originItem.getAttribute('dir'), null, 'localized origin prose stays in the RTL direction');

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
		`#vlessSniPanel .sni-scan-item-meta span[dir="ltr"] { white-space: nowrap; }`,
	} {
		if !strings.Contains(head, want) {
			t.Errorf("server page local style missing rule %q", want)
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
