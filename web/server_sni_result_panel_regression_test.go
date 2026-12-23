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

  const technical = panel.querySelectorAll('#vlessScanResults .sni-scan-item-meta, #vlessScanResults .sni-scan-item-reason');
  assert(technical.length > 0, 'technical evidence lines are mounted');
  technical.forEach(function(el) {
    assert.strictEqual(el.getAttribute('dir'), 'ltr', 'technical evidence line is explicitly LTR: ' + el.textContent);
  });
  const addresses = panel.querySelectorAll('#vlessScanResults .sni-scan-address');
  assert.strictEqual(addresses.length, 2, 'every per-IP observation keeps its own line');
  addresses.forEach(function(el) {
    assert.strictEqual(el.getAttribute('dir'), 'ltr', 'per-IP address/status/timing line is explicitly LTR');
  });
  assert.strictEqual(addresses[1].textContent,
    '2001:db8::2 (ipv6) · ok · connect 10 ' + tr('vpn_unit_ms') + ' · tls 11 ' + tr('vpn_unit_ms') + ' · v6 edge');
  assert.strictEqual(addresses[1].dataset.address, '2001:db8::2');
  assert.strictEqual(addresses[1].dataset.status, 'ok');
  const certLines = Array.from(panel.querySelectorAll('.sni-scan-attributes'));
  assert(certLines.length > 0, 'certificate/PQ evidence lines are retained');
  certLines.forEach(function(el) {
    assert.strictEqual(el.getAttribute('dir'), 'ltr', 'certificate/PQ evidence line is explicitly LTR');
  });
  assert(certLines.some(function(el) {
    return el.textContent.indexOf(tr('sni_scan_cert_chain', { bytes: 2345 })) !== -1;
  }), 'the certificate-chain evidence value is retained');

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

func TestSNICompactResultPanelPageLocalScopeGuards(t *testing.T) {
	head := renderServerSniBlock(t, true, "head_extra")
	content := renderServerSniBlock(t, true, "content")

	// F2: the catalog link gets its own page-local accessible color and a
	// visible hover/focus state without changing shared anchor styling.
	for _, want := range []string{
		"#vlessSniPanel .sni-workflow-catalog-link { overflow-wrap: anywhere; color: var(--text-secondary); }",
		"#vlessSniPanel .sni-workflow-catalog-link:hover,",
		"#vlessSniPanel .sni-workflow-catalog-link:focus-visible { color: var(--text-primary); text-decoration: underline; }",
	} {
		if !strings.Contains(head, want) {
			t.Errorf("server page local style missing catalog-link contrast/focus rule %q", want)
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
