package web

// JSDOM behaviours of the automatic Find Best SNIs panel: one click starts the
// automatic run, batches are drawn until a recommendation or the budget is
// exhausted, failure reasons are reported per batch, the recommended rows feed
// the existing explicit "Use this target" selection and Install confirmation,
// and no authorization, confirmation dialog or separate scan control exists.

import "testing"

func TestSNIAutoRunOneClickFindsRecommendationAndSelectsExplicitly(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  const opener = $('vlessScanBtn'), panel = $('vlessSniPanel');
  assert(opener && panel, 'admin markup must include the opener and panel');
  assert.strictEqual(panel.hidden, true, 'the panel starts hidden');
  assert.strictEqual(fetchCalls.length, 0, 'no request happens before the click');

  let autoCalls = 0;
  responder = function (entry) {
    if (entry.method === 'GET' && entry.url === '/api/servers/42/reality/sni-workflow') {
      return jsonResponse(200, workflowState({ snapshot: baseSnapshot({ stale: true }) }));
    }
    if (entry.method === 'POST' && entry.url === '/api/servers/42/reality/auto-scan') {
      autoCalls += 1;
      assert.deepStrictEqual(entry.body, { new_run: true }, 'the first batch starts a server-issued run');
      return jsonResponse(200, batchWith(
        ['ok.example', 'cdn.example'],
        [okResult('ok.example'), failedResult('cdn.example', 'ok', { compatibility: 'compatible', asn: 13335, reason: 'cdn edge' })],
        [{ hostname: 'cdn.example', reason: 'cdn', detail: 'cdn edge' }],
        ['ok.example'],
        { remaining: 12, snapshot: baseSnapshot({ stale: true }) }
      ));
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };

  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'the automatic run found a recommendation');

  assert.strictEqual(opener.getAttribute('aria-expanded'), 'true', 'the click opens the panel');
  assert.strictEqual(autoCalls, 1, 'one click ran exactly one batch');
  assert.strictEqual(confirmCalls.length, 0, 'no confirmation dialog is opened');
  assert(fetchCalls.every(function(entry) {
    return entry.url.indexOf('sni-authorizations') === -1 && entry.url.indexOf('scan-sni') === -1 &&
      entry.url.indexOf('sni-catalog/refresh') === -1;
  }), 'the automatic run uses no authorization, manual scan or direct refresh endpoint');
  assert.strictEqual(fetchCalls[0].method, 'GET', 'the first request reads the workflow state');
  assert.strictEqual(fetchCalls[1].method, 'POST', 'the second request checks one batch');
  assert.strictEqual(fetchCalls[1].url, '/api/servers/42/reality/auto-scan', 'the batch posts to the shipped server id');

  // Country and snapshot freshness stay visible; the removed reference notice
  // and provenance URL are not rendered on this panel.
  assert.strictEqual($('vlessSniCountryValue').textContent, 'ru');
  assert.strictEqual($('vlessSniCountryUnknown').hidden, true);
  assert.strictEqual($('vlessSniReferenceNotice'), null, 'the reference notice is no longer part of the panel');
  assert.strictEqual($('vlessSniSnapshotMonth').textContent, '202611');
  assert.strictEqual($('vlessSniSnapshotFreshness').dataset.freshness, 'stale');
  assert.strictEqual($('vlessSniStaleNotice').hidden, false, 'a stale snapshot says so');
  assert.strictEqual($('vlessSniSnapshotSource'), null, 'the provenance URL stays on the catalog page');
  assert.strictEqual($('vlessSniAttribution').textContent, 'Chrome UX Report');

  // A found run carries no failure breakdown and no per-batch log: the
  // cumulative reasons are reported only when a run is exhausted.
  assert.strictEqual($('vlessSniBatchLog'), null, 'no per-batch log is built');
  assert.strictEqual($('vlessSniFailureSummary').hidden, true, 'a found run shows no failure breakdown');
  assert.strictEqual($('vlessSniFailureSummary').textContent, '');
  assert.strictEqual($('vlessSniPanelStatus').textContent, tr('sni_auto_found', { count: 1, checked: 2 }));

  // Only the recommended candidate is rendered for selection, with the
  // existing explicit "Use this target" control on a flat row.
  const rows = $('vlessScanResults').querySelectorAll('li.sni-scan-item');
  assert.strictEqual(rows.length, 1, 'only recommended candidates are offered for selection');
  const row = rows[0];
  assert.strictEqual(row.dataset.domain, 'ok.example');
  assert.strictEqual(row.dataset.recommended, 'true');
  assert.strictEqual(row.querySelector('.sni-scan-recommended'), null, 'the compact row suppresses the redundant recommended badge');
  assert.strictEqual(row.querySelector('details.sni-candidate-details'), null, 'no per-candidate Details is rendered');
  assert.strictEqual(row.children.length, 1, 'the flat row holds only its head line');
  assert.strictEqual(row.textContent.indexOf(tr('vpn_diag_duration')), -1, 'candidate evidence is no longer displayed');
  const useBtn = row.querySelector('button[data-sni-select]');
  assert(useBtn && useBtn.textContent === tr('sni_scan_use_button'), 'the recommended row offers Use this target');

  assert.strictEqual($('installVlessSni').value, 'gateway.icloud.com', 'the run never writes the SNI input');
  assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'the prefilled value is not an explicit choice');
  useBtn.click();
  assert.strictEqual($('installVlessSni').value, 'ok.example', 'only an explicit click selects the target');
  assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'the explicit choice satisfies the Install confirmation');
  const evidence = w.vlessSniSelectedEvidence();
  assert(evidence && evidence.domain === 'ok.example', 'the chosen target carries its scan evidence');
  assert.strictEqual(evidence.scope, 'deployment_host_native');
  assert.strictEqual(evidence.resolved_ips[0], '11.0.0.1');
  assert(typeof evidence.scanned_at === 'string' && evidence.scanned_at !== '', 'the evidence carries its measurement time');
  assert.strictEqual(confirmCalls.length, 0, 'selection never uses a confirmation dialog');
  assert.strictEqual($('installBtn').disabled, false, 'the Install confirmation button stays unchanged');
  console.log('AUTO_SNI_FOUND_PASS');
  process.exit(0);
})().catch(function(err) { console.error((err && err.stack) || err); process.exit(1); });
`, "AUTO_SNI_FOUND_PASS")
}

func TestSNIAutoRunLoopsBatchesWithoutRepeatsAndReportsReasons(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  const panel = $('vlessSniPanel');
  const autoBodies = [];
  responder = function (entry) {
    if (entry.method === 'GET' && entry.url === '/api/servers/42/reality/sni-workflow') {
      return jsonResponse(200, workflowState({}));
    }
    if (entry.method === 'POST' && entry.url === '/api/servers/42/reality/auto-scan') {
      autoBodies.push(entry.body);
      if (autoBodies.length === 1) {
        assert.deepStrictEqual(entry.body, { new_run: true }, 'the first batch starts a server-issued run');
        return jsonResponse(200, batchWith(
          ['cdn1.example', 'down.example'],
          [failedResult('cdn1.example', 'ok', { compatibility: 'compatible', asn: 13335 }), failedResult('down.example', 'tls_failed', { compatibility: 'transport_failure' })],
          [{ hostname: 'cdn1.example', reason: 'cdn' }, { hostname: 'down.example', reason: 'unreachable' }],
          [],
          { remaining: 20 }
        ));
      }
      assert.deepStrictEqual(entry.body, { run_id: 'run-1' }, 'the next batch names the server-issued run and sends no attempted history');
      assert.strictEqual(entry.body.attempted, undefined, 'continuations never carry candidate history');
      return jsonResponse(200, batchWith(
        ['good.example', 'legacy.example'],
        [okResult('good.example'), failedResult('legacy.example', 'tls_failed', { compatibility: 'protocol_incompatible' })],
        [{ hostname: 'legacy.example', reason: 'incompatible' }],
        ['good.example'],
        { attempted: ['cdn1.example', 'down.example', 'good.example', 'legacy.example'], remaining: 18 }
      ));
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };

  $('vlessScanBtn').click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'the second batch found a recommendation');

  assert.strictEqual(autoBodies.length, 2, 'the loop stopped at the batch that recommended a target');
  assert.strictEqual($('vlessScanResults').querySelectorAll('li.sni-scan-item').length, 1, 'only the recommended row is selectable');
  assert.strictEqual($('vlessScanResults').querySelector('li.sni-scan-item').dataset.domain, 'good.example');

  // Neither the checked batches nor their failures are built as DOM during a
  // found run; only the recommended target is listed.
  assert.strictEqual($('vlessSniBatchLog'), null, 'no per-batch log exists');
  assert.strictEqual($('vlessScanResults').querySelectorAll('li.sni-auto-batch').length, 0, 'no batch group is rendered');
  assert.strictEqual($('vlessScanResults').querySelectorAll('li.sni-auto-failure').length, 0, 'no failure row is rendered');
  assert.strictEqual($('vlessSniFailureSummary').hidden, true, 'a found run shows no failure breakdown');
  assert.strictEqual($('vlessSniFailureSummary').textContent, '');
  assert.strictEqual($('vlessSniPanelStatus').textContent, tr('sni_auto_found', { count: 1, checked: 4 }));
  assert.strictEqual($('vlessSniError').hidden, true, 'a successful run shows no error');
  console.log('AUTO_SNI_LOOP_PASS');
  process.exit(0);
})().catch(function(err) { console.error((err && err.stack) || err); process.exit(1); });
`, "AUTO_SNI_LOOP_PASS")
}

func TestSNIAutoRunExhaustionShowsSummaryAndRetriesFresh(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  const panel = $('vlessSniPanel');
  const autoBodies = [];
  let retried = false;
  responder = function (entry) {
    if (entry.method === 'GET' && entry.url === '/api/servers/42/reality/sni-workflow') {
      return jsonResponse(200, workflowState({}));
    }
    if (entry.method === 'POST' && entry.url === '/api/servers/42/reality/auto-scan') {
      autoBodies.push(entry.body);
      if (retried) {
        assert.deepStrictEqual(entry.body, { new_run: true }, 'Retry starts a fresh server-issued run');
        return jsonResponse(200, batchWith(['fresh.example'], [okResult('fresh.example')], [], ['fresh.example'], { run_id: 'run-2', attempted: ['fresh.example'], remaining: 0 }));
      }
      if (autoBodies.length === 1) {
        assert.deepStrictEqual(entry.body, { new_run: true }, 'the first batch starts a server-issued run');
        const hosts = ['f1.example','f2.example','f3.example','f4.example','f5.example','f6.example','f7.example','f8.example','f9.example','f10.example'];
        return jsonResponse(200, batchWith(hosts,
          hosts.map(function(h) { return failedResult(h, 'dns_failed', { reason: 'DNS resolution failed' }); }),
          hosts.map(function(h) { return { hostname: h, reason: 'dns', detail: 'DNS resolution failed' }; }),
          [], { attempted: hosts.slice().sort(), remaining: 5 }));
      }
      assert.deepStrictEqual(entry.body, { run_id: 'run-1' }, 'the second batch names the server-issued run without sending attempted history');
      const secondHosts = ['f11.example','f12.example','f13.example','f14.example','f15.example'];
      return jsonResponse(200, batchWith(secondHosts,
        [
          failedResult('f11.example', 'dns_failed', { reason: 'DNS resolution failed' }),
          failedResult('f12.example', 'dns_failed', { reason: 'DNS resolution failed' }),
          failedResult('f13.example', 'dns_failed', { reason: 'DNS resolution failed' }),
          failedResult('f14.example', 'dns_failed', { reason: 'DNS resolution failed' }),
          failedResult('f15.example', 'tls_failed', { compatibility: 'transport_failure', reason: 'tcp dial failed' })
        ],
        [
          { hostname: 'f11.example', reason: 'dns', detail: 'DNS resolution failed' },
          { hostname: 'f12.example', reason: 'dns', detail: 'DNS resolution failed' },
          { hostname: 'f13.example', reason: 'dns', detail: 'DNS resolution failed' },
          { hostname: 'f14.example', reason: 'dns', detail: 'DNS resolution failed' },
          { hostname: 'f15.example', reason: 'unreachable', detail: 'tcp dial failed' }
        ],
        [], { attempted: ['f1.example','f10.example','f11.example','f12.example','f13.example','f14.example','f15.example','f2.example','f3.example','f4.example','f5.example','f6.example','f7.example','f8.example','f9.example'], exhausted: true, remaining: 0 }));
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };

  $('vlessScanBtn').click();
  await until(function() { return panel.dataset.state === 'exhausted'; }, 'the run exhausted its candidates');

  assert.strictEqual(autoBodies.length, 2, 'the loop ran both available batches');
  assert.strictEqual($('vlessSniPanelStatus').textContent, tr('sni_auto_exhausted', { checked: 15, batches: 2 }));
  assert.strictEqual($('vlessSniError').hidden, true);
  assert.strictEqual($('vlessSniRetryBtn').hidden, false, 'exhaustion renders its Retry control');
  assert.strictEqual($('vlessSniActions').hidden, false, 'exhaustion reveals the Retry action row');
  assert.strictEqual($('vlessSniScanBlock').hidden, true, 'no recommended block is shown when nothing was found');
  assert.strictEqual($('vlessScanResults').querySelectorAll('li.sni-scan-item').length, 0, 'exhaustion offers no selectable target');
  assert.strictEqual($('vlessSniBatchLog'), null, 'exhaustion builds no per-batch log');
  const exhaustedDetails = $('vlessSniDetails');
  assert.strictEqual(exhaustedDetails.hidden, false, 'exhaustion exposes the single Details disclosure');
  assert.strictEqual(exhaustedDetails.open, false, 'the Details disclosure ends closed on settle');
  const failureSummary = $('vlessSniFailureSummary');
  assert.strictEqual(failureSummary.hidden, false, 'the failure breakdown is shown inside Details');
  assert.strictEqual(failureSummary.textContent, tr('sni_auto_checked_counts', {
    checked: 15,
    reasons: tr('sni_auto_reason_dns') + ': 14 · ' + tr('sni_auto_reason_unreachable') + ': 1'
  }), 'the breakdown totals every reason once across all batches in the fixed vocabulary order');
  assert.strictEqual(exhaustedDetails.contains(failureSummary), true, 'the breakdown sits inside Details');
  assert.strictEqual(exhaustedDetails.querySelectorAll('li').length, 0, 'no individual failure row is rendered');
  assert.strictEqual(exhaustedDetails.textContent.indexOf('tcp dial failed'), -1, 'raw failure details are not rendered');
  assert.strictEqual($('installVlessSni').value, 'gateway.icloud.com', 'an exhausted run never writes the SNI input');

  // Retry starts a new automatic run with a fresh random draw.
  retried = true;
  $('vlessSniRetryBtn').click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'the retry found a recommendation');
  assert.strictEqual($('vlessScanResults').querySelectorAll('li.sni-scan-item').length, 1);
  assert.strictEqual($('vlessSniActions').hidden, true, 'the retry action row hides once a run succeeds');
  console.log('AUTO_SNI_EXHAUSTED_PASS');
  process.exit(0);
})().catch(function(err) { console.error((err && err.stack) || err); process.exit(1); });
`, "AUTO_SNI_EXHAUSTED_PASS")
}

func TestSNIAutoRunBlockedErrorsAndMalformedResponses(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  const panel = $('vlessSniPanel');
  const opener = $('vlessScanBtn');
  function autoCalls() {
    return fetchCalls.filter(function(entry) { return entry.url === '/api/servers/42/reality/auto-scan'; }).length;
  }
  async function startAndSettle() {
    fetchCalls.length = 0;
    resetPanel();
    opener.click();
    await until(function() {
      const state = panel.dataset.state;
      return state === 'blocked' || state === 'error' || state === 'exhausted' || state === 'ready';
    }, 'the run settled');
  }

  // Country unknown: explicit block, nothing probed, no retry offered.
  responder = function (entry) {
    if (entry.url === '/api/servers/42/reality/sni-workflow') {
      return jsonResponse(200, workflowState({ country: '', snapshot: null, refresh_enabled: false }));
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };
  await startAndSettle();
  assert.strictEqual(panel.dataset.state, 'blocked');
  assert.strictEqual(panel.dataset.countryState, 'unknown');
  assert.strictEqual($('vlessSniCountryUnknown').hidden, false);
  assert.strictEqual($('vlessSniError').hidden, false);
  assert.strictEqual($('vlessSniError').textContent, tr('sni_auto_country_unknown'));
  assert.strictEqual(autoCalls(), 0, 'an unknown country never calls the batch endpoint');
  assert.strictEqual($('vlessSniActions').hidden, true, 'an unknown country is not retryable');

  // Busy panel: reported as blocked with a retry.
  responder = function (entry) {
    if (entry.url === '/api/servers/42/reality/sni-workflow') return jsonResponse(200, workflowState({}));
    return jsonResponse(200, baseBatch({ blocked: true, blocked_reason: 'scan_busy' }));
  };
  await startAndSettle();
  assert.strictEqual(panel.dataset.state, 'blocked');
  assert.strictEqual($('vlessSniError').textContent, tr('sni_auto_scan_busy'));
  assert.strictEqual($('vlessSniActions').hidden, false);
  assert.strictEqual($('vlessSniScanBlock').hidden, true);

  // Disabled refresh gate: the exact switch is named once in a single <code>
  // node and no retry is offered. The server detail names the same switch, so
  // the message must still carry it while only one element is a <code>.
  responder = function (entry) {
    if (entry.url === '/api/servers/42/reality/sni-workflow') return jsonResponse(200, workflowState({ snapshot: null }));
    return jsonResponse(403, {
      error: 'sni_catalog_disabled',
      detail: 'the owner must set SNI_CATALOG_REFRESH_ENABLED before this source is used',
    });
  };
  await startAndSettle();
  assert.strictEqual(panel.dataset.state, 'blocked');
  assert.strictEqual(autoCalls(), 1, 'the gate refusal is not retried automatically');
  const errorNode = $('vlessSniError');
  assert.strictEqual(errorNode.hidden, false);
  assert(errorNode.textContent.indexOf(tr('sni_server_refresh_disabled')) === 0, 'the gate copy is shown: ' + errorNode.textContent);
  assert(errorNode.textContent.indexOf('the owner must set SNI_CATALOG_REFRESH_ENABLED before this source is used') !== -1, 'the server detail is kept');
  const codeNodes = errorNode.querySelectorAll('code');
  assert.strictEqual(codeNodes.length, 1, 'the switch identifier is isolated in exactly one <code> node: ' + errorNode.innerHTML);
  assert.strictEqual(codeNodes[0].textContent, 'SNI_CATALOG_REFRESH_ENABLED');
  assert.strictEqual(codeNodes[0].getAttribute('dir'), 'ltr');
  assert(errorNode.textContent.indexOf('before this source is used') !== -1, 'the repeated mention stays readable text');
  assert.strictEqual($('vlessSniActions').hidden, true, 'a disabled source is not offered as a blind retry');

  // Snapshot download failure: named error with a retry.
  responder = function (entry) {
    if (entry.url === '/api/servers/42/reality/sni-workflow') return jsonResponse(200, workflowState({ snapshot: null }));
    return jsonResponse(502, { error: 'sni_catalog_refresh_failed', detail: 'upstream unavailable' });
  };
  await startAndSettle();
  assert.strictEqual(panel.dataset.state, 'error');
  assert.strictEqual($('vlessSniError').textContent, tr('sni_auto_snapshot_failed') + ': upstream unavailable');
  assert.strictEqual($('vlessSniActions').hidden, false);

  // A response that marks a failed CDN candidate recommended is refused whole.
  responder = function (entry) {
    if (entry.url === '/api/servers/42/reality/sni-workflow') return jsonResponse(200, workflowState({}));
    return jsonResponse(200, batchWith(
      ['cdn.example'],
      [failedResult('cdn.example', 'ok', { compatibility: 'compatible', asn: 13335, recommended: true })],
      [{ hostname: 'cdn.example', reason: 'cdn' }],
      ['cdn.example'],
      { exhausted: false, remaining: 5 }
    ));
  };
  await startAndSettle();
  assert.strictEqual(panel.dataset.state, 'error', 'a self-contradicting response is refused');
  assert.strictEqual($('vlessSniError').textContent, tr('sni_auto_scan_failed'));
  assert.strictEqual($('vlessScanResults').querySelectorAll('li.sni-scan-item').length, 0, 'no candidate from a refused response is selectable');
  assert.strictEqual($('vlessSniActions').hidden, false);

  // Workflow read failure keeps the existing load-failure copy.
  responder = function () { return Promise.resolve(jsonResponse(500, { error: 'database_error', detail: 'db closed' })); };
  await startAndSettle();
  assert.strictEqual(panel.dataset.state, 'error');
  assert.strictEqual($('vlessSniError').textContent, tr('sni_server_panel_load_failed') + ': db closed');
  assert.strictEqual(autoCalls(), 0);
  assert.strictEqual($('vlessSniActions').hidden, false);
  console.log('AUTO_SNI_ERRORS_PASS');
  process.exit(0);
})().catch(function(err) { console.error((err && err.stack) || err); process.exit(1); });
`, "AUTO_SNI_ERRORS_PASS")
}

func TestSNIAutoRunPreservesManualTargetAndResetsOnModalOpen(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  const panel = $('vlessSniPanel');
  const opener = $('vlessScanBtn');
  const input = $('installVlessSni');
  input.value = 'manual.example.com';
  input.dispatchEvent(new w.Event('input', { bubbles: true }));
  assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'a typed manual target is an explicit choice');

  // A pending batch that never resolves yet: cancel through the opener.
  let pendingSignal = null;
  responder = function (entry) {
    if (entry.url === '/api/servers/42/reality/sni-workflow') return jsonResponse(200, workflowState({}));
    pendingSignal = entry.signal;
    return new Promise(function(resolve, reject) {
      if (entry.signal) {
        entry.signal.addEventListener('abort', function() {
          const err = new Error('aborted');
          err.name = 'AbortError';
          reject(err);
        });
      }
    });
  };
  opener.click();
  await until(function() { return pendingSignal !== null; }, 'the first batch started');
  assert.strictEqual(input.value, 'manual.example.com', 'starting a run keeps the manual target');
  opener.click();
  await settle();
  assert.strictEqual(pendingSignal.aborted, true, 'closing the panel aborts the in-flight batch');
  assert.strictEqual(panel.hidden, true, 'the second opener click closes the panel');
  assert.strictEqual(opener.getAttribute('aria-expanded'), 'false');
  assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'cancelling a run keeps the manual target');
  assert.strictEqual(input.value, 'manual.example.com');

  // A successful run, then a modal reopen: the report-derived choice is retired
  // while a manual target would survive.
  responder = function (entry) {
    if (entry.url === '/api/servers/42/reality/sni-workflow') return jsonResponse(200, workflowState({}));
    return jsonResponse(200, batchWith(['ok.example'], [okResult('ok.example')], [], ['ok.example'], { attempted: ['ok.example'], remaining: 0 }));
  };
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'the run found a recommendation');
  const useBtn = $('vlessScanResults').querySelector('button[data-sni-select]');
  useBtn.click();
  assert.strictEqual(input.value, 'ok.example');
  assert.strictEqual(w.vlessSniTargetConfirmed(), true);
  resetPanel();
  await settle();
  assert.strictEqual(panel.hidden, true, 'reopening the modal resets the panel');
  assert.strictEqual(opener.getAttribute('aria-expanded'), 'false');
  assert.strictEqual($('vlessSniPanelStatus').textContent, '');
  assert.strictEqual($('vlessSniFailureSummary').textContent, '', 'the failure breakdown is cleared on modal open');
  assert.strictEqual($('vlessSniFailureSummary').hidden, true);
  assert.strictEqual($('vlessSniAttribution').textContent, '', 'the attribution is cleared on modal open');
  assert.strictEqual($('vlessSniDetails').hidden, true, 'the empty Details is hidden after reset');
  assert.strictEqual($('vlessSniError').hidden, true);
  assert.strictEqual($('vlessScanRegion').hidden, true, 'the evidence region is reset on modal open');
  assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'a report-derived choice is retired with its report');
  assert.strictEqual(input.value, 'ok.example', 'the input text itself is not rewritten by the reset');
  assert.strictEqual(confirmCalls.length, 0, 'the automatic panel never opens a confirmation dialog');
  console.log('AUTO_SNI_RESET_PASS');
  process.exit(0);
})().catch(function(err) { console.error((err && err.stack) || err); process.exit(1); });
`, "AUTO_SNI_RESET_PASS")
}

// A CDN-only batch reports only unsuitable failures; the automatic search must
// continue with the next batch instead of terminating as a successful find.
func TestSNIAutoRunContinuesAfterCDNOnlyBatch(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  const panel = $('vlessSniPanel');
  const bodies = [];
  let autoCalls = 0;
  responder = function (entry) {
    if (entry.method === 'GET' && entry.url === '/api/servers/42/reality/sni-workflow') {
      return jsonResponse(200, workflowState({}));
    }
    if (entry.method === 'POST' && entry.url === '/api/servers/42/reality/auto-scan') {
      autoCalls += 1;
      bodies.push(entry.body);
      if (autoCalls === 1) {
        assert.deepStrictEqual(entry.body, { new_run: true }, 'the first batch starts a server-issued run');
        return jsonResponse(200, batchWith(
          ['cdn1.example', 'cdn2.example'],
          [
            failedResult('cdn1.example', 'ok', { compatibility: 'compatible', asn: 13335 }),
            failedResult('cdn2.example', 'ok', { compatibility: 'compatible', asn: 13335 })
          ],
          [{ hostname: 'cdn1.example', reason: 'cdn' }, { hostname: 'cdn2.example', reason: 'cdn' }],
          [],
          { remaining: 18, exhausted: false }
        ));
      }
      assert.deepStrictEqual(entry.body, { run_id: 'run-1' }, 'the next batch names the CDN-only run without sending attempted history');
      return jsonResponse(200, batchWith(
        ['good.example'],
        [okResult('good.example')],
        [],
        ['good.example'],
        { attempted: ['cdn1.example', 'cdn2.example', 'good.example'], remaining: 17 }
      ));
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };

  $('vlessScanBtn').click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'the batch after the CDN-only batch found a recommendation');

  assert.strictEqual(autoCalls, 2, 'a CDN-only batch continues to the next batch');
  assert.strictEqual($('vlessScanResults').querySelectorAll('li.sni-scan-item').length, 1, 'only the later direct candidate is selectable');
  assert.strictEqual($('vlessScanResults').querySelector('li.sni-scan-item').dataset.domain, 'good.example');
  assert.strictEqual($('vlessSniBatchLog'), null, 'no per-batch log is built for the CDN-only batch');
  assert.strictEqual($('vlessSniFailureSummary').hidden, true, 'the found run carries no failure breakdown');
  assert.strictEqual($('vlessSniPanelStatus').textContent, tr('sni_auto_found', { count: 1, checked: 3 }));
  console.log('AUTO_SNI_CDN_CONTINUE_PASS');
  process.exit(0);
})().catch(function(err) { console.error((err && err.stack) || err); process.exit(1); });
`, "AUTO_SNI_CDN_CONTINUE_PASS")
}

// Before-candidate scanner failures arrive as typed blocked responses; the
// panel routes them to its unavailable/failed path with the reason visible and
// coherent Retry, never offering a recommendation or selectable result.
func TestSNIAutoRunPreCandidateBlockedUnavailablePath(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  const panel = $('vlessSniPanel');
  const opener = $('vlessScanBtn');
  const reasons = ['ssh_unavailable', 'managed_inventory_unavailable'];
  for (let i = 0; i < reasons.length; i += 1) {
    const reason = reasons[i];
    let autoCalls = 0;
    responder = function (entry) {
      if (entry.method === 'GET' && entry.url === '/api/servers/42/reality/sni-workflow') {
        return jsonResponse(200, workflowState({}));
      }
      if (entry.method === 'POST' && entry.url === '/api/servers/42/reality/auto-scan') {
        autoCalls += 1;
        return jsonResponse(200, baseBatch({
          blocked: true, blocked_reason: reason, host_capability: { status: 'unknown' }
        }));
      }
      throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
    };
    resetPanel();
    fetchCalls.length = 0;
    opener.click();
    await until(function() { return panel.dataset.state === 'blocked'; }, 'the pre-candidate failure settled blocked for ' + reason);

    assert.strictEqual(autoCalls, 1, reason + ': the blocked response stops the batch loop');
    assert.strictEqual($('vlessSniError').hidden, false, reason + ': the reason is shown');
    assert.strictEqual($('vlessSniError').textContent, tr('sni_scan_state_unavailable') + ': ' + reason,
      reason + ': the unavailable path shows the actionable reason');
    assert.strictEqual($('vlessSniActions').hidden, false, reason + ': Retry is offered coherently');
    assert.strictEqual($('vlessSniScanBlock').hidden, true, reason + ': no recommendation block is shown');
    assert.strictEqual($('vlessSniFailureSummary').hidden, true, reason + ': no failure breakdown is built');
    assert.strictEqual($('vlessSniFailureSummary').textContent, '');
    assert.strictEqual($('vlessScanResults').querySelectorAll('li.sni-scan-item').length, 0, reason + ': no selectable result');
    assert.strictEqual($('installVlessSni').value, 'gateway.icloud.com', reason + ': the SNI input is unchanged');
  }
  console.log('AUTO_SNI_PRECANDIDATE_BLOCKED_PASS');
  process.exit(0);
})().catch(function(err) { console.error((err && err.stack) || err); process.exit(1); });
`, "AUTO_SNI_PRECANDIDATE_BLOCKED_PASS")
}

// A continuation response that names a different run id is refused whole: the
// panel neither renders its candidates nor drops the run it already named.
func TestSNIAutoRunRefusesMismatchedRunIdResponse(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  const panel = $('vlessSniPanel');
  const autoBodies = [];
  responder = function (entry) {
    if (entry.method === 'GET' && entry.url === '/api/servers/42/reality/sni-workflow') {
      return jsonResponse(200, workflowState({}));
    }
    if (entry.method === 'POST' && entry.url === '/api/servers/42/reality/auto-scan') {
      autoBodies.push(entry.body);
      if (autoBodies.length === 1) {
        assert.deepStrictEqual(entry.body, { new_run: true }, 'the first request starts a run');
        return jsonResponse(200, batchWith(
          ['cdn.example'],
          [failedResult('cdn.example', 'ok', { compatibility: 'compatible', asn: 13335 })],
          [{ hostname: 'cdn.example', reason: 'cdn' }],
          [],
          { run_id: 'run-1', attempted: ['cdn.example'], remaining: 10 }
        ));
      }
      assert.deepStrictEqual(entry.body, { run_id: 'run-1' }, 'the continuation names the issued run without attempted history');
      return jsonResponse(200, batchWith(
        ['ok.example'],
        [okResult('ok.example')],
        [],
        ['ok.example'],
        { run_id: 'run-2', attempted: ['cdn.example', 'ok.example'], remaining: 9 }
      ));
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };

  $('vlessScanBtn').click();
  await until(function() { return panel.dataset.state === 'error'; }, 'a mismatched run id response is refused');

  assert.strictEqual(autoBodies.length, 2, 'the continuation was attempted once');
  assert.strictEqual($('vlessSniError').textContent, tr('sni_auto_scan_failed'), 'the response is rejected as a failed run');
  assert.strictEqual($('vlessScanResults').querySelectorAll('li.sni-scan-item').length, 0, 'no candidate from the mismatched run is selectable');
  assert.strictEqual($('installVlessSni').value, 'gateway.icloud.com', 'the mismatched response never writes the SNI input');
  assert.strictEqual($('vlessSniActions').hidden, false, 'Retry is offered for a fresh run');
  console.log('AUTO_SNI_RUN_MISMATCH_PASS');
  process.exit(0);
})().catch(function(err) { console.error((err && err.stack) || err); process.exit(1); });
`, "AUTO_SNI_RUN_MISMATCH_PASS")
}
