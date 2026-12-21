package web

// Regression coverage for an unconfirmed authorization mutation whose current
// workflow read fails: the terminal error panel must retire report-derived
// evidence and confirmation before an operator can install with the old
// report. A manual target and an authoritative unchanged-grant read keep their
// existing behavior.

import (
	"fmt"
	"strings"
	"testing"
)

const sniWorkflowFailedReadbackScript = `
const mode = '__MODE__';
const manual = __MANUAL__;
(async () => {
  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  const input = $('installVlessSni');
  const region = $('vlessScanRegion');
  const target = 'target.example.net';
  const manualTarget = 'manual.example.net';
  const now = new Date().toISOString();
  const refreshMode = mode === 'refresh-fail';
  const refuse = mode === 'direct-refuse';
  const authFailureDetail = refuse ? 'Failed to revoke scan authorization' : 'lost acknowledgement after commit';
  const readFailureDetail = 'Failed to read SNI workflow state';
  let releaseReconcileGet = null;
  let releaseRefreshAck = null;
  let workflowGets = 0;
  let revokePosts = 0;
  let scanPosts = 0;
  let refreshPosts = 0;
  let installPosts = 0;
  function view(hasSnapshot, hasGrant) {
    return baseState({
      snapshot: hasSnapshot ? baseSnapshot() : null,
      refresh_enabled: true,
      candidates: hasSnapshot ? [baseCandidate(target, { authorized: hasGrant })] : [],
      count: hasSnapshot ? 1 : 0, total: hasSnapshot ? 1 : 0, limit: 50,
      authorized: hasGrant ? [authRecord(target)] : [],
      global_authorized_count: 0,
      scan_eligible: hasGrant
    });
  }
  const report = {
    scope: 'deployment_host_native', outcome: 'measured', engine_profile: 'legacy',
    scanned_at: now, server_ip: '198.51.100.1', server_country: 'RU', server_asn: 100,
    results: [{
      domain: target, status: 'ok', compatibility: 'compatible', recommended: true,
      resolved_ips: ['198.51.100.10'], rtt_ms: 14, median_ms: 14, sample_count: 1,
      negotiation_measured: true, tls13: true, x25519: true, alpn: 'h2', alpn_h2: true,
      country: 'RU', asn: 100, reason: 'country match'
    }]
  };
  responder = function(entry) {
    if (workflowEntry(entry)) {
      workflowGets += 1;
      if (workflowGets === 1) return jsonResponse(200, view(false, true));
      if (refuse && workflowGets === 2) return jsonResponse(200, view(false, true));
      if (refreshMode && workflowGets === 2) {
        // The failure reconciliation GET captured the pre-revoke grant view and
        // stays outstanding while the refresh reload takes over and fails.
        const stale = view(false, true);
        return new Promise(function(resolve) {
          releaseReconcileGet = function() { resolve(jsonResponse(200, stale)); };
        });
      }
      if (!refuse && workflowGets === 2) {
        return jsonResponse(500, { error: 'database_error', detail: readFailureDetail });
      }
      if (refreshMode && workflowGets === 3) {
        return jsonResponse(500, { error: 'database_error', detail: readFailureDetail });
      }
      if (workflowGets === (refreshMode ? 4 : 3)) return jsonResponse(200, view(true, false));
      throw new Error('unexpected extra workflow GET ' + workflowGets);
    }
    if (entry.url === '/api/servers/42/reality/scan-sni' && entry.method === 'POST') {
      scanPosts += 1;
      assert.deepStrictEqual(JSON.parse(entry.body), {});
      return jsonResponse(200, report);
    }
    if (entry.url === '/api/admin/sni-catalog/refresh' && entry.method === 'POST') {
      refreshPosts += 1;
      assert.deepStrictEqual(JSON.parse(entry.body), { country: 'ru' });
      const ack = jsonResponse(200, refreshBody('ru'));
      return new Promise(function(resolve) {
        releaseRefreshAck = function() { resolve(ack); };
      });
    }
    if (entry.url === '/api/servers/42/reality/sni-authorizations/revoke' && entry.method === 'POST') {
      revokePosts += 1;
      assert.deepStrictEqual(JSON.parse(entry.body), { domain: target });
      if (refuse) {
        // Refused before commit: the retained local grant is unchanged.
        return jsonResponse(500, { error: 'database_error', detail: authFailureDetail });
      }
      // Committed on the server, but the acknowledgement is lost.
      return Promise.reject(new Error(authFailureDetail));
    }
    if (entry.url === '/api/servers/42/install' && entry.method === 'POST') {
      installPosts += 1;
      throw new Error('install must not be posted');
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };
  confirmResult = true;

  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'initial workflow ready');
  assert.strictEqual($('vlessSniRefreshBtn').hidden, false, 'refresh is offered for a missing snapshot');
  $('vlessScanRunBtn').click();
  await until(function() { return region.dataset.state === 'complete'; }, 'report rendered');
  $('vlessScanResults').querySelector('button[data-sni-select]').click();
  assert.strictEqual(input.value, target);
  assert.strictEqual(w.vlessSniTargetConfirmed(), true);
  assert(Boolean(w.vlessSniSelectedEvidence()), 'report selection carries evidence');
  if (manual) {
    input.value = manualTarget;
    input.dispatchEvent(new w.Event('input', { bubbles: true }));
    assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'manual entry is confirmed');
    assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'manual entry carries no report evidence');
  }

  if (refreshMode) {
    $('vlessSniRefreshBtn').click();
    await until(function() {
      return refreshPosts === 1 && typeof releaseRefreshAck === 'function';
    }, 'refresh POST outstanding');
    assert.strictEqual($('vlessSniRefreshBtn').disabled, true, 'the refresh control is busy');
  }
  const revokeBtn = $('vlessSniAuthorized').querySelector('button[data-sni-auth-action="revoke"]');
  assert(revokeBtn, 'the retained local grant offers Revoke');
  assert.strictEqual(revokeBtn.disabled, false, 'Revoke stays available');
  revokeBtn.click();

  if (refuse) {
    await until(function() {
      return workflowGets === 2 && $('vlessSniAuthError').hidden === false;
    }, 'failed revoke reconciled from an authoritative read');
    await settle();
    await settle();
    assert.strictEqual(panel.dataset.state, 'ready', 'a successful unchanged-grant read keeps the panel ready');
    assert.strictEqual($('vlessSniPanelStatus').textContent, '');
    assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 1, 'the local grant is retained');
    assert.strictEqual($('vlessSniAuthorized').querySelector('li').dataset.domain, target);
    assert.strictEqual(panel.dataset.scanEligible, 'true', 'scan eligibility is retained');
    assert.strictEqual($('vlessScanRunBtn').disabled, false, 'scan stays available');
    assert.strictEqual(region.dataset.state, 'complete', 'the report is preserved');
    assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 1, 'the report row is preserved');
    const evidence = w.vlessSniSelectedEvidence();
    assert(evidence && evidence.domain === target, 'report-derived evidence is preserved');
    assert.strictEqual(input.value, target);
    assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'report-derived consent is preserved');
    assert.strictEqual($('vlessSniAuthError').hidden, false, 'the refused revoke stays reported');
    assert.strictEqual($('vlessSniAuthError').textContent, tr('sni_auth_failed') + ': ' + authFailureDetail);
    assert.strictEqual($('vlessSniAuthStatus').textContent, '', 'no success status is claimed');
    assert.strictEqual(scanPosts, 1, 'no automatic scan starts');
    assert.strictEqual(revokePosts, 1);
    assert.strictEqual(refreshPosts, 0);
    assert.strictEqual(installPosts, 0);
    assert.strictEqual(workflowGets, 2);
    console.log('__MARKER__');
    process.exit(0);
  }

  if (refreshMode) {
    await until(function() {
      return workflowGets === 2 && typeof releaseReconcileGet === 'function';
    }, 'reconciliation GET held after unconfirmed revoke');
    assert.strictEqual($('vlessSniAuthError').hidden, false, 'the unconfirmed revoke is reported');
    releaseRefreshAck();
    await until(function() {
      return workflowGets === 3 && panel.dataset.state === 'error';
    }, 'refresh reload read failed');
    // Deliver the superseded reconciliation response late: it must not republish.
    releaseReconcileGet();
    await settle();
    await settle();
  } else {
    await until(function() {
      return workflowGets === 2 && panel.dataset.state === 'error';
    }, 'reconciliation read failed');
  }

  assert.strictEqual(panel.dataset.state, 'error', 'the panel shows the terminal read error');
  assert.strictEqual(panel.getAttribute('aria-busy'), 'false');
  assert.strictEqual($('vlessSniPanelStatus').textContent,
    tr('sni_server_panel_load_failed') + ': ' + readFailureDetail);
  assert.strictEqual($('vlessSniLoadActions').hidden, false, 'Retry is offered');
  assert.strictEqual($('vlessSniScanBlock').hidden, true, 'the scan block is hidden');
  assert.strictEqual($('vlessScanRunBtn').disabled, true, 'Scan stays unavailable');
  assert.strictEqual(panel.dataset.scanEligible, 'false');
  assert.strictEqual(w.vlessSniWorkflowAllowsScan(), false);
  assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 0);
  assert.strictEqual($('vlessSniAuthError').hidden, true, 'the load error replaces the authorization error');
  assert.strictEqual($('vlessSniAuthStatus').textContent, '', 'no success status is claimed');
  assert.strictEqual(region.dataset.state, 'authorization_changed', 'the old report is retired');
  assert.strictEqual($('vlessScanStatus').textContent, tr('sni_scan_state_authorization_changed'));
  assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 0, 'report rows are gone');
  assert.strictEqual($('vlessScanActions').children.length, 0, 'no scan action is offered on the retired report');
  assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'report-derived evidence is unavailable');
  if (manual) {
    assert.strictEqual(input.value, manualTarget, 'the manual target is preserved');
    assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'manual consent is preserved');
  } else {
    assert.strictEqual(input.value, target, 'the selected text is preserved');
    assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'report-derived confirmation is retired');
    toasts.length = 0;
    w.eval("currentInstallProto = 'vless'");
    await w.installProtocol();
    assert.strictEqual(installPosts, 0, 'Install is refused before Retry');
    assert.strictEqual(toasts.length, 1, 'Install reports the explicit-selection rule');
    assert.strictEqual(toasts[0].message, tr('sni_target_hint'));
  }
  // Neither the evidence retry path nor the workflow control may start a scan.
  if (typeof w.startVlessSniScan === 'function') await w.startVlessSniScan();
  await settle();
  assert.strictEqual(scanPosts, 1, 'no auto scan starts before Retry');
  assert.strictEqual(revokePosts, 1);
  assert.strictEqual(refreshPosts, refreshMode ? 1 : 0);
  assert.strictEqual(workflowGets, refreshMode ? 3 : 2);
  assert.strictEqual(installPosts, 0);

  $('vlessSniLoadRetryBtn').click();
  await until(function() {
    return panel.dataset.state === 'ready' && workflowGets === (refreshMode ? 4 : 3);
  }, 'retry recovered the panel');
  await settle();
  assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 0, 'the revoked grant stays absent');
  assert.strictEqual($('vlessSniAuthEmpty').hidden, false);
  assert.strictEqual($('vlessSniAuthEmpty').textContent, tr('sni_auth_no_any'));
  const candidate = Array.from($('vlessSniCandidates').querySelectorAll('li')).find(function(li) {
    return li.dataset.hostname === target;
  });
  assert(candidate, 'the revoked target remains a reference candidate');
  assert.strictEqual(candidate.dataset.authorized, 'false');
  assert(candidate.querySelector('button[data-sni-auth-action="authorize"]'), 'the candidate offers Authorize');
  assert.strictEqual(candidate.querySelector('button[data-sni-auth-action="revoke"]'), null);
  assert.strictEqual(panel.dataset.scanEligible, 'false');
  assert.strictEqual($('vlessScanRunBtn').disabled, true);
  assert.strictEqual(region.dataset.state, 'authorization_changed');
  assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 0, 'the report stays retired after Retry');
  assert.strictEqual(w.vlessSniSelectedEvidence(), null);
  if (manual) {
    assert.strictEqual(input.value, manualTarget, 'the manual target survives Retry');
    assert.strictEqual(w.vlessSniTargetConfirmed(), true);
  } else {
    assert.strictEqual(input.value, target, 'the selected text survives Retry');
    assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'Retry does not restore report-derived consent');
  }
  assert.strictEqual(scanPosts, 1, 'no automatic scan starts');
  assert.strictEqual(installPosts, 0, 'no automatic install runs');
  console.log('__MARKER__');
  process.exit(0);
})().catch(function(err) {
  console.error((err && err.stack) || err);
  process.exit(1);
});
`

func runSNIWorkflowFailedReadback(t *testing.T, mode string, manual bool, marker string) {
	t.Helper()
	script := strings.ReplaceAll(sniWorkflowFailedReadbackScript, "__MODE__", mode)
	script = strings.ReplaceAll(script, "__MANUAL__", fmt.Sprintf("%t", manual))
	script = strings.ReplaceAll(script, "__MARKER__", marker)
	runSNIWorkflowScript(t, script, marker)
}

func TestSNIWorkflowFailedReconciliationRetiresReport(t *testing.T) {
	runSNIWorkflowFailedReadback(t, "direct-fail", false, "SNI_WORKFLOW_FAILED_READ_DIRECT_OK")
}

func TestSNIWorkflowFailedReconciliationPreservesManualTarget(t *testing.T) {
	runSNIWorkflowFailedReadback(t, "direct-fail", true, "SNI_WORKFLOW_FAILED_READ_DIRECT_MANUAL_OK")
}

func TestSNIWorkflowFailedRefreshReloadRetiresReport(t *testing.T) {
	runSNIWorkflowFailedReadback(t, "refresh-fail", false, "SNI_WORKFLOW_FAILED_READ_REFRESH_OK")
}

func TestSNIWorkflowFailedRefreshReloadPreservesManualTarget(t *testing.T) {
	runSNIWorkflowFailedReadback(t, "refresh-fail", true, "SNI_WORKFLOW_FAILED_READ_REFRESH_MANUAL_OK")
}

func TestSNIWorkflowFailedRevokeUnchangedReadPreservesReport(t *testing.T) {
	runSNIWorkflowFailedReadback(t, "direct-refuse", false, "SNI_WORKFLOW_FAILED_READ_CONTROL_OK")
}
