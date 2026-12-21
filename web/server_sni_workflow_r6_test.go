package web

// Regression coverage for a licensed catalog refresh whose reload read arrives
// while the reconciliation read of an unconfirmed grant mutation is still
// outstanding. The surviving read replaces the visible grant view; when the
// grant set actually changed it must also retire report-derived evidence and
// confirmation, and when the mutation failed before commit it must keep both.

import (
	"fmt"
	"strings"
	"testing"
)

const sniWorkflowRefreshOverlapScript = `
const refuse = __REFUSE__;
const manual = __MANUAL__;
(async () => {
  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  const input = $('installVlessSni');
  const region = $('vlessScanRegion');
  const target = 'target.example.net';
  const manualTarget = 'manual.example.net';
  const now = new Date().toISOString();
  const authFailureDetail = refuse ? 'Failed to revoke scan authorization' : 'lost acknowledgement after commit';
  let releaseReconcileGet = null;
  let releaseRefreshAck = null;
  let workflowGets = 0;
  let revokePosts = 0;
  let scanPosts = 0;
  let refreshPosts = 0;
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
      if (workflowGets === 2) {
        // The failure reconciliation GET captured the pre-revoke grant view and
        // stays outstanding until the refresh reload has published.
        const stale = view(false, true);
        return new Promise(function(resolve) {
          releaseReconcileGet = function() { resolve(jsonResponse(200, stale)); };
        });
      }
      if (workflowGets === 3) return jsonResponse(200, view(true, refuse));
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
        return jsonResponse(500, { error: 'database_error', detail: 'Failed to revoke scan authorization' });
      }
      // Committed on the server, but the acknowledgement is lost.
      return Promise.reject(new Error('lost acknowledgement after commit'));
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

  // Start the licensed catalog refresh; its acknowledgement is held so the
  // refresh is still pending when the revoke is requested.
  $('vlessSniRefreshBtn').click();
  await until(function() {
    return refreshPosts === 1 && typeof releaseRefreshAck === 'function';
  }, 'refresh POST outstanding');
  assert.strictEqual($('vlessSniRefreshBtn').disabled, true, 'the refresh control is busy');
  const revokeBtn = $('vlessSniAuthorized').querySelector('button[data-sni-auth-action="revoke"]');
  assert(revokeBtn, 'the retained local grant offers Revoke');
  assert.strictEqual(revokeBtn.disabled, false, 'Revoke stays available while the refresh is pending');
  revokeBtn.click();

  // The revoke settles unconfirmed and its reconciliation GET is held.
  await until(function() {
    return revokePosts === 1 && workflowGets === 2 && typeof releaseReconcileGet === 'function';
  }, 'reconciliation GET held after unconfirmed revoke');
  assert.strictEqual($('vlessSniAuthError').hidden, false, 'the unconfirmed revoke is reported');

  // The refresh acknowledges and its reload read publishes the current grant
  // view while the reconciliation GET is still held.
  releaseRefreshAck();
  await until(function() {
    return workflowGets === 3 && panel.dataset.snapshotState === 'present';
  }, 'refresh reload published the current grant view');
  assert.strictEqual($('vlessSniRefreshStatus').textContent,
    tr('sni_catalog_refresh_success', { country: 'ru', snapshot: '202611', imported: 3, skipped: 1 }),
    'refresh success is acknowledged');

  // Deliver the superseded reconciliation response late.
  releaseReconcileGet();
  await settle();
  await settle();

  assert.strictEqual(panel.dataset.state, 'ready', 'panel stays ready after the superseded read arrives');
  assert.strictEqual($('vlessSniRefreshStatus').textContent,
    tr('sni_catalog_refresh_success', { country: 'ru', snapshot: '202611', imported: 3, skipped: 1 }),
    'refresh success is retained');
  assert.strictEqual($('vlessSniAuthError').hidden, false, 'the unconfirmed failure stays reported');
  assert.strictEqual($('vlessSniAuthError').textContent, tr('sni_auth_failed') + ': ' + authFailureDetail);
  assert.strictEqual($('vlessSniAuthStatus').textContent, '', 'no success status is claimed');
  assert.strictEqual(scanPosts, 1, 'no automatic scan starts');
  assert.strictEqual(refreshPosts, 1);
  assert.strictEqual(revokePosts, 1);
  assert.strictEqual(workflowGets, 3);
  const candidate = Array.from($('vlessSniCandidates').querySelectorAll('li')).find(function(li) {
    return li.dataset.hostname === target;
  });

  if (refuse) {
    // Failed before commit: the grant, its Revoke control and the report stay.
    assert(candidate, 'the retained grant stays listed as a candidate');
    assert.strictEqual(candidate.dataset.authorized, 'true');
    assert(candidate.querySelector('button[data-sni-auth-action="revoke"]'), 'the candidate still offers Revoke');
    assert.strictEqual(candidate.querySelector('button[data-sni-auth-action="authorize"]'), null);
    assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 1, 'the local grant is retained');
    assert.strictEqual($('vlessSniAuthorized').querySelector('li').dataset.domain, target);
    assert.strictEqual(panel.dataset.scanEligible, 'true', 'scan eligibility is retained');
    assert.strictEqual($('vlessScanRunBtn').disabled, false, 'scan stays available');
    assert.strictEqual(region.dataset.state, 'complete', 'the report stays rendered');
    assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 1, 'the report row is retained');
    const evidence = w.vlessSniSelectedEvidence();
    assert(evidence && evidence.domain === target, 'report-derived evidence is retained');
    assert.strictEqual(input.value, target);
    assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'report-derived consent is retained');
  } else {
    // Committed but unacknowledged: the surviving read retires the report.
    assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 0, 'zero local grants are shown');
    assert.strictEqual($('vlessSniAuthEmpty').hidden, false);
    assert.strictEqual($('vlessSniAuthEmpty').textContent, tr('sni_auth_no_any'));
    assert(candidate, 'the revoked target remains a reference candidate');
    assert.strictEqual(candidate.dataset.authorized, 'false');
    assert(candidate.querySelector('button[data-sni-auth-action="authorize"]'), 'the candidate offers Authorize');
    assert.strictEqual(candidate.querySelector('button[data-sni-auth-action="revoke"]'), null,
      'the candidate no longer offers Revoke');
    assert.strictEqual(candidate.querySelector('.badge').textContent, tr('sni_catalog_reference_badge'));
    assert.strictEqual(panel.dataset.scanEligible, 'false', 'scan eligibility is retired');
    assert.strictEqual($('vlessScanRunBtn').disabled, true, 'scan is disabled');
    assert.strictEqual(region.dataset.state, 'authorization_changed');
    assert.strictEqual($('vlessScanStatus').textContent, tr('sni_scan_state_authorization_changed'));
    assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 0, 'report rows are retired');
    assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'report-derived evidence is retired');
    if (manual) {
      assert.strictEqual(input.value, manualTarget, 'the manual target is preserved');
      assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'manual consent is preserved');
    } else {
      assert.strictEqual(input.value, target, 'the selected text is preserved');
      assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'report-derived confirmation is retired');
    }
  }
  console.log('__MARKER__');
  process.exit(0);
})().catch(function(err) {
  console.error((err && err.stack) || err);
  process.exit(1);
});
`

func runSNIWorkflowRefreshOverlap(t *testing.T, refuse, manual bool, marker string) {
	t.Helper()
	script := strings.ReplaceAll(sniWorkflowRefreshOverlapScript, "__REFUSE__", fmt.Sprintf("%t", refuse))
	script = strings.ReplaceAll(script, "__MANUAL__", fmt.Sprintf("%t", manual))
	script = strings.ReplaceAll(script, "__MARKER__", marker)
	runSNIWorkflowScript(t, script, marker)
}

func TestSNIWorkflowRefreshSupersedingRevokeReconciliationRetiresReport(t *testing.T) {
	runSNIWorkflowRefreshOverlap(t, false, false, "SNI_WORKFLOW_OVERLAP_REVOKE_OK")
}

func TestSNIWorkflowRefreshSupersedingRevokeReconciliationPreservesManualTarget(t *testing.T) {
	runSNIWorkflowRefreshOverlap(t, false, true, "SNI_WORKFLOW_OVERLAP_MANUAL_OK")
}

func TestSNIWorkflowRefreshSupersedingFailedRevokeKeepsReportAndGrant(t *testing.T) {
	runSNIWorkflowRefreshOverlap(t, true, false, "SNI_WORKFLOW_OVERLAP_NO_COMMIT_OK")
}
