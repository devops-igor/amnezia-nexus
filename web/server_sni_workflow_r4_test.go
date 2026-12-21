package web

// Regression coverage for a grant mutation that is still pending when the
// disclosure is collapsed and reopened: the pending marker survives the toggle,
// a pre-settlement workflow read is not rendered as current, and settlement
// reconciles the reopened panel from authoritative state.

import (
	"fmt"
	"strings"
	"testing"
)

const sniWorkflowPendingReopenScript = `
const failAck = __FAIL__;
const manual = __MANUAL__;
const pendingOnly = __PENDING_ONLY__;
(async () => {
  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  const input = $('installVlessSni');
  const region = $('vlessScanRegion');
  const target = 'target.example.net';
  const manualTarget = 'manual.example.net';
  const now = new Date().toISOString();
  let granted = true;
  let releaseRevoke = null;
  let releaseReopenGet = null;
  let revokePosts = 0;
  let scanPosts = 0;
  let workflowGets = 0;
  function state() {
    return baseState({
      snapshot: baseSnapshot(),
      candidates: [baseCandidate(target, { authorized: granted })],
      count: 1, total: 1, limit: 50,
      authorized: granted ? [authRecord(target)] : [],
      global_authorized_count: 0,
      scan_eligible: granted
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
      if (workflowGets === 2) {
        return new Promise(function(resolve) {
          releaseReopenGet = function() { resolve(jsonResponse(200, state())); };
        });
      }
      return jsonResponse(200, state());
    }
    if (entry.url === '/api/servers/42/reality/scan-sni' && entry.method === 'POST') {
      scanPosts += 1;
      assert.deepStrictEqual(JSON.parse(entry.body), {});
      return jsonResponse(200, report);
    }
    if (entry.url === '/api/servers/42/reality/sni-authorizations/revoke' && entry.method === 'POST') {
      revokePosts += 1;
      assert.deepStrictEqual(JSON.parse(entry.body), { domain: target });
      return new Promise(function(resolve, reject) {
        releaseRevoke = function() {
          granted = false;
          if (failAck) reject(new Error('lost acknowledgement'));
          else resolve(jsonResponse(200, state()));
        };
      });
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };
  confirmResult = true;

  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'initial workflow ready');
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

  $('vlessSniAuthorized').querySelector('button[data-sni-auth-action="revoke"]').click();
  await until(function() { return confirmCalls.length === 1 && typeof releaseRevoke === 'function'; }, 'revoke pending');
  assert.strictEqual(revokePosts, 1);
  assert.strictEqual($('vlessScanRunBtn').disabled, true, 'scan is disabled while the mutation is pending');

  // Collapse while the revoke POST is pending, then reopen: the reopening GET
  // is answered with the still-valid pre-settlement grant.
  opener.click();
  assert.strictEqual(panel.hidden, true, 'disclosure collapses while revoke is pending');
  opener.click();
  assert.strictEqual(panel.hidden, false, 'disclosure reopens before revoke settles');
  await until(function() {
    return workflowGets === 2 && typeof releaseReopenGet === 'function';
  }, 'reopening GET issued');
  releaseReopenGet();
  await settle();

  if (pendingOnly) {
    assert.notStrictEqual(panel.dataset.state, 'ready', 'a pre-settlement read must not render as ready');
    assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 0, 'no stale grant row while pending');
    assert.strictEqual($('vlessSniAuthEmpty').querySelectorAll('li').length, 0);
    assert.strictEqual($('vlessScanRunBtn').disabled, true, 'scan stays disabled while pending');
    assert.strictEqual(panel.dataset.scanEligible, 'false');
    assert.strictEqual(scanPosts, 1, 'no scan starts while pending');
    console.log('__MARKER__');
    process.exit(0);
    return;
  }

  // Let the held POST settle: valid DTO or lost acknowledgement.
  releaseRevoke();
  await settle();
  await settle();

  assert.strictEqual(panel.dataset.state, 'ready', 'settlement reconciles the open panel');
  assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 0, 'revoked local grant is removed');
  assert.strictEqual($('vlessSniAuthEmpty').hidden, false);
  assert.strictEqual($('vlessSniAuthEmpty').textContent, tr('sni_auth_no_any'));
  const candidate = Array.from($('vlessSniCandidates').querySelectorAll('li')).find(function(li) {
    return li.dataset.hostname === target;
  });
  assert(candidate, 'candidate row remains visible');
  assert.strictEqual(candidate.dataset.authorized, 'false');
  assert(candidate.querySelector('button[data-sni-auth-action="authorize"]'), 'candidate offers Authorize');
  assert.strictEqual(candidate.querySelector('button[data-sni-auth-action="revoke"]'), null, 'candidate no longer offers Revoke');
  assert.strictEqual(candidate.querySelector('.badge').textContent, tr('sni_catalog_reference_badge'));
  assert.strictEqual(panel.dataset.scanEligible, 'false');
  assert.strictEqual($('vlessScanRunBtn').disabled, true, 'scan is disabled after settled local-only revoke');
  assert.strictEqual(scanPosts, 1, 'revoke settlement starts no automatic scan');
  assert.strictEqual(region.dataset.state, 'authorization_changed');
  assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 0, 'report rows are retired');
  assert.strictEqual($('vlessScanStatus').textContent, tr('sni_scan_state_authorization_changed'));
  assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'report-derived evidence is retired');
  if (manual) {
    assert.strictEqual(input.value, manualTarget, 'manual target is preserved');
    assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'manual consent is preserved');
  } else {
    assert.strictEqual(input.value, target, 'selected text is preserved');
    assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'report-derived consent is retired');
  }
  if (failAck) {
    assert.strictEqual($('vlessSniAuthError').hidden, false, 'lost acknowledgement shows reconciliation failure');
    assert($('vlessSniAuthError').textContent.indexOf(tr('sni_auth_failed')) === 0, 'failure names the authorization update');
    assert.strictEqual($('vlessSniAuthStatus').textContent, '');
  } else {
    assert.strictEqual($('vlessSniAuthError').hidden, true);
    assert.strictEqual($('vlessSniAuthStatus').textContent, tr('sni_auth_revoked', { domain: target }));
  }
  assert.strictEqual(revokePosts, 1, 'one revoke POST was sent');
  console.log('__MARKER__');
  process.exit(0);
})().catch(function(err) {
  console.error((err && err.stack) || err);
  process.exit(1);
});
`

func runSNIWorkflowPendingReopen(t *testing.T, failAck, manual, pendingOnly bool, marker string) {
	t.Helper()
	script := strings.ReplaceAll(sniWorkflowPendingReopenScript, "__FAIL__", fmt.Sprintf("%t", failAck))
	script = strings.ReplaceAll(script, "__MANUAL__", fmt.Sprintf("%t", manual))
	script = strings.ReplaceAll(script, "__PENDING_ONLY__", fmt.Sprintf("%t", pendingOnly))
	script = strings.ReplaceAll(script, "__MARKER__", marker)
	runSNIWorkflowScript(t, script, marker)
}

func TestSNIWorkflowReopenedPendingRevokeDoesNotShowStaleGrant(t *testing.T) {
	runSNIWorkflowPendingReopen(t, false, false, true, "SNI_WORKFLOW_PENDING_REOPEN_GUARD_OK")
}

func TestSNIWorkflowReopenedPendingRevokeReconcilesOnSuccess(t *testing.T) {
	runSNIWorkflowPendingReopen(t, false, false, false, "SNI_WORKFLOW_PENDING_REOPEN_SUCCESS_OK")
}

func TestSNIWorkflowReopenedPendingRevokeReconcilesOnLostAck(t *testing.T) {
	runSNIWorkflowPendingReopen(t, true, false, false, "SNI_WORKFLOW_PENDING_REOPEN_LOST_ACK_OK")
}

func TestSNIWorkflowReopenedPendingRevokePreservesManualTarget(t *testing.T) {
	runSNIWorkflowPendingReopen(t, false, true, false, "SNI_WORKFLOW_PENDING_REOPEN_MANUAL_OK")
}
