package web

// Regression coverage for an older same-session workflow read arriving after a
// later successful revoke: both a failure reconciliation read and the read that
// follows a catalog refresh must be fenced by the grant settlement, so neither
// can republish the revoked grant, its action or scan eligibility.

import (
	"fmt"
	"strings"
	"testing"
)

const sniWorkflowStaleReadScript = `
const failMode = __FAIL_MODE__;
const manual = __MANUAL__;
(async () => {
  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  const input = $('installVlessSni');
  const region = $('vlessScanRegion');
  const target = 'target.example.net';
  const manualTarget = 'manual.example.net';
  const now = new Date().toISOString();
  let granted = true;
  let releaseOldReconcileGet = null;
  let releaseReloadGet = null;
  let workflowGets = 0;
  let revokePosts = 0;
  let scanPosts = 0;
  let refreshPosts = 0;
  function withGrant(hasSnapshot) {
    return baseState({
      snapshot: hasSnapshot ? baseSnapshot() : null,
      refresh_enabled: true,
      candidates: hasSnapshot ? [baseCandidate(target, { authorized: true })] : [],
      count: hasSnapshot ? 1 : 0, total: hasSnapshot ? 1 : 0, limit: 50,
      authorized: granted ? [authRecord(target)] : [],
      global_authorized_count: 0,
      scan_eligible: granted
    });
  }
  function revokedState() {
    return baseState({
      snapshot: baseSnapshot(),
      refresh_enabled: true,
      candidates: [baseCandidate(target, { authorized: false })],
      count: 1, total: 1, limit: 50,
      authorized: [],
      global_authorized_count: 0,
      scan_eligible: false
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
      if (failMode) {
        if (workflowGets === 1) return jsonResponse(200, withGrant(true));
        if (workflowGets === 2) {
          const stale = withGrant(true);
          return new Promise(function(resolve) {
            releaseOldReconcileGet = function() { resolve(jsonResponse(200, stale)); };
          });
        }
        throw new Error('unexpected extra workflow GET ' + workflowGets);
      }
      if (workflowGets === 1) return jsonResponse(200, withGrant(false));
      if (workflowGets === 2) {
        const stale = withGrant(true);
        return new Promise(function(resolve) {
          releaseReloadGet = function() { resolve(jsonResponse(200, stale)); };
        });
      }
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
      return jsonResponse(200, refreshBody('ru'));
    }
    if (entry.url === '/api/servers/42/reality/sni-authorizations/revoke' && entry.method === 'POST') {
      revokePosts += 1;
      assert.deepStrictEqual(JSON.parse(entry.body), { domain: target });
      if (failMode && revokePosts === 1) {
        return jsonResponse(500, { error: 'internal_error', detail: 'store write failed' });
      }
      granted = false;
      return jsonResponse(200, revokedState());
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

  if (failMode) {
    // First revoke fails before commit; its failure reconciliation GET is
    // outstanding and captured the still-granted state while Revoke is usable.
    $('vlessSniAuthorized').querySelector('button[data-sni-auth-action="revoke"]').click();
    await until(function() {
      return $('vlessSniAuthError').hidden === false &&
        typeof releaseOldReconcileGet === 'function' &&
        $('vlessSniAuthorized').querySelectorAll('button[data-sni-auth-action="revoke"]:not([disabled])').length > 0;
    }, 'first revoke failed while reconciliation GET is outstanding');
    assert.strictEqual(revokePosts, 1);
    assert.strictEqual(workflowGets, 2, 'failure reconciliation GET is outstanding');
    $('vlessSniAuthorized').querySelector('button[data-sni-auth-action="revoke"]').click();
    await until(function() {
      return revokePosts === 2 && panel.dataset.state === 'ready' &&
        $('vlessSniAuthorized').querySelectorAll('li').length === 0;
    }, 'second revoke committed its valid DTO');
    assert.strictEqual($('vlessSniAuthError').hidden, true);
    assert.strictEqual($('vlessSniAuthStatus').textContent, tr('sni_auth_revoked', { domain: target }));
    releaseOldReconcileGet();
    await settle();
    await settle();
  } else {
    // A retained local grant is visible while the country lacks a snapshot.
    const refreshBtn = $('vlessSniRefreshBtn');
    assert.strictEqual(refreshBtn.hidden, false, 'refresh is offered for a missing snapshot');
    refreshBtn.click();
    await until(function() {
      return refreshPosts === 1 && typeof releaseReloadGet === 'function';
    }, 'refresh acknowledged while reload GET is outstanding');
    assert.strictEqual($('vlessSniRefreshStatus').textContent,
      tr('sni_catalog_refresh_success', { country: 'ru', snapshot: '202611', imported: 3, skipped: 1 }));
    $('vlessSniAuthorized').querySelector('button[data-sni-auth-action="revoke"]').click();
    await until(function() {
      return revokePosts === 1 && panel.dataset.state === 'ready' &&
        $('vlessSniAuthorized').querySelectorAll('li').length === 0;
    }, 'revoke committed its valid DTO');
    assert.strictEqual($('vlessSniAuthStatus').textContent, tr('sni_auth_revoked', { domain: target }));
    releaseReloadGet();
    await settle();
    await settle();
  }

  assert.strictEqual(panel.dataset.state, 'ready', 'panel stays ready after the older read arrives');
  assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 0, 'revoked local grant stays removed');
  assert.strictEqual($('vlessSniAuthEmpty').hidden, false);
  assert.strictEqual($('vlessSniAuthEmpty').textContent, tr('sni_auth_no_any'));
  const candidate = Array.from($('vlessSniCandidates').querySelectorAll('li')).find(function(li) {
    return li.dataset.hostname === target;
  });
  assert(candidate, 'revoked target remains a reference candidate');
  assert.strictEqual(candidate.dataset.authorized, 'false');
  assert(candidate.querySelector('button[data-sni-auth-action="authorize"]'), 'candidate offers Authorize');
  assert.strictEqual(candidate.querySelector('button[data-sni-auth-action="revoke"]'), null, 'candidate no longer offers Revoke');
  assert.strictEqual(candidate.querySelector('.badge').textContent, tr('sni_catalog_reference_badge'));
  assert.strictEqual(panel.dataset.scanEligible, 'false', 'scan eligibility stays false');
  assert.strictEqual($('vlessScanRunBtn').disabled, true, 'scan stays disabled after the older read');
  assert.strictEqual(scanPosts, 1, 'no automatic scan starts');
  assert.strictEqual(region.dataset.state, 'authorization_changed');
  assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 0, 'report rows stay retired');
  assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'report-derived evidence stays retired');
  assert.strictEqual($('vlessSniAuthStatus').textContent,
    tr('sni_auth_revoked', { domain: target }), 'revoke-success status is retained');
  assert.strictEqual($('vlessSniAuthError').hidden, true, 'no older authorization error is restored');
  assert.strictEqual($('vlessSniAuthError').textContent, '');
  if (manual) {
    assert.strictEqual(input.value, manualTarget, 'manual target is preserved');
    assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'manual consent is preserved');
  } else {
    assert.strictEqual(input.value, target, 'selected text is preserved');
    assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'report-derived consent is retired');
  }
  assert.strictEqual(revokePosts, failMode ? 2 : 1);
  console.log('__MARKER__');
  process.exit(0);
})().catch(function(err) {
  console.error((err && err.stack) || err);
  process.exit(1);
});
`

func runSNIWorkflowStaleRead(t *testing.T, failMode, manual bool, marker string) {
	t.Helper()
	script := strings.ReplaceAll(sniWorkflowStaleReadScript, "__FAIL_MODE__", fmt.Sprintf("%t", failMode))
	script = strings.ReplaceAll(script, "__MANUAL__", fmt.Sprintf("%t", manual))
	script = strings.ReplaceAll(script, "__MARKER__", marker)
	runSNIWorkflowScript(t, script, marker)
}

func TestSNIWorkflowFailedRevokeReconciliationReadCannotOverrideLaterRevoke(t *testing.T) {
	runSNIWorkflowStaleRead(t, true, false, "SNI_WORKFLOW_STALE_RECONCILE_READ_OK")
}

func TestSNIWorkflowRefreshReloadReadCannotOverrideLaterRevoke(t *testing.T) {
	runSNIWorkflowStaleRead(t, false, false, "SNI_WORKFLOW_STALE_REFRESH_READ_OK")
}

func TestSNIWorkflowStaleReconcileReadPreservesManualTarget(t *testing.T) {
	runSNIWorkflowStaleRead(t, true, true, "SNI_WORKFLOW_STALE_RECONCILE_MANUAL_OK")
}

func TestSNIWorkflowStaleRefreshReadPreservesManualTarget(t *testing.T) {
	runSNIWorkflowStaleRead(t, false, true, "SNI_WORKFLOW_STALE_REFRESH_MANUAL_OK")
}
