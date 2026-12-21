package web

// Regression coverage for collapsing the disclosure while the reconciliation
// read of an unconfirmed grant mutation is outstanding: abandoning that read
// must retire report-derived evidence and confirmation before Install can use
// the old report. A manual target and an authoritative settled read keep their
// existing behavior.

import (
	"fmt"
	"strings"
	"testing"
)

const sniWorkflowCollapseUnconfirmedScript = `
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
  let releaseReconcileGet = null;
  let workflowGets = 0;
  let revokePosts = 0;
  let scanPosts = 0;
  let installPosts = 0;
  function view(hasGrant) {
    return baseState({
      snapshot: baseSnapshot(),
      refresh_enabled: false,
      candidates: [baseCandidate(target, { authorized: hasGrant })],
      count: 1, total: 1, limit: 50,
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
      if (workflowGets === 1) return jsonResponse(200, view(true));
      if (workflowGets === 2) {
        // The reconciliation GET stays outstanding; the operator collapses the
        // disclosure while it is pending and the old reply is delivered late.
        const stale = view(true);
        return new Promise(function(resolve) {
          releaseReconcileGet = function() { resolve(jsonResponse(200, stale)); };
        });
      }
      if (workflowGets === 3) return jsonResponse(200, view(false));
      throw new Error('unexpected extra workflow GET ' + workflowGets);
    }
    if (entry.url === '/api/servers/42/reality/scan-sni' && entry.method === 'POST') {
      scanPosts += 1;
      assert.deepStrictEqual(JSON.parse(entry.body), {});
      return jsonResponse(200, report);
    }
    if (entry.url === '/api/servers/42/reality/sni-authorizations/revoke' && entry.method === 'POST') {
      revokePosts += 1;
      assert.deepStrictEqual(JSON.parse(entry.body), { domain: target });
      if (mode === 'malformed') {
        // The revoke committed, but the reply body is unusable.
        return jsonResponse(200, { revoked: true, unexpected: true });
      }
      // The revoke committed, but the acknowledgement is lost.
      return Promise.reject(new Error('lost acknowledgement after commit'));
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

  const revokeBtn = $('vlessSniAuthorized').querySelector('button[data-sni-auth-action="revoke"]');
  assert(revokeBtn, 'the retained local grant offers Revoke');
  revokeBtn.click();
  await until(function() {
    return workflowGets === 2 && typeof releaseReconcileGet === 'function' &&
      $('vlessSniAuthError').hidden === false;
  }, 'reconciliation GET held after unconfirmed revoke');
  assert.strictEqual(revokePosts, 1);
  assert.strictEqual($('vlessSniAuthStatus').textContent, '', 'no success status is claimed');

  // Collapse the disclosure, not the install modal, while the read is pending.
  opener.click();
  assert.strictEqual(panel.hidden, true, 'the disclosure collapses');
  assert.strictEqual(panel.dataset.state, 'closed');
  assert.strictEqual(opener.getAttribute('aria-expanded'), 'false');
  assert.strictEqual(region.dataset.state, 'authorization_changed', 'the old report is retired on collapse');
  assert.strictEqual($('vlessScanStatus').textContent, tr('sni_scan_state_authorization_changed'));
  assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 0, 'report rows are gone');
  assert.strictEqual($('vlessScanActions').children.length, 0, 'no scan action is offered on the retired report');
  assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'report-derived evidence is unavailable');
  assert.strictEqual(panel.dataset.scanEligible, 'false');
  assert.strictEqual(w.vlessSniWorkflowAllowsScan(), false);
  assert.strictEqual($('vlessScanRunBtn').disabled, true);
  assert.strictEqual(input.value, manual ? manualTarget : target, 'selected text is preserved');
  if (manual) {
    assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'manual consent is preserved');
  } else {
    assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'report-derived confirmation is retired');
  }

  // Deliver the stale pre-revoke reply after the cancellation; the existing
  // response fence must discard it and no replacement GET runs while closed.
  releaseReconcileGet();
  await settle();
  await settle();
  assert.strictEqual(panel.hidden, true, 'the panel stays collapsed');
  assert.strictEqual(workflowGets, 2, 'the late reply cannot publish or start another read');
  assert.strictEqual(region.dataset.state, 'authorization_changed');
  assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 0);
  assert.strictEqual(w.vlessSniSelectedEvidence(), null);
  if (manual) {
    assert.strictEqual(w.vlessSniTargetConfirmed(), true);
  } else {
    assert.strictEqual(w.vlessSniTargetConfirmed(), false);
  }

  if (typeof w.startVlessSniScan === 'function') await w.startVlessSniScan();
  await settle();
  assert.strictEqual(scanPosts, 1, 'no scan starts after collapse');

  if (!manual) {
    toasts.length = 0;
    w.eval("currentInstallProto = 'vless'");
    await w.installProtocol();
    assert.strictEqual(installPosts, 0, 'Install is refused with the old report retired');
    assert.strictEqual(toasts.length, 1, 'Install reports the explicit-selection rule');
    assert.strictEqual(toasts[0].message, tr('sni_target_hint'));
  }

  // Reopening reads the authoritative revoked view; the report stays retired
  // and the preserved text is not promoted to report-derived consent.
  opener.click();
  await until(function() {
    return panel.dataset.state === 'ready' && workflowGets === 3;
  }, 'reopened panel ready');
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
  assert.strictEqual(region.dataset.state, 'authorization_changed', 'the report stays retired after reopening');
  assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 0);
  assert.strictEqual(w.vlessSniSelectedEvidence(), null);
  assert.strictEqual(input.value, manual ? manualTarget : target, 'the input text survives reopening');
  if (manual) {
    assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'manual consent survives reopening');
  } else {
    assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'reopening does not restore report-derived consent');
  }
  assert.strictEqual(scanPosts, 1, 'no automatic scan starts');
  assert.strictEqual(revokePosts, 1);
  assert.strictEqual(installPosts, 0, 'no automatic install runs');
  console.log('__MARKER__');
  process.exit(0);
})().catch(function(err) {
  console.error((err && err.stack) || err);
  process.exit(1);
});
`

func runSNIWorkflowCollapseUnconfirmed(t *testing.T, mode string, manual bool, marker string) {
	t.Helper()
	script := strings.ReplaceAll(sniWorkflowCollapseUnconfirmedScript, "__MODE__", mode)
	script = strings.ReplaceAll(script, "__MANUAL__", fmt.Sprintf("%t", manual))
	script = strings.ReplaceAll(script, "__MARKER__", marker)
	runSNIWorkflowScript(t, script, marker)
}

func TestSNIWorkflowCollapseAfterUnconfirmedRevokeRetiresConsent(t *testing.T) {
	runSNIWorkflowCollapseUnconfirmed(t, "malformed", false, "SNI_WORKFLOW_COLLAPSE_UNCONFIRMED_OK")
}

func TestSNIWorkflowCollapseAfterUnconfirmedRevokePreservesManualTarget(t *testing.T) {
	runSNIWorkflowCollapseUnconfirmed(t, "reject", true, "SNI_WORKFLOW_COLLAPSE_UNCONFIRMED_MANUAL_OK")
}
