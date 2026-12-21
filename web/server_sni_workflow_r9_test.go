package web

// Regression coverage for Install while a committed grant mutation's outcome
// is unconfirmed: the report was measured under the last published grant view,
// so its derived choice and evidence must be unusable until a read proves the
// grants unchanged. The input text and report stay visible, a distinct manual
// entry still installs without evidence, an unchanged-grant read restores
// report consent, and changed grants, a terminal read error or collapse still
// retire the report.

import (
	"strings"
	"testing"
)

const sniWorkflowUnconfirmedConsentScript = `
const mode = '__MODE__';
const ackMode = '__ACK__';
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
  const installBodies = [];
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
        if (mode === 'terminal-error') {
          return jsonResponse(500, { error: 'database_error', detail: 'Failed to read SNI workflow state' });
        }
        // The reconciliation GET stays outstanding until the test releases it.
        // A stale pre-revoke reply (collapse) and an unchanged grant keep the
        // grant; a changed grant reports the committed revoke.
        const reply = (mode === 'settled-same' || mode === 'collapse') ? view(true) : view(false);
        return new Promise(function(resolve) {
          releaseReconcileGet = function() { resolve(jsonResponse(200, reply)); };
        });
      }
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
      if (ackMode === 'malformed') {
        // The revoke committed, but the reply body is unusable.
        return jsonResponse(200, { revoked: true, unexpected: true });
      }
      // The revoke committed, but the acknowledgement is lost.
      return Promise.reject(new Error('lost acknowledgement after commit'));
    }
    if (entry.url === '/api/servers/42/install' && entry.method === 'POST') {
      installBodies.push(JSON.parse(entry.body));
      return jsonResponse(200, { status: 'ok', log: [] });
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
  const revokeBtn = $('vlessSniAuthorized').querySelector('button[data-sni-auth-action="revoke"]');
  assert(revokeBtn, 'the retained local grant offers Revoke');
  revokeBtn.click();

  if (mode === 'terminal-error') {
    await until(function() {
      return workflowGets === 2 && panel.dataset.state === 'error';
    }, 'reconciliation read failed');
    await settle();
    assert.strictEqual(panel.dataset.state, 'error', 'the panel shows the terminal read error');
    assert.strictEqual($('vlessSniLoadActions').hidden, false, 'Retry is offered');
    assert.strictEqual(region.dataset.state, 'authorization_changed', 'the old report is retired');
    assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 0, 'report rows are gone');
    assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'report-derived evidence is unavailable');
    assert.strictEqual(input.value, target, 'the selected text is preserved');
    assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'report-derived consent is retired');
    toasts.length = 0;
    w.eval("currentInstallProto = 'vless'");
    await w.installProtocol();
    assert.strictEqual(installBodies.length, 0, 'Install is refused after the terminal read error');
    assert.strictEqual(toasts.length, 1, 'Install reports the explicit-selection rule');
    assert.strictEqual(toasts[0].message, tr('sni_target_hint'));
    assert.strictEqual(scanPosts, 1, 'no automatic scan starts');
    assert.strictEqual(revokePosts, 1);
  } else {
    await until(function() {
      return workflowGets === 2 && typeof releaseReconcileGet === 'function' &&
        $('vlessSniAuthError').hidden === false;
    }, 'reconciliation GET held after unconfirmed revoke');
    assert.strictEqual(revokePosts, 1);
    assert.strictEqual($('vlessSniAuthStatus').textContent, '', 'no success status is claimed');

    if (mode === 'collapse') {
      opener.click();
      assert.strictEqual(panel.hidden, true, 'the disclosure collapses');
      assert.strictEqual(region.dataset.state, 'authorization_changed', 'the old report is retired on collapse');
      assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 0, 'report rows are gone');
      assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'report-derived evidence is unavailable');
      assert.strictEqual(input.value, target, 'selected text is preserved');
      assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'report-derived confirmation is retired');
      releaseReconcileGet();
      await settle();
      await settle();
      assert.strictEqual(workflowGets, 2, 'the late reply cannot publish or start another read');
      assert.strictEqual(region.dataset.state, 'authorization_changed');
      toasts.length = 0;
      w.eval("currentInstallProto = 'vless'");
      await w.installProtocol();
      assert.strictEqual(installBodies.length, 0, 'Install is refused with the report retired on collapse');
      assert.strictEqual(toasts.length, 1, 'Install reports the explicit-selection rule');
      assert.strictEqual(toasts[0].message, tr('sni_target_hint'));
      assert.strictEqual(scanPosts, 1, 'no automatic scan starts');
    } else {
      // The report and its chosen text stay visible while the read is pending.
      assert.strictEqual(region.dataset.state, 'complete', 'the report stays rendered while the grant outcome is unconfirmed');
      assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 1, 'the report row stays rendered');
      assert.strictEqual(input.value, target, 'the chosen input text is preserved');

      // The actual Install listener must not post the old report-derived
      // choice or its scan evidence before the read resolves.
      toasts.length = 0;
      w.eval("currentInstallProto = 'vless'");
      await w.installProtocol();
      assert.strictEqual(installBodies.length, 0, 'Install posts nothing from report consent while the grant outcome is unconfirmed');
      assert.strictEqual(toasts.length, 1, 'Install reports the explicit-selection rule');
      assert.strictEqual(toasts[0].message, tr('sni_target_hint'));
      assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'report-derived consent is unavailable while unconfirmed');
      assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'report-derived evidence is unavailable while unconfirmed');

      if (mode === 'open-unconfirmed') {
        // A distinct manual entry stays independent and installs with no evidence.
        input.value = manualTarget;
        input.dispatchEvent(new w.Event('input', { bubbles: true }));
        assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'manual entry stays an explicit choice');
        assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'manual entry carries no report evidence');
        toasts.length = 0;
        await w.installProtocol();
        assert.strictEqual(installBodies.length, 1, 'the manual target posts exactly one Install request');
        assert.strictEqual(installBodies[0].protocol, 'vless');
        assert.strictEqual(installBodies[0].vless_options.server_name, manualTarget);
        assert.strictEqual(Object.prototype.hasOwnProperty.call(installBodies[0].vless_options, 'scan_evidence'), false,
          'the manual Install request carries no scan evidence');
        // The changed grant view that resolves later still retires the report
        // and keeps the deliberate manual target.
        releaseReconcileGet();
        await until(function() {
          return region.dataset.state === 'authorization_changed';
        }, 'changed grant read retired the report');
        await settle();
        assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 0, 'report rows are retired');
        assert.strictEqual(w.vlessSniSelectedEvidence(), null);
        assert.strictEqual(input.value, manualTarget, 'the manual target survives retirement');
        assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'manual consent survives retirement');
        assert.strictEqual(installBodies.length, 1, 'no automatic install runs');
        assert.strictEqual(scanPosts, 1, 'no automatic scan starts');
      } else if (mode === 'settled-same') {
        // An unchanged-grant read proves the report scope is still current and
        // lifts the temporary restriction without retiring the report.
        releaseReconcileGet();
        await until(function() {
          return w.vlessSniTargetConfirmed();
        }, 'unchanged grant read lifted the restriction');
        await settle();
        assert.strictEqual(panel.dataset.state, 'ready', 'the authoritative read keeps the panel ready');
        assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 1, 'the retained grant stays listed');
        assert.strictEqual(region.dataset.state, 'complete', 'the report is preserved');
        assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 1, 'the report row is preserved');
        assert.strictEqual(input.value, target);
        assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'unchanged grant read restores report-derived consent');
        const evidence = w.vlessSniSelectedEvidence();
        assert(evidence && evidence.domain === target, 'unchanged grant read restores report-derived evidence');
        toasts.length = 0;
        await w.installProtocol();
        assert.strictEqual(installBodies.length, 1, 'the restored report choice posts exactly one Install request');
        assert.strictEqual(installBodies[0].vless_options.server_name, target);
        assert(installBodies[0].vless_options.scan_evidence &&
          installBodies[0].vless_options.scan_evidence.domain === target,
          'the restored report Install carries its scan evidence');
        assert.strictEqual(installBodies[0].vless_options.scan_evidence.scope, 'deployment_host_native');
        assert.strictEqual(scanPosts, 1, 'no automatic scan starts');
      } else if (mode === 'settled-changed') {
        // A changed-grant read retires the report and its consent.
        releaseReconcileGet();
        await until(function() {
          return region.dataset.state === 'authorization_changed';
        }, 'changed grant read retired the report');
        await settle();
        assert.strictEqual(panel.dataset.state, 'ready');
        assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 0, 'the revoked grant is absent');
        assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 0, 'report rows are retired');
        assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'report-derived evidence is retired');
        assert.strictEqual(input.value, target, 'the selected text is preserved');
        assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'report-derived consent is retired');
        toasts.length = 0;
        await w.installProtocol();
        assert.strictEqual(installBodies.length, 0, 'the retired report cannot post Install');
        assert.strictEqual(toasts.length, 1, 'Install reports the explicit-selection rule');
        assert.strictEqual(toasts[0].message, tr('sni_target_hint'));
        assert.strictEqual(scanPosts, 1, 'no automatic scan starts');
      } else {
        throw new Error('unknown mode ' + mode);
      }
    }
  }
  console.log('__MARKER__');
  process.exit(0);
})().catch(function(err) {
  console.error((err && err.stack) || err);
  process.exit(1);
});
`

func runSNIWorkflowUnconfirmedConsent(t *testing.T, mode, ack, marker string) {
	t.Helper()
	script := strings.ReplaceAll(sniWorkflowUnconfirmedConsentScript, "__MODE__", mode)
	script = strings.ReplaceAll(script, "__ACK__", ack)
	script = strings.ReplaceAll(script, "__MARKER__", marker)
	runSNIWorkflowScript(t, script, marker)
}

func TestSNIWorkflowUnconfirmedRevokeBlocksReportInstall(t *testing.T) {
	runSNIWorkflowUnconfirmedConsent(t, "open-unconfirmed", "malformed", "SNI_WORKFLOW_UNCONFIRMED_BLOCK_OK")
}

func TestSNIWorkflowUnconfirmedRevokeSameGrantRestoresReport(t *testing.T) {
	runSNIWorkflowUnconfirmedConsent(t, "settled-same", "reject", "SNI_WORKFLOW_UNCONFIRMED_SAME_OK")
}

func TestSNIWorkflowUnconfirmedRevokeChangedGrantsRetireReport(t *testing.T) {
	runSNIWorkflowUnconfirmedConsent(t, "settled-changed", "reject", "SNI_WORKFLOW_UNCONFIRMED_CHANGED_OK")
}

func TestSNIWorkflowUnconfirmedRevokeTerminalErrorRetiresReport(t *testing.T) {
	runSNIWorkflowUnconfirmedConsent(t, "terminal-error", "malformed", "SNI_WORKFLOW_UNCONFIRMED_ERROR_OK")
}

func TestSNIWorkflowUnconfirmedRevokeCollapseRetiresReport(t *testing.T) {
	runSNIWorkflowUnconfirmedConsent(t, "collapse", "reject", "SNI_WORKFLOW_UNCONFIRMED_COLLAPSE_OK")
}
