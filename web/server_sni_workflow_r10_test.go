package web

// Regression coverage for Install while the successful acknowledgement of a
// committed grant mutation is still pending: from the confirmed POST dispatch
// through authoritative settlement, a report-derived choice and its evidence
// must be unusable even before an unusable reply marks the outcome unconfirmed.
// The actual rendered footer drives Install; a deliberate manual entry still
// installs without evidence, and an unchanged-grant acknowledgement restores
// the report choice while a changed-grant acknowledgement retires it.

import (
	"strings"
	"testing"
)

const sniWorkflowPendingAckScript = `
const mode = '__MODE__';
(async () => {
  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  const input = $('installVlessSni');
  const region = $('vlessScanRegion');
  const footer = $('installBtn');
  const target = 'target.example.net';
  const manualTarget = 'manual.example.net';
  const now = new Date().toISOString();
  let releaseAck = null;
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
  function hasEvidence(body) {
    return Boolean(body && body.vless_options &&
      Object.prototype.hasOwnProperty.call(body.vless_options, 'scan_evidence'));
  }
  async function footerInstall() {
    const before = installBodies.length;
    footer.click();
    await settle();
    return installBodies.length - before;
  }
  responder = function(entry) {
    if (workflowEntry(entry)) {
      workflowGets += 1;
      if (workflowGets === 1) return jsonResponse(200, view(true));
      if (workflowGets === 2) {
        // The reconciliation GET stays outstanding until the test releases it.
        return new Promise(function(resolve) {
          releaseReconcileGet = function() { resolve(jsonResponse(200, view(true))); };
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
      // The revoke commits on the server; the valid acknowledgement is held
      // until the test releases it to model a delayed HTTP response.
      const reply = mode === 'unchanged'
        ? jsonResponse(200, { revoked: true, unexpected: true })
        : jsonResponse(200, view(false));
      return new Promise(function(resolve) {
        releaseAck = function() { resolve(reply); };
      });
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
  await until(function() {
    return revokePosts === 1 && typeof releaseAck === 'function';
  }, 'successful revoke acknowledgement held before release');
  assert.strictEqual($('vlessSniAuthStatus').textContent, '', 'no acknowledgement has settled yet');
  assert.strictEqual(region.dataset.state, 'complete', 'the report stays rendered while the POST is pending');
  assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 1, 'the report row stays rendered');
  assert.strictEqual(input.value, target, 'the chosen input text is preserved');

  // The actual footer must refuse the report-derived target while the grant
  // POST acknowledgement is pending, not only after an unusable reply.
  w.eval("currentInstallProto = 'vless'");
  toasts.length = 0;
  assert.strictEqual(await footerInstall(), 0,
    'the footer posts nothing from report consent while the grant POST is pending');
  assert.strictEqual(installBodies.filter(hasEvidence).length, 0,
    'no report-backed Install POST was dispatched before acknowledgement');
  assert.strictEqual(toasts.length, 1, 'Install reports the explicit-selection rule');
  assert.strictEqual(toasts[0].message, tr('sni_target_hint'));
  assert.strictEqual(w.vlessSniTargetConfirmed(), false,
    'report-derived consent is unavailable from confirmed POST dispatch');
  assert.strictEqual(w.vlessSniSelectedEvidence(), null,
    'report-derived evidence is unavailable from confirmed POST dispatch');

  if (mode === 'changed-manual') {
    // A distinct manual entry stays independent of the pending grant view.
    input.value = manualTarget;
    input.dispatchEvent(new w.Event('input', { bubbles: true }));
    assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'manual entry stays an explicit choice');
    assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'manual entry carries no report evidence');
    toasts.length = 0;
    assert.strictEqual(await footerInstall(), 1, 'the manual target posts exactly one Install request');
    assert.strictEqual(installBodies.length, 1);
    assert.strictEqual(installBodies[0].protocol, 'vless');
    assert.strictEqual(installBodies[0].vless_options.server_name, manualTarget);
    assert.strictEqual(hasEvidence(installBodies[0]), false,
      'the manual Install request carries no scan evidence');

    // Releasing the valid changed-grant acknowledgement retires the old report
    // and never revives old-report Install; the manual choice survives.
    releaseAck();
    await until(function() {
      return region.dataset.state === 'authorization_changed';
    }, 'changed grant acknowledgement retired the report');
    await settle();
    assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 0, 'report rows are retired');
    assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'report-derived evidence is retired');
    assert.strictEqual(input.value, manualTarget, 'the manual target survives retirement');
    assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'manual consent survives retirement');
    assert.strictEqual(installBodies.length, 1, 'no old-report Install POST follows acknowledgement');
    assert.strictEqual(installBodies.filter(hasEvidence).length, 0, 'no request carried old report evidence');
    assert.strictEqual(installBodies.filter(function(body) {
      return body.vless_options.server_name === target;
    }).length, 0, 'the retired report target was never installed');
    assert.strictEqual(scanPosts, 1, 'no automatic scan starts');
  } else if (mode === 'changed-only') {
    // Without a manual entry, releasing the valid changed-grant acknowledgement
    // retires the report and the preserved text is not a confirmed choice.
    releaseAck();
    await until(function() {
      return region.dataset.state === 'authorization_changed';
    }, 'changed grant acknowledgement retired the report');
    await settle();
    assert.strictEqual(panel.dataset.state, 'ready');
    assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 0, 'the revoked grant is absent');
    assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 0, 'report rows are retired');
    assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'report-derived evidence is retired');
    assert.strictEqual(input.value, target, 'the selected text is preserved');
    assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'report-derived consent is retired');
    toasts.length = 0;
    assert.strictEqual(await footerInstall(), 0, 'the retired report target posts no Install request');
    assert.strictEqual(installBodies.length, 0, 'no Install request was dispatched at all');
    assert.strictEqual(toasts.length, 1, 'Install reports the explicit-selection rule');
    assert.strictEqual(toasts[0].message, tr('sni_target_hint'));
    assert.strictEqual(scanPosts, 1, 'no automatic scan starts');
  } else if (mode === 'unchanged') {
    // An unusable acknowledgement followed by a winning unchanged-grant read
    // proves the report scope is still current: it preserves the report and
    // restores its consent and evidence.
    releaseAck();
    await until(function() {
      return workflowGets === 2 && typeof releaseReconcileGet === 'function' &&
        $('vlessSniAuthError').hidden === false;
    }, 'reconciliation GET held after unusable acknowledgement');
    releaseReconcileGet();
    await until(function() {
      return panel.dataset.state === 'ready' && w.vlessSniTargetConfirmed();
    }, 'unchanged grant read restored report consent');
    await settle();
    assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 1, 'the retained grant stays listed');
    assert.strictEqual(region.dataset.state, 'complete', 'the report is preserved');
    assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 1, 'the report row is preserved');
    assert.strictEqual(input.value, target);
    const evidence = w.vlessSniSelectedEvidence();
    assert(evidence && evidence.domain === target, 'unchanged grant read restores report evidence');
    assert.strictEqual(evidence.scope, 'deployment_host_native');
    toasts.length = 0;
    assert.strictEqual(await footerInstall(), 1, 'the restored report choice posts exactly one Install request');
    assert.strictEqual(installBodies[0].protocol, 'vless');
    assert.strictEqual(installBodies[0].vless_options.server_name, target);
    assert.strictEqual(hasEvidence(installBodies[0]), true, 'the restored Install carries scan evidence');
    assert.strictEqual(installBodies[0].vless_options.scan_evidence.domain, target);
    assert.strictEqual(installBodies[0].vless_options.scan_evidence.scope, 'deployment_host_native');
    assert.strictEqual(scanPosts, 1, 'no automatic scan starts');
  } else {
    throw new Error('unknown mode ' + mode);
  }
  console.log('__MARKER__');
  process.exit(0);
})().catch(function(err) {
  console.error((err && err.stack) || err);
  process.exit(1);
});
`

func runSNIWorkflowPendingAck(t *testing.T, mode, marker string) {
	t.Helper()
	script := strings.ReplaceAll(sniWorkflowPendingAckScript, "__MODE__", mode)
	script = strings.ReplaceAll(script, "__MARKER__", marker)
	runSNIWorkflowScript(t, script, marker)
}

func TestSNIWorkflowPendingRevokeAckBlocksReportInstall(t *testing.T) {
	runSNIWorkflowPendingAck(t, "changed-manual", "SNI_WORKFLOW_PENDING_ACK_BLOCK_OK")
}

func TestSNIWorkflowPendingRevokeChangedAckRetiresReport(t *testing.T) {
	runSNIWorkflowPendingAck(t, "changed-only", "SNI_WORKFLOW_PENDING_ACK_CHANGED_OK")
}

func TestSNIWorkflowPendingRevokeUnusableAckUnchangedReadPreservesReport(t *testing.T) {
	runSNIWorkflowPendingAck(t, "unchanged", "SNI_WORKFLOW_PENDING_ACK_UNCHANGED_OK")
}
