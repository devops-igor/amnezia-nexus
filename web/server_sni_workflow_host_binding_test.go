package web

// Host-binding UI coverage for the SNI workflow panel: the confirmation dialog
// binds the attestation to the host identity the view presented, a host
// replacement while that dialog is open is refused and reconciled with a fresh
// view, and the fresh confirmation of the replacement host succeeds.

import "testing"

func TestSNIWorkflowHostBindingStaleConfirmationRefreshesAndRequiresFreshConfirm(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  const target = 'stale.example.net';
  let serverName = 'srv-alpha';
  let serverHost = '10.0.0.10';
  let serverFingerprint = 'SHA256:alpha';
  let granted = false;
  const authorizeBodies = [];
  const resolveConfirms = [];
  w.UI.confirm = function(options) {
    confirmCalls.push(options);
    return new Promise(function(resolve) { resolveConfirms.push(resolve); });
  };
  function state() {
    return baseState({
      server_name: serverName,
      server_host: serverHost,
      host_fingerprint: serverFingerprint,
      snapshot: baseSnapshot(),
      candidates: [baseCandidate(target, { authorized: granted })],
      count: 1, total: 1, limit: 50,
      authorized: granted ? [authRecord(target)] : [],
      global_authorized_count: 0, scan_eligible: granted
    });
  }
  responder = function(entry) {
    if (workflowEntry(entry)) return jsonResponse(200, state());
    if (entry.url === '/api/servers/42/reality/sni-authorizations' && entry.method === 'POST') {
      const body = JSON.parse(entry.body);
      authorizeBodies.push(body);
      if (body.server_host !== serverHost || body.host_fingerprint !== serverFingerprint) {
        return jsonResponse(409, {
          error: 'sni_candidate_changed',
          detail: 'The server host, verified SSH fingerprint or catalog candidate changed; reload SNI workflow state'
        });
      }
      granted = true;
      return jsonResponse(200, state());
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };

  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'workflow ready');
  confirmResult = true;

  // The operator opens the confirmation on view A; the server record is
  // replaced with host B while the dialog is still open.
  const authorizeBtn = $('vlessSniCandidates').querySelector('button[data-sni-auth-action="authorize"]');
  assert(authorizeBtn, 'candidate offers an authorize control on the presented view');
  authorizeBtn.click();
  await until(function() { return confirmCalls.length === 1; }, 'old-view confirmation dialog');
  assert.strictEqual(confirmCalls[0].message, tr('sni_auth_confirm_body', { domain: target, server: 'srv-alpha' }));
  serverName = 'srv-beta';
  serverHost = '10.0.0.20';
  serverFingerprint = 'SHA256:beta';
  resolveConfirms.shift()(true);
  await until(function() { return authorizeBodies.length === 1; }, 'stale authorize submitted');
  assert.deepStrictEqual(authorizeBodies[0], {
    domain: target, permission_confirmed: true,
    server_host: '10.0.0.10', host_fingerprint: 'SHA256:alpha'
  });

  // The refusal refreshes the panel to view B, shows the failure and leaves no
  // success status or active grant.
  await until(function() { return $('vlessSniAuthError').hidden === false; }, 'stale confirmation refusal shown');
  await until(function() {
    return fetchCalls.filter(function(entry) { return workflowEntry(entry); }).length >= 2;
  }, 'reconciled read after stale confirmation');
  assert.strictEqual($('vlessSniAuthError').textContent,
    tr('sni_auth_failed') + ': The server host, verified SSH fingerprint or catalog candidate changed; reload SNI workflow state');
  assert.strictEqual($('vlessSniAuthStatus').textContent, '', 'no success status for the stale confirmation');
  assert.strictEqual(granted, false, 'stale confirmation left no active grant');
  assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 0, 'no authorized row is rendered');
  assert.strictEqual(panel.dataset.scanEligible, 'false');
  const refreshedRow = $('vlessSniCandidates').querySelector('li[data-hostname="' + target + '"]');
  assert(refreshedRow, 'candidate row survives the refresh');
  assert.strictEqual(refreshedRow.dataset.authorized, 'false');
  const freshAuthorize = refreshedRow.querySelector('button[data-sni-auth-action="authorize"]');
  assert(freshAuthorize, 'fresh authorization control is offered after the refresh');

  // A fresh confirmation names the replacement host and succeeds with B bound.
  freshAuthorize.click();
  await until(function() { return confirmCalls.length === 2; }, 'fresh confirmation dialog for replacement host');
  assert.strictEqual(confirmCalls[1].message, tr('sni_auth_confirm_body', { domain: target, server: 'srv-beta' }));
  assert.strictEqual(confirmCalls[1].message.indexOf('srv-alpha'), -1, 'fresh prompt names the replacement host only');
  assert.strictEqual(authorizeBodies.length, 1, 'fresh dialog sends nothing before confirmation');
  resolveConfirms.shift()(true);
  await until(function() {
    return $('vlessSniAuthStatus').textContent === tr('sni_auth_authorized', { domain: target });
  }, 'fresh authorize success for replacement host');
  assert.deepStrictEqual(authorizeBodies[1], {
    domain: target, permission_confirmed: true,
    server_host: '10.0.0.20', host_fingerprint: 'SHA256:beta'
  });
  assert.strictEqual(granted, true);
  assert($('vlessSniAuthorized').querySelector('li[data-domain="' + target + '"]'),
    'fresh B confirmation is persisted and rendered');
  assert.strictEqual($('vlessSniAuthError').hidden, true, 'fresh confirmation clears the previous failure');

  console.log('SNI_WORKFLOW_HOST_BINDING_UI_OK');
  process.exit(0);
})().catch(function(err) {
  console.error((err && err.stack) || err);
  process.exit(1);
});
`, "SNI_WORKFLOW_HOST_BINDING_UI_OK")
}
