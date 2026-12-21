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
  assert.strictEqual(confirmCalls[0].message, tr('sni_auth_confirm_body', {
    domain: target, server: 'srv-alpha', host: '10.0.0.10', fingerprint: 'SHA256:alpha'
  }));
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
  assert.strictEqual(confirmCalls[1].message, tr('sni_auth_confirm_body', {
    domain: target, server: 'srv-beta', host: '10.0.0.20', fingerprint: 'SHA256:beta'
  }));
  assert.strictEqual(confirmCalls[1].message.indexOf('srv-alpha'), -1, 'fresh prompt names the replacement host only');
  assert.strictEqual(confirmCalls[1].message.indexOf('10.0.0.10'), -1, 'fresh prompt drops the old address');
  assert.strictEqual(confirmCalls[1].message.indexOf('SHA256:alpha'), -1, 'fresh prompt drops the old fingerprint');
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

// Same-name replacement coverage: the fresh authorization prompt identifies the
// replacement address or fingerprint-only change before an explicit new POST,
// while a renamed control stays distinct and an unrecorded key is named.
func TestSNIWorkflowHostBindingSameNameReplacementPromptIdentifiesSubject(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  const target = 'stale.example.net';
  let serverName = 'srv-alpha';
  let serverHost = '10.0.0.10';
  let serverFingerprint = 'SHA256:alpha';
  let granted = false;
  const posts = [];
  const resolveConfirms = [];
  w.UI.confirm = function(options) {
    confirmCalls.push(options);
    return new Promise(function(resolve) { resolveConfirms.push(resolve); });
  };
  function currentState() {
    return baseState({
      server_name: serverName,
      server_host: serverHost,
      host_fingerprint: serverFingerprint,
      country: 'ru',
      snapshot: baseSnapshot(),
      candidates: [baseCandidate(target, { authorized: granted })],
      count: 1, total: 1, limit: 50,
      authorized: granted ? [authRecord(target)] : [],
      global_authorized_count: 0, scan_eligible: granted
    });
  }
  responder = function(entry) {
    if (workflowEntry(entry)) return jsonResponse(200, currentState());
    if (entry.url === '/api/servers/42/reality/sni-authorizations' && entry.method === 'POST') {
      const body = JSON.parse(entry.body);
      posts.push(body);
      if (body.server_host !== serverHost || body.host_fingerprint !== serverFingerprint) {
        return jsonResponse(409, {
          error: 'sni_candidate_changed',
          detail: 'The server host, verified SSH fingerprint or catalog candidate changed; reload SNI workflow state'
        });
      }
      granted = true;
      return jsonResponse(200, currentState());
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };

  async function confirmReplacement(label, before, after, expectations) {
    resetPanel();
    confirmCalls.length = 0;
    fetchCalls.length = 0;
    posts.length = 0;
    resolveConfirms.length = 0;
    granted = false;
    serverName = before.name;
    serverHost = before.host;
    serverFingerprint = before.fp;
    opener.click();
    await until(function() { return panel.dataset.state === 'ready'; }, label + ' view ready');
    const oldButton = $('vlessSniCandidates').querySelector('button[data-sni-auth-action="authorize"]');
    assert(oldButton, label + ': candidate offers authorize');
    oldButton.click();
    await until(function() { return confirmCalls.length === 1; }, label + ': old confirmation');
    const oldPrompt = confirmCalls[0].message;
    assert.strictEqual(oldPrompt, tr('sni_auth_confirm_body', {
      domain: target, server: before.name, host: before.host, fingerprint: before.fp
    }), label + ': old prompt shows the tuple the view presented');
    assert.strictEqual(posts.length, 0, label + ': no POST before confirmation');
    serverName = after.name;
    serverHost = after.host;
    serverFingerprint = after.fp;
    resolveConfirms.shift()(true);
    await until(function() { return posts.length === 1; }, label + ': stale tuple submitted');
    assert.deepStrictEqual(posts[0], {
      domain: target, permission_confirmed: true,
      server_host: before.host, host_fingerprint: before.fp
    }, label + ': stale confirmation carries the old tuple');
    await until(function() {
      const fresh = $('vlessSniCandidates').querySelector('button[data-sni-auth-action="authorize"]');
      return fresh && fresh !== oldButton && $('vlessSniAuthError').hidden === false &&
        panel.dataset.state === 'ready';
    }, label + ': reconciled after refusal');
    assert.strictEqual(granted, false, label + ': refused confirmation wrote no grant');
    assert.strictEqual(posts.length, 1, label + ': refusal sends no automatic retry');
    assert.strictEqual($('vlessSniAuthStatus').textContent, '', label + ': no false success status');
    assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 0, label + ': refused tuple writes no authorized row');
    assert.strictEqual(panel.dataset.scanEligible, 'false', label + ': refusal grants no scan eligibility');
    const freshButton = $('vlessSniCandidates').querySelector('button[data-sni-auth-action="authorize"]');
    assert(freshButton, label + ': fresh authorize offered');
    freshButton.click();
    await until(function() { return confirmCalls.length === 2; }, label + ': fresh confirmation');
    const freshPrompt = confirmCalls[1].message;
    assert.notStrictEqual(freshPrompt, oldPrompt, label + ': fresh prompt differs from old');
    assert(freshPrompt.indexOf(after.host) !== -1, label + ': fresh prompt shows the current host');
    assert(freshPrompt.indexOf(after.fp) !== -1, label + ': fresh prompt shows the current fingerprint');
    if (expectations.oldHostAbsent) assert.strictEqual(freshPrompt.indexOf(before.host), -1, label + ': fresh prompt drops old host');
    if (expectations.oldFingerprintAbsent) assert.strictEqual(freshPrompt.indexOf(before.fp), -1, label + ': fresh prompt drops old fingerprint');
    if (expectations.oldNameAbsent) assert.strictEqual(freshPrompt.indexOf(before.name), -1, label + ': fresh prompt drops old name');
    if (expectations.newNameShown) assert(freshPrompt.indexOf(after.name) !== -1, label + ': fresh prompt shows the current name');
    assert.strictEqual(posts.length, 1, label + ': fresh dialog sends nothing before confirmation');
    resolveConfirms.shift()(true);
    await until(function() { return posts.length === 2; }, label + ': fresh tuple submitted');
    assert.deepStrictEqual(posts[1], {
      domain: target, permission_confirmed: true,
      server_host: after.host, host_fingerprint: after.fp
    }, label + ': fresh confirmation carries the replacement tuple');
    await until(function() {
      return $('vlessSniAuthStatus').textContent === tr('sni_auth_authorized', { domain: target });
    }, label + ': fresh authorization settled');
    assert.strictEqual(granted, true, label + ': fresh authorization persisted');
    assert.strictEqual($('vlessSniAuthError').hidden, true, label + ': fresh confirmation clears refusal');
  }

  await confirmReplacement('replacement-address',
    { name: 'srv-alpha', host: '10.0.0.10', fp: 'SHA256:alpha' },
    { name: 'srv-alpha', host: '10.0.0.20', fp: 'SHA256:alpha' },
    { oldHostAbsent: true });
  await confirmReplacement('fingerprint-only',
    { name: 'srv-alpha', host: '10.0.0.10', fp: 'SHA256:alpha' },
    { name: 'srv-alpha', host: '10.0.0.10', fp: 'SHA256:beta' },
    { oldFingerprintAbsent: true });
  // Renamed control: a name-only change stays distinct even with the bound
  // host tuple unchanged, and cancelling both prompts sends no POST.
  resetPanel();
  confirmCalls.length = 0;
  fetchCalls.length = 0;
  posts.length = 0;
  resolveConfirms.length = 0;
  granted = false;
  serverName = 'srv-alpha';
  serverHost = '10.0.0.10';
  serverFingerprint = 'SHA256:alpha';
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'renamed control ready');
  $('vlessSniCandidates').querySelector('button[data-sni-auth-action="authorize"]').click();
  await until(function() { return confirmCalls.length === 1; }, 'renamed old prompt');
  const renamedOldPrompt = confirmCalls[0].message;
  assert(renamedOldPrompt.indexOf('srv-alpha') !== -1, 'renamed old prompt shows the old name');
  assert(renamedOldPrompt.indexOf('srv-beta') === -1, 'renamed old prompt omits the new name');
  resolveConfirms.shift()(false);
  await settle();
  assert.strictEqual(posts.length, 0, 'cancelled old renamed prompt sends no POST');
  serverName = 'srv-beta';
  resetPanel();
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'renamed control refreshed');
  $('vlessSniCandidates').querySelector('button[data-sni-auth-action="authorize"]').click();
  await until(function() { return confirmCalls.length === 2; }, 'renamed fresh prompt');
  const renamedFreshPrompt = confirmCalls[1].message;
  assert.notStrictEqual(renamedFreshPrompt, renamedOldPrompt, 'renamed prompt differs from the old name');
  assert(renamedFreshPrompt.indexOf('srv-beta') !== -1, 'renamed fresh prompt shows the new name');
  assert.strictEqual(renamedFreshPrompt.indexOf('srv-alpha'), -1, 'renamed fresh prompt drops the old name');
  resolveConfirms.shift()(false);
  await settle();
  assert.strictEqual(posts.length, 0, 'cancelled renamed prompts send no POST');

  // Unknown-key state: the prompt names an explicit unknown identity instead
  // of rendering an empty address or fingerprint.
  resetPanel();
  confirmCalls.length = 0;
  fetchCalls.length = 0;
  posts.length = 0;
  resolveConfirms.length = 0;
  granted = false;
  serverName = 'srv-alpha';
  serverHost = '';
  serverFingerprint = '';
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'unknown-key view ready');
  $('vlessSniCandidates').querySelector('button[data-sni-auth-action="authorize"]').click();
  await until(function() { return confirmCalls.length === 1; }, 'unknown-key confirmation');
  const unknownPrompt = confirmCalls[0].message;
  assert(unknownPrompt.indexOf(tr('sni_auth_host_unknown')) !== -1, 'unknown host is explicit');
  assert(unknownPrompt.indexOf(tr('sni_auth_fingerprint_unknown')) !== -1, 'unknown key fingerprint is explicit');
  assert.strictEqual(posts.length, 0, 'unknown-key prompt sends nothing before confirmation');
  resolveConfirms.shift()(false);
  await settle();
  assert.strictEqual(posts.length, 0, 'cancelling the unknown-key confirmation sends no POST');

  console.log('SNI_WORKFLOW_SAME_NAME_REPLACEMENT_UI_OK');
  process.exit(0);
})().catch(function(err) {
  console.error((err && err.stack) || err);
  process.exit(1);
});
`, "SNI_WORKFLOW_SAME_NAME_REPLACEMENT_UI_OK")
}
