package web

// Regression coverage for the shipped server identity binding, truthful
// revocation messaging and retirement of report-derived consent when an
// authorization mutation settles around a disclosure collapse.

import (
	"fmt"
	"strings"
	"testing"
)

func TestSNIWorkflowShippedBootstrapRequestsSelectedServer(t *testing.T) {
	adminScripts := renderServerSniBlock(t, true, "scripts")
	supportScripts := renderServerSniBlock(t, false, "scripts")
	bootstrap := serverSniBootstrapScriptRe.FindStringSubmatch(adminScripts)
	if len(bootstrap) != 2 {
		t.Fatalf("rendered admin scripts block has no server bootstrap: %s", adminScripts)
	}
	workflowIdx := strings.Index(adminScripts, "server_sni_workflow.js")
	bootstrapIdx := strings.Index(adminScripts, bootstrap[0])
	if workflowIdx < 0 || bootstrapIdx < 0 || workflowIdx > bootstrapIdx {
		t.Fatal("server_sni_workflow.js must load before the SERVER_ID bootstrap")
	}
	if !serverSniBootstrapServerIDRe.MatchString(bootstrap[1]) {
		t.Fatalf("rendered bootstrap must define the selected server id as a lexical constant: %s", bootstrap[1])
	}
	if strings.Contains(supportScripts, "server_sni_workflow.js") {
		t.Error("Support must not load the admin workflow controller")
	}
	if !serverSniBootstrapServerIDRe.MatchString(supportScripts) {
		t.Error("Support must keep the page SERVER_ID bootstrap")
	}

	script := readStaticForSNIWorkflow(t, "static/js/server_sni_workflow.js")
	for _, forbidden := range []string{"root.SERVER_ID", "window.SERVER_ID"} {
		if strings.Contains(script, forbidden) {
			t.Errorf("server_sni_workflow.js must consume the page lexical binding, found %q", forbidden)
		}
	}
	if !strings.Contains(script, "String(SERVER_ID)") {
		t.Error("server_sni_workflow.js must request the page's selected server id")
	}

	runSNIWorkflowScript(t, `
(async () => {
  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  assert.strictEqual(w.SERVER_ID, undefined, 'the page bootstrap must not create a window property');
  assert.strictEqual(w.eval('SERVER_ID'), 42, 'the rendered bootstrap exposes lexical SERVER_ID to page scripts');
  assert.strictEqual(fetchCalls.length, 0, 'opening the modal issues no workflow request before the disclosure opens');

  const state = baseState({
    snapshot: baseSnapshot(),
    candidates: [baseCandidate('ref.example.net')],
    count: 1, total: 1, limit: 50,
    authorized: [], global_authorized_count: 0, scan_eligible: false
  });
  responder = function(entry) {
    if (entry.method !== 'GET' || entry.url !== '/api/servers/42/reality/sni-workflow') {
      throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
    }
    return jsonResponse(200, state);
  };

  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'workflow ready for selected server');
  assert.strictEqual(fetchCalls.length, 1, 'opening issues exactly one workflow GET');
  assert.strictEqual(fetchCalls[0].url, '/api/servers/42/reality/sni-workflow');
  assert.strictEqual(fetchCalls[0].method, 'GET');
  assert.strictEqual(panel.dataset.state, 'ready');
  assert.strictEqual($('vlessSniPanelStatus').textContent, '');

  opener.click();
  assert.strictEqual(panel.hidden, true, 'the disclosure closes on a second click');
  opener.click();
  await until(function() { return panel.dataset.state === 'ready' && fetchCalls.length === 2; }, 'reopened workflow ready');
  assert.strictEqual(fetchCalls[1].url, '/api/servers/42/reality/sni-workflow');

  console.log('SNI_WORKFLOW_SERVER_ID_OK');
  process.exit(0);
})().catch(function(err) {
  console.error((err && err.stack) || err);
  process.exit(1);
});
`, "SNI_WORKFLOW_SERVER_ID_OK")
}

func TestSNIWorkflowRevokeCopyStatesLocalScopeAndGlobalPermission(t *testing.T) {
	dictionaries := hostingLocaleDictionaries(t)
	oldFalsePromises := map[string]struct {
		confirm string
		status  string
	}{
		"en": {"Future scans from this server will not probe it", "Future scans will not probe it"},
		"fa": {"کاوش نخواهند کرد", "کاوش نخواهند کرد"},
		"fr": {"ne le sonderont pas", "ne le sonderont pas"},
		"ru": {"не будут проверять его", "не будут его проверять"},
		"zh": {"将不会探测它", "将不会探测它"},
	}
	for _, locale := range requiredLocales {
		confirm := dictionaries[locale]["sni_revoke_confirm_body"]
		status := dictionaries[locale]["sni_auth_revoked"]
		for _, value := range []string{confirm, status} {
			if !strings.Contains(value, "REALITY_SCAN_DOMAINS") {
				t.Errorf("%s.json revocation copy must name REALITY_SCAN_DOMAINS as the continuing global permission: %q", locale, value)
			}
		}
		if !strings.Contains(confirm, "{domain}") || !strings.Contains(confirm, "{server}") {
			t.Errorf("%s.json sni_revoke_confirm_body must keep {domain} and {server}: %q", locale, confirm)
		}
		if !strings.Contains(status, "{domain}") {
			t.Errorf("%s.json sni_auth_revoked must keep {domain}: %q", locale, status)
		}
		old := oldFalsePromises[locale]
		if strings.Contains(confirm, old.confirm) {
			t.Errorf("%s.json sni_revoke_confirm_body keeps the false promise %q", locale, old.confirm)
		}
		if strings.Contains(status, old.status) {
			t.Errorf("%s.json sni_auth_revoked keeps the false promise %q", locale, old.status)
		}
	}
	enConfirm := dictionaries["en"]["sni_revoke_confirm_body"]
	enStatus := dictionaries["en"]["sni_auth_revoked"]
	if !strings.Contains(enConfirm, "local") || !strings.Contains(enConfirm, "global") {
		t.Errorf("en.json revoke confirmation must distinguish local removal from continuing global permission: %q", enConfirm)
	}
	if !strings.Contains(enStatus, "local") || !strings.Contains(enStatus, "global") {
		t.Errorf("en.json revoke acknowledgement must distinguish local removal from continuing global permission: %q", enStatus)
	}
}

func TestSNIWorkflowRevokeMessagesMatchLocalAndGlobalScope(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  const overlap = 'overlap.example.test';
  const outside = 'outside.example.test';
  let mode = 'overlap-granted';
  function overlapState(granted) {
    return baseState({
      snapshot: baseSnapshot(),
      candidates: [baseCandidate(overlap, { authorized: granted, global_authorized: true })],
      count: 1, total: 1, limit: 50,
      authorized: granted ? [authRecord(overlap)] : [],
      global_authorized_count: 1,
      scan_eligible: true
    });
  }
  function outsideState(granted) {
    return baseState({
      snapshot: baseSnapshot(),
      candidates: [baseCandidate('candidate-only.example.test')],
      count: 1, total: 1, limit: 50,
      authorized: granted ? [authRecord(outside)] : [],
      global_authorized_count: 0,
      scan_eligible: granted
    });
  }
  let current = overlapState(true);
  const revokeBodies = [];
  responder = function(entry) {
    if (workflowEntry(entry)) return jsonResponse(200, current);
    if (entry.url === '/api/servers/42/reality/sni-authorizations/revoke' && entry.method === 'POST') {
      const body = JSON.parse(entry.body);
      revokeBodies.push(body);
      if (mode === 'overlap-granted' && body.domain === overlap) {
        current = overlapState(false);
        mode = 'overlap-revoked';
        return jsonResponse(200, current);
      }
      if (mode === 'outside-granted' && body.domain === outside) {
        current = outsideState(false);
        mode = 'outside-revoked';
        return jsonResponse(200, current);
      }
      throw new Error('unexpected revoke for ' + body.domain);
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };
  confirmResult = true;

  // Overlap: the local grant is removed while global authorization remains.
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'overlap state ready');
  const expectedConfirmOverlap = tr('sni_revoke_confirm_body', { domain: overlap, server: 'srv-alpha' });
  const expectedStatusOverlap = tr('sni_auth_revoked', { domain: overlap });
  assert(expectedConfirmOverlap.indexOf('REALITY_SCAN_DOMAINS') !== -1, 'confirmation names the global rule');
  assert(expectedConfirmOverlap.indexOf('local') !== -1, 'confirmation names the local scope');
  assert(expectedStatusOverlap.indexOf('REALITY_SCAN_DOMAINS') !== -1, 'status names the global rule');
  $('vlessSniAuthorized').querySelector('button[data-sni-auth-action="revoke"]').click();
  await until(function() { return $('vlessSniAuthStatus').textContent === expectedStatusOverlap; }, 'overlap revoke settled');
  assert.strictEqual(confirmCalls.length, 1);
  assert.strictEqual(confirmCalls[0].message, expectedConfirmOverlap);
  assert.deepStrictEqual(revokeBodies, [{ domain: overlap }]);
  assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 0, 'local grant is removed from the list');
  assert.strictEqual($('vlessSniAuthEmpty').textContent, tr('sni_auth_no_local'));
  assert.strictEqual(panel.dataset.scanEligible, 'true', 'global authorization keeps scan eligibility');
  assert.strictEqual($('vlessScanRunBtn').disabled, false, 'overlap revoke leaves scan enabled');
  const overlapRow = Array.from($('vlessSniCandidates').querySelectorAll('li')).find(function(li) { return li.dataset.hostname === overlap; });
  assert(overlapRow, 'overlap candidate row remains visible');
  assert.strictEqual(overlapRow.dataset.authorized, 'false');
  assert.strictEqual(overlapRow.dataset.globalAuthorized, 'true');
  assert.strictEqual(overlapRow.querySelector('.badge').textContent, tr('sni_auth_global_badge'));
  assert.strictEqual(overlapRow.querySelector('button[data-sni-auth-action]'), null, 'global permission offers no local revoke');

  // Local-only grant for a domain outside the current candidate page.
  resetPanel();
  current = outsideState(true);
  mode = 'outside-granted';
  confirmCalls.length = 0;
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'outside state ready');
  const outsideRow = $('vlessSniAuthorized').querySelector('li[data-domain="' + outside + '"]');
  assert(outsideRow, 'authorized list exposes a domain outside the candidate page');
  outsideRow.querySelector('button[data-sni-auth-action="revoke"]').click();
  const expectedConfirmOutside = tr('sni_revoke_confirm_body', { domain: outside, server: 'srv-alpha' });
  const expectedStatusOutside = tr('sni_auth_revoked', { domain: outside });
  await until(function() { return $('vlessSniAuthStatus').textContent === expectedStatusOutside; }, 'outside revoke settled');
  assert.strictEqual(confirmCalls.length, 1);
  assert.strictEqual(confirmCalls[0].message, expectedConfirmOutside);
  assert(confirmCalls[0].message.indexOf('REALITY_SCAN_DOMAINS') !== -1, 'outside-domain confirmation names the global rule');
  assert(expectedStatusOutside.indexOf('REALITY_SCAN_DOMAINS') !== -1, 'outside-domain status names the global rule');
  assert.deepStrictEqual(revokeBodies, [{ domain: overlap }, { domain: outside }]);
  assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 0);
  assert.strictEqual($('vlessSniAuthEmpty').textContent, tr('sni_auth_no_any'));
  assert.strictEqual(panel.dataset.scanEligible, 'false');
  assert.strictEqual($('vlessScanRunBtn').disabled, true, 'local-only revoke makes the target ineligible');
  assert.strictEqual(fetchCalls.filter(function(entry) { return entry.url.endsWith('/scan-sni'); }).length, 0, 'revoke starts no scan');

  console.log('SNI_WORKFLOW_REVOKE_COPY_OK');
  process.exit(0);
})().catch(function(err) {
  console.error((err && err.stack) || err);
  process.exit(1);
});
`, "SNI_WORKFLOW_REVOKE_COPY_OK")
}

const sniWorkflowDeferredRevocationScript = `
const collapse = __COLLAPSE__;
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
  let releaseRevoke = null;
  let revokePosts = 0;
  let scanPosts = 0;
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
    if (workflowEntry(entry)) return jsonResponse(200, state());
    if (entry.url === '/api/servers/42/reality/scan-sni' && entry.method === 'POST') {
      scanPosts += 1;
      assert.deepStrictEqual(JSON.parse(entry.body), {});
      return jsonResponse(200, report);
    }
    if (entry.url === '/api/servers/42/reality/sni-authorizations/revoke' && entry.method === 'POST') {
      revokePosts += 1;
      assert.deepStrictEqual(JSON.parse(entry.body), { domain: target });
      return new Promise(function(resolve) {
        releaseRevoke = function() {
          granted = false;
          resolve(jsonResponse(200, state()));
        };
      });
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };
  confirmResult = true;

  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'workflow ready');
  $('vlessScanRunBtn').click();
  await until(function() { return region.dataset.state === 'complete'; }, 'scan report rendered');
  $('vlessScanResults').querySelector('button[data-sni-select]').click();
  assert.strictEqual(input.value, target);
  assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'report selection is confirmed');
  assert(Boolean(w.vlessSniSelectedEvidence()), 'report selection carries evidence');
  if (manual) {
    input.value = manualTarget;
    input.dispatchEvent(new w.Event('input', { bubbles: true }));
    assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'manual entry is an explicit choice');
    assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'manual entry carries no scan evidence');
  }

  const revokeBtn = $('vlessSniAuthorized').querySelector('button[data-sni-auth-action="revoke"]');
  assert(revokeBtn, 'authorized row offers revoke');
  revokeBtn.click();
  await until(function() { return confirmCalls.length === 1 && typeof releaseRevoke === 'function'; }, 'revoke pending');
  assert.strictEqual(revokePosts, 1);
  assert.strictEqual(confirmCalls[0].message, tr('sni_revoke_confirm_body', { domain: target, server: 'srv-alpha' }));
  assert(confirmCalls[0].message.indexOf('REALITY_SCAN_DOMAINS') !== -1);

  if (collapse) {
    opener.click();
    assert.strictEqual(panel.hidden, true, 'disclosure collapses while revoke is pending');
  }
  releaseRevoke();
  await settle();
  if (!collapse) {
    await until(function() {
      return $('vlessSniAuthStatus').textContent === tr('sni_auth_revoked', { domain: target });
    }, 'stayed-open revoke settled');
  } else {
    await settle();
    opener.click();
    await until(function() { return panel.dataset.state === 'ready'; }, 'reopened panel ready');
  }

  assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 0, 'authorized list is empty');
  assert.strictEqual($('vlessSniAuthEmpty').textContent, tr('sni_auth_no_any'));
  assert.strictEqual($('vlessSniAuthEmpty').hidden, false);
  assert.strictEqual($('vlessScanRunBtn').disabled, true, 'local-only revoke disables scan');
  assert.strictEqual(panel.dataset.scanEligible, 'false');
  assert.strictEqual(region.dataset.state, 'authorization_changed');
  assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 0, 'report rows are gone');
  assert.strictEqual($('vlessScanStatus').textContent, tr('sni_scan_state_authorization_changed'));
  assert.strictEqual(w.vlessSniSelectedEvidence(), null, 'selected evidence is gone');
  assert.strictEqual(scanPosts, 1, 'no scan starts automatically after revoke');
  assert.strictEqual(revokePosts, 1, 'one revoke POST was sent');
  if (manual) {
    assert.strictEqual(input.value, manualTarget, 'manually typed target is preserved');
    assert.strictEqual(w.vlessSniTargetConfirmed(), true, 'manual consent is preserved');
  } else {
    assert.strictEqual(input.value, target, 'selected text remains in the field');
    assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'report-derived target is no longer confirmed');
  }

  console.log('__MARKER__');
  process.exit(0);
})().catch(function(err) {
  console.error((err && err.stack) || err);
  process.exit(1);
});
`

func runSNIWorkflowDeferredRevocation(t *testing.T, collapse, manual bool, marker string) {
	t.Helper()
	script := strings.ReplaceAll(sniWorkflowDeferredRevocationScript, "__COLLAPSE__", fmt.Sprintf("%t", collapse))
	script = strings.ReplaceAll(script, "__MANUAL__", fmt.Sprintf("%t", manual))
	script = strings.ReplaceAll(script, "__MARKER__", marker)
	runSNIWorkflowScript(t, script, marker)
}

func TestSNIWorkflowStayedOpenRevokeRetiresReportChoice(t *testing.T) {
	runSNIWorkflowDeferredRevocation(t, false, false, "SNI_WORKFLOW_STAYED_OPEN_REVOKE_OK")
}

func TestSNIWorkflowCollapsedRevokeRetiresReportChoice(t *testing.T) {
	runSNIWorkflowDeferredRevocation(t, true, false, "SNI_WORKFLOW_COLLAPSED_REVOKE_OK")
}

func TestSNIWorkflowCollapsedRevokePreservesManualTarget(t *testing.T) {
	runSNIWorkflowDeferredRevocation(t, true, true, "SNI_WORKFLOW_COLLAPSED_MANUAL_OK")
}
