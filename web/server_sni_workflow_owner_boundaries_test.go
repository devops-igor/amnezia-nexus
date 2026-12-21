package web

// Owner boundary coverage for the country-aware Find Best SNIs workflow
// panel (#1141): the explicit operator permission attestation sent only from
// the confirmed authorize dialog, truthful confirmation/authorized-list copy in
// all five locales, and the UI view when a stale host-bound grant is no longer
// reported as authorized by the backend.

import (
	"strings"
	"testing"
)

func TestSNIWorkflowPermissionAttestationCopyInAllLocales(t *testing.T) {
	dictionaries := hostingLocaleDictionaries(t)
	type copyRequirement struct {
		confirm    []string
		approved   []string
		provenance []string
	}
	required := map[string]copyRequirement{
		"en": {
			confirm:    []string{"permission from the owner", "does not itself grant permission"},
			approved:   []string{"did not verify permission"},
			provenance: []string{"Operator-confirmed", "does not verify or grant permission"},
		},
		"fa": {
			confirm:    []string{"اجازه", "مجوز نمی‌دهد"},
			approved:   []string{"بررسی نکرد"},
			provenance: []string{"تأییدشده توسط اپراتور", "بررسی یا اعطا نمی‌کند"},
		},
		"fr": {
			confirm:    []string{"autorisation du propriétaire", "n'accorde pas lui-même l'autorisation"},
			approved:   []string{"n'a pas vérifié l'autorisation"},
			provenance: []string{"confirmée par l'opérateur", "ne vérifie ni n'accorde"},
		},
		"ru": {
			confirm:    []string{"разрешение владельца", "не выдаёт разрешение"},
			approved:   []string{"не проверяла разрешение"},
			provenance: []string{"Подтверждённое оператором", "не проверяет и не выдаёт"},
		},
		"zh": {
			confirm:    []string{"所有者的许可", "不授予许可"},
			approved:   []string{"未核实许可"},
			provenance: []string{"操作员确认", "不核实也不授予许可"},
		},
	}
	for _, locale := range requiredLocales {
		dict := dictionaries[locale]
		confirm := dict["sni_auth_confirm_body"]
		approved := dict["sni_auth_authorized"]
		provenance := dict["sni_auth_provenance"]
		hostUnknown := dict["sni_auth_host_unknown"]
		keyUnknown := dict["sni_auth_fingerprint_unknown"]
		countryUnknown := dict["sni_server_country_unknown"]
		if hostUnknown == keyUnknown || hostUnknown == countryUnknown || keyUnknown == countryUnknown {
			t.Errorf("%s.json unknown-subject labels must remain distinct: host=%q key=%q country=%q",
				locale, hostUnknown, keyUnknown, countryUnknown)
		}
		if strings.Count(confirm, "{domain}") != 2 || strings.Count(confirm, "{server}") != 2 ||
			strings.Count(confirm, "{host}") != 1 || strings.Count(confirm, "{fingerprint}") != 1 {
			t.Errorf("%s.json sni_auth_confirm_body placeholders = %q, want two {domain}, two {server}, one {host} and one {fingerprint}", locale, confirm)
		}
		if !strings.Contains(approved, "{domain}") {
			t.Errorf("%s.json sni_auth_authorized must keep {domain}: %q", locale, approved)
		}
		if !strings.Contains(provenance, "{country}") || !strings.Contains(provenance, "{snapshot}") {
			t.Errorf("%s.json sni_auth_provenance must keep {country} and {snapshot}: %q", locale, provenance)
		}
		req := required[locale]
		for _, phrase := range req.confirm {
			if !strings.Contains(confirm, phrase) {
				t.Errorf("%s.json sni_auth_confirm_body must state the permission confirmation and portal recording limit, missing %q: %q", locale, phrase, confirm)
			}
		}
		for _, phrase := range req.approved {
			if !strings.Contains(approved, phrase) {
				t.Errorf("%s.json sni_auth_authorized must not claim verified permission, missing %q: %q", locale, phrase, approved)
			}
		}
		for _, phrase := range req.provenance {
			if !strings.Contains(provenance, phrase) {
				t.Errorf("%s.json sni_auth_provenance must state the operator confirmation and portal verification limit, missing %q: %q", locale, phrase, provenance)
			}
		}
	}
}

func TestSNIWorkflowAuthorizeUIRequiresAttestationAndSendsItOnlyOnConfirm(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  const target = 'ref.example.net';
  let granted = false;
  let authorizeBody = null;
  let revokeBody = null;
  function state() {
    return baseState({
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
      authorizeBody = JSON.parse(entry.body);
      granted = true;
      return jsonResponse(200, state());
    }
    if (entry.url === '/api/servers/42/reality/sni-authorizations/revoke' && entry.method === 'POST') {
      revokeBody = JSON.parse(entry.body);
      granted = false;
      return jsonResponse(200, state());
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };

  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'workflow ready');
  assert.strictEqual(fetchCalls.length, 1, 'opening sends only the workflow GET');
  assert.strictEqual(authorizeBody, null, 'loading never sends an authorization POST');

  confirmResult = false;
  const authorizeBtn = $('vlessSniCandidates').querySelector('button[data-sni-auth-action="authorize"]');
  assert(authorizeBtn, 'candidate offers an authorize control');
  authorizeBtn.click();
  await until(function() { return confirmCalls.length === 1; }, 'authorize confirmation');
  assert.strictEqual(confirmCalls[0].title, tr('sni_auth_confirm_title'));
  assert.strictEqual(confirmCalls[0].message, tr('sni_auth_confirm_body', {
    domain: target, server: 'srv-alpha', host: '10.0.0.10', fingerprint: 'SHA256:alpha'
  }));
  assert.strictEqual(confirmCalls[0].confirmText, tr('sni_auth_authorize_btn'));
  await settle();
  assert.strictEqual(fetchCalls.length, 1, 'cancelling the attestation sends no POST');
  assert.strictEqual(authorizeBody, null, 'cancelling the attestation sends no body');

  confirmResult = true;
  authorizeBtn.click();
  await until(function() { return granted === true && $('vlessSniAuthStatus').textContent === tr('sni_auth_authorized', { domain: target }); }, 'confirmed authorization');
  assert.deepStrictEqual(authorizeBody, {
    domain: target, permission_confirmed: true,
    server_host: '10.0.0.10', host_fingerprint: 'SHA256:alpha'
  });
  assert.strictEqual(fetchCalls.filter(function(entry) { return entry.method === 'POST'; }).length, 1, 'the confirmed authorize sends exactly one POST');
  const authorizedRow = $('vlessSniAuthorized').querySelector('li[data-domain="' + target + '"]');
  assert(authorizedRow, 'authorized list renders the confirmed grant');
  assert(authorizedRow.querySelector('.sni-scan-item-meta').textContent.indexOf(tr('sni_auth_provenance', { country: 'ru', snapshot: '202611' })) !== -1,
    'authorized list states operator-confirmed provenance without verified permission');

  const revokeBtn = $('vlessSniCandidates').querySelector('button[data-sni-auth-action="revoke"]');
  assert(revokeBtn, 'authorized candidate offers revoke');
  revokeBtn.click();
  await until(function() { return granted === false && $('vlessSniAuthStatus').textContent === tr('sni_auth_revoked', { domain: target }); }, 'revoke');
  assert.deepStrictEqual(revokeBody, { domain: target });
  assert.strictEqual(Object.prototype.hasOwnProperty.call(revokeBody, 'permission_confirmed'), false, 'revoke does not carry a permission attestation');

  console.log('SNI_WORKFLOW_ATTESTATION_UI_OK');
  process.exit(0);
})().catch(function(err) {
  console.error((err && err.stack) || err);
  process.exit(1);
});
`, "SNI_WORKFLOW_ATTESTATION_UI_OK")
}

func TestSNIWorkflowStaleHostBoundGrantIsNotShownAuthorizedUI(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  const target = 'stale.example.net';
  const state = baseState({
    snapshot: baseSnapshot(),
    candidates: [baseCandidate(target, { authorized: false })],
    count: 1, total: 1, limit: 50,
    authorized: [], global_authorized_count: 0, scan_eligible: false
  });
  responder = function(entry) {
    if (workflowEntry(entry)) return jsonResponse(200, state);
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };

  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'workflow ready after stale grant');
  assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 0, 'stale grant is not listed as authorized');
  assert.strictEqual($('vlessSniAuthEmpty').textContent, tr('sni_auth_no_any'));
  const row = $('vlessSniCandidates').querySelector('li[data-hostname="stale.example.net"]');
  assert(row, 'candidate row still renders');
  assert.strictEqual(row.dataset.authorized, 'false');
  assert(row.querySelector('button[data-sni-auth-action="authorize"]'), 'candidate offers explicit re-authorization');
  assert.strictEqual(row.querySelector('button[data-sni-auth-action="revoke"]'), null, 'stale grant offers no revoke');
  assert.strictEqual($('vlessScanRunBtn').disabled, true, 'scan stays disabled without an active grant');
  assert.strictEqual(panel.dataset.scanEligible, 'false');

  console.log('SNI_WORKFLOW_STALE_GRANT_UI_OK');
  process.exit(0);
})().catch(function(err) {
  console.error((err && err.stack) || err);
  process.exit(1);
});
`, "SNI_WORKFLOW_STALE_GRANT_UI_OK")
}
