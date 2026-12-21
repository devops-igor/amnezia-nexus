package web

// Regression coverage for the refresh busy indicator and keyboard focus on the
// country-aware Find Best SNIs panel. The spinner must be rendered from inside
// the refresh button so the shared button-spinner rule gives it a box, and
// keyboard focus must never drop to <body> while a refresh is in flight, when a
// refusal removes the refresh control, or after an authorization refusal
// rebuilds the rows.

import (
	"regexp"
	"strings"
	"testing"
)

func TestSNIWorkflowRefreshSpinnerIsRenderedByItsButton(t *testing.T) {
	adminContent := renderServerSniBlock(t, true, "content")
	button := regexp.MustCompile(`(?s)<button[^>]*id="vlessSniRefreshBtn"[^>]*>.*?</button>`).FindString(adminContent)
	if button == "" {
		t.Fatal("admin server content has no refresh button")
	}
	for _, want := range []string{
		`class="btn btn-secondary btn-sm"`,
		`<span id="vlessSniRefreshBtnText">`,
		`<span class="spinner hidden" id="vlessSniRefreshSpinner" aria-hidden="true"></span>`,
	} {
		if !strings.Contains(button, want) {
			t.Errorf("refresh button is missing %q: %s", want, button)
		}
	}
	// The spinner no longer stands beside the button, so no .btn ancestor is
	// lost and the label keeps its own element for syncActions to update.
	section := regexp.MustCompile(`(?s)<section id="vlessSniNoSnapshot".*?</section>`).FindString(adminContent)
	if section == "" {
		t.Fatal("admin server content has no missing-snapshot section")
	}
	if got := strings.Count(section, "spinner"); got != 1 {
		t.Errorf("missing-snapshot section has %d spinner occurrences, want exactly the one inside the button", got)
	}
	if strings.Contains(adminContent, `</button>`+"\n"+`                                <span class="spinner`) {
		t.Error("the refresh spinner must not remain a sibling of the refresh button")
	}

	// The button-spinner presentation rule is what gives the nested spinner its
	// visible box and animation; the shared components stylesheet is shipped by
	// the base shell.
	css := readStaticForSNIWorkflow(t, "static/css/components.css")
	rule := regexp.MustCompile(`(?s)\.btn \.spinner\s*\{([^}]*)\}`).FindStringSubmatch(css)
	if rule == nil {
		t.Fatal("the shipped components stylesheet has no .btn .spinner rule")
	}
	for _, want := range []string{"width: 16px;", "height: 16px;", "border-radius: 50%;", "animation: spin"} {
		if !strings.Contains(rule[1], want) {
			t.Errorf(".btn .spinner rule is missing %q", want)
		}
	}
	base, err := TemplatesFS.ReadFile("templates/base.html")
	if err != nil {
		t.Fatalf("read base.html: %v", err)
	}
	if !strings.Contains(string(base), `asset_url "/static/css/components.css"`) {
		t.Error("the base shell no longer ships the components stylesheet that styles the nested spinner")
	}
}

func TestSNIWorkflowFocusIsRestoredAcrossRefreshAndAuthorizationTransitions(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  const refreshBtn = $('vlessSniRefreshBtn');
  const spinner = $('vlessSniRefreshSpinner');
  const title = $('vlessSniPanelTitle');

  function expectPanelFocus(label) {
    const active = d.activeElement;
    assert(active && active !== d.body && active !== d.documentElement, label + ': focus must not sit on <body>');
    assert(d.contains(active), label + ': focus must not sit on a detached node');
    return active;
  }

  const missingEnabled = baseState({
    snapshot: null, refresh_enabled: true, candidates: [], count: 0, total: 0,
    authorized: [], global_authorized_count: 0, scan_eligible: false
  });
  const withSnapshot = baseState({
    snapshot: baseSnapshot(), refresh_enabled: true,
    candidates: [baseCandidate('ref.example.net')], count: 1, total: 1,
    authorized: [], global_authorized_count: 0, scan_eligible: false
  });

  // D1/D2: a pending refresh shows the button's own spinner and parks focus on
  // the panel heading instead of dropping it to <body>.
  let workflowReads = 0;
  let releaseRefresh = null;
  responder = function(entry) {
    if (workflowEntry(entry)) {
      workflowReads += 1;
      return jsonResponse(200, workflowReads === 1 ? missingEnabled : withSnapshot);
    }
    if (entry.url === '/api/admin/sni-catalog/refresh' && entry.method === 'POST') {
      const response = jsonResponse(200, refreshBody('ru'));
      return new Promise(function(resolve) { releaseRefresh = function() { resolve(response); }; });
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'missing snapshot ready');
  assert.strictEqual(spinner.parentElement, refreshBtn, 'the spinner is a child of the refresh button');
  assert.strictEqual(refreshBtn.textContent, tr('sni_server_refresh_btn', { country: 'ru' }), 'the button label is unchanged');
  assert.strictEqual(spinner.classList.contains('hidden'), true, 'the spinner starts hidden');
  refreshBtn.focus();
  assert.strictEqual(d.activeElement, refreshBtn, 'the refresh button takes keyboard focus');
  refreshBtn.click();
  await settle();
  assert.strictEqual($('vlessSniRefreshStatus').textContent, tr('sni_catalog_refresh_busy', { country: 'ru' }));
  assert.strictEqual(refreshBtn.disabled, true, 'the button is disabled while the refresh is in flight');
  assert.strictEqual(spinner.classList.contains('hidden'), false, 'the spinner is shown while the refresh is in flight');
  assert.strictEqual(spinner.parentElement, refreshBtn, 'the visible spinner is inside the disabled button');
  assert.strictEqual(expectPanelFocus('busy refresh'), title, 'focus parks on the panel heading during the refresh');
  releaseRefresh();
  await until(function() { return panel.dataset.snapshotState === 'present'; }, 'refresh success reload');
  await settle();
  assert.strictEqual(expectPanelFocus('refresh success'), title, 'focus stays on the panel heading after refresh success');
  assert.strictEqual(spinner.classList.contains('hidden'), true, 'the spinner clears once the refresh settles');
  assert.strictEqual(refreshBtn.hidden, true, 'the refresh control is removed once a snapshot exists');
  assert($('vlessSniRefreshStatus').textContent.indexOf('replaced') !== -1, 'the success status stays announced');

  // D2: a disabled-now refusal removes the focused control; focus moves to the
  // panel heading and the alert still announces the refusal.
  resetPanel();
  workflowReads = 0;
  responder = function(entry) {
    if (workflowEntry(entry)) {
      workflowReads += 1;
      return jsonResponse(200, Object.assign({}, missingEnabled, { refresh_enabled: true }));
    }
    if (entry.url === '/api/admin/sni-catalog/refresh' && entry.method === 'POST') {
      return jsonResponse(403, { error: 'sni_catalog_disabled', detail: 'Catalog refresh is disabled' });
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'disabled-now ready');
  refreshBtn.focus();
  refreshBtn.click();
  await until(function() {
    return $('vlessSniRefreshError').hidden === false && panel.dataset.refreshEnabled === 'false';
  }, 'disabled-now refusal settled');
  await settle();
  assert.strictEqual(expectPanelFocus('disabled-now removal'), title, 'focus moves to the panel heading when the refresh control is removed');
  assert.strictEqual(refreshBtn.hidden, true);
  assert.strictEqual(refreshBtn.disabled, true);
  assert.strictEqual(spinner.classList.contains('hidden'), true, 'the spinner clears on a refusal');
  assert.strictEqual($('vlessSniRefreshError').textContent,
    tr('sni_catalog_refresh_disabled_now') + ': Catalog refresh is disabled', 'the refusal alert is still announced');

  // D2: an unreadable answer keeps the control; focus returns to it instead of
  // staying parked or falling to <body>.
  resetPanel();
  workflowReads = 0;
  responder = function(entry) {
    if (workflowEntry(entry)) {
      workflowReads += 1;
      return jsonResponse(200, Object.assign({}, missingEnabled, { refresh_enabled: true }));
    }
    if (entry.url === '/api/admin/sni-catalog/refresh' && entry.method === 'POST') {
      return rawResponse(500, 'text/html', '<html><body>bad gateway</body></html>');
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'unconfirmed refusal ready');
  refreshBtn.focus();
  refreshBtn.click();
  await until(function() {
    return $('vlessSniRefreshError').hidden === false && refreshBtn.disabled === false;
  }, 'unconfirmed refusal settled');
  await settle();
  assert.strictEqual($('vlessSniRefreshError').textContent, tr('sni_catalog_refresh_unconfirmed'));
  assert.strictEqual(refreshBtn.hidden, false, 'an unconfirmed failure keeps the refresh control');
  assert.strictEqual(expectPanelFocus('unconfirmed refusal'), refreshBtn, 'focus returns to the usable refresh control');
  assert.strictEqual(spinner.classList.contains('hidden'), true, 'the spinner clears after a failed refresh');

  // D2: authorization refusals rebuild every row; focus lands on the control
  // for the same candidate, or the authorized heading when it is gone.
  resetPanel();
  function fullState() {
    return baseState({
      snapshot: baseSnapshot(),
      candidates: [
        baseCandidate('ref.example.net'),
        baseCandidate('auth.example.net', { authorized: true }),
        baseCandidate('gone.example.net')
      ],
      count: 3, total: 3, limit: 50,
      authorized: [authRecord('auth.example.net')],
      global_authorized_count: 0, scan_eligible: true
    });
  }
  let currentState = fullState();
  const failDomains = { 'ref.example.net': 1, 'gone.example.net': 0 };
  function setAuthorized(domain, authorized) {
    currentState = Object.assign({}, currentState, {
      candidates: currentState.candidates.map(function(candidate) {
        return candidate.hostname === domain ? Object.assign({}, candidate, { authorized: authorized }) : candidate;
      }),
      authorized: authorized
        ? currentState.authorized.filter(function(r) { return r.domain !== domain; }).concat([authRecord(domain)])
        : currentState.authorized.filter(function(r) { return r.domain !== domain; })
    });
  }
  responder = function(entry) {
    if (workflowEntry(entry)) return jsonResponse(200, currentState);
    if (entry.url === '/api/servers/42/reality/sni-authorizations' && entry.method === 'POST') {
      const domain = JSON.parse(entry.body).domain;
      if (failDomains[domain]) {
        if (failDomains[domain] === 2) {
          currentState = Object.assign({}, currentState, {
            candidates: currentState.candidates.filter(function(c) { return c.hostname !== domain; }),
            count: currentState.count - 1, total: currentState.total - 1
          });
        }
        return jsonResponse(409, { error: 'sni_authorization_limit', detail: 'The authorized scan inventory is full' });
      }
      setAuthorized(domain, true);
      return jsonResponse(200, currentState);
    }
    if (entry.url === '/api/servers/42/reality/sni-authorizations/revoke' && entry.method === 'POST') {
      const domain = JSON.parse(entry.body).domain;
      setAuthorized(domain, false);
      return jsonResponse(200, currentState);
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };
  function authControl(action, domain) {
    return Array.from(panel.querySelectorAll('button[data-sni-auth-action]')).find(function(btn) {
      return btn.getAttribute('data-sni-auth-action') === action && btn.getAttribute('data-domain') === domain;
    }) || null;
  }

  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'authorization state ready');
  confirmResult = true;

  let callsBefore = fetchCalls.length;
  const refAuthorize = authControl('authorize', 'ref.example.net');
  assert(refAuthorize, 'the candidate offers an Authorize control');
  refAuthorize.focus();
  assert.strictEqual(d.activeElement, refAuthorize);
  refAuthorize.click();
  await until(function() { return $('vlessSniAuthError').hidden === false; }, 'authorization refusal shown');
  await until(function() { return fetchCalls.length >= callsBefore + 2; }, 'authorization refusal reconciliation read');
  await settle();
  assert.strictEqual($('vlessSniAuthError').textContent,
    tr('sni_auth_failed') + ': The authorized scan inventory is full', 'the refusal alert is still announced');
  const restored = expectPanelFocus('authorization failure');
  assert(restored !== refAuthorize, 'focus is not left on the detached control');
  assert.strictEqual(restored.getAttribute('data-sni-auth-action'), 'authorize', 'focus returns to the rebuilt Authorize control');
  assert.strictEqual(restored.getAttribute('data-domain'), 'ref.example.net');

  // A successful authorize hands focus to the resulting Revoke control, and a
  // successful revoke hands it back to the rebuilt Authorize control.
  failDomains['ref.example.net'] = 0;
  callsBefore = fetchCalls.length;
  restored.click();
  await until(function() {
    return $('vlessSniAuthStatus').textContent === tr('sni_auth_authorized', { domain: 'ref.example.net' });
  }, 'authorize success');
  await settle();
  const afterAuthorize = expectPanelFocus('authorize success');
  assert.strictEqual(afterAuthorize.getAttribute('data-sni-auth-action'), 'revoke', 'focus moves to the resulting Revoke control');
  assert.strictEqual(afterAuthorize.getAttribute('data-domain'), 'ref.example.net');
  assert.strictEqual($('vlessSniAuthError').hidden, true, 'the earlier refusal alert is cleared by success');
  assert.strictEqual(fetchCalls.length, callsBefore + 1, 'the successful authorize sends only its own POST');

  afterAuthorize.click();
  await until(function() {
    return $('vlessSniAuthStatus').textContent === tr('sni_auth_revoked', { domain: 'ref.example.net' });
  }, 'revoke success');
  await settle();
  const afterRevoke = expectPanelFocus('revoke success');
  assert.strictEqual(afterRevoke.getAttribute('data-sni-auth-action'), 'authorize', 'focus returns to the candidate Authorize control');
  assert.strictEqual(afterRevoke.getAttribute('data-domain'), 'ref.example.net');

  // A refusal whose reconciliation no longer lists the candidate falls back to
  // the authorized heading instead of <body>.
  failDomains['gone.example.net'] = 2;
  callsBefore = fetchCalls.length;
  const goneAuthorize = authControl('authorize', 'gone.example.net');
  assert(goneAuthorize, 'the second candidate offers an Authorize control');
  goneAuthorize.focus();
  goneAuthorize.click();
  await until(function() { return $('vlessSniAuthError').hidden === false; }, 'second authorization refusal shown');
  await until(function() { return fetchCalls.length >= callsBefore + 2; }, 'second refusal reconciliation read');
  await settle();
  assert.strictEqual($('vlessSniAuthError').textContent,
    tr('sni_auth_failed') + ': The authorized scan inventory is full');
  const fallback = expectPanelFocus('removed-candidate failure');
  assert.strictEqual(fallback, $('vlessSniAuthHeading'), 'focus falls back to the authorized heading');

  console.log('SNI_WORKFLOW_FOCUS_OK');
  process.exit(0);
})().catch(function(err) {
  console.error((err && err.stack) || err);
  process.exit(1);
});
`, "SNI_WORKFLOW_FOCUS_OK")
}
