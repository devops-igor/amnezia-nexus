package web

// Browser and source coverage for the country-aware Find Best SNIs workflow
// panel (#1141): admin-only markup, the new page script's network and DOM
// contract, exact copy in all five locales, and the JSDOM behaviours of
// lazy loading, snapshot/refresh states, explicit authorization/revocation,
// scan gating, focus handling and manual SNI preservation.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func sniWorkflowTemplateFuncs(admin bool, english map[string]string) template.FuncMap {
	return withAssetURL(template.FuncMap{
		"_": func(key string, args ...any) string {
			if value, ok := english[key]; ok {
				return value
			}
			return key
		},
		"replace": func(s, old, new any) string {
			return strings.ReplaceAll(fmt.Sprint(s), fmt.Sprint(old), fmt.Sprint(new))
		},
		"safe_html":    func(s any) template.HTML { return template.HTML(fmt.Sprint(s)) },
		"is_admin":     func(any) bool { return admin },
		"has_role":     func(any, ...string) bool { return admin },
		"upper":        strings.ToUpper,
		"lower":        strings.ToLower,
		"json":         func(any) (string, error) { return "{}", nil },
		"format_bytes": func(any) string { return "0 B" },
		"format_time":  func(any) string { return "" },
		"proto_title":  func(any) string { return "" },
		"is_installed": func(any) bool { return false },
		"safe_js":      func(v any) template.JS { return template.JS("{}") },
		"slice_str":    func(s string, start, end int) string { return "" },
		"get":          func(_ any, _ any, fallback ...any) any { return nil },
	})
}

func sniWorkflowEnglish(t *testing.T) map[string]string {
	t.Helper()
	transFS, err := GetTranslationsSubFS()
	if err != nil {
		t.Fatalf("GetTranslationsSubFS: %v", err)
	}
	raw, err := fs.ReadFile(transFS, "en.json")
	if err != nil {
		t.Fatalf("read en.json: %v", err)
	}
	var dict map[string]string
	if err := json.Unmarshal(raw, &dict); err != nil {
		t.Fatalf("parse en.json: %v", err)
	}
	return dict
}

func renderServerSniBlock(t *testing.T, admin bool, block string) string {
	t.Helper()
	english := sniWorkflowEnglish(t)
	tmpl, err := template.New("server.html").Funcs(sniWorkflowTemplateFuncs(admin, english)).ParseFS(TemplatesFS, "templates/server.html")
	if err != nil {
		t.Fatalf("parse server.html: %v", err)
	}
	data := map[string]any{
		"server_id": 42,
		"server": map[string]any{
			"ID": 42, "Name": "srv-alpha", "Host": "198.51.100.10", "SSHPort": 22, "SSHUser": "root",
		},
		"users":        []any{},
		"current_user": map[string]any{"ID": "1", "Username": "admin", "Role": "admin"},
	}
	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, block, data); err != nil {
		t.Fatalf("execute server.html block %q: %v", block, err)
	}
	return buf.String()
}

func readStaticForSNIWorkflow(t *testing.T, name string) string {
	t.Helper()
	data, err := StaticFS.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(data)
}

func TestSNIWorkflowPanelMarkupIsAdminOnlyAndScoped(t *testing.T) {
	adminContent := renderServerSniBlock(t, true, "content")
	adminScripts := renderServerSniBlock(t, true, "scripts")
	adminHead := renderServerSniBlock(t, true, "head_extra")
	supportContent := renderServerSniBlock(t, false, "content")
	supportScripts := renderServerSniBlock(t, false, "scripts")

	requiredAdminIDs := []string{
		"vlessScanBtn", "vlessSniPanel", "vlessSniPanelTitle", "vlessSniPanelStatus",
		"vlessSniLoadRetryBtn", "vlessSniRefreshStatus", "vlessSniRefreshError",
		"vlessSniContext", "vlessSniCountryValue", "vlessSniCountryUnknown",
		"vlessSniReferenceNotice", "vlessSniSnapshotSection", "vlessSniSnapshotMonth",
		"vlessSniSnapshotFreshness", "vlessSniSnapshotSource", "vlessSniSnapshotImported",
		"vlessSniAttribution", "vlessSniStaleNotice", "vlessSniSummary", "vlessSniCandidatesHeading",
		"vlessSniCandidates", "vlessSniNoCandidates", "vlessSniNoSnapshot", "vlessSniNoSnapshotDesc",
		"vlessSniRefreshDisabled", "vlessSniRefreshBtn", "vlessSniRefreshSpinner",
		"vlessSniAuthorizedSection", "vlessSniAuthHeading", "vlessSniAuthorized",
		"vlessSniAuthEmpty", "vlessSniAuthStatus", "vlessSniAuthError",
		"vlessSniScanBlock", "vlessScanRunBtn", "vlessScanScopeHint",
		"vlessScanRegion", "vlessScanStatus", "vlessScanMeta", "vlessScanActions", "vlessScanResults",
	}
	for _, id := range requiredAdminIDs {
		if !strings.Contains(adminContent, `id="`+id+`"`) {
			t.Errorf("admin server content is missing #%s", id)
		}
	}
	for _, want := range []string{
		`id="vlessSniPanel" class="sni-workflow-panel" hidden`,
		`id="vlessScanBtn" aria-expanded="false" aria-controls="vlessSniPanel"`,
		`href="/sni-catalog"`,
		`id="vlessSniPanelTitle" class="sni-workflow-title" tabindex="-1"`,
		`<code dir="ltr">REALITY_SCAN_DOMAINS</code>`,
		`<code dir="ltr">SNI_CATALOG_REFRESH_ENABLED=true</code>`,
	} {
		if !strings.Contains(adminContent, want) {
			t.Errorf("admin server content is missing %q", want)
		}
	}
	if strings.Contains(adminContent, `onclick="scanRealitySNI()`) {
		t.Error("the Find Best SNIs disclosure must not call the old inline scan handler")
	}
	panelStart := strings.Index(adminContent, `<div id="vlessSniPanel"`)
	panelEnd := -1
	if panelStart >= 0 {
		if rel := strings.Index(adminContent[panelStart:], `<div class="form-group">`); rel > 0 {
			panelEnd = panelStart + rel
		}
	}
	if panelStart < 0 || panelEnd < 0 {
		t.Fatal("could not isolate the workflow panel markup")
	}
	panel := adminContent[panelStart:panelEnd]
	if strings.Contains(panel, ` style=`) {
		t.Error("the workflow panel markup must not carry inline style attributes")
	}
	if regexp.MustCompile(`\son[a-z]+\s*=`).MatchString(panel) {
		t.Error("the workflow panel markup must not carry inline event handler attributes")
	}
	if strings.Contains(panel, "<script") {
		t.Error("the workflow panel markup must not contain inline script elements")
	}
	for _, live := range []string{"vlessSniPanelStatus", "vlessSniAuthStatus", "vlessSniRefreshStatus"} {
		frag := regexp.MustCompile(`id="` + live + `"[^>]*role="status"[^>]*aria-live="polite"`)
		if !frag.MatchString(panel) {
			t.Errorf("#%s must be a mounted polite status region", live)
		}
	}
	for _, alert := range []string{"vlessSniAuthError", "vlessSniRefreshError"} {
		frag := regexp.MustCompile(`id="` + alert + `"[^>]*role="alert"`)
		if !frag.MatchString(panel) {
			t.Errorf("#%s must be a mounted alert region", alert)
		}
	}

	if !regexp.MustCompile(`server_sni_workflow\.js\?v=[0-9a-f]{64}`).MatchString(adminScripts) {
		t.Error("the admin scripts block must load server_sni_workflow.js under its content identity")
	}

	for _, absent := range []string{
		"vlessSniPanel", "vlessScanBtn", "vlessScanRunBtn", "vlessScanRegion",
		"vlessScanStatus", "vlessScanMeta", "vlessScanActions", "vlessScanResults",
	} {
		if strings.Contains(supportContent, absent) {
			t.Errorf("Support must not receive the workflow markup token %q", absent)
		}
	}
	for _, present := range []string{`id="installVlessSni"`, sniWorkflowEnglish(t)["sni_target_hint"], `id="installBtn"`} {
		if !strings.Contains(supportContent, present) {
			t.Errorf("Support must keep the manual SNI/install control %q", present)
		}
	}
	if strings.Contains(supportScripts, "server_sni_workflow.js") {
		t.Error("Support must not load the workflow panel script")
	}
	if !strings.Contains(supportScripts, "server_vless_sni.js") {
		t.Error("Support must keep the manual-target controller script")
	}

	head := adminHead
	if !strings.Contains(head, `#vlessSniPanel[hidden], #vlessSniPanel [hidden] { display: none !important; }`) {
		t.Error("the page-local style must keep the forced hidden attribute authoritative inside the panel")
	}
	styleStart := strings.Index(head, "#vlessSniPanel[hidden]")
	if styleStart < 0 {
		t.Fatal("head_extra has no workflow panel style section")
	}
	panelCSS := head[styleStart:]
	for _, want := range []string{
		"#vlessSniPanel .sni-workflow-header",
		"min-inline-size: 0",
		"margin-block-start",
		"overflow-wrap: anywhere",
		"unicode-bidi: isolate",
		"white-space: normal",
		"text-align: start",
	} {
		if !strings.Contains(panelCSS, want) {
			t.Errorf("workflow panel style is missing %q", want)
		}
	}
	for _, forbidden := range []string{"margin-left:", "margin-right:", "padding-left:", "padding-right:", "text-align:left", "text-align:right"} {
		if strings.Contains(panelCSS, forbidden) {
			t.Errorf("workflow panel style must use logical properties, found %q", forbidden)
		}
	}
}

func TestSNIWorkflowScriptContract(t *testing.T) {
	script := readStaticForSNIWorkflow(t, "static/js/server_sni_workflow.js")
	for _, forbidden := range []string{"innerHTML", "document.write", "eval(", "<script", "onclick=", "fetch("} {
		if strings.Contains(script, forbidden) {
			t.Errorf("server_sni_workflow.js must not use %q (text insertion and the API client only)", forbidden)
		}
	}
	for _, endpoint := range []string{"/api/admin/sni-catalog/refresh", "'sni-workflow'", "'sni-authorizations'", "'sni-authorizations/revoke'"} {
		if !strings.Contains(script, endpoint) {
			t.Errorf("server_sni_workflow.js is missing the endpoint token %q", endpoint)
		}
	}
	for _, forbiddenEndpoint := range []string{"/reality/scan-sni", "/install", "/sni-catalog/search"} {
		if strings.Contains(script, forbiddenEndpoint) {
			t.Errorf("server_sni_workflow.js must not name %q", forbiddenEndpoint)
		}
	}
	for _, want := range []string{"UI.confirm", "startVlessSniScan", "vlessSniAuthorizationChanged", "addEventListener('click'"} {
		if !strings.Contains(script, want) {
			t.Errorf("server_sni_workflow.js is missing %q", want)
		}
	}
}

var sniWorkflowLocaleKeys = []string{
	"sni_find_btn",
	"sni_server_country_label",
	"sni_server_country_unknown",
	"sni_server_no_snapshot_desc",
	"sni_server_refresh_btn",
	"sni_server_refresh_disabled",
	"sni_server_no_candidates",
	"sni_auth_section_heading",
	"sni_auth_badge",
	"sni_auth_global_badge",
	"sni_auth_authorize_btn",
	"sni_auth_revoke_btn",
	"sni_auth_confirm_title",
	"sni_auth_confirm_body",
	"sni_auth_host_unknown",
	"sni_auth_fingerprint_unknown",
	"sni_revoke_confirm_title",
	"sni_revoke_confirm_body",
	"sni_auth_authorized",
	"sni_auth_revoked",
	"sni_auth_failed",
	"sni_auth_no_local",
	"sni_auth_no_any",
	"sni_auth_provenance",
	"sni_scan_authorized_btn",
	"sni_scan_scope_hint",
	"sni_scan_state_authorization_changed",
	"sni_server_panel_load_failed",
	"sni_catalog_reference_notice",
	"sni_catalog_stale_notice",
}

var sniWorkflowEnglishCopy = map[string]string{
	"sni_find_btn":                         "Find Best SNIs",
	"sni_server_country_label":             "Server country",
	"sni_server_country_unknown":           "Unknown (not found in the panel GeoDB)",
	"sni_server_no_snapshot_desc":          "No retained CrUX snapshot for {country}. Refresh can import one when the catalog refresh switch is enabled.",
	"sni_server_refresh_btn":               "Refresh {country} snapshot",
	"sni_server_refresh_disabled":          "Snapshot refresh is disabled: the owner must set SNI_CATALOG_REFRESH_ENABLED=true first. No snapshot was fetched.",
	"sni_server_no_candidates":             "The retained snapshot has no reference candidates for this country.",
	"sni_auth_section_heading":             "Authorized for this server (operator-confirmed)",
	"sni_auth_badge":                       "Authorized for scan",
	"sni_auth_global_badge":                "Authorized in REALITY_SCAN_DOMAINS",
	"sni_auth_authorize_btn":               "Authorize for scan",
	"sni_auth_revoke_btn":                  "Revoke",
	"sni_auth_confirm_title":               "Confirm permission and authorize scan target?",
	"sni_auth_confirm_body":                "Confirm that you have permission from the owner of {domain} to test that domain from server {server} at {host} (SSH host key fingerprint {fingerprint}). The portal records your confirmation and does not itself grant permission. Authorizing lets scans connect to {domain} from {server} and record the result as evidence; nothing is scanned until you start a scan.",
	"sni_auth_host_unknown":                "Unknown host",
	"sni_auth_fingerprint_unknown":         "Not recorded (unknown SSH host key)",
	"sni_revoke_confirm_title":             "Revoke scan authorization?",
	"sni_revoke_confirm_body":              "Revoke the local scan authorization for {domain} on server {server}? This removes only this server's local grant for {domain}; current scan results on this panel will be cleared and the SNI target field is not changed. If {domain} is also listed in REALITY_SCAN_DOMAINS, global authorization still allows scans to probe it. No scan starts automatically.",
	"sni_auth_authorized":                  "Recorded your permission confirmation for {domain} on this server. The portal did not verify permission; no probe has run yet.",
	"sni_auth_revoked":                     "Revoked the local scan authorization for {domain} on this server. If {domain} is also listed in REALITY_SCAN_DOMAINS, global authorization still allows it to be probed. No scan starts automatically.",
	"sni_auth_failed":                      "Could not update scan authorization.",
	"sni_auth_no_local":                    "No candidates are authorized for this server yet.",
	"sni_auth_no_any":                      "No candidates are authorized for this server, and REALITY_SCAN_DOMAINS is empty. Authorize a candidate or configure REALITY_SCAN_DOMAINS.",
	"sni_auth_provenance":                  "Operator-confirmed authorization from {country} snapshot {snapshot}; the portal records the confirmation and does not verify or grant permission",
	"sni_scan_authorized_btn":              "Scan authorized candidates",
	"sni_scan_scope_hint":                  "Scans use candidates authorized for this server plus domains configured in REALITY_SCAN_DOMAINS. Nothing is probed until you start a scan.",
	"sni_scan_state_authorization_changed": "Authorization changed. Previous scan results were cleared; the target field is unchanged. Scan again to validate the current authorized candidates.",
	"sni_server_panel_load_failed":         "Could not load the server's CrUX candidates.",
	"sni_catalog_reference_notice":         "Reference data only. Catalog entries are not authorized targets: searching, viewing or refreshing them never contacts an origin or starts a probe. Scans use only domains explicitly authorized for a server, plus REALITY_SCAN_DOMAINS.",
	"sni_catalog_stale_notice":             "The retained snapshot shown is stale. The data is stored as-is and does not refresh automatically.",
}

func TestSNIWorkflowLocaleKeysCoverAllLocales(t *testing.T) {
	dictionaries := hostingLocaleDictionaries(t)
	templateBytes, err := TemplatesFS.ReadFile("templates/server.html")
	if err != nil {
		t.Fatalf("read server.html: %v", err)
	}
	scriptSource := readStaticForSNIWorkflow(t, "static/js/server_sni_workflow.js")
	vlessSource := readStaticForSNIWorkflow(t, "static/js/server_vless_sni.js")
	source := string(templateBytes) + "\n" + scriptSource + "\n" + vlessSource

	placeholderRe := regexp.MustCompile(`\{[a-z_]+\}`)
	for _, key := range sniWorkflowLocaleKeys {
		if !strings.Contains(source, key) {
			t.Errorf("locale key %q is not referenced by the shipped panel source", key)
		}
		english, ok := dictionaries["en"][key]
		if !ok || strings.TrimSpace(english) == "" {
			t.Errorf("en.json is missing or has an empty value for %q", key)
			continue
		}
		if want := sniWorkflowEnglishCopy[key]; english != want {
			t.Errorf("en.json %q = %q, want %q", key, english, want)
		}
		wantPlaceholders := append([]string(nil), placeholderRe.FindAllString(english, -1)...)
		sort.Strings(wantPlaceholders)
		for _, locale := range requiredLocales {
			value, ok := dictionaries[locale][key]
			if !ok || strings.TrimSpace(value) == "" {
				t.Errorf("%s.json is missing or has an empty value for %q", locale, key)
				continue
			}
			got := append([]string(nil), placeholderRe.FindAllString(value, -1)...)
			sort.Strings(got)
			if strings.Join(got, ",") != strings.Join(wantPlaceholders, ",") {
				t.Errorf("%s.json placeholders for %q are %v, want %v", locale, key, got, wantPlaceholders)
			}
		}
	}
	for _, locale := range requiredLocales {
		for _, key := range []string{"sni_auth_global_badge", "sni_auth_no_any", "sni_scan_scope_hint", "sni_catalog_reference_notice"} {
			if !strings.Contains(dictionaries[locale][key], "REALITY_SCAN_DOMAINS") {
				t.Errorf("%s.json %q must keep the literal REALITY_SCAN_DOMAINS", locale, key)
			}
		}
		if !strings.Contains(dictionaries[locale]["sni_server_refresh_disabled"], "SNI_CATALOG_REFRESH_ENABLED=true") {
			t.Errorf("%s.json sni_server_refresh_disabled must keep SNI_CATALOG_REFRESH_ENABLED=true", locale)
		}
	}
	// A changed shared notice must not silently become another locale's copy.
	for _, locale := range requiredLocales[1:] {
		if dictionaries[locale]["sni_auth_badge"] == dictionaries[locale]["sni_auth_confirm_title"] {
			t.Errorf("%s.json new authorization labels must remain distinct", locale)
		}
	}
}

// Builds on the shared JSDOM harness in server_sni_workflow_harness_test.go.

func runSNIWorkflowScript(t *testing.T, body, marker string) {
	t.Helper()
	nodePath := requireJSDOMForEditorRoundTrip(t)
	adminMarkup := renderServerSniBlock(t, true, "content")
	adminScripts := renderServerSniBlock(t, true, "scripts")
	bootstrapMatch := serverSniBootstrapScriptRe.FindStringSubmatch(adminScripts)
	if len(bootstrapMatch) != 2 {
		t.Fatalf("rendered server scripts block has no telemetry/SERVER_ID bootstrap: %s", adminScripts)
	}
	bootstrapJS := strings.TrimSpace(bootstrapMatch[1])
	workflowScriptIdx := strings.Index(adminScripts, "server_sni_workflow.js")
	bootstrapIdx := strings.Index(adminScripts, bootstrapMatch[0])
	if workflowScriptIdx < 0 || bootstrapIdx < 0 || workflowScriptIdx > bootstrapIdx {
		t.Fatalf("server_sni_workflow.js must load before the SERVER_ID bootstrap in the rendered scripts block")
	}
	apiJS := readStaticForSNIWorkflow(t, "static/js/api.js")
	vlessJS := readStaticForSNIWorkflow(t, "static/js/server_vless_sni.js")
	actionsJS := readStaticForSNIWorkflow(t, "static/js/server_actions.js")
	workflowJS := readStaticForSNIWorkflow(t, "static/js/server_sni_workflow.js")
	transFS, err := GetTranslationsSubFS()
	if err != nil {
		t.Fatalf("GetTranslationsSubFS: %v", err)
	}
	enRaw, err := fs.ReadFile(transFS, "en.json")
	if err != nil {
		t.Fatalf("read en.json: %v", err)
	}
	var enDict map[string]string
	if err := json.Unmarshal(enRaw, &enDict); err != nil {
		t.Fatalf("parse en.json: %v", err)
	}
	encode := func(value string) string {
		encoded, marshalErr := json.Marshal(value)
		if marshalErr != nil {
			t.Fatalf("marshal fixture: %v", marshalErr)
		}
		return string(encoded)
	}
	enJSON, err := json.Marshal(enDict)
	if err != nil {
		t.Fatalf("marshal en dictionary: %v", err)
	}

	var sb strings.Builder
	sb.WriteString(jsdomBootstrapSnippet)
	sb.WriteString("\nconst markupRaw = " + encode(adminMarkup) + ";\n")
	sb.WriteString("const enDictRaw = " + string(enJSON) + ";\n")
	sb.WriteString("const apiJs = " + encode(apiJS) + ";\n")
	sb.WriteString("const vlessJs = " + encode(vlessJS) + ";\n")
	sb.WriteString("const actionsJs = " + encode(actionsJS) + ";\n")
	sb.WriteString("const workflowJs = " + encode(workflowJS) + ";\n")
	sb.WriteString("const bootstrapJs = " + encode(bootstrapJS) + ";\n")
	sb.WriteString(sniWorkflowHarnessPrelude)
	sb.WriteString(body)

	out, err := execNodeScript(nodePath, sb.String())
	if err != nil {
		t.Fatalf("JSDOM execution failed: %v\nOutput:\n%s", err, string(out))
	}
	if !strings.Contains(string(out), marker) {
		t.Fatalf("script did not report %s. Output:\n%s", marker, string(out))
	}
}

func TestSNIWorkflowPanelLoadsLazilyAndRendersContextStates(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  assert(opener && panel, 'admin markup must include the disclosure and panel');
  assert.strictEqual(panel.hidden, true, 'the panel starts hidden');
  assert.strictEqual(opener.getAttribute('aria-expanded'), 'false');
  assert.strictEqual(fetchCalls.length, 0, 'A1: opening the modal must issue zero panel requests');

  // A1: explicit open performs exactly one workflow GET and no scan/auth/refresh.
  const state = baseState({
    snapshot: baseSnapshot({ stale: true }),
    candidates: [
      baseCandidate('ref.example.net'),
      baseCandidate('auth.example.net', { authorized: true }),
      baseCandidate('global.example.net', { global_authorized: true })
    ],
    count: 3, total: 3, limit: 50,
    authorized: [authRecord('auth.example.net')],
    global_authorized_count: 1, scan_eligible: true
  });
  responder = function(entry) {
    if (workflowEntry(entry)) return jsonResponse(200, state);
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };
  opener.focus();
  opener.click();
  assert.strictEqual(panel.hidden, false, 'the opener reveals the panel');
  assert.strictEqual(opener.getAttribute('aria-expanded'), 'true');
  assert.strictEqual(panel.dataset.state, 'loading');
  assert.strictEqual(panel.getAttribute('aria-busy'), 'true');
  assert.strictEqual($('vlessSniPanelStatus').textContent, tr('policy_panel_loading'));
  assert.strictEqual(d.activeElement, opener, 'opening keeps focus on the disclosure');
  await until(function() { return panel.dataset.state === 'ready'; }, 'workflow ready');
  assert.strictEqual(fetchCalls.length, 1, 'A1: opening issues exactly one workflow GET');
  assert.strictEqual(fetchCalls[0].url, '/api/servers/42/reality/sni-workflow');
  assert.strictEqual(fetchCalls[0].method, 'GET');
  assert.strictEqual(panel.getAttribute('aria-busy'), 'false');
  assert.strictEqual($('vlessSniPanelStatus').textContent, '');

  // A2/A3: known country, retained stale snapshot, provenance, attribution and rows.
  assert.strictEqual(panel.dataset.countryState, 'known');
  assert.strictEqual(panel.dataset.snapshotState, 'present');
  assert.strictEqual($('vlessSniCountryValue').textContent, 'ru');
  assert.strictEqual($('vlessSniCountryValue').getAttribute('dir'), 'ltr');
  assert.strictEqual($('vlessSniCountryValue').hidden, false);
  assert.strictEqual($('vlessSniCountryUnknown').hidden, true);
  assert.strictEqual($('vlessSniContext').hidden, false);
  assert.strictEqual($('vlessSniReferenceNotice').hidden, false);
  assert($('vlessSniReferenceNotice').textContent.indexOf('REALITY_SCAN_DOMAINS') !== -1, 'reference notice keeps the literal');
  assert($('vlessSniReferenceNotice').querySelector('code[dir="ltr"]'), 'reference notice isolates the literal identifier');
  assert.strictEqual($('vlessSniSnapshotSection').hidden, false);
  assert.strictEqual($('vlessSniSnapshotMonth').textContent, '202611');
  assert.strictEqual($('vlessSniSnapshotFreshness').textContent, tr('sni_catalog_freshness_stale'));
  assert.strictEqual($('vlessSniSnapshotFreshness').className, 'badge badge-warn');
  assert.strictEqual($('vlessSniSnapshotSource').textContent, state.snapshot.source_url);
  assert.strictEqual($('vlessSniSnapshotImported').getAttribute('datetime'), state.snapshot.imported_at);
  assert($('vlessSniSnapshotImported').textContent.indexOf('Imported ') === 0, 'imported time uses the existing label');
  assert.strictEqual($('vlessSniAttribution').textContent, 'Chrome UX Report');
  assert.strictEqual($('vlessSniStaleNotice').hidden, false, 'a stale retained snapshot shows the stale notice');
  assert.strictEqual($('vlessSniStaleNotice').textContent, tr('sni_catalog_stale_notice'));
  assert.strictEqual($('vlessSniRefreshBtn').hidden, true, 'refresh is never offered when a snapshot exists');
  assert.strictEqual($('vlessSniNoSnapshot').hidden, true);
  assert.strictEqual($('vlessSniSummary').textContent, tr('sni_catalog_summary', { count: 3, total: 3, limit: 50 }));

  // A5/A8: candidate rows are reference/authorized/global with no selection affordance.
  const rows = Array.from($('vlessSniCandidates').querySelectorAll('li.sni-scan-item'));
  assert.strictEqual(rows.length, 3, 'every retained candidate is listed');
  function rowFor(domain) {
    return rows.find(function(li) { return li.dataset.hostname === domain; });
  }
  const ref = rowFor('ref.example.net');
  const auth = rowFor('auth.example.net');
  const globalRow = rowFor('global.example.net');
  assert.strictEqual(ref.dataset.authorized, 'false');
  assert.strictEqual(ref.querySelector('button[data-sni-auth-action="authorize"]').textContent, tr('sni_auth_authorize_btn'));
  assert.strictEqual(ref.querySelector('button[data-sni-auth-action="revoke"]'), null);
  assert.strictEqual(ref.querySelector('button[data-sni-select]'), null, 'reference rows offer no target selection');
  assert.strictEqual(ref.getAttribute('tabindex'), null, 'reference rows are not focusable');
  assert.strictEqual(auth.querySelector('.badge').textContent, tr('sni_auth_badge'));
  assert.strictEqual(auth.querySelector('button[data-sni-auth-action="revoke"]').textContent, tr('sni_auth_revoke_btn'));
  assert(auth.textContent.indexOf(tr('sni_auth_provenance', { country: 'ru', snapshot: '202611' })) !== -1, 'authorized rows show provenance');
  assert.strictEqual(globalRow.querySelector('.badge').textContent, tr('sni_auth_global_badge'));
  assert(globalRow.querySelector('code[dir="ltr"]').textContent === 'REALITY_SCAN_DOMAINS', 'the global badge isolates the literal');
  assert.strictEqual(globalRow.querySelector('button[data-sni-auth-action]'), null, 'a global-only row has no local authorize or revoke');
  const refButton = ref.querySelector('button[data-sni-auth-action="authorize"]');
  assert.strictEqual(refButton.getAttribute('aria-describedby'), ref.querySelector('strong').id, 'the action names its domain via aria-describedby');
  assert.strictEqual($('vlessScanRunBtn').disabled, false, 'authorized/global targets keep scan available');
  assert($('vlessScanScopeHint').textContent.indexOf('REALITY_SCAN_DOMAINS') !== -1);
  assert($('vlessScanScopeHint').querySelector('code[dir="ltr"]'), 'scope hint isolates the literal');
  assert.strictEqual($('vlessSniAuthEmpty').hidden, true, 'authorized rows are listed in the authorized section');
  assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li.sni-workflow-auth-item').length, 1);

  // A2: unknown country hides snapshot/reference context but keeps authorizations and scan controls.
  resetPanel();
  assert.strictEqual(panel.hidden, true);
  const unknown = baseState({
    country: '', snapshot: null, candidates: [], count: 0, total: 0,
    authorized: [authRecord('old.example.net')], global_authorized_count: 1, scan_eligible: true
  });
  responder = function(entry) {
    if (workflowEntry(entry)) return jsonResponse(200, unknown);
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'unknown country state');
  assert.strictEqual(panel.dataset.countryState, 'unknown');
  assert.strictEqual($('vlessSniCountryValue').hidden, true);
  assert.strictEqual($('vlessSniCountryUnknown').hidden, false);
  assert.strictEqual($('vlessSniReferenceNotice').hidden, true, 'unknown country hides the reference notice');
  assert.strictEqual($('vlessSniSnapshotSection').hidden, true);
  assert.strictEqual($('vlessSniNoSnapshot').hidden, true);
  assert.strictEqual($('vlessSniAuthorizedSection').hidden, false, 'the authorized list still renders without a known country');
  assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 1);
  assert.strictEqual($('vlessScanRunBtn').disabled, false);
  assert.strictEqual(panel.dataset.snapshotState, 'none');

  // A3: missing snapshot with refresh disabled: no button, no POST even on an explicit event.
  resetPanel();
  const missingDisabled = baseState({
    snapshot: null, refresh_enabled: false, candidates: [], count: 0, total: 0,
    authorized: [], global_authorized_count: 0, scan_eligible: false
  });
  responder = function(entry) {
    if (workflowEntry(entry)) return jsonResponse(200, missingDisabled);
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'missing snapshot disabled');
  assert.strictEqual(panel.dataset.snapshotState, 'missing');
  assert.strictEqual($('vlessSniSnapshotSection').hidden, true);
  assert.strictEqual($('vlessSniNoSnapshot').hidden, false);
  assert.strictEqual($('vlessSniNoSnapshotDesc').textContent, tr('sni_server_no_snapshot_desc', { country: 'ru' }));
  assert.strictEqual($('vlessSniRefreshDisabled').hidden, false);
  assert($('vlessSniRefreshDisabled').querySelector('code[dir="ltr"]').textContent === 'SNI_CATALOG_REFRESH_ENABLED=true', 'disabled notice isolates the literal');
  assert.strictEqual($('vlessSniRefreshBtn').hidden, true, 'refresh is not offered when disabled');
  assert.strictEqual($('vlessSniRefreshBtn').disabled, true);
  const beforeRefreshCalls = fetchCalls.length;
  $('vlessSniRefreshBtn').click();
  $('vlessSniRefreshBtn').dispatchEvent(new w.Event('click', { bubbles: true }));
  await settle();
  assert.strictEqual(fetchCalls.length, beforeRefreshCalls, 'A4: no refresh request is sent when disabled');
  assert($('vlessSniAuthEmpty').textContent.indexOf('REALITY_SCAN_DOMAINS') !== -1);
  assert($('vlessSniAuthEmpty').querySelectorAll('code[dir="ltr"]').length >= 2, 'both literal occurrences are isolated');
  assert.strictEqual($('vlessScanRunBtn').disabled, true, 'zero authorizations and zero global targets disable scan');
  assert.strictEqual($('vlessScanRunBtn').getAttribute('aria-describedby'), 'vlessSniAuthEmpty');
  const beforeScanCalls = fetchCalls.length;
  $('vlessScanRunBtn').dispatchEvent(new w.Event('click', { bubbles: true }));
  await settle();
  assert.strictEqual(fetchCalls.length, beforeScanCalls, 'A8: a disabled scan with no eligible target sends nothing');

  // A3: retained snapshot with zero candidates and unknown freshness.
  resetPanel();
  const emptySnapshot = baseState({
    snapshot: baseSnapshot({ freshness_known: false, stale: false }),
    candidates: [], count: 0, total: 0, limit: 50,
    authorized: [], global_authorized_count: 0, scan_eligible: false
  });
  responder = function(entry) {
    if (workflowEntry(entry)) return jsonResponse(200, emptySnapshot);
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'empty candidate snapshot');
  assert.strictEqual($('vlessSniSnapshotSection').hidden, false, 'snapshot metadata remains visible with no candidates');
  assert.strictEqual($('vlessSniSnapshotFreshness').textContent, tr('sni_catalog_freshness_unknown'));
  assert.strictEqual($('vlessSniNoCandidates').hidden, false);
  assert.strictEqual($('vlessSniCandidates').hidden, true);
  assert.strictEqual($('vlessSniCandidates').querySelectorAll('li').length, 0);

  // Load failure: retry re-issues only the workflow GET and recovers.
  resetPanel();
  let failedOnce = false;
  responder = function(entry) {
    if (workflowEntry(entry)) {
      if (!failedOnce) {
        failedOnce = true;
        return Promise.reject(new Error('network down'));
      }
      return jsonResponse(200, baseState());
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };
  opener.click();
  await until(function() { return panel.dataset.state === 'error'; }, 'panel load error');
  assert.strictEqual(panel.dataset.state, 'error');
  assert.strictEqual($('vlessSniPanelStatus').textContent, tr('sni_server_panel_load_failed') + ': network down');
  assert.strictEqual($('vlessSniLoadActions').hidden, false, 'load failure exposes Retry');
  assert.strictEqual($('vlessSniContext').hidden, true, 'no stale panel content is shown as current');
  const errorCalls = fetchCalls.length;
  $('vlessSniLoadRetryBtn').click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'panel retry recovery');
  assert.strictEqual(fetchCalls.length, errorCalls + 1, 'Retry re-issues only the workflow GET');
  assert.strictEqual(fetchCalls[errorCalls].url, '/api/servers/42/reality/sni-workflow');
  assert.strictEqual(fetchCalls[errorCalls].method, 'GET');
  assert.strictEqual($('vlessSniPanelStatus').textContent, '');

  console.log('SNI_WORKFLOW_LOAD_OK');
  process.exit(0);
})().catch(function(err) {
  console.error((err && err.stack) || err);
  process.exit(1);
});
`, "SNI_WORKFLOW_LOAD_OK")
}

func TestSNIWorkflowRefreshIsExplicitAndStaysBehindTheSwitch(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  const input = $('installVlessSni');
  input.value = 'typed.example.net';
  input.dispatchEvent(new w.Event('input', { bubbles: true }));

  const missingEnabled = baseState({
    snapshot: null, refresh_enabled: true, candidates: [], count: 0, total: 0,
    authorized: [], global_authorized_count: 0, scan_eligible: false
  });
  const withSnapshot = baseState({
    snapshot: baseSnapshot(), refresh_enabled: true,
    candidates: [baseCandidate('ref.example.net')], count: 1, total: 1,
    authorized: [], global_authorized_count: 0, scan_eligible: false
  });

  // A4: enabled refresh only for known country + missing snapshot; success re-reads.
  let workflowReads = 0;
  let refreshPosts = 0;
  responder = function(entry) {
    if (workflowEntry(entry)) {
      workflowReads += 1;
      return jsonResponse(200, workflowReads === 1 ? missingEnabled : withSnapshot);
    }
    if (entry.url === '/api/admin/sni-catalog/refresh' && entry.method === 'POST') {
      refreshPosts += 1;
      assert.deepStrictEqual(JSON.parse(entry.body), { country: 'ru' });
      return jsonResponse(200, refreshBody('ru'));
    }
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'missing snapshot enabled');
  const refreshBtn = $('vlessSniRefreshBtn');
  assert.strictEqual(refreshBtn.hidden, false, 'enabled refresh offers the missing-snapshot button');
  assert.strictEqual(refreshBtn.disabled, false);
  assert.strictEqual(refreshBtn.textContent, tr('sni_server_refresh_btn', { country: 'ru' }));
  assert.strictEqual($('vlessSniRefreshDisabled').hidden, true);
  refreshBtn.click();
  assert.strictEqual($('vlessSniRefreshStatus').textContent, tr('sni_catalog_refresh_busy', { country: 'ru' }));
  await until(function() { return $('vlessSniRefreshStatus').textContent.indexOf('replaced') !== -1 && panel.dataset.snapshotState === 'present'; }, 'refresh success reload');
  assert.strictEqual(refreshPosts, 1, 'one explicit refresh POST is sent');
  assert.strictEqual(workflowReads, 2, 'success re-reads the workflow state');
  assert.strictEqual(fetchCalls.length, 3, 'no authorization or scan request accompanies refresh');
  assert.strictEqual(fetchCalls[1].url, '/api/admin/sni-catalog/refresh');
  assert.strictEqual(fetchCalls[1].method, 'POST');
  assert.strictEqual(fetchCalls[2].url, '/api/servers/42/reality/sni-workflow');
  assert.strictEqual($('vlessSniRefreshStatus').textContent,
    tr('sni_catalog_refresh_success', { country: 'ru', snapshot: '202611', imported: 3, skipped: 1 }),
    'acknowledged success stays visible after the reload');
  assert.strictEqual($('vlessSniNoSnapshot').hidden, true);
  assert.strictEqual($('vlessSniSnapshotSection').hidden, false);
  assert.strictEqual($('vlessSniSnapshotMonth').textContent, '202611');
  assert.strictEqual(d.activeElement, $('vlessSniPanelTitle'), 'focus moves to the panel heading after refresh success');
  assert.strictEqual(input.value, 'typed.example.net', 'refresh does not alter the SNI input');
  assert.strictEqual(w.vlessSniTargetConfirmed(), true);

  // Failure: a structured disabled-now refusal hides refresh and keeps the empty state.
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
  await until(function() { return panel.dataset.state === 'ready'; }, 'refresh refusal load');
  assert.strictEqual($('vlessSniRefreshBtn').hidden, false);
  $('vlessSniRefreshBtn').click();
  await until(function() { return $('vlessSniRefreshError').hidden === false; }, 'refresh refusal shown');
  assert.strictEqual($('vlessSniRefreshError').textContent,
    tr('sni_catalog_refresh_disabled_now') + ': Catalog refresh is disabled');
  assert.strictEqual($('vlessSniRefreshStatus').textContent, '', 'busy text is cleared on failure');
  assert.strictEqual($('vlessSniNoSnapshot').hidden, false, 'the empty snapshot state remains');
  assert.strictEqual($('vlessSniRefreshDisabled').hidden, false, 'disabled-now copy is shown');
  assert.strictEqual($('vlessSniRefreshBtn').hidden, true, 'the refresh control is removed after disabled-now');
  assert.strictEqual($('vlessSniRefreshBtn').disabled, true);

  // Failure: an unreadable answer stays unconfirmed rather than claiming storage is unchanged.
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
  await until(function() { return panel.dataset.state === 'ready'; }, 'refresh unconfirmed load');
  $('vlessSniRefreshBtn').click();
  await until(function() { return $('vlessSniRefreshError').hidden === false; }, 'refresh unconfirmed shown');
  assert.strictEqual($('vlessSniRefreshError').textContent, tr('sni_catalog_refresh_unconfirmed'));
  assert.strictEqual($('vlessSniNoSnapshot').hidden, false);
  assert.strictEqual($('vlessSniRefreshBtn').hidden, false, 'an unconfirmed failure keeps the explicit refresh control');

  console.log('SNI_WORKFLOW_REFRESH_OK');
  process.exit(0);
})().catch(function(err) {
  console.error((err && err.stack) || err);
  process.exit(1);
});
`, "SNI_WORKFLOW_REFRESH_OK")
}

func TestSNIWorkflowAuthorizationScanAndEligibilityStates(t *testing.T) {
	runSNIWorkflowScript(t, `
(async () => {
  const opener = $('vlessScanBtn');
  const panel = $('vlessSniPanel');
  const input = $('installVlessSni');
  input.value = 'typed.example.net';
  input.dispatchEvent(new w.Event('input', { bubbles: true }));

  const now = new Date().toISOString();
  const scanReport = {
    scope: 'deployment_host_native', outcome: 'partial', engine_profile: 'legacy',
    scanned_at: now, server_ip: '198.51.100.1', server_country: 'RU', server_asn: 100,
    results: [
      { domain: 'res-one.example.net', status: 'ok', compatibility: 'compatible', recommended: true,
        resolved_ips: ['198.51.100.10'], rtt_ms: 14, median_ms: 14, sample_count: 1,
        negotiation_measured: true, tls13: true, x25519: true, alpn: 'h2', alpn_h2: true,
        country: 'RU', asn: 100, reason: 'country match' },
      { domain: 'res-two.example.net', status: 'ok', compatibility: 'compatible', recommended: false,
        resolved_ips: ['198.51.100.11'], rtt_ms: 24, median_ms: 24, sample_count: 1,
        negotiation_measured: true, tls13: true, x25519: true, alpn: 'h2', alpn_h2: true,
        country: 'RU', asn: 100, reason: 'country match' },
      { domain: 'res-bad.example.net', status: 'tls_failed', compatibility: 'protocol_incompatible',
        reason: 'requires TLS 1.3', negotiation_measured: true, tls13: true, x25519: true,
        alpn: 'http/1.1', alpn_h2: false, sample_count: 1 }
    ]
  };

  function freshFull() {
    return baseState({
      snapshot: baseSnapshot(),
      candidates: [
        baseCandidate('ref.example.net'),
        baseCandidate('auth.example.net', { authorized: true }),
        baseCandidate('global.example.net', { global_authorized: true }),
        baseCandidate('ref2.example.net')
      ],
      count: 4, total: 4, limit: 50,
      authorized: [authRecord('auth.example.net')],
      global_authorized_count: 1, scan_eligible: true
    });
  }
  let currentState = freshFull();
  let authorizeFailure = null;
  let scanPosts = 0;
  function setAuthorized(domain, authorized) {
    currentState = Object.assign({}, currentState, {
      candidates: currentState.candidates.map(function(candidate) {
        return candidate.hostname === domain ? Object.assign({}, candidate, { authorized: authorized }) : candidate;
      }),
      authorized: authorized
        ? currentState.authorized.filter(function(record) { return record.domain !== domain; }).concat([authRecord(domain)])
        : currentState.authorized.filter(function(record) { return record.domain !== domain; })
    });
  }
  responder = function(entry) {
    if (workflowEntry(entry)) return jsonResponse(200, currentState);
    if (entry.url === '/api/servers/42/reality/scan-sni' && entry.method === 'POST') {
      scanPosts += 1;
      assert.deepStrictEqual(JSON.parse(entry.body), {});
      return jsonResponse(200, scanReport);
    }
    if (entry.url === '/api/servers/42/reality/sni-authorizations' && entry.method === 'POST') {
      const domain = JSON.parse(entry.body).domain;
      if (authorizeFailure && authorizeFailure === domain) {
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

  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'full workflow state');
  assert.strictEqual(fetchCalls.length, 1, 'opening the panel reads the workflow only');
  assert.strictEqual(input.value, 'typed.example.net', 'loading the panel preserves the manual target');
  assert.strictEqual(w.vlessSniTargetConfirmed(), true);

  // A5/A6: authorize asks exact consent and Cancel sends nothing.
  confirmResult = false;
  const refRow = Array.from($('vlessSniCandidates').querySelectorAll('li')).find(function(li) { return li.dataset.hostname === 'ref.example.net'; });
  const authRow = Array.from($('vlessSniCandidates').querySelectorAll('li')).find(function(li) { return li.dataset.hostname === 'auth.example.net'; });
  const globalRow = Array.from($('vlessSniCandidates').querySelectorAll('li')).find(function(li) { return li.dataset.hostname === 'global.example.net'; });
  assert.strictEqual(globalRow.querySelector('button[data-sni-auth-action]'), null, 'A8: global-only row has no local action');
  assert(globalRow.querySelector('.badge code[dir="ltr"]').textContent === 'REALITY_SCAN_DOMAINS');
  const refButton = refRow.querySelector('button[data-sni-auth-action="authorize"]');
  const callsBeforeCancel = fetchCalls.length;
  refButton.click();
  await until(function() { return confirmCalls.length === 1; }, 'authorize confirm');
  assert.strictEqual(confirmCalls[0].title, tr('sni_auth_confirm_title'));
  assert.strictEqual(confirmCalls[0].message, tr('sni_auth_confirm_body', { domain: 'ref.example.net', server: 'srv-alpha', host: '10.0.0.10', fingerprint: 'SHA256:alpha' }));
  assert.strictEqual(confirmCalls[0].confirmText, tr('sni_auth_authorize_btn'));
  assert.strictEqual(confirmCalls[0].confirmVariant, 'primary');
  await settle();
  assert.strictEqual(fetchCalls.length, callsBeforeCancel, 'A6: cancelling sends zero requests');
  assert.strictEqual(input.value, 'typed.example.net');

  // A9/A10: explicit scan posts {} and renders existing evidence with a visible recommended badge.
  const scanRun = $('vlessScanRunBtn');
  scanRun.click();
  await until(function() { return $('vlessScanRegion').dataset.state === 'partial'; }, 'partial scan evidence');
  assert.strictEqual(scanPosts, 1);
  assert.strictEqual(input.value, 'typed.example.net', 'scanning does not write the SNI input');
  assert($('vlessScanStatus').textContent.indexOf('nothing is applied automatically') !== -1);
  const resOne = $('vlessScanResults').querySelector('li[data-domain="res-one.example.net"]');
  const resTwo = $('vlessScanResults').querySelector('li[data-domain="res-two.example.net"]');
  const resBad = $('vlessScanResults').querySelector('li[data-domain="res-bad.example.net"]');
  assert.strictEqual(resOne.dataset.recommended, 'true');
  assert.strictEqual(Array.from(resOne.querySelectorAll('.badge')).some(function(b) { return b.textContent === tr('recommended'); }), true,
    'A9: the recommended row shows the existing recommended badge');
  assert.strictEqual(Array.from(resTwo.querySelectorAll('.badge')).some(function(b) { return b.textContent === tr('recommended'); }), false);
  assert.strictEqual(resBad.querySelector('button[data-sni-select]'), null, 'rejected rows remain unselectable');

  // Selection from the report is explicit; the choice is invalidated when authorization changes.
  resTwo.querySelector('button[data-sni-select]').click();
  assert.strictEqual(input.value, 'res-two.example.net');
  assert.strictEqual(w.vlessSniTargetConfirmed(), true);
  assert.strictEqual(scanRun.disabled, false);
  confirmResult = true;
  const callsBeforeAuthorize = fetchCalls.length;
  refRow.querySelector('button[data-sni-auth-action="authorize"]').click();
  await until(function() { return $('vlessSniAuthStatus').textContent === tr('sni_auth_authorized', { domain: 'ref.example.net' }); }, 'authorize success');
  assert.strictEqual(fetchCalls.length, callsBeforeAuthorize + 1, 'A6: authorizing starts no scan or other request');
  assert.strictEqual(fetchCalls[callsBeforeAuthorize].url, '/api/servers/42/reality/sni-authorizations');
  assert.deepStrictEqual(JSON.parse(fetchCalls[callsBeforeAuthorize].body), {
    domain: 'ref.example.net', permission_confirmed: true,
    server_host: '10.0.0.10', host_fingerprint: 'SHA256:alpha'
  });
  assert.strictEqual(scanPosts, 1, 'A6: no scan starts after authorizing');
  assert.strictEqual($('vlessSniAuthError').hidden, true);
  assert.strictEqual($('vlessSniScanBlock').hidden, false);
  assert.strictEqual($('vlessScanRegion').dataset.state, 'authorization_changed');
  assert.strictEqual($('vlessScanStatus').textContent, tr('sni_scan_state_authorization_changed'));
  assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 0, 'A7: previous scan results are cleared');
  assert.strictEqual(input.value, 'res-two.example.net', 'clearing evidence does not rewrite the input text');
  assert.strictEqual(w.vlessSniTargetConfirmed(), false, 'a target chosen from the cleared report is no longer a choice');
  const newRefRow = Array.from($('vlessSniCandidates').querySelectorAll('li')).find(function(li) { return li.dataset.hostname === 'ref.example.net'; });
  const focusedAfterAuthorize = d.activeElement;
  assert(focusedAfterAuthorize && focusedAfterAuthorize.getAttribute('data-sni-auth-action') === 'revoke' &&
    focusedAfterAuthorize.getAttribute('data-domain') === 'ref.example.net', 'focus moves to the resulting Revoke control');
  assert.strictEqual(newRefRow.querySelector('.badge').textContent, tr('sni_auth_badge'));
  assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 2, 'the authorized list gains the record');
  assert($('vlessSniAuthorized').textContent.indexOf(
    tr('sni_auth_provenance', { country: 'ru', snapshot: '202611' })) !== -1,
    'the authorized list shows the persisted provenance');

  // A7/A10: a deliberate manual edit survives revoke and the report stays cleared.
  input.value = 'manual.example.net';
  input.dispatchEvent(new w.Event('input', { bubbles: true }));
  assert.strictEqual(w.vlessSniTargetConfirmed(), true);
  confirmCalls.length = 0;
  const callsBeforeRevoke = fetchCalls.length;
  newRefRow.querySelector('button[data-sni-auth-action="revoke"]').click();
  await until(function() { return $('vlessSniAuthStatus').textContent === tr('sni_auth_revoked', { domain: 'ref.example.net' }); }, 'revoke success');
  assert.strictEqual(confirmCalls[0].title, tr('sni_revoke_confirm_title'));
  assert.strictEqual(confirmCalls[0].message, tr('sni_revoke_confirm_body', { domain: 'ref.example.net', server: 'srv-alpha' }));
  assert.strictEqual(confirmCalls[0].confirmText, tr('sni_auth_revoke_btn'));
  assert.strictEqual(confirmCalls[0].confirmVariant, 'danger');
  assert.strictEqual(fetchCalls.length, callsBeforeRevoke + 1);
  assert.strictEqual(fetchCalls[callsBeforeRevoke].url, '/api/servers/42/reality/sni-authorizations/revoke');
  assert.deepStrictEqual(JSON.parse(fetchCalls[callsBeforeRevoke].body), { domain: 'ref.example.net' });
  assert.strictEqual(input.value, 'manual.example.net', 'A10: revoke preserves the manual target');
  assert.strictEqual(w.vlessSniTargetConfirmed(), true);
  assert.strictEqual($('vlessScanRegion').dataset.state, 'authorization_changed');
  assert.strictEqual($('vlessScanResults').querySelectorAll('li').length, 0);
  const revokedRefRow = Array.from($('vlessSniCandidates').querySelectorAll('li')).find(function(li) { return li.dataset.hostname === 'ref.example.net'; });
  assert.strictEqual(revokedRefRow.querySelector('.badge').textContent, tr('sni_catalog_reference_badge'));
  const focusedAfterRevoke = d.activeElement;
  assert(focusedAfterRevoke && focusedAfterRevoke.getAttribute('data-sni-auth-action') === 'authorize' &&
    focusedAfterRevoke.getAttribute('data-domain') === 'ref.example.net', 'focus returns to the candidate Authorize control');
  assert.strictEqual(scanPosts, 1, 'A7: revoke starts no scan');

  // A7: a refused authorization shows the failure and reconciles without false success.
  authorizeFailure = 'ref2.example.net';
  const callsBeforeFailure = fetchCalls.length;
  const ref2Row = Array.from($('vlessSniCandidates').querySelectorAll('li')).find(function(li) { return li.dataset.hostname === 'ref2.example.net'; });
  ref2Row.querySelector('button[data-sni-auth-action="authorize"]').click();
  await until(function() { return $('vlessSniAuthError').hidden === false; }, 'authorize failure shown');
  await until(function() { return fetchCalls.length >= callsBeforeFailure + 2; }, 'authorize failure reconcile read');
  assert.strictEqual($('vlessSniAuthError').textContent,
    tr('sni_auth_failed') + ': The authorized scan inventory is full');
  assert.strictEqual($('vlessSniAuthStatus').textContent, '');
  const postFailureRef2 = Array.from($('vlessSniCandidates').querySelectorAll('li')).find(function(li) { return li.dataset.hostname === 'ref2.example.net'; });
  assert.strictEqual(postFailureRef2.querySelector('.badge').textContent, tr('sni_catalog_reference_badge'), 'a refused candidate is not shown authorized');
  assert(postFailureRef2.querySelector('button[data-sni-auth-action="authorize"]'), 'the refused candidate keeps its Authorize control');
  assert.strictEqual(fetchCalls[callsBeforeFailure + 1].url, '/api/servers/42/reality/sni-workflow', 'failure reconciles with a workflow GET');

  // A8: local zero with global targets keeps scan available and explains the empty local list.
  resetPanel();
  const globalOnly = baseState({
    snapshot: baseSnapshot(),
    candidates: [baseCandidate('global.example.net', { global_authorized: true })],
    count: 1, total: 1, limit: 50, authorized: [], global_authorized_count: 1, scan_eligible: true
  });
  currentState = globalOnly;
  authorizeFailure = null;
  responder = function(entry) {
    if (workflowEntry(entry)) return jsonResponse(200, currentState);
    throw new Error('unexpected request ' + entry.method + ' ' + entry.url);
  };
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'global-only state');
  assert.strictEqual($('vlessSniAuthEmpty').textContent, tr('sni_auth_no_local'));
  assert.strictEqual($('vlessSniAuthEmpty').hidden, false);
  assert.strictEqual($('vlessScanRunBtn').disabled, false, 'global targets keep scan enabled');
  assert.strictEqual($('vlessSniAuthorized').querySelectorAll('li').length, 0);
  const globalRowAgain = $('vlessSniCandidates').querySelector('li');
  assert.strictEqual(globalRowAgain.querySelector('button[data-sni-auth-action]'), null);

  // A8: local zero and global zero disables scan with a named explanation and no request.
  resetPanel();
  const zero = baseState({
    snapshot: baseSnapshot(), candidates: [baseCandidate('ref.example.net')],
    count: 1, total: 1, limit: 50, authorized: [], global_authorized_count: 0, scan_eligible: false
  });
  currentState = zero;
  const callsBeforeZero = fetchCalls.length;
  opener.click();
  await until(function() { return panel.dataset.state === 'ready'; }, 'zero eligible state');
  assert.strictEqual($('vlessSniAuthEmpty').textContent, tr('sni_auth_no_any'));
  assert($('vlessSniAuthEmpty').querySelectorAll('code[dir="ltr"]').length >= 2);
  assert.strictEqual($('vlessScanRunBtn').disabled, true);
  assert.strictEqual($('vlessScanRunBtn').getAttribute('aria-describedby'), 'vlessSniAuthEmpty');
  $('vlessScanRunBtn').dispatchEvent(new w.Event('click', { bubbles: true }));
  await settle();
  assert.strictEqual(fetchCalls.length, callsBeforeZero + 1, 'A8: zero eligibility sends no scan request');

  console.log('SNI_WORKFLOW_AUTH_SCAN_OK');
  process.exit(0);
})().catch(function(err) {
  console.error((err && err.stack) || err);
  process.exit(1);
});
`, "SNI_WORKFLOW_AUTH_SCAN_OK")
}
