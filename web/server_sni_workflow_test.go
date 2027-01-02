package web

// Source, markup and locale coverage for the automatic Find Best SNIs workflow
// panel: admin-only markup, the page script's network and DOM contract, exact
// copy in all five locales, and proof that the obsolete per-domain
// authorization, candidate-selection and separate-scan controls are gone.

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

func sniWorkflowDictionary(t *testing.T, locale string) map[string]string {
	t.Helper()
	transFS, err := GetTranslationsSubFS()
	if err != nil {
		t.Fatalf("GetTranslationsSubFS: %v", err)
	}
	raw, err := fs.ReadFile(transFS, locale+".json")
	if err != nil {
		t.Fatalf("read %s.json: %v", locale, err)
	}
	var dict map[string]string
	if err := json.Unmarshal(raw, &dict); err != nil {
		t.Fatalf("parse %s.json: %v", locale, err)
	}
	return dict
}

func sniWorkflowEnglish(t *testing.T) map[string]string {
	t.Helper()
	return sniWorkflowDictionary(t, "en")
}

func renderServerSniBlockForDictionary(t *testing.T, admin bool, block string, dict map[string]string) string {
	t.Helper()
	tmpl, err := template.New("server.html").Funcs(sniWorkflowTemplateFuncs(admin, dict)).ParseFS(TemplatesFS, "templates/server.html")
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

func renderServerSniBlock(t *testing.T, admin bool, block string) string {
	t.Helper()
	return renderServerSniBlockForDictionary(t, admin, block, sniWorkflowEnglish(t))
}

func readStaticForSNIWorkflow(t *testing.T, name string) string {
	t.Helper()
	data, err := StaticFS.ReadFile(name)
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return string(data)
}

// sniAutoPanelMarkup isolates the workflow panel markup from the rendered
// server page so scoping assertions cannot accidentally match another element.
func sniAutoPanelMarkup(t *testing.T, content string) string {
	t.Helper()
	start := strings.Index(content, `<div id="vlessSniPanel"`)
	if start < 0 {
		t.Fatal("server.html must render #vlessSniPanel")
	}
	rel := strings.Index(content[start:], `<div class="form-group">`)
	if rel < 0 {
		t.Fatal("could not isolate the workflow panel markup")
	}
	return content[start : start+rel]
}

func TestSNIAutoPanelMarkupIsAdminOnlyAndScoped(t *testing.T) {
	adminContent := renderServerSniBlock(t, true, "content")
	adminScripts := renderServerSniBlock(t, true, "scripts")
	adminHead := renderServerSniBlock(t, true, "head_extra")
	supportContent := renderServerSniBlock(t, false, "content")
	supportScripts := renderServerSniBlock(t, false, "scripts")

	requiredAdminIDs := []string{
		"vlessScanBtn", "vlessSniPanel", "vlessSniPanelTitle", "vlessSniPanelStatus",
		"vlessSniError", "vlessSniActions", "vlessSniRetryBtn",
		"vlessSniContext", "vlessSniCountryValue", "vlessSniCountryUnknown",
		"vlessSniSnapshotCompact", "vlessSniSnapshotMonth",
		"vlessSniSnapshotFreshness",
		"vlessSniAttributionLine", "vlessSniAttribution", "vlessSniStaleNotice",
		"vlessSniFailureSummary",
		"vlessSniScanBlock", "vlessSniRecommendedHeading",
		"vlessScanRegion", "vlessScanStatus", "vlessScanActions", "vlessScanResults",
		"vlessSniDetails", "vlessSniDetailsSummary", "vlessSniDetailsBody",
	}
	for _, id := range requiredAdminIDs {
		if !strings.Contains(adminContent, `id="`+id+`"`) {
			t.Errorf("admin server content is missing #%s", id)
		}
	}
	panel := sniAutoPanelMarkup(t, adminContent)
	if !strings.Contains(panel, `<div class="sni-workflow-status-row">`) {
		t.Error("the workflow panel must render the .sni-workflow-status-row wrapper")
	}
	statusRow := regexp.MustCompile(`(?s)<div class="sni-workflow-status-row">\s*<span class="loading-spinner" aria-hidden="true"></span>\s*<p id="vlessSniPanelStatus" class="sni-workflow-status" role="status" aria-live="polite" aria-atomic="true"></p>\s*</div>`)
	if !statusRow.MatchString(panel) {
		t.Error("the status row must hold the decorative spinner directly before #vlessSniPanelStatus")
	}
	if got := strings.Count(panel, `class="loading-spinner"`); got != 1 {
		t.Errorf("the workflow panel must render exactly one spinner, got %d", got)
	}
	spinnerTag := regexp.MustCompile(`<span[^>]*class="loading-spinner"[^>]*>`).FindString(panel)
	if spinnerTag == "" {
		t.Fatal("the workflow panel is missing the decorative spinner span")
	}
	for _, attr := range []string{"role=", "aria-live", "aria-label", "title=", "tabindex"} {
		if strings.Contains(spinnerTag, attr) {
			t.Errorf("the decorative spinner must not carry %q: %s", attr, spinnerTag)
		}
	}
	if !strings.Contains(spinnerTag, `aria-hidden="true"`) {
		t.Errorf("the decorative spinner must be aria-hidden: %s", spinnerTag)
	}
	// The obsolete per-domain authorization, candidate-selection, separate-scan
	// controls and the removed nested result/details markup must be gone.
	for _, removed := range []string{
		"vlessScanRunBtn", "vlessSniRefreshBtn", "vlessSniRefreshStatus", "vlessSniRefreshError",
		"vlessSniRefreshDisabled", "vlessSniNoSnapshot", "vlessSniAuthorizedSection", "vlessSniAuthorized",
		"vlessSniAuthStatus", "vlessSniAuthError", "vlessSniAuthHeading", "vlessSniAuthEmpty",
		"vlessSniCandidates", "vlessSniNoCandidates", "vlessSniCandidatesHeading",
		"vlessScanScopeHint", "vlessSniLoadRetryBtn", "vlessSniLoadActions",
		"vlessSniBatchSection", "vlessSniBatchesHeading", "vlessSniBatchLog",
		"vlessSniSnapshotSection", "vlessSniSnapshotHeading",
		"vlessSniSnapshotSource", "vlessSniSnapshotImported",
		"vlessSniReferenceNotice", "vlessScanMeta",
	} {
		if strings.Contains(adminContent, `id="`+removed+`"`) {
			t.Errorf("admin server content still renders the obsolete control #%s", removed)
		}
	}
	for _, want := range []string{
		`id="vlessSniPanel" class="sni-workflow-panel" hidden`,
		`id="vlessScanBtn" aria-expanded="false" aria-controls="vlessSniPanel"`,
		`href="/sni-catalog"`,
		`id="vlessSniPanelTitle" class="sni-workflow-title" tabindex="-1"`,
	} {
		if !strings.Contains(adminContent, want) {
			t.Errorf("admin server content is missing %q", want)
		}
	}
	if regexp.MustCompile(`scanRealitySNI\(\)|vlessScanRunBtn|data-sni-auth-action|sni-auth-action`).MatchString(adminContent) {
		t.Error("admin server content still names a removed scan or authorization control")
	}

	if strings.Contains(panel, ` style=`) {
		t.Error("the workflow panel markup must not carry inline style attributes")
	}
	if regexp.MustCompile(`\son[a-z]+\s*=`).MatchString(panel) {
		t.Error("the workflow panel markup must not carry inline event handler attributes")
	}
	if strings.Contains(panel, "<script") {
		t.Error("the workflow panel markup must not contain inline script elements")
	}
	for _, live := range []string{"vlessSniPanelStatus", "vlessScanStatus"} {
		frag := regexp.MustCompile(`id="` + live + `"[^>]*role="status"[^>]*aria-live="polite"`)
		if !frag.MatchString(panel) {
			t.Errorf("#%s must be a mounted polite status region", live)
		}
	}
	// The failure breakdown is written once inside the closed Details, so it is
	// plain text, not a second announcement of the already-announced outcome.
	failureFrag := regexp.MustCompile(`id="vlessSniFailureSummary"[^>]*class="sni-workflow-failure-summary"[^>]*hidden`)
	if !failureFrag.MatchString(panel) {
		t.Error("#vlessSniFailureSummary must be a hidden plain paragraph inside Details")
	}
	if regexp.MustCompile(`id="vlessSniFailureSummary"[^>]*(role="status"|aria-live)`).MatchString(panel) {
		t.Error("#vlessSniFailureSummary must not be a live region")
	}
	if strings.Contains(panel, "<table") || strings.Contains(panel, "sni-candidate-details") {
		t.Error("the results panel must not render a nested table or a per-candidate Details control")
	}
	if !regexp.MustCompile(`id="vlessSniError"[^>]*role="alert"`).MatchString(panel) {
		t.Error("#vlessSniError must be a mounted alert region")
	}
	if !regexp.MustCompile(`server_sni_workflow\.js\?v=[0-9a-f]{64}`).MatchString(adminScripts) {
		t.Error("the admin scripts block must load server_sni_workflow.js under its content identity")
	}
	openerIdx := strings.Index(adminContent, `id="vlessScanBtn"`)
	inputIdx := strings.Index(adminContent, `id="installVlessSni"`)
	if openerIdx < 0 || inputIdx < 0 || openerIdx > inputIdx {
		t.Error("the Find Best SNIs opener must sit beside the SNI input label before the input")
	}

	for _, absent := range []string{
		"vlessSniPanel", "vlessScanBtn", "vlessScanRegion", "vlessScanRunBtn",
		"vlessSniPanelStatus", "vlessSniBatchLog", "vlessSniAuthorized",
		"sni-workflow-status-row",
	} {
		if strings.Contains(supportContent, absent) {
			t.Errorf("Support must not receive the workflow markup token %q", absent)
		}
	}
	// The shared connections overlay carries the same .loading-spinner class for
	// every role, so the class token itself is not panel markup; Support still
	// receives no decorative panel spinner.
	if strings.Contains(supportContent, `<span class="loading-spinner" aria-hidden="true"></span>`) {
		t.Error("Support must not receive the workflow panel's decorative spinner")
	}
	if got := strings.Count(supportContent, `class="loading-spinner"`); got != 1 {
		t.Errorf("Support must keep only the shared connections overlay spinner, got %d", got)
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

	// The manual target selection and Install confirmation stay in the dialog.
	if !strings.Contains(adminContent, `id="installVlessSni"`) || !strings.Contains(adminContent, `id="installBtn"`) {
		t.Error("the install dialog must keep the SNI input and Install confirmation button")
	}

	head := adminHead
	if !strings.Contains(head, `#vlessSniPanel[hidden], #vlessSniPanel [hidden] { display: none !important; }`) {
		t.Error("the page-local style must keep the forced hidden attribute authoritative inside the panel")
	}
	styleStart := strings.Index(head, ".sni-scan-region {")
	if styleStart < 0 {
		t.Fatal("head_extra has no workflow panel style section")
	}
	panelCSS := head[styleStart:]
	for _, want := range []string{
		"#vlessSniPanel .sni-workflow-header",
		"#vlessSniPanel .sni-workflow-details-summary",
		".sni-scan-item + .sni-scan-item { border-block-start: 1px solid var(--border-color); }",
		".sni-scan-item[data-selected=\"true\"] { border-inline-start-color: var(--accent); }",
		".sni-scan-region { margin-top: var(--space-sm); padding: 0; border: 0; border-radius: 0; background: transparent; font-size: 0.85rem; }",
		"min-inline-size: 0",
		"margin-block-start",
		"overflow-wrap: anywhere",
		"unicode-bidi: isolate",
		"white-space: normal",
		"text-align: start",
		"#vlessSniPanel .sni-workflow-status-row",
		"#vlessSniPanel .sni-workflow-status-row > .loading-spinner",
		"width: 20px; height: 20px; border-width: 2px;",
		"#vlessSniPanel[aria-busy=\"true\"] .sni-workflow-status-row > .loading-spinner",
		`#vlessSniPanel:not([aria-busy="true"]) .sni-workflow-status-row:has(> #vlessSniPanelStatus:empty) { margin-block-end: 0; }`,
		"@media (prefers-reduced-motion: reduce)",
		"#vlessSniPanel .sni-workflow-status-row > .loading-spinner { animation: none; }",
	} {
		if !strings.Contains(panelCSS, want) {
			t.Errorf("workflow panel style is missing %q", want)
		}
	}
	for _, dead := range []string{".sni-auto-batch", ".sni-auto-failure", ".sni-candidate-details", ".sni-workflow-mono", ".sni-scan-item-meta", ".sni-scan-meta"} {
		if strings.Contains(panelCSS, dead) {
			t.Errorf("workflow panel style still carries the removed rule %q", dead)
		}
	}
	for _, forbidden := range []string{"margin-left:", "margin-right:", "padding-left:", "padding-right:", "text-align:left", "text-align:right"} {
		if strings.Contains(panelCSS, forbidden) {
			t.Errorf("workflow panel style must use logical properties, found %q", forbidden)
		}
	}
}

func TestSNIAutoWorkflowScriptContract(t *testing.T) {
	script := readStaticForSNIWorkflow(t, "static/js/server_sni_workflow.js")
	for _, forbidden := range []string{
		"innerHTML", "document.write", "eval(", "<script", "onclick=", "fetch(", "window.confirm",
		"UI.confirm", "sni-authorizations", "/reality/scan-sni", "startVlessSniScan",
	} {
		if strings.Contains(script, forbidden) {
			t.Errorf("server_sni_workflow.js must not use %q", forbidden)
		}
	}
	for _, required := range []string{
		"/api/servers/", "'sni-workflow'", "'auto-scan'", "attempted", "run_id", "new_run", "run_busy",
		"presentVlessSniReport", "resetVlessSniRunEvidence", "vlessSniRetryAction",
		"addEventListener('click'", "sni_auto_reason_cdn", "sni_auto_exhausted", "sni_auto_run_limit",
	} {
		if !strings.Contains(script, required) {
			t.Errorf("server_sni_workflow.js is missing %q", required)
		}
	}
	if strings.Contains(script, "/api/admin/sni-catalog/refresh") {
		t.Error("the automatic panel must not call the admin catalog refresh endpoint directly")
	}

	// The evidence controller exposes one shared report/selection path to the
	// automatic controller and keeps the manual scan fallback for its retry.
	vless := readStaticForSNIWorkflow(t, "static/js/server_vless_sni.js")
	for _, required := range []string{"function presentVlessSniReport", "function resetVlessSniRunEvidence", "vlessSniRetryAction"} {
		if !strings.Contains(vless, required) {
			t.Errorf("server_vless_sni.js is missing %q", required)
		}
	}
}

var sniAutoLocaleKeys = []string{
	"sni_find_btn",
	"sni_server_country_label",
	"sni_server_country_unknown",
	"sni_server_refresh_disabled",
	"sni_server_no_candidates",
	"sni_server_panel_load_failed",
	"sni_catalog_stale_notice",
	"sni_catalog_col_snapshot",
	"sni_catalog_attribution_label",
	"sni_catalog_freshness_current",
	"sni_catalog_freshness_stale",
	"sni_catalog_freshness_unknown",
	"sni_scan_state_unavailable",
	"sni_auto_recommended_heading",
	"sni_auto_found",
	"sni_auto_exhausted",
	"sni_auto_country_unknown",
	"sni_auto_scan_busy",
	"sni_auto_scan_failed",
	"sni_auto_run_limit",
	"sni_auto_snapshot_failed",
	"sni_auto_checked_counts",
	"sni_auto_reason_dns",
	"sni_auto_reason_too_many_addresses",
	"sni_auto_reason_cdn",
	"sni_auto_reason_unreachable",
	"sni_auto_reason_incompatible",
	"sni_auto_reason_partial",
	"sni_auto_reason_unknown",
	"sni_auto_reason_disallowed",
	"sni_auto_reason_canceled",
	"sni_details_toggle",
}

// sniAutoRemovedKeys were deleted from every dictionary with the nested
// result/details markup (contract section 4.2). No shipped source may name
// them again and no locale may keep a line for one.
var sniAutoRemovedKeys = []string{
	"sni_auto_progress",
	"sni_auto_failures_heading",
	"sni_auto_batch_head",
	"sni_auto_no_failures",
	"sni_scan_class_label",
	"sni_scan_class_protocol_incompatible",
	"sni_scan_class_certificate_failure",
	"sni_scan_class_transport_failure",
	"sni_scan_class_unknown_capability",
	"sni_scan_cert_kind_hostname",
	"sni_scan_cert_kind_untrusted",
	"sni_scan_cert_kind_expired",
	"sni_scan_profile_label",
	"sni_scan_pq_capable",
	"sni_scan_pq_not_capable",
	"sni_scan_cert_chain",
	"sni_scan_probes_row",
	"sni_scan_origin_tunnel",
	"sni_scan_origin_panel",
	"sni_scan_origin_unknown",
	"sni_scan_geo_note",
}

var sniAutoEnglishCopy = map[string]string{
	"sni_auto_recommended_heading":       "Recommended targets",
	"sni_auto_found":                     "Recommended targets found: {count} (checked {checked} candidates). Choose a target explicitly; nothing is applied automatically.",
	"sni_auto_exhausted":                 "No suitable target was found after checking {checked} candidates in {batches} batches. Retry starts a new random set of candidates.",
	"sni_auto_country_unknown":           "The server's country is not known from the panel GeoDB, so no CrUX candidate list can be selected. Nothing was probed.",
	"sni_auto_scan_busy":                 "Another scan is already running. Wait for it to finish, then press Retry.",
	"sni_auto_scan_failed":               "The automatic search could not run.",
	"sni_auto_run_limit":                 "All automatic run slots for this server are in use. Wait for an active run to finish or expire, then press Retry.",
	"sni_auto_snapshot_failed":           "The CrUX snapshot could not be downloaded.",
	"sni_auto_checked_counts":            "Checked {checked} candidates: {reasons}",
	"sni_auto_reason_dns":                "DNS lookup failed",
	"sni_auto_reason_too_many_addresses": "Too many DNS addresses",
	"sni_auto_reason_cdn":                "Multi-region CDN (unsuitable)",
	"sni_auto_reason_unreachable":        "Unreachable",
	"sni_auto_reason_incompatible":       "Incompatible protocol",
	"sni_auto_reason_partial":            "Partial evidence",
	"sni_auto_reason_unknown":            "Inconclusive evidence",
	"sni_auto_reason_disallowed":         "Destination not permitted",
	"sni_auto_reason_canceled":           "Canceled",
	"sni_server_panel_load_failed":       "Could not load the server's country and CrUX snapshot.",
	"sni_details_toggle":                 "Details",
}

var sniAutoReasonKeys = []string{
	"sni_auto_reason_dns", "sni_auto_reason_too_many_addresses", "sni_auto_reason_cdn",
	"sni_auto_reason_unreachable", "sni_auto_reason_incompatible", "sni_auto_reason_partial",
	"sni_auto_reason_unknown", "sni_auto_reason_disallowed", "sni_auto_reason_canceled",
}

func TestSNIAutoLocaleKeysCoverAllLocales(t *testing.T) {
	dictionaries := hostingLocaleDictionaries(t)
	templateBytes, err := TemplatesFS.ReadFile("templates/server.html")
	if err != nil {
		t.Fatalf("read server.html: %v", err)
	}
	workflowSource := readStaticForSNIWorkflow(t, "static/js/server_sni_workflow.js")
	vlessSource := readStaticForSNIWorkflow(t, "static/js/server_vless_sni.js")
	source := string(templateBytes) + "\n" + workflowSource + "\n" + vlessSource

	placeholderRe := regexp.MustCompile(`\{[a-z_]+\}`)
	for _, key := range sniAutoLocaleKeys {
		if !strings.Contains(source, key) {
			t.Errorf("locale key %q is not referenced by the shipped panel source", key)
		}
		english, ok := dictionaries["en"][key]
		if !ok || strings.TrimSpace(english) == "" {
			t.Errorf("en.json is missing or has an empty value for %q", key)
			continue
		}
		if want, checked := sniAutoEnglishCopy[key]; checked && english != want {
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

	// An obsolete authorization/candidate label must not survive anywhere, and
	// no locale may keep a stale copy of the superseded reference notice.
	obsolete := []string{
		"sni_auth_authorize_btn", "sni_auth_confirm_title", "sni_auth_confirm_body", "sni_auth_badge",
		"sni_auth_authorized", "sni_auth_revoked", "sni_auth_failed", "sni_auth_no_any", "sni_auth_no_local",
		"sni_auth_provenance", "sni_auth_section_heading", "sni_auth_global_badge", "sni_auth_revoke_btn",
		"sni_revoke_confirm_title", "sni_revoke_confirm_body", "sni_scan_authorized_btn",
		"sni_scan_scope_hint", "sni_server_refresh_btn", "sni_server_no_snapshot_desc",
	}
	for _, locale := range requiredLocales {
		for _, key := range obsolete {
			if value, ok := dictionaries[locale][key]; ok {
				t.Errorf("%s.json still carries the obsolete authorization/candidate key %q (%q)", locale, key, value)
			}
		}
		for _, key := range sniAutoRemovedKeys {
			if value, ok := dictionaries[locale][key]; ok {
				t.Errorf("%s.json still carries the removed key %q (%q)", locale, key, value)
			}
		}
		if strings.Contains(dictionaries[locale]["sni_catalog_reference_notice"], "REALITY_SCAN_DOMAINS") {
			t.Errorf("%s.json reference notice still describes per-domain authorization", locale)
		}
		if !strings.Contains(dictionaries[locale]["sni_server_refresh_disabled"], "SNI_CATALOG_REFRESH_ENABLED=true") {
			t.Errorf("%s.json sni_server_refresh_disabled must keep SNI_CATALOG_REFRESH_ENABLED=true", locale)
		}
	}

	// The removed keys must be gone from the shipped panel source as well, so a
	// reference cannot outlive its dictionary line.
	panelSource := string(templateBytes) + "\n" + workflowSource + "\n" + vlessSource
	for _, key := range sniAutoRemovedKeys {
		if strings.Contains(panelSource, key) {
			t.Errorf("panel source still names the removed locale key %q", key)
		}
	}
	// The catalog page keeps the reference notice, provenance column and import
	// timestamp that the server panel no longer shows.
	for _, key := range []string{"sni_catalog_reference_notice", "sni_catalog_col_provenance", "sni_catalog_imported_fmt"} {
		for _, locale := range requiredLocales {
			if strings.TrimSpace(dictionaries[locale][key]) == "" {
				t.Errorf("%s.json is missing the catalog label %q", locale, key)
			}
		}
	}

	// The new failure reason labels and the new state strings must be distinct
	// from one another in every locale, so a copied translation cannot make two
	// different reasons read the same.
	for _, locale := range requiredLocales {
		seenReasons := map[string]string{}
		for _, key := range sniAutoReasonKeys {
			value := dictionaries[locale][key]
			if value == "" {
				continue
			}
			if other, dup := seenReasons[value]; dup {
				t.Errorf("%s.json renders %q identically to %q", locale, key, other)
			}
			seenReasons[value] = key
		}
		seenStates := map[string]string{}
		for _, key := range []string{
			"sni_auto_country_unknown", "sni_auto_scan_busy", "sni_auto_scan_failed",
			"sni_auto_run_limit", "sni_auto_snapshot_failed", "sni_auto_found", "sni_auto_exhausted",
		} {
			value := dictionaries[locale][key]
			if value == "" {
				continue
			}
			if other, dup := seenStates[value]; dup {
				t.Errorf("%s.json renders %q identically to %q", locale, key, other)
			}
			seenStates[value] = key
		}
		if dictionaries[locale]["sni_auto_found"] == dictionaries[locale]["sni_auto_exhausted"] {
			t.Errorf("%s.json found and exhausted messages must differ", locale)
		}
	}

	// The page script's shipped source must not reference a locale key outside
	// the declared vocabulary, so a new label without locale coverage fails here.
	declared := map[string]bool{}
	for _, key := range sniAutoLocaleKeys {
		declared[key] = true
	}
	for _, key := range []string{
		"sni_scan_state_results", "sni_scan_state_inconclusive",
		"policy_panel_loading", "deploy_retry_btn", "cancel",
	} {
		declared[key] = true
	}
	sourceKeyRe := regexp.MustCompile(`\b(sni_auto_[a-z0-9_]+|sni_server_[a-z0-9_]+)\b`)
	var undeclared []string
	for _, match := range sourceKeyRe.FindAllStringSubmatch(string(templateBytes)+"\n"+workflowSource, -1) {
		if !declared[match[1]] {
			undeclared = append(undeclared, match[1])
		}
	}
	if len(undeclared) != 0 {
		sort.Strings(undeclared)
		t.Errorf("panel source references undeclared locale keys: %v", undeclared)
	}
}

// Builds on the shared JSDOM harness in server_sni_workflow_harness_test.go.

func runSNIWorkflowScript(t *testing.T, body, marker string) {
	t.Helper()
	runSNIWorkflowScriptForLocale(t, "en", body, marker)
}

func runSNIWorkflowScriptForLocale(t *testing.T, locale, body, marker string) {
	t.Helper()
	nodePath := requireJSDOMForEditorRoundTrip(t)
	dict := sniWorkflowDictionary(t, locale)
	adminMarkup := renderServerSniBlockForDictionary(t, true, "content", dict)
	adminScripts := renderServerSniBlockForDictionary(t, true, "scripts", dict)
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
	encode := func(value string) string {
		encoded, marshalErr := json.Marshal(value)
		if marshalErr != nil {
			t.Fatalf("marshal fixture: %v", marshalErr)
		}
		return string(encoded)
	}
	dictJSON, err := json.Marshal(dict)
	if err != nil {
		t.Fatalf("marshal %s dictionary: %v", locale, err)
	}
	dir := ""
	if locale == "fa" {
		dir = "rtl"
	}

	var sb strings.Builder
	sb.WriteString(jsdomBootstrapSnippet)
	sb.WriteString("\nconst docLangRaw = " + encode(locale) + ";\n")
	sb.WriteString("const docDirRaw = " + encode(dir) + ";\n")
	sb.WriteString("const markupRaw = " + encode(adminMarkup) + ";\n")
	sb.WriteString("const enDictRaw = " + string(dictJSON) + ";\n")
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
