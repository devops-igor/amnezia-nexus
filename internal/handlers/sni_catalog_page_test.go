package handlers

// Page contract for the admin-only CrUX reference catalog UI (#1134).
//
// The assertions parse the HTML an administrator receives through the real page
// handler and template engine. They cover the stable DOM hooks, the server-rendered
// refresh switch (default disabled and explicitly enabled), the admin-only markup
// defense, the sidebar entry and its order, and the reference-only separation from
// authorized targets. The search/refresh controller behaviour is exercised in
// web/sni_catalog_ui_test.go against the shipped static/js/sni_catalog.js.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"testing"

	"golang.org/x/net/html"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/web"
)

// renderSNICatalogPageFor renders /sni-catalog through the real page handler for
// the supplied role. The route's RequireAdmin refusal is pinned in internal/router;
// this render proves the template half is admin-gated as well.
func renderSNICatalogPageFor(t *testing.T, h *Handlers, role models.UserRole) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/sni-catalog", nil)
	ctx := middleware.WithSession(req.Context(), &models.SessionData{
		UserID:   "user-1",
		Username: string(role),
		Role:     role,
	})
	ctx = middleware.WithCSRFToken(ctx, "csrf-test-token")
	w := httptest.NewRecorder()
	h.SNICatalogPageHandler(w, req.WithContext(ctx))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /sni-catalog as %s = %d, want 200", role, w.Code)
	}
	return w.Body.String()
}

// sniCatalogSurfaceIDs is the stable hook list from the accepted design contract.
var sniCatalogSurfaceIDs = []string{
	"sniCatalogCard", "sniCatalogTitle", "sniCatalogReferenceBadge", "sniCatalogReferenceNotice",
	"sniCatalogSearchForm", "sniCatalogSearchHeading", "sniCatalogQuery", "sniCatalogQueryHint",
	"sniCatalogCountry", "sniCatalogCountryHint", "sniCatalogSearchBtn",
	"sniCatalogSearchBtnText", "sniCatalogSearchSpinner", "sniCatalogSummary",
	"sniCatalogSearchError", "sniCatalogResults", "sniCatalogStaleNotice",
	"sniCatalogTruncatedHint", "sniCatalogTableWrap", "sniCatalogTable", "sniCatalogRows",
	"sniCatalogEmpty", "sniCatalogEmptyTitle", "sniCatalogEmptyDesc", "sniCatalogDataNotes",
	"sniCatalogAttribution", "sniCatalogBucketNote", "sniCatalogCountryNote",
	"sniCatalogRefreshHeading", "sniCatalogRefreshHint", "sniCatalogRefreshDisabledHint",
	"sniCatalogRefreshForm", "sniCatalogRefreshCountry", "sniCatalogRefreshCountryHint",
	"sniCatalogRefreshSnapshot", "sniCatalogRefreshSnapshotHint", "sniCatalogRefreshBtn",
	"sniCatalogRefreshBtnText", "sniCatalogRefreshSpinner", "sniCatalogRefreshStatus",
	"sniCatalogRefreshError", "sniCatalogRefreshSearchHint",
}

func TestSNICatalogPageRendersEveryStableHook(t *testing.T) {
	h, _, _ := setupTestHandlers(t)
	body := renderSNICatalogPageFor(t, h, models.RoleAdmin)

	for _, id := range sniCatalogSurfaceIDs {
		if got := strings.Count(body, `id="`+id+`"`); got != 1 {
			t.Errorf("#%s renders %d times on /sni-catalog, want exactly 1", id, got)
		}
	}

	doc := parseSettingsDocument(t, body)
	seen := map[string]int{}
	walkLive(doc, func(n *html.Node) {
		if id, ok := attr(n, "id"); ok {
			seen[id]++
		}
	})
	for id, count := range seen {
		if count > 1 {
			t.Errorf("id %q appears %d times in the rendered document", id, count)
		}
	}

	// Every stable script/style reference is either the existing shell or the
	// page controller requested through asset_url.
	if !strings.Contains(body, `/static/js/sni_catalog.js?v=`) {
		t.Error("the page does not load /static/js/sni_catalog.js under its content identity")
	}
	if !strings.Contains(body, `aria-labelledby="sniCatalogTitle"`) {
		t.Error("the catalog card is not named by its title")
	}
	title := elementByID(doc, "sniCatalogTitle")
	if title == nil || title.Data != "h2" {
		t.Fatalf("#sniCatalogTitle is missing or not an h2 card title")
	}
	if tabindex, _ := attr(title, "tabindex"); tabindex != "-1" {
		t.Errorf("#sniCatalogTitle has tabindex=%q, want the stable focus target -1", tabindex)
	}
	if text := textOf(title); text != englishTranslation(t, "sni_catalog_card_title") {
		t.Errorf("card title reads %q, want %q", text, englishTranslation(t, "sni_catalog_card_title"))
	}
	heading := elementByID(doc, "sniCatalogSearchHeading")
	if heading == nil || heading.Data != "h3" {
		t.Error("the search heading is missing or not an h3")
	}
	refreshHeading := elementByID(doc, "sniCatalogRefreshHeading")
	if refreshHeading == nil || refreshHeading.Data != "h3" {
		t.Error("the refresh heading is missing or not an h3")
	}

	// The page title and h1 use the catalog title; the sidebar label is its own key.
	var pageTitle, h1 string
	walkLive(doc, func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "title" {
			pageTitle = textOf(n)
		}
		if n.Type == html.ElementNode && n.Data == "h1" {
			h1 = textOf(n)
		}
	})
	titleKey := englishTranslation(t, "sni_catalog_title")
	if !strings.Contains(pageTitle, titleKey) {
		t.Errorf("browser title %q does not name the page %q", pageTitle, titleKey)
	}
	if h1 != titleKey {
		t.Errorf("page heading reads %q, want %q", h1, titleKey)
	}
}

func TestSNICatalogPageRefreshSwitchRendersServerState(t *testing.T) {
	t.Run("disabled by default", func(t *testing.T) {
		h, _, cfg := setupTestHandlers(t)
		if cfg.SNICatalogRefreshEnabled {
			t.Fatal("test configuration must leave catalog refresh disabled by default")
		}
		doc := parseSettingsDocument(t, renderSNICatalogPageFor(t, h, models.RoleAdmin))

		card := elementByID(doc, "sniCatalogCard")
		if card == nil {
			t.Fatal("#sniCatalogCard is missing")
		}
		if got, _ := attr(card, "data-refresh-enabled"); got != "false" {
			t.Errorf("card data-refresh-enabled=%q, want false", got)
		}
		if got, _ := attr(card, "data-reference-only"); got != "true" {
			t.Errorf("card data-reference-only=%q, want true", got)
		}
		if _, ok := attr(card, "data-sni-catalog"); !ok {
			t.Error("card is missing data-sni-catalog")
		}
		form := elementByID(doc, "sniCatalogRefreshForm")
		if got, _ := attr(form, "data-state"); got != "disabled" {
			t.Errorf("refresh form data-state=%q, want disabled", got)
		}
		for _, id := range []string{"sniCatalogRefreshCountry", "sniCatalogRefreshSnapshot", "sniCatalogRefreshBtn"} {
			node := elementByID(doc, id)
			if node == nil {
				t.Fatalf("#%s is missing", id)
			}
			if _, ok := attr(node, "disabled"); !ok {
				t.Errorf("#%s is not server-rendered disabled while refresh is off", id)
			}
		}
		hint := elementByID(doc, "sniCatalogRefreshDisabledHint")
		if hint == nil {
			t.Fatal("#sniCatalogRefreshDisabledHint is missing")
		}
		if _, hidden := attr(hint, "hidden"); hidden {
			t.Error("the disabled explanation is hidden while refresh is off")
		}
		if !strings.Contains(textOf(hint), "SNI_CATALOG_REFRESH_ENABLED=true") {
			t.Errorf("disabled explanation does not name the switch: %q", textOf(hint))
		}
		// Search stays usable while refresh is off.
		for _, id := range []string{"sniCatalogQuery", "sniCatalogCountry", "sniCatalogSearchBtn"} {
			if _, ok := attr(elementByID(doc, id), "disabled"); ok {
				t.Errorf("#%s is disabled while only refresh is off", id)
			}
		}
	})

	t.Run("enabled renders idle controls", func(t *testing.T) {
		h, _, cfg := setupTestHandlers(t)
		cfg.SNICatalogRefreshEnabled = true
		doc := parseSettingsDocument(t, renderSNICatalogPageFor(t, h, models.RoleAdmin))

		card := elementByID(doc, "sniCatalogCard")
		if got, _ := attr(card, "data-refresh-enabled"); got != "true" {
			t.Errorf("card data-refresh-enabled=%q, want true", got)
		}
		form := elementByID(doc, "sniCatalogRefreshForm")
		if got, _ := attr(form, "data-state"); got != "idle" {
			t.Errorf("refresh form data-state=%q, want idle", got)
		}
		for _, id := range []string{"sniCatalogRefreshCountry", "sniCatalogRefreshSnapshot", "sniCatalogRefreshBtn"} {
			node := elementByID(doc, id)
			if node == nil {
				t.Fatalf("#%s is missing", id)
			}
			if _, disabled := attr(node, "disabled"); disabled {
				t.Errorf("#%s is disabled while refresh is enabled", id)
			}
		}
		hint := elementByID(doc, "sniCatalogRefreshDisabledHint")
		if _, hidden := attr(hint, "hidden"); !hidden {
			t.Error("the disabled explanation is visible while refresh is enabled")
		}
	})
}

func TestSNICatalogPageCardMarkupIsAdminOnly(t *testing.T) {
	h, _, _ := setupTestHandlers(t)
	for _, role := range []models.UserRole{models.RoleSupport, models.RoleUser} {
		t.Run(string(role), func(t *testing.T) {
			body := renderSNICatalogPageFor(t, h, role)
			for _, absent := range []string{
				"id=\"sniCatalogCard\"", "sni_catalog.js", "sniCatalogSearchForm", "sniCatalogRefreshForm",
			} {
				if strings.Contains(body, absent) {
					t.Errorf("%s received admin-only catalog markup (%q)", role, absent)
				}
			}
			if !strings.Contains(body, `section-title`) {
				t.Errorf("%s page lost its shell heading", role)
			}
		})
	}
}

func TestSNICatalogSidebarEntryOrderAndVisibility(t *testing.T) {
	h, _, _ := setupTestHandlers(t)

	entryOf := func(body string) (*html.Node, int) {
		doc := parseSettingsDocument(t, body)
		var found *html.Node
		index, at := 0, -1
		walkLive(doc, func(n *html.Node) {
			index++
			if n.Type != html.ElementNode || n.Data != "a" {
				return
			}
			if href, _ := attr(n, "href"); href == "/sni-catalog" {
				if found == nil {
					found = n
					at = index
				}
			}
		})
		return found, at
	}
	orderOf := func(body, href string) int {
		doc := parseSettingsDocument(t, body)
		index, at := 0, -1
		walkLive(doc, func(n *html.Node) {
			index++
			if at >= 0 || n.Type != html.ElementNode || n.Data != "a" {
				return
			}
			if got, _ := attr(n, "href"); got == href {
				at = index
			}
		})
		return at
	}

	catalogBody := renderSNICatalogPageFor(t, h, models.RoleAdmin)
	routingBody := renderRoutingPageFor(t, h, models.RoleAdmin)
	settingsBody := renderSettingsPageFor(t, h, models.RoleAdmin)

	entry, _ := entryOf(catalogBody)
	if entry == nil {
		t.Fatal("the admin sidebar has no SNI catalog entry on /sni-catalog")
	}
	if !hasClass(entry, "sidebar-nav-link") || !hasClass(entry, "nav-link") {
		t.Errorf("the entry carries class %q, want the sidebar link classes", mustAttr(entry, "class"))
	}
	if !hasClass(entry, "active") {
		t.Error("the SNI catalog entry is not marked current on /sni-catalog")
	}
	if current, _ := attr(entry, "aria-current"); current != "page" {
		t.Errorf("the entry carries aria-current=%q, want page", current)
	}
	if label := textOf(entry); label != englishTranslation(t, "nav_sni_catalog") {
		t.Errorf("the entry reads %q, want %q", label, englishTranslation(t, "nav_sni_catalog"))
	}
	icon := nearestDescendantWithClass(entry, "nav-icon")
	if icon == nil {
		t.Error("the entry has no .nav-icon")
	}
	if svg := nearestDescendantWithClass(entry, "icon"); svg == nil || !strings.Contains(renderNode(svg), "#icon-book") {
		t.Error("the entry does not use the book icon")
	}

	for name, body := range map[string]string{"routing": routingBody, "settings": settingsBody} {
		other, _ := entryOf(body)
		if other == nil {
			t.Fatalf("the admin sidebar has no SNI catalog entry on %s", name)
		}
		if hasClass(other, "active") {
			t.Errorf("the SNI catalog entry is marked current while the reader is on %s", name)
		}
		if _, ok := attr(other, "aria-current"); ok {
			t.Errorf("the SNI catalog entry carries aria-current while the reader is on %s", name)
		}
	}

	routing := orderOf(catalogBody, "/routing")
	catalog := orderOf(catalogBody, "/sni-catalog")
	settings := orderOf(catalogBody, "/settings")
	if routing < 0 || catalog < 0 || settings < 0 {
		t.Fatalf("sidebar entries missing (routing=%d catalog=%d settings=%d)", routing, catalog, settings)
	}
	if !(routing < catalog && catalog < settings) {
		t.Errorf("sidebar order is Routing=%d SNI catalog=%d Settings=%d, want Routing then SNI catalog then Settings", routing, catalog, settings)
	}

	for _, role := range []models.UserRole{models.RoleSupport, models.RoleUser} {
		body := renderSNICatalogPageFor(t, h, role)
		if other, _ := entryOf(body); other != nil {
			t.Errorf("%s is offered the SNI catalog entry, which they cannot open", role)
		}
	}
}

func TestSNICatalogPageIsReferenceOnlyAndTargetSeparated(t *testing.T) {
	h, _, _ := setupTestHandlers(t)
	body := renderSNICatalogPageFor(t, h, models.RoleAdmin)
	doc := parseSettingsDocument(t, body)

	notice := elementByID(doc, "sniCatalogReferenceNotice")
	if notice == nil {
		t.Fatal("#sniCatalogReferenceNotice is missing")
	}
	if !hasClass(notice, "settings-notice") || !hasClass(notice, "settings-notice-warning") {
		t.Errorf("reference notice carries class %q, want the warning notice classes", mustAttr(notice, "class"))
	}
	noticeText := textOf(notice)
	if !strings.Contains(noticeText, "Find Best SNIs") {
		t.Errorf("reference notice does not name the automatic finder: %q", noticeText)
	}
	if !strings.Contains(noticeText, "never contacts an origin") {
		t.Errorf("reference notice does not keep the no-origin-contact rule: %q", noticeText)
	}
	if strings.Contains(noticeText, "REALITY_SCAN_DOMAINS") {
		t.Errorf("reference notice still describes superseded per-domain authorization: %q", noticeText)
	}
	if !strings.Contains(noticeText, englishTranslation(t, "sni_catalog_reference_notice")[:40]) {
		t.Errorf("reference notice copy is not the localized notice: %q", noticeText)
	}
	badge := elementByID(doc, "sniCatalogReferenceBadge")
	if badge == nil || !hasClass(badge, "badge") || !hasClass(badge, "badge-info") {
		t.Error("the persistent reference-only badge is missing or not badge-info")
	}
	if textOf(badge) != englishTranslation(t, "sni_catalog_reference_badge") {
		t.Errorf("reference badge reads %q", textOf(badge))
	}

	card := elementByID(doc, "sniCatalogCard")
	if card == nil {
		t.Fatal("#sniCatalogCard is missing")
	}
	// No target-picker affordances inside the card or the table.
	walkLive(card, func(n *html.Node) {
		if n.Type != html.ElementNode {
			return
		}
		switch n.Data {
		case "a", "input":
			if n.Data == "a" {
				t.Errorf("catalog card contains an anchor (%q), which would imply navigation/probing", mustAttr(n, "href"))
			}
			if n.Data == "input" {
				if typ, _ := attr(n, "type"); typ == "checkbox" || typ == "radio" {
					t.Errorf("catalog card contains a %s selection input", typ)
				}
			}
		}
		if n.Data == "button" {
			if typ, _ := attr(n, "type"); typ != "submit" {
				t.Errorf("catalog card contains a non-submit button %q", mustAttr(n, "id"))
			}
		}
		for _, forbidden := range []string{"data-select", "data-scan", "data-action", "aria-selected", "role"} {
			if _, ok := attr(n, forbidden); ok && (forbidden != "role" || mustAttr(n, "role") == "option") {
				t.Errorf("catalog markup carries target-picker attribute %s", forbidden)
			}
		}
		if onclick, _ := attr(n, "onclick"); onclick != "" {
			t.Errorf("catalog markup carries an inline click handler: %q", onclick)
		}
	})
	table := elementByID(doc, "sniCatalogTable")
	if table == nil || !hasClass(table, "data-table") {
		t.Error("the catalog table is missing or not a data table")
	}
	if got, _ := attr(table, "aria-label"); got != englishTranslation(t, "sni_catalog_table_label") {
		t.Errorf("table aria-label=%q, want %q", got, englishTranslation(t, "sni_catalog_table_label"))
	}
	tableHTML := renderNode(table)
	for _, forbidden := range []string{"<button", "<input", "data-select", "data-action", "onclick"} {
		if strings.Contains(tableHTML, forbidden) {
			t.Errorf("catalog table markup contains %q", forbidden)
		}
	}
	headers := 0
	walkLive(table, func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "th" {
			headers++
			if scope, _ := attr(n, "scope"); scope != "col" {
				t.Errorf("table column heading is missing scope=col")
			}
		}
	})
	if headers != 5 {
		t.Errorf("catalog table has %d column headings, want 5", headers)
	}

	// The template loads one controller through asset_url and contains no inline
	// script or inline event/style attributes of its own.
	templateBytes, err := web.TemplatesFS.ReadFile("templates/sni_catalog.html")
	if err != nil {
		t.Fatalf("read sni_catalog.html: %v", err)
	}
	templateSrc := string(templateBytes)
	if strings.Count(templateSrc, "<script") != 1 || strings.Contains(templateSrc, "<script>") {
		t.Error("sni_catalog.html must load its one controller by src and contain no inline script")
	}
	if regexp.MustCompile(`\son[a-z]+\s*=`).MatchString(templateSrc) {
		t.Error("sni_catalog.html contains an inline event handler attribute")
	}
	if strings.Contains(templateSrc, " style=") {
		t.Error("sni_catalog.html contains an inline style attribute")
	}

	// The controller never uses innerHTML, never references a target-authority
	// endpoint or the authorized scan list, and only names the two catalog APIs.
	scriptBytes, err := web.StaticFS.ReadFile("static/js/sni_catalog.js")
	if err != nil {
		t.Fatalf("read sni_catalog.js: %v", err)
	}
	scriptSrc := string(scriptBytes)
	if strings.Contains(strings.ToLower(scriptSrc), "innerhtml") {
		t.Error("sni_catalog.js references innerHTML; server values must be inserted as text")
	}
	for _, forbidden := range []string{
		"/server/", "/api/servers", "/api/system", "/reality/scan-sni", "/reality/scan-evidence",
		"/api/settings", "/api/vpn/policy", "REALITY_SCAN_DOMAINS",
	} {
		if strings.Contains(scriptSrc, forbidden) {
			t.Errorf("sni_catalog.js references %q, which is outside the reference-catalog surface", forbidden)
		}
	}
	apiRefs := regexp.MustCompile(`/api/[A-Za-z0-9_./-]+`).FindAllString(scriptSrc, -1)
	seenAPI := map[string]bool{}
	for _, ref := range apiRefs {
		seenAPI[ref] = true
	}
	for ref := range seenAPI {
		if ref != "/api/admin/sni-catalog/search" && ref != "/api/admin/sni-catalog/refresh" {
			t.Errorf("sni_catalog.js names unexpected endpoint %q", ref)
		}
	}
	if len(seenAPI) != 2 {
		t.Errorf("sni_catalog.js names endpoints %v, want exactly the two catalog endpoints", seenAPI)
	}
}

func TestSNICatalogTranslationKeysCoverAllLocales(t *testing.T) {
	languages := []string{"en", "ru", "fr", "zh", "fa"}
	keys := []string{
		"nav_sni_catalog", "sni_catalog_title", "sni_catalog_card_title",
		"sni_catalog_reference_badge", "sni_catalog_reference_notice",
		"sni_catalog_search_heading", "sni_catalog_search_hint", "sni_catalog_query_label",
		"sni_catalog_query_hint", "sni_catalog_query_placeholder", "sni_catalog_country_label",
		"sni_catalog_country_hint", "sni_catalog_country_placeholder", "sni_catalog_search_btn",
		"sni_catalog_searching", "sni_catalog_idle_hint", "sni_catalog_summary",
		"sni_catalog_truncated_hint", "sni_catalog_invalid_query", "sni_catalog_invalid_country",
		"sni_catalog_invalid_snapshot", "sni_catalog_search_failed", "sni_catalog_search_failed_kept",
		"sni_catalog_empty_no_snapshot_title", "sni_catalog_empty_no_snapshot_desc_all",
		"sni_catalog_empty_no_snapshot_desc_country", "sni_catalog_empty_no_match_title",
		"sni_catalog_empty_no_match_desc", "sni_catalog_stale_notice",
		"sni_catalog_freshness_current", "sni_catalog_freshness_stale", "sni_catalog_freshness_unknown",
		"sni_catalog_col_origin", "sni_catalog_col_country", "sni_catalog_col_bucket",
		"sni_catalog_col_snapshot", "sni_catalog_col_provenance", "sni_catalog_table_label",
		"sni_catalog_imported_fmt", "sni_catalog_attribution_label",
		"sni_catalog_bucket_note_label", "sni_catalog_country_note_label",
		"sni_catalog_refresh_heading", "sni_catalog_refresh_hint",
		"sni_catalog_refresh_country_label", "sni_catalog_refresh_country_hint",
		"sni_catalog_refresh_snapshot_label", "sni_catalog_refresh_snapshot_hint",
		"sni_catalog_refresh_btn", "sni_catalog_refresh_busy", "sni_catalog_refresh_disabled",
		"sni_catalog_refresh_success", "sni_catalog_refresh_search_again",
		"sni_catalog_refresh_failed", "sni_catalog_refresh_stale",
		"sni_catalog_refresh_disabled_now", "sni_catalog_refresh_invalid",
		"sni_catalog_refresh_unconfirmed",
	}
	placeholderRe := regexp.MustCompile(`\{[a-z_]+\}`)
	dictionaries := map[string]map[string]string{}
	for _, lang := range languages {
		data, err := web.TranslationsFS.ReadFile("translations/" + lang + ".json")
		if err != nil {
			t.Fatalf("read %s.json: %v", lang, err)
		}
		var dict map[string]string
		if err := json.Unmarshal(data, &dict); err != nil {
			t.Fatalf("decode %s.json: %v", lang, err)
		}
		dictionaries[lang] = dict
	}
	for _, key := range keys {
		base, ok := dictionaries["en"][key]
		if !ok || strings.TrimSpace(base) == "" {
			t.Errorf("en.json is missing or has empty %q", key)
			continue
		}
		basePlaceholders := placeholderRe.FindAllString(base, -1)
		for _, lang := range languages[1:] {
			value, ok := dictionaries[lang][key]
			if !ok || strings.TrimSpace(value) == "" {
				t.Errorf("%s.json is missing or has empty %q", lang, key)
				continue
			}
			got := placeholderRe.FindAllString(value, -1)
			sort.Strings(got)
			want := append([]string(nil), basePlaceholders...)
			sort.Strings(want)
			if strings.Join(got, ",") != strings.Join(want, ",") {
				t.Errorf("%s.json placeholders for %q are %v, want %v", lang, key, got, want)
			}
		}
	}
	for _, lang := range languages {
		// The reference notice now describes the automatic finder; no locale may
		// keep a stale copy that still promises per-domain authorization.
		if strings.Contains(dictionaries[lang]["sni_catalog_reference_notice"], "REALITY_SCAN_DOMAINS") {
			t.Errorf("%s.json notice still describes superseded per-domain authorization", lang)
		}
		if !strings.Contains(dictionaries[lang]["sni_server_refresh_disabled"], "SNI_CATALOG_REFRESH_ENABLED=true") {
			t.Errorf("%s.json refresh gate hint must keep the literal SNI_CATALOG_REFRESH_ENABLED=true", lang)
		}
		if !strings.Contains(dictionaries[lang]["sni_catalog_refresh_disabled"], "SNI_CATALOG_REFRESH_ENABLED=true") {
			t.Errorf("%s.json disabled hint changed the literal SNI_CATALOG_REFRESH_ENABLED=true", lang)
		}
	}
	if dictionaries["en"]["sni_catalog_freshness_current"] == dictionaries["en"]["sni_catalog_freshness_stale"] ||
		dictionaries["en"]["sni_catalog_freshness_stale"] == dictionaries["en"]["sni_catalog_freshness_unknown"] {
		t.Error("freshness labels must be distinct states")
	}
	for _, lang := range languages {
		if dictionaries[lang]["sni_catalog_refresh_unconfirmed"] == dictionaries[lang]["sni_catalog_refresh_failed"] {
			t.Errorf("%s.json unconfirmed outcome copy must differ from the confirmed no-write copy", lang)
		}
	}
	// The unconfirmed outcome must not promise that stored data is unchanged
	// and must direct the operator to check storage with an explicit Search.
	unconfirmed := dictionaries["en"]["sni_catalog_refresh_unconfirmed"]
	if !strings.Contains(unconfirmed, "may have changed") || !strings.Contains(unconfirmed, "Search") {
		t.Errorf("en.json unconfirmed copy must state the catalog may have changed and direct the operator to Search: %q", unconfirmed)
	}
	if strings.Contains(unconfirmed, "catalog and the results above are unchanged") {
		t.Errorf("en.json unconfirmed copy must not claim the stored catalog is unchanged: %q", unconfirmed)
	}
}

// sniCatalogCSSRule is one parsed declaration block from the page-local style
// or from a shared stylesheet, with its selector list split and its declarations
// reduced to property/value pairs.
type sniCatalogCSSRule struct {
	selectors []string
	decls     map[string]string
}

var sniCatalogCSSComment = regexp.MustCompile(`(?s)/\*.*?\*/`)

func parseSNICatalogCSS(src string) []sniCatalogCSSRule {
	src = sniCatalogCSSComment.ReplaceAllString(src, "")
	var rules []sniCatalogCSSRule
	for _, chunk := range strings.Split(src, "}") {
		open := strings.Index(chunk, "{")
		if open < 0 {
			continue
		}
		prelude := strings.TrimSpace(chunk[:open])
		body := strings.TrimSpace(chunk[open+1:])
		rule := sniCatalogCSSRule{decls: map[string]string{}}
		for _, rawSel := range strings.Split(prelude, ",") {
			if sel := strings.Join(strings.Fields(rawSel), " "); sel != "" {
				rule.selectors = append(rule.selectors, sel)
			}
		}
		for _, decl := range strings.Split(body, ";") {
			decl = strings.TrimSpace(decl)
			if decl == "" {
				continue
			}
			kv := strings.SplitN(decl, ":", 2)
			if len(kv) != 2 {
				continue
			}
			prop := strings.ToLower(strings.TrimSpace(kv[0]))
			val := strings.Join(strings.Fields(kv[1]), " ")
			rule.decls[prop] = val
		}
		rules = append(rules, rule)
	}
	return rules
}

func sniCatalogDecl(rules []sniCatalogCSSRule, selector, prop string) (string, bool) {
	for _, rule := range rules {
		for _, sel := range rule.selectors {
			if sel == selector {
				if val, ok := rule.decls[prop]; ok {
					return val, true
				}
			}
		}
	}
	return "", false
}

// TestSNICatalogPageStylesGuardNarrowTableAndButtonWrap pins the page-scoped
// style block that keeps the results table readable at 320 and 390 pixels and
// lets translated button labels wrap. It fails if the rules disappear, drift
// into a shared selector, or the shared table/button rules they override stop
// carrying the properties the override is written against.
func TestSNICatalogPageStylesGuardNarrowTableAndButtonWrap(t *testing.T) {
	h, _, _ := setupTestHandlers(t)
	body := renderSNICatalogPageFor(t, h, models.RoleAdmin)

	doc := parseSettingsDocument(t, body)
	var pageStyles []string
	walkLive(doc, func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "style" {
			if text := textOf(n); strings.Contains(text, "#sniCatalogCard") {
				pageStyles = append(pageStyles, text)
			}
		}
	})
	if len(pageStyles) != 1 {
		t.Fatalf("rendered page has %d page-local style blocks mentioning #sniCatalogCard, want 1", len(pageStyles))
	}
	rules := parseSNICatalogCSS(pageStyles[0])
	if len(rules) == 0 {
		t.Fatal("the page-local style block parsed to no rules")
	}

	// Every selector in the emitted page-local style stays scoped to the card,
	// so no shared table, button or component selector can be added here.
	for _, rule := range rules {
		if len(rule.selectors) == 0 {
			t.Error("page-local style contains a rule with no selector")
		}
		for _, sel := range rule.selectors {
			if !strings.HasPrefix(sel, "#sniCatalogCard") {
				t.Errorf("page-local style selector %q is not scoped to #sniCatalogCard", sel)
			}
		}
	}

	require := func(selector, prop, want string) {
		t.Helper()
		got, ok := sniCatalogDecl(rules, selector, prop)
		if !ok {
			t.Errorf("page-local style has no rule declaring %s for %q", prop, selector)
			return
		}
		if got != want {
			t.Errorf("%s { %s: %s }, want %s", selector, prop, got, want)
		}
	}

	require("#sniCatalogCard #sniCatalogTable", "table-layout", "fixed")
	require("#sniCatalogCard #sniCatalogTable", "min-width", "960px")
	require("#sniCatalogCard #sniCatalogTable th", "vertical-align", "top")
	require("#sniCatalogCard #sniCatalogTable td", "vertical-align", "top")
	require("#sniCatalogCard #sniCatalogTable th", "white-space", "normal")
	require("#sniCatalogCard #sniCatalogTable th", "overflow-wrap", "anywhere")
	for i, want := range map[int]string{1: "30%", 2: "10%", 3: "11%", 4: "14%", 5: "35%"} {
		sel := "#sniCatalogCard #sniCatalogTable th:nth-child(" + string(rune('0'+i)) + ")"
		require(sel, "width", want)
	}

	for _, sel := range []string{"#sniCatalogCard #sniCatalogSearchBtn", "#sniCatalogCard #sniCatalogRefreshBtn"} {
		require(sel, "max-width", "100%")
		require(sel, "white-space", "normal")
		require(sel, "text-align", "start")
	}
	for _, sel := range []string{"#sniCatalogCard #sniCatalogSearchBtnText", "#sniCatalogCard #sniCatalogRefreshBtnText"} {
		require(sel, "min-width", "0")
		require(sel, "overflow-wrap", "anywhere")
	}
	// The confirmed-refusal notice appends the refresh failure detail, whose
	// unbreakable SNI_CATALOG_REFRESH_ENABLED token crosses the shared
	// notice border at 320px under overflow-wrap: normal. This page-scoped
	// rule keeps that full text inside the notice without touching the shared
	// notice contract.
	require("#sniCatalogCard .settings-notice", "overflow-wrap", "anywhere")

	// The shared component rules this page overrides must stay as shipped, so
	// the page-scoped override remains additive instead of masking a shared edit.
	sharedBytes, err := web.StaticFS.ReadFile("static/css/components.css")
	if err != nil {
		t.Fatalf("read shared components.css: %v", err)
	}
	sharedRules := parseSNICatalogCSS(string(sharedBytes))
	shared := func(selector, prop, want string) {
		t.Helper()
		got, ok := sniCatalogDecl(sharedRules, selector, prop)
		if !ok {
			t.Errorf("shared components.css lost %s on %q", prop, selector)
			return
		}
		if got != want {
			t.Errorf("shared %s { %s: %s }, want %s", selector, prop, got, want)
		}
	}
	shared(".btn", "white-space", "nowrap")
	shared(".data-table th", "white-space", "nowrap")
	shared(".data-table td", "vertical-align", "middle")

	// The notice wrap fix belongs to the catalog card only: the shared
	// .settings-notice rule must keep its shipped wrapping behavior.
	settingsBytes, err := web.StaticFS.ReadFile("static/css/settings.css")
	if err != nil {
		t.Fatalf("read shared settings.css: %v", err)
	}
	settingsRules := parseSNICatalogCSS(string(settingsBytes))
	for _, rule := range settingsRules {
		for _, sel := range rule.selectors {
			if sel == ".settings-notice" {
				if wrap, ok := rule.decls["overflow-wrap"]; ok {
					t.Errorf("shared .settings-notice declares overflow-wrap: %s; the catalog fix must stay page-scoped", wrap)
				}
			}
		}
	}

	// A non-admin render receives neither the card nor its page-local style.
	for _, role := range []models.UserRole{models.RoleSupport, models.RoleUser} {
		other := renderSNICatalogPageFor(t, h, role)
		if strings.Contains(other, "#sniCatalogCard #sniCatalogTable") {
			t.Errorf("%s received the page-local catalog style block", role)
		}
	}
}
