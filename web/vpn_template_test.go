package web

import (
	"bytes"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/html"
)

// vpnScriptsByPage is the script chain the shell loads UP FRONT, in evaluation
// order. The merged page is one document again, so there is one entry: the resolver,
// the shared helpers, the Overview controller, the health renderers the status tick
// paints with, and the boot that activates everything else.
//
// The section controllers are NOT here. They are declared on the element that needs
// them (data-vpn-modules) and are fetched when that surface is activated, which is
// what keeps an unopened Backends card or Advanced panel from blocking the essential
// read. vpnDeferredModulesBySection is the other half of this contract.
var vpnScriptsByPage = map[string][]string{
	"vpn": {
		"/static/js/vpn/anchor_handoff.js",
		"/static/js/vpn/common.js",
		"/static/js/vpn/overview.js",
		"/static/js/vpn/health_problems.js",
		"/static/js/vpn/health_summary.js",
		"/static/js/vpn/page.js",
	},
}

// vpnDeferredModulesByTarget is every controller the shell does NOT load up front,
// keyed by the element that declares it. The order inside each entry is the
// dependency order: backends_page.js drives backends.js, and diagnostics_page.js
// drives the sessions table. The chart module belongs to the Advanced disclosure
// alone, so it is not requested until that panel is opened.
var vpnDeferredModulesByTarget = map[string]struct {
	element string
	modules []string
}{
	"backends": {
		element: "backends-region",
		modules: []string{"/static/js/vpn/backends.js", "/static/js/vpn/backends_page.js"},
	},
	"diagnostics": {
		element: "diagnostics-region",
		modules: []string{"/static/js/vpn/sessions.js", "/static/js/vpn/diagnostics_page.js"},
	},
	"advanced": {
		element: "vpn-diagnostics",
		modules: []string{"/static/js/vpn/charts.js"},
	},
}

// canonicalVPNScripts is every VPN module this delivery ships, for checks that
// must cover all of them (static serving) rather than one document's chain.
var canonicalVPNScripts = []string{
	"/static/js/vpn/anchor_handoff.js",
	"/static/js/vpn/backends.js",
	"/static/js/vpn/backends_page.js",
	"/static/js/vpn/charts.js",
	"/static/js/vpn/common.js",
	"/static/js/vpn/diagnostics_page.js",
	"/static/js/vpn/health_problems.js",
	"/static/js/vpn/health_summary.js",
	"/static/js/vpn/overview.js",
	"/static/js/vpn/page.js",
	"/static/js/vpn/sessions.js",
}

var coreScripts = []string{
	"/static/js/qrcode.min.js",
	"/static/js/api.js",
	"/static/js/ui.js",
	"/static/js/tables.js",
	"/static/js/telemetry.js",
}

func getVPNFuncMap() template.FuncMap {
	return withAssetURL(template.FuncMap{
		"_": func(key string, args ...any) string {
			return key
		},
		"has_role": func(u any, roles ...string) bool {
			return true
		},
		"upper": func(s any) string {
			return strings.ToUpper(fmt.Sprint(s))
		},
		"safe_js": func(s any) template.JS {
			return template.JS(fmt.Sprint(s))
		},
	})
}

// vpnTestAppVersion stands in for config.AppVersion, which this package cannot
// import. The shell reads it for the cache-busting query, so the render must
// supply one, and the mutation tests below must look for the same value.
const vpnTestAppVersion = "9.9.9-test"

func renderBaseAndVPNTemplate(t *testing.T) string {
	t.Helper()
	return renderVPNPage(t, "vpn")
}

// renderVPNPage renders the shell with one VPN document. The document is the
// page whose scripts block and body the assertion is about, so the page name is
// explicit rather than implied.
func renderVPNPage(t *testing.T, page string) string {
	t.Helper()

	templatesFS, err := GetTemplatesSubFS()
	if err != nil {
		t.Fatalf("GetTemplatesSubFS failed: %v", err)
	}

	tmpl, err := template.New("base.html").Funcs(getVPNFuncMap()).ParseFS(templatesFS, "base.html", page+".html")
	if err != nil {
		t.Fatalf("failed to parse base.html and %s.html: %v", page, err)
	}

	data := map[string]any{
		"title":             "VPN Test",
		"lang":              "en",
		"active_page":       page,
		"csrf_token":        "csrf-test-token",
		"translations_json": "{}",
		"app_version":       vpnTestAppVersion,
		"current_user":      map[string]any{"Username": "admin", "Role": "admin"},
		"site_settings": map[string]any{
			"Title":    "Amnezia",
			"Subtitle": "Nexus",
		},
	}

	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		t.Fatalf("failed to execute template: %v", err)
	}

	return buf.String()
}

func renderVPNScriptsBlock(t *testing.T) string {
	t.Helper()
	return renderVPNPageScriptsBlock(t, "vpn")
}

func renderVPNPageScriptsBlock(t *testing.T, page string) string {
	t.Helper()

	templatesFS, err := GetTemplatesSubFS()
	if err != nil {
		t.Fatalf("GetTemplatesSubFS failed: %v", err)
	}

	tmpl, err := template.New(page+".html").Funcs(getVPNFuncMap()).ParseFS(templatesFS, page+".html")
	if err != nil {
		t.Fatalf("failed to parse %s.html: %v", page, err)
	}

	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, "scripts", nil); err != nil {
		t.Fatalf("failed to execute scripts block in %s.html: %v", page, err)
	}
	return buf.String()
}

func findElementByTagAndClass(n *html.Node, tag, class string) *html.Node {
	if n.Type == html.ElementNode && n.Data == tag {
		for _, a := range n.Attr {
			if a.Key == "class" {
				for _, c := range strings.Fields(a.Val) {
					if c == class {
						return n
					}
				}
			}
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		if found := findElementByTagAndClass(c, tag, class); found != nil {
			return found
		}
	}
	return nil
}

func collectScriptNodes(n *html.Node) []*html.Node {
	var scripts []*html.Node
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.ElementNode && node.Data == "script" {
			scripts = append(scripts, node)
		}
		for c := node.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return scripts
}

func getAttr(n *html.Node, key string) (string, bool) {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, key) {
			return a.Val, true
		}
	}
	return "", false
}

func hasAttr(n *html.Node, key string) bool {
	_, ok := getAttr(n, key)
	return ok
}

func getNodeText(n *html.Node) string {
	var sb strings.Builder
	var walk func(*html.Node)
	walk = func(node *html.Node) {
		if node.Type == html.TextNode {
			sb.WriteString(node.Data)
		}
		for c := node.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(n)
	return sb.String()
}

func validateClassicExecutionAttributes(s *html.Node) error {
	if hasAttr(s, "async") {
		return errors.New("script must not have async attribute")
	}
	if hasAttr(s, "defer") {
		return errors.New("script must not have defer attribute")
	}
	if hasAttr(s, "nomodule") {
		return errors.New("script must not have nomodule attribute")
	}
	rawType, hasType := getAttr(s, "type")
	if hasType {
		normType := strings.ToLower(strings.TrimSpace(rawType))
		if normType != "" && normType != "text/javascript" && normType != "application/javascript" {
			return fmt.Errorf("script has non-classic type %q", rawType)
		}
	}
	return nil
}

// validateScriptElement verifies that a script node has the expected src,
// executes strictly as a classic blocking script (no async, defer, or nomodule),
// has an allowed classic JavaScript MIME type (or omitted), and has an empty body.
func validateScriptElement(s *html.Node, expectedSrc string) error {
	if err := validateClassicExecutionAttributes(s); err != nil {
		return err
	}
	if !hasAttr(s, "src") {
		return fmt.Errorf("script missing src attribute, expected %q", expectedSrc)
	}
	src, _ := getAttr(s, "src")
	srcBase := strings.Split(src, "?")[0]
	if srcBase != expectedSrc {
		return fmt.Errorf("expected src %q, got %q", expectedSrc, src)
	}
	body := strings.TrimSpace(getNodeText(s))
	if len(body) != 0 {
		return fmt.Errorf("script %q must have empty body, got: %q", src, body)
	}
	return nil
}

// validateVPNScriptsBlock enforces that the scripts block has strictly the 6 canonical
// classic blocking scripts with empty bodies and zero extra scripts.
func validateVPNScriptsBlock(scriptsHTML string) error {
	return validateVPNScriptsBlockFor("vpn", scriptsHTML)
}

func validateVPNScriptsBlockFor(page, scriptsHTML string) error {
	expected := vpnScriptsByPage[page]
	doc, err := html.Parse(strings.NewReader(scriptsHTML))
	if err != nil {
		return fmt.Errorf("failed to parse scripts block: %w", err)
	}
	scripts := collectScriptNodes(doc)
	if len(scripts) != len(expected) {
		return fmt.Errorf("expected strictly %d <script> elements in scripts block, got %d",
			len(expected), len(scripts))
	}
	for i, s := range scripts {
		if err := validateScriptElement(s, expected[i]); err != nil {
			return fmt.Errorf("script index %d in scripts block: %w", i, err)
		}
	}
	return nil
}

// validateRenderedVPNPage verifies script placement, canonical ordering, classic execution mode,
// zero content-area scripts, strict pre-bootstrap core sequence, zero unexpected inline scripts,
// and strict precedence of base bootstrap over VPN scripts.
func validateRenderedVPNPage(renderedHTML string) error {
	return validateRenderedVPNPageFor("vpn", renderedHTML)
}

func validateRenderedVPNPageFor(page, renderedHTML string) error {
	expected := vpnScriptsByPage[page]
	doc, err := html.Parse(strings.NewReader(renderedHTML))
	if err != nil {
		return fmt.Errorf("failed to parse rendered HTML: %w", err)
	}

	// 1. Assert content area (main.app-main) contains ZERO <script> elements
	mainContent := findElementByTagAndClass(doc, "main", "app-main")
	if mainContent == nil {
		return errors.New("could not find <main class=\"app-main\"> in rendered document")
	}

	contentScripts := collectScriptNodes(mainContent)
	if len(contentScripts) > 0 {
		return fmt.Errorf("expected 0 <script> elements inside content area (main.app-main), found %d", len(contentScripts))
	}

	// 2. Assert script elements across document
	allScripts := collectScriptNodes(doc)
	if len(allScripts) == 0 {
		return errors.New("no <script> elements found in rendered page")
	}

	// 3. Find index of base inline bootstrap script (contains window.I18N or window.translations)
	bootstrapIdx := -1
	for i, s := range allScripts {
		body := getNodeText(s)
		if strings.Contains(body, "window.I18N") || strings.Contains(body, "window.translations") {
			bootstrapIdx = i
			break
		}
	}
	if bootstrapIdx == -1 {
		return errors.New("base inline bootstrap / I18N script not found in rendered page")
	}

	// 4. Verify exact sequence of scripts before base bootstrap:
	// Exactly 1 theme inline script, followed by the core scripts in exact sequence.
	expectedPreBootstrapCount := 1 + len(coreScripts)
	if bootstrapIdx != expectedPreBootstrapCount {
		return fmt.Errorf("expected strictly %d scripts before base bootstrap, found %d",
			expectedPreBootstrapCount, bootstrapIdx)
	}

	// Check index 0: inline theme script
	themeScript := allScripts[0]
	if hasAttr(themeScript, "src") {
		return errors.New("inline theme script must not have src attribute")
	}
	if err := validateClassicExecutionAttributes(themeScript); err != nil {
		return fmt.Errorf("inline theme script execution attribute validation failed: %w", err)
	}
	themeBody := strings.TrimSpace(getNodeText(themeScript))
	if len(themeBody) == 0 {
		return errors.New("inline theme script must have non-empty body")
	}
	if !strings.Contains(themeBody, "data-theme") && !strings.Contains(themeBody, "theme") {
		return errors.New("expected inline theme script at index 0")
	}

	// Check indices 1..len(coreScripts): strictly core prerequisite scripts in exact order
	for j, core := range coreScripts {
		s := allScripts[1+j]
		if err := validateScriptElement(s, core); err != nil {
			return fmt.Errorf("core prerequisite script index %d before bootstrap: %w", j, err)
		}
	}

	// 5. Verify the base bootstrap script itself at bootstrapIdx
	bootstrapScript := allScripts[bootstrapIdx]
	if hasAttr(bootstrapScript, "src") {
		return errors.New("base bootstrap script must not have src attribute")
	}
	if err := validateClassicExecutionAttributes(bootstrapScript); err != nil {
		return fmt.Errorf("base bootstrap script execution attribute validation failed: %w", err)
	}
	bootstrapBody := getNodeText(bootstrapScript)
	if !strings.Contains(bootstrapBody, "window.I18N =") && !strings.Contains(bootstrapBody, "window.translations =") {
		return errors.New("base bootstrap script must contain translation initialization assignment (window.I18N = or window.translations =)")
	}

	// 6. Ensure NO VPN companion scripts exist at or before bootstrapIdx
	for i := 0; i <= bootstrapIdx; i++ {
		src, _ := getAttr(allScripts[i], "src")
		for _, vpnScript := range expected {
			if src == vpnScript {
				return fmt.Errorf("VPN script %q placed at or before base bootstrap (index %d vs %d)",
					src, i, bootstrapIdx)
			}
		}
	}

	// 7. Scripts after base bootstrap must be strictly the 6 canonical VPN scripts, with zero extra
	scriptsAfterBootstrap := allScripts[bootstrapIdx+1:]
	if len(scriptsAfterBootstrap) != len(expected) {
		return fmt.Errorf("expected strictly %d <script> elements after base bootstrap, found %d",
			len(expected), len(scriptsAfterBootstrap))
	}

	for i, s := range scriptsAfterBootstrap {
		if err := validateScriptElement(s, expected[i]); err != nil {
			return fmt.Errorf("script index %d after bootstrap: %w", i, err)
		}
	}

	return nil
}

func TestRenderedVPNTemplateScriptPlacementAndOrder(t *testing.T) {
	// 1. Verify isolated scripts block
	scriptsHTML := renderVPNScriptsBlock(t)
	if err := validateVPNScriptsBlock(scriptsHTML); err != nil {
		t.Fatalf("scripts block validation failed: %v", err)
	}

	// 2. Verify full rendered page
	pageHTML := renderBaseAndVPNTemplate(t)
	if err := validateRenderedVPNPage(pageHTML); err != nil {
		t.Fatalf("full page validation failed: %v", err)
	}
}

// emittedSrcAttr returns the exact src="…" attribute a rendered page carries for
// path, whatever query the template emitted for it. The mutation tests below
// need the real attribute: the identity of a delivered script comes from its
// bytes, so it cannot be spelled as a literal here without pinning a query this
// change is meant to stop pinning.
func emittedSrcAttr(t *testing.T, markup, path string) string {
	t.Helper()
	pattern := regexp.MustCompile(`src="` + regexp.QuoteMeta(path) + `\?v=[^"]*"`)
	matches := pattern.FindAllString(markup, -1)
	if len(matches) == 0 {
		t.Fatalf("%s is not requested under a cache identity in the rendered markup, so the mutation "+
			"could not be applied and a passing mutation check would prove nothing", path)
	}
	if len(matches) > 1 {
		t.Fatalf("%s is requested %d times (%v); the mutation would be ambiguous", path, len(matches), matches)
	}
	return matches[0]
}

// withExtraAttribute turns src="…" into src="…" <attr>: the attribute is added
// after the closed value, not inside it.
func withExtraAttribute(attr, extra string) string {
	return attr + " " + extra
}

func TestRenderedVPNTemplateRejectAsyncMutant(t *testing.T) {
	rendered := renderVPNPage(t, "vpn")
	scriptsBlock := renderVPNPageScriptsBlock(t, "vpn")

	target := emittedSrcAttr(t, rendered, "/static/js/vpn/health_summary.js")
	mutated := strings.Replace(rendered, target, withExtraAttribute(target, "async"), 1)
	if mutated == rendered {
		t.Fatal("failed to apply async mutation")
	}
	err := validateRenderedVPNPageFor("vpn", mutated)
	if err == nil {
		t.Fatal("expected validateRenderedVPNPage to reject async mutant, but it passed")
	}
	if !strings.Contains(err.Error(), "async") {
		t.Fatalf("expected error mentioning 'async', got: %v", err)
	}

	blockTarget := emittedSrcAttr(t, scriptsBlock, "/static/js/vpn/health_summary.js")
	mutatedBlock := strings.Replace(scriptsBlock, blockTarget, withExtraAttribute(blockTarget, "async"), 1)
	if mutatedBlock == scriptsBlock {
		t.Fatal("failed to apply async mutation to scripts block")
	}
	if err := validateVPNScriptsBlockFor("vpn", mutatedBlock); err == nil || !strings.Contains(err.Error(), "async") {
		t.Fatalf("expected validateVPNScriptsBlock to reject async mutant, got: %v", err)
	}
}

// emittedScriptTag is the whole script element a rendered page carries for path.
func emittedScriptTag(t *testing.T, markup, path string) string {
	t.Helper()
	return `<script ` + emittedSrcAttr(t, markup, path) + `></script>`
}

func TestRenderedVPNTemplateRejectInlineScriptMutant(t *testing.T) {
	rendered := renderBaseAndVPNTemplate(t)
	scriptsBlock := renderVPNScriptsBlock(t)

	pageTag := emittedScriptTag(t, rendered, "/static/js/vpn/overview.js")
	mutated := strings.Replace(rendered, pageTag, pageTag+`<script>window.unexpectedInline = true</script>`, 1)
	if mutated == rendered {
		t.Fatal("failed to apply inline script mutation")
	}
	if err := validateRenderedVPNPage(mutated); err == nil {
		t.Fatal("expected validateRenderedVPNPage to reject inline script mutant, but it passed")
	}

	blockTag := emittedScriptTag(t, scriptsBlock, "/static/js/vpn/overview.js")
	mutatedBlock := strings.Replace(scriptsBlock, blockTag, blockTag+`<script>window.unexpectedInline = true</script>`, 1)
	if mutatedBlock == scriptsBlock {
		t.Fatal("failed to apply inline script mutation to scripts block")
	}
	if err := validateVPNScriptsBlock(mutatedBlock); err == nil {
		t.Fatal("expected validateVPNScriptsBlock to reject inline script mutant, but it passed")
	}
}

func TestRenderedVPNTemplateRejectExtraScriptMutant(t *testing.T) {
	rendered := renderBaseAndVPNTemplate(t)
	scriptsBlock := renderVPNScriptsBlock(t)

	pageTag := emittedScriptTag(t, rendered, "/static/js/vpn/overview.js")
	mutated := strings.Replace(rendered, pageTag, pageTag+`<script src="/static/js/vpn/extra.js"></script>`, 1)
	if mutated == rendered {
		t.Fatal("failed to apply extra script mutation")
	}
	if err := validateRenderedVPNPage(mutated); err == nil {
		t.Fatal("expected validateRenderedVPNPage to reject extra script mutant, but it passed")
	}

	blockTag := emittedScriptTag(t, scriptsBlock, "/static/js/vpn/overview.js")
	mutatedBlock := strings.Replace(scriptsBlock, blockTag, blockTag+`<script src="/static/js/vpn/extra.js"></script>`, 1)
	if mutatedBlock == scriptsBlock {
		t.Fatal("failed to apply extra script mutation to scripts block")
	}
	if err := validateVPNScriptsBlock(mutatedBlock); err == nil {
		t.Fatal("expected validateVPNScriptsBlock to reject extra script mutant, but it passed")
	}
}

func TestRenderedVPNTemplateRejectOrderMutant(t *testing.T) {
	rendered := renderVPNPage(t, "vpn")

	// Swap two eager modules, keeping each element's own identity query with it: the
	// order is what this rejects, not the URLs. overview.js must precede the health
	// renderers the shared status tick paints with.
	b1 := emittedScriptTag(t, rendered, "/static/js/vpn/overview.js")
	b2 := emittedScriptTag(t, rendered, "/static/js/vpn/health_problems.js")
	mutated := strings.Replace(rendered, b1, "__PLACEHOLDER__", 1)
	mutated = strings.Replace(mutated, b2, b1, 1)
	mutated = strings.Replace(mutated, "__PLACEHOLDER__", b2, 1)
	if mutated == rendered {
		t.Fatal("failed to apply order mutation")
	}
	if err := validateRenderedVPNPageFor("vpn", mutated); err == nil {
		t.Fatal("expected validateRenderedVPNPage to reject order mutant, but it passed")
	}

	scriptsBlock := renderVPNPageScriptsBlock(t, "vpn")
	blk1 := emittedScriptTag(t, scriptsBlock, "/static/js/vpn/overview.js")
	blk2 := emittedScriptTag(t, scriptsBlock, "/static/js/vpn/health_problems.js")
	mutatedBlock := strings.Replace(scriptsBlock, blk1, "__PLACEHOLDER__", 1)
	mutatedBlock = strings.Replace(mutatedBlock, blk2, blk1, 1)
	mutatedBlock = strings.Replace(mutatedBlock, "__PLACEHOLDER__", blk2, 1)
	if mutatedBlock == scriptsBlock {
		t.Fatal("failed to apply order mutation to scripts block")
	}
	if err := validateVPNScriptsBlockFor("vpn", mutatedBlock); err == nil {
		t.Fatal("expected validateVPNScriptsBlock to reject order mutant, but it passed")
	}
}

func TestRenderedVPNTemplateRejectDeferAndNonClassicTypeMutants(t *testing.T) {
	rendered := renderVPNPage(t, "vpn")
	scriptsBlock := renderVPNPageScriptsBlock(t, "vpn")

	typeMutants := []struct {
		name      string
		targetSrc string
		attr      string
	}{
		// These mutants apply to an EAGER script: a deferred controller is not in
		// the emitted script block at all, so mutating it here would prove nothing
		// (and emittedSrcAttr fails loudly rather than passing vacuously).
		{"Defer", `/static/js/vpn/page.js`, `defer`},
		{"ModuleLowercase", `/static/js/vpn/health_summary.js`, `type="module"`},
		{"ModuleUppercase", `/static/js/vpn/health_summary.js`, `type="MODULE"`},
		{"ModuleWhitespace", `/static/js/vpn/health_summary.js`, `type=" module"`},
		{"ApplicationJSON", `/static/js/vpn/health_summary.js`, `type="application/json"`},
		{"TextPlain", `/static/js/vpn/health_summary.js`, `type="text/plain"`},
		{"NoModule", `/static/js/vpn/health_summary.js`, `nomodule`},
	}

	for _, tc := range typeMutants {
		t.Run(tc.name, func(t *testing.T) {
			// Page check
			origTarget := emittedSrcAttr(t, rendered, tc.targetSrc)
			mutatedPage := strings.Replace(rendered, origTarget, withExtraAttribute(origTarget, tc.attr), 1)
			if mutatedPage == rendered {
				t.Fatalf("failed to apply %s mutation to rendered page", tc.name)
			}
			if err := validateRenderedVPNPageFor("vpn", mutatedPage); err == nil {
				t.Fatalf("expected validateRenderedVPNPage to reject %s mutant, but it passed", tc.name)
			}

			// Block check
			origBlockTarget := emittedSrcAttr(t, scriptsBlock, tc.targetSrc)
			mutatedBlock := strings.Replace(scriptsBlock, origBlockTarget, withExtraAttribute(origBlockTarget, tc.attr), 1)
			if mutatedBlock == scriptsBlock {
				t.Fatalf("failed to apply %s mutation to scripts block", tc.name)
			}
			if err := validateVPNScriptsBlockFor("vpn", mutatedBlock); err == nil {
				t.Fatalf("expected validateVPNScriptsBlock to reject %s mutant, but it passed", tc.name)
			}
		})
	}
}

func TestRenderedVPNTemplateRejectPreBootstrapMutants(t *testing.T) {
	rendered := renderBaseAndVPNTemplate(t)

	t.Run("VPNPrecedingBootstrapRejected", func(t *testing.T) {
		mutated := strings.Replace(rendered, `<head>`, `<head><script src="/static/js/vpn/overview.js"></script>`, 1)
		if mutated == rendered {
			t.Fatal("failed to apply VPN preceding bootstrap mutation")
		}
		if err := validateRenderedVPNPage(mutated); err == nil {
			t.Fatal("expected validateRenderedVPNPage to reject VPN script preceding bootstrap, but it passed")
		}
	})

	t.Run("InlineScriptInHeadBeforeBootstrap", func(t *testing.T) {
		mutated := strings.Replace(rendered, `<head>`, `<head><script>window.unexpectedHead = true;</script>`, 1)
		if mutated == rendered {
			t.Fatal("failed to apply inline script in head mutation")
		}
		if err := validateRenderedVPNPage(mutated); err == nil {
			t.Fatal("expected validateRenderedVPNPage to reject extra inline script in head, but it passed")
		}
	})

	t.Run("InlineScriptInBodyBeforeBootstrap", func(t *testing.T) {
		mutated := strings.Replace(rendered, `<script>`, `<script>window.unexpectedBody = true;</script><script>`, 2)
		if mutated == rendered {
			t.Fatal("failed to apply inline script in body mutation")
		}
		if err := validateRenderedVPNPage(mutated); err == nil {
			t.Fatal("expected validateRenderedVPNPage to reject extra inline script before bootstrap, but it passed")
		}
	})

	t.Run("DecoyI18NInHead", func(t *testing.T) {
		mutated := strings.Replace(rendered, `<head>`, `<head><script>window.I18N = {};</script>`, 1)
		if mutated == rendered {
			t.Fatal("failed to apply decoy I18N mutation")
		}
		if err := validateRenderedVPNPage(mutated); err == nil {
			t.Fatal("expected validateRenderedVPNPage to reject decoy I18N in head, but it passed")
		}
	})

	t.Run("CoreScriptOrderSwapped", func(t *testing.T) {
		// Both tags are read from the render: the shipped URLs carry the digest of
		// each script's bytes, so a literal bare tag matches nothing the page emits
		// and the mutation would silently swap something else or nothing at all.
		s1 := `<script ` + emittedSrcAttr(t, rendered, "/static/js/qrcode.min.js") + `></script>`
		s2 := `<script ` + emittedSrcAttr(t, rendered, "/static/js/api.js") + `></script>`
		mutated := strings.Replace(rendered, s1, "__PLACEHOLDER__", 1)
		mutated = strings.Replace(mutated, s2, s1, 1)
		mutated = strings.Replace(mutated, "__PLACEHOLDER__", s2, 1)
		if mutated == rendered {
			t.Fatal("failed to apply core script swap mutation")
		}
		if err := validateRenderedVPNPage(mutated); err == nil {
			t.Fatal("expected validateRenderedVPNPage to reject swapped core scripts, but it passed")
		}
	})

	t.Run("CoreScriptNonClassicType", func(t *testing.T) {
		// The table engine is delivered under the digest of its own bytes, so the
		// attribute has to be read from the render. Spelling the bare tag here
		// would silently stop mutating anything the page emits — the same mistake
		// as pinning a bare URL, and the mutation would then "pass" by doing
		// nothing.
		target := emittedSrcAttr(t, rendered, "/static/js/tables.js")
		mutated := strings.Replace(rendered, target, withExtraAttribute(target, `type="module"`), 1)
		if mutated == rendered {
			t.Fatalf("failed to apply core script non-classic type mutation")
		}
		if err := validateRenderedVPNPage(mutated); err == nil {
			t.Fatal("expected validateRenderedVPNPage to reject core script module type, but it passed")
		}
	})

	t.Run("CoreScriptNomodule", func(t *testing.T) {
		// Read the emitted attribute, for the same reason as the module-type mutant
		// above: the telemetry module's URL carries the digest of its bytes.
		target := emittedSrcAttr(t, rendered, "/static/js/telemetry.js")
		mutated := strings.Replace(rendered, target, withExtraAttribute(target, "nomodule"), 1)
		if mutated == rendered {
			t.Fatalf("failed to apply core script nomodule mutation")
		}
		if err := validateRenderedVPNPage(mutated); err == nil {
			t.Fatal("expected validateRenderedVPNPage to reject core script nomodule attribute, but it passed")
		}
	})
}

func TestRenderedVPNTemplateRejectBootstrapMutants(t *testing.T) {
	rendered := renderBaseAndVPNTemplate(t)

	mutateBootstrap := func(t *testing.T, tagReplacement string) string {
		t.Helper()
		const marker = "window.I18N"
		idx := strings.Index(rendered, marker)
		if idx == -1 {
			t.Fatalf("translation bootstrap marker %q not found in rendered template", marker)
		}
		scriptIdx := strings.LastIndex(rendered[:idx], "<script>")
		if scriptIdx == -1 {
			t.Fatalf("opening <script> tag before translation bootstrap marker not found; prefix: %q", rendered[max(0, idx-100):idx])
		}
		return rendered[:scriptIdx] + tagReplacement + rendered[scriptIdx+len("<script>"):]
	}

	t.Run("BootstrapApplicationJSON", func(t *testing.T) {
		mutated := mutateBootstrap(t, `<script type="application/json">`)
		if err := validateRenderedVPNPage(mutated); err == nil {
			t.Fatalf("expected validateRenderedVPNPage to reject bootstrap type application/json, but it passed")
		}
	})

	t.Run("BootstrapTextPlain", func(t *testing.T) {
		mutated := mutateBootstrap(t, `<script type="text/plain">`)
		if err := validateRenderedVPNPage(mutated); err == nil {
			t.Fatalf("expected validateRenderedVPNPage to reject bootstrap type text/plain, but it passed")
		}
	})

	t.Run("BootstrapModule", func(t *testing.T) {
		mutated := mutateBootstrap(t, `<script type="module">`)
		if err := validateRenderedVPNPage(mutated); err == nil {
			t.Fatalf("expected validateRenderedVPNPage to reject bootstrap type module, but it passed")
		}
	})

	t.Run("BootstrapModuleUppercase", func(t *testing.T) {
		mutated := mutateBootstrap(t, `<script type="MODULE">`)
		if err := validateRenderedVPNPage(mutated); err == nil {
			t.Fatalf("expected validateRenderedVPNPage to reject bootstrap type MODULE, but it passed")
		}
	})

	t.Run("BootstrapEmptySrc", func(t *testing.T) {
		mutated := mutateBootstrap(t, `<script src="">`)
		if err := validateRenderedVPNPage(mutated); err == nil {
			t.Fatalf("expected validateRenderedVPNPage to reject bootstrap src=\"\", but it passed")
		}
	})

	t.Run("BootstrapValidClassicMIME", func(t *testing.T) {
		mutated := mutateBootstrap(t, `<script type="text/javascript">`)
		if err := validateRenderedVPNPage(mutated); err != nil {
			t.Fatalf("expected validateRenderedVPNPage to accept valid classic MIME type text/javascript, got: %v", err)
		}
	})

	t.Run("BootstrapAssignmentDeleted", func(t *testing.T) {
		const marker = "window.I18N ="
		idx := strings.Index(rendered, marker)
		if idx == -1 {
			t.Fatalf("bootstrap assignment marker %q not found in rendered template", marker)
		}
		semiIdx := strings.Index(rendered[idx:], ";")
		if semiIdx == -1 {
			t.Fatalf("semicolon after %q not found", marker)
		}
		end := idx + semiIdx + 1
		mutated := rendered[:idx] + rendered[end:]
		if err := validateRenderedVPNPage(mutated); err == nil {
			t.Fatalf("expected validateRenderedVPNPage to reject bootstrap with assignment deleted, but it passed")
		}
	})

	t.Run("BootstrapReferenceOnly", func(t *testing.T) {
		const marker = "window.I18N"
		idx := strings.Index(rendered, marker)
		if idx == -1 {
			t.Fatalf("translation bootstrap marker %q not found in rendered template", marker)
		}
		scriptIdx := strings.LastIndex(rendered[:idx], "<script>")
		if scriptIdx == -1 {
			t.Fatalf("opening <script> tag before translation bootstrap marker not found")
		}
		closeIdx := strings.Index(rendered[idx:], "</script>")
		if closeIdx == -1 {
			t.Fatalf("closing </script> tag after translation bootstrap marker not found")
		}
		endScriptIdx := idx + closeIdx
		bodyStart := scriptIdx + len("<script>")
		mutated := rendered[:bodyStart] + "window.I18N;" + rendered[endScriptIdx:]
		if err := validateRenderedVPNPage(mutated); err == nil {
			t.Fatalf("expected validateRenderedVPNPage to reject bootstrap with reference only, but it passed")
		}
	})
}

func TestStaticVPNScriptHTTPServing(t *testing.T) {
	staticSubFS, err := GetStaticSubFS()
	if err != nil {
		t.Fatalf("GetStaticSubFS failed: %v", err)
	}

	server := httptest.NewServer(http.StripPrefix("/static/", http.FileServer(http.FS(staticSubFS))))
	defer server.Close()

	client := server.Client()

	for _, vpnScriptPath := range canonicalVPNScripts {
		t.Run(vpnScriptPath, func(t *testing.T) {
			relPath := strings.TrimPrefix(vpnScriptPath, "/static/")
			expectedBytes, err := fs.ReadFile(staticSubFS, relPath)
			if err != nil {
				t.Fatalf("failed to read embedded %s: %v", relPath, err)
			}
			if len(bytes.TrimSpace(expectedBytes)) == 0 {
				t.Fatalf("embedded %s is empty or whitespace", relPath)
			}

			url := server.URL + vpnScriptPath
			resp, err := client.Get(url)
			if err != nil {
				t.Fatalf("HTTP GET %s failed: %v", url, err)
			}
			defer resp.Body.Close()

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("expected HTTP 200 for %s, got %d", vpnScriptPath, resp.StatusCode)
			}

			contentType := resp.Header.Get("Content-Type")
			if !strings.Contains(contentType, "javascript") {
				t.Errorf("expected Content-Type containing 'javascript' for %s, got %q",
					vpnScriptPath, contentType)
			}

			bodyBytes, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("failed reading response body for %s: %v", vpnScriptPath, err)
			}

			if !bytes.Equal(bodyBytes, expectedBytes) {
				t.Errorf("served bytes do not match embedded bytes for %s (len served=%d, len embedded=%d)",
					vpnScriptPath, len(bodyBytes), len(expectedBytes))
			}
		})
	}

	// Negative test: non-existent static file returns 404
	t.Run("NonExistentVPNScriptReturns404", func(t *testing.T) {
		resp, err := client.Get(server.URL + "/static/js/vpn/nonexistent_module.js")
		if err != nil {
			t.Fatalf("HTTP GET failed: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("expected HTTP 404 for non-existent asset, got %d", resp.StatusCode)
		}
	})
}

// vpnDeclaredModulePairs reads the "name=url" pairs an element declares for deferred
// loading, in the declared order. It is the test's own reader of the SHIPPED markup:
// the boot reads the same attribute, so a declaration that stops being emitted fails
// here even though the module file still exists.
func vpnDeclaredModulePairs(t *testing.T, markup, elementID string) []string {
	t.Helper()
	doc, err := html.Parse(strings.NewReader(markup))
	if err != nil {
		t.Fatalf("parse rendered vpn page: %v", err)
	}
	var target *html.Node
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if target != nil {
			return
		}
		if n.Type == html.ElementNode {
			if id, ok := getAttr(n, "id"); ok && id == elementID {
				target = n
				return
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	if target == nil {
		t.Fatalf("the rendered page has no element #%s to declare deferred modules on", elementID)
	}
	declared, ok := getAttr(target, "data-vpn-modules")
	if !ok {
		t.Fatalf("#%s declares no data-vpn-modules, so nothing would ever load its controller", elementID)
	}
	return strings.Fields(declared)
}

// TestVPNPageDefersSectionControllers is the delivery regression for lazy loading.
//
// The shell is rendered and the SCRIPT TAGS it actually emits are read: a controller
// that returns to a parser-blocking <script> in the head fails here even though every
// module still exists and every other test still finds it. The opposite error is
// covered too - a controller that is removed from the head but never declared for
// loading would leave its section permanently dead, so each deferred module must be
// declared on the element that needs it, in dependency order.
//
// The chart module is held to the same rule and named explicitly: it belongs to the
// Advanced Diagnostics disclosure, so opening Backends or reaching Diagnostics must
// not fetch it.
func TestVPNPageDefersSectionControllers(t *testing.T) {
	rendered := renderBaseAndVPNTemplate(t)
	eager := scriptSrcs(t, renderVPNScriptsBlock(t))

	eagerPaths := make([]string, 0, len(eager))
	for _, src := range eager {
		path, _, _ := strings.Cut(src, "?")
		eagerPaths = append(eagerPaths, path)
	}
	if !slices.Equal(eagerPaths, vpnScriptsByPage["vpn"]) {
		t.Fatalf("the shell loads %v up front, want %v", eagerPaths, vpnScriptsByPage["vpn"])
	}

	for target, declaration := range vpnDeferredModulesByTarget {
		t.Run(target, func(t *testing.T) {
			declared := vpnDeclaredModulePairs(t, rendered, declaration.element)
			var gotPaths []string
			for _, pair := range declared {
				name, url, ok := strings.Cut(pair, "=")
				if !ok || name == "" || url == "" {
					t.Fatalf("#%s declares %q, which is not a name=url pair", declaration.element, pair)
				}
				path, query, hasQuery := strings.Cut(url, "?")
				if !hasQuery {
					t.Fatalf("#%s declares %s without a cache identity, so a browser that cached the "+
						"predecessor keeps running it", declaration.element, path)
				}
				want, err := AssetURL(path)
				if err != nil {
					t.Fatalf("AssetURL(%s): %v", path, err)
				}
				if url != want {
					t.Fatalf("#%s declares %s at %q, want the digest of its own bytes %q",
						declaration.element, path, url, want)
				}
				if !hasQuery || path == "" {
					t.Fatalf("unusable declaration %q", pair)
				}
				_ = query
				gotPaths = append(gotPaths, path)
			}
			if !slices.Equal(gotPaths, declaration.modules) {
				t.Fatalf("#%s declares %v; want %v in dependency order",
					declaration.element, gotPaths, declaration.modules)
			}
			// A controller cannot be in both halves: loading it eagerly while also
			// declaring it deferred would fetch it twice and prove neither rule.
			for _, path := range declaration.modules {
				if slices.Contains(vpnScriptsByPage["vpn"], path) {
					t.Fatalf("%s is loaded up front AND declared deferred on #%s; one of the two is stale",
						path, declaration.element)
				}
			}
		})
	}

	// Every module the build ships is in exactly one of the two halves. A file that is
	// in neither would never load at all.
	accounted := map[string]bool{}
	for _, path := range vpnScriptsByPage["vpn"] {
		accounted[path] = true
	}
	for _, declaration := range vpnDeferredModulesByTarget {
		for _, path := range declaration.modules {
			accounted[path] = true
		}
	}
	for _, path := range canonicalVPNScripts {
		if !accounted[path] {
			t.Errorf("%s is neither loaded up front nor declared for deferred loading, so nothing "+
				"ever evaluates it", path)
		}
	}
}
