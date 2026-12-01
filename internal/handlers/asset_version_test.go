package handlers

// Cache-busting contract for the page shells.
//
// /static/* is served with Cache-Control: public, max-age=86400, so a browser
// that already holds a stylesheet keeps using it for up to a day unless the URL
// changes. The release version in a query changes only when a release moves it,
// so an asset edited inside one release keeps the URL its predecessor served and
// a returning browser runs the old bytes against the new markup. Every asset
// reference therefore asks for the URL derived from that asset's own bytes
// (asset_url), and a version query is a defect in any form.
//
// Three checks, because each catches what the others cannot:
//
//   - a source scan: no template may spell a version query at all, and the shells
//     that must link assets through asset_url really do. A render check alone
//     cannot see a literal path left in a template nothing renders;
//   - a render check: every /static script and stylesheet the four shells emit is
//     requested under the digest of the bytes this build ships, parsed as a query
//     parameter so the version is found wherever it sits;
//   - a byte-change check: changing one asset's bytes moves its URL and leaves an
//     unchanged asset's URL alone. Pinning the emitted query would pass for both
//     contents and prove nothing.

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"

	"golang.org/x/net/html"

	"github.com/devops-igor/amnezia-nexus/internal/config"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/web"
)

// versionQuery finds a version parameter in a PLAIN query spelling. Template text
// is not a plain spelling: an attribute may carry the separator as "&amp;" or
// "&#38;", and a URL may percent-encode the separator or the key ("%26v%3D",
// "%3Fv%3D", "%76="). A scan over the raw line misses those and reports a clean
// template that still ships a version-locked asset, so a line is decoded the way
// the HTML parser and the URL parser decode it before this is matched. It is
// applied to every decoded spelling by versionQueryOffenders.
var versionQuery = regexp.MustCompile(`[?&]v=`)

// versionQueryOffenders returns "line N: text" for every line of src that spells a
// version query in any spelling that resolves to one.
func versionQueryOffenders(src string) []string {
	var offenders []string
	for i, line := range strings.Split(src, "\n") {
		if lineSpellsVersionQuery(line) {
			offenders = append(offenders, "line "+strconv.Itoa(i+1)+": "+strings.TrimSpace(line))
		}
	}
	return offenders
}

// lineSpellsVersionQuery reports whether one line of template source carries a
// version query in any spelling that a browser resolves to the same query.
func lineSpellsVersionQuery(line string) bool {
	for _, spelling := range decodedSpellings(line) {
		if spellsVersionQuery(spelling) {
			return true
		}
	}
	return false
}

// decodedSpellings returns line and every form of it that HTML-entity and
// percent-decoding produce, until decoding stops changing it. A template can spell
// a separator or a query key in any of these forms and a browser reads them all as
// the same query, so the scan has to read them the same way too.
func decodedSpellings(line string) []string {
	spellings := []string{line}
	current := line
	for i := 0; i < 4; i++ {
		decoded := html.UnescapeString(percentDecode(current))
		if decoded == current {
			break
		}
		spellings = append(spellings, decoded)
		current = decoded
	}
	return spellings
}

// percentDecode decodes the percent-escapes of one URL fragment and returns the
// input unchanged when it carries none — a stylesheet's "width: 100%" is not an
// escape. The result is only ever used to decide whether a version parameter
// appears, never as a URL to request.
func percentDecode(s string) string {
	decoded, err := url.PathUnescape(s)
	if err != nil {
		return s
	}
	return decoded
}

// spellsVersionQuery reports whether one spelling carries a version parameter. The
// literal form is matched directly, and the candidate is also parsed as a URL so
// the parameter is found wherever it sits in the query and a spelling that differs
// only by escaping is read the way a browser reads it.
func spellsVersionQuery(candidate string) bool {
	if versionQuery.MatchString(candidate) {
		return true
	}
	parsed, err := url.Parse(candidate)
	if err != nil {
		return false
	}
	_, ok := parsed.Query()["v"]
	return ok
}

func TestAssetVersionScannerRejectsEveryVersionQuery(t *testing.T) {
	cases := []struct {
		name string
		src  string
		want int
	}{
		{"content identity", `<link href="{{ asset_url "/static/css/a.css" }}">`, 0},
		{"content identity without spaces", `<script src="{{asset_url "/x.js"}}"></script>`, 0},
		{"release version action", `<link href="/static/css/a.css?v={{ .app_version }}">`, 1},
		{"release version without spaces", `<script src="/x.js?v={{.app_version}}"></script>`, 1},
		{"literal version", `<link href="/static/css/a.css?v=1.1.0">`, 1},
		{"literal matching the release", `<script src="/x.js?v=2.5.0"></script>`, 1},
		{"other action", `<link href="/a.css?v={{ .something_else }}">`, 1},
		{"empty value", `<link href="/a.css?v=">`, 1},
		{"version after another parameter", `<link href="/a.css?theme=dark&v=abc">`, 1},
		// A separator spelled as an HTML entity is the same query to a browser, so
		// a scan that read the raw text would accept it.
		{"html-escaped separator", `<link href="/static/css/a.css?theme=dark&amp;v=abc">`, 1},
		{"numeric-entity separator", `<link href="/static/css/a.css?theme=dark&#38;v=abc">`, 1},
		// Percent-encoded separators and keys decode to the same parameter.
		{"percent-encoded separator", `<link href="/static/css/a.css?theme=dark%26v%3Dabc">`, 1},
		{"percent-encoded query start", `<link href="/static/css/a.css%3Fv%3Dabc">`, 1},
		{"percent-encoded key", `<link href="/static/css/a.css?%76=abc">`, 1},
		// Controls: the decoded forms must not turn an unrelated parameter into a
		// version, and an escaped separator alone is not a defect.
		{"another parameter behind an escaped separator", `<link href="/static/css/a.css?theme=dark&amp;lang=en">`, 0},
		{"a parameter whose name starts with v", `<link href="/static/css/a.css?version=2">`, 0},
		{"no query", `<link href="/static/css/a.css">`, 0},
		{"one bad line among good ones", "a?v={{ .app_version }}\nb{{ asset_url \"/static/x.js\" }}\nc?v=9", 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := versionQueryOffenders(tc.src); len(got) != tc.want {
				t.Fatalf("versionQueryOffenders(%q) = %v, want %d offender(s)", tc.src, got, tc.want)
			}
		})
	}
}

// TestAssetVersionParamReadsTheQueryNotThePrefix is the control for the parser the
// render check uses. The version is a query PARAMETER: a URL that spells another
// parameter first still carries it, and a matcher for a leading "?v=" would report
// such an asset as unversioned and accept a URL whose version it never read.
func TestAssetVersionParamReadsTheQueryNotThePrefix(t *testing.T) {
	cases := []struct {
		name   string
		url    string
		want   string
		wantOK bool
	}{
		{"version only", "/static/css/a.css?v=abc123", "abc123", true},
		{"version after another parameter", "/static/css/a.css?theme=dark&v=abc123", "abc123", true},
		{"version before another parameter", "/static/css/a.css?v=abc123&theme=dark", "abc123", true},
		{"another parameter only", "/static/css/a.css?theme=dark", "", false},
		{"no query at all", "/static/css/a.css", "", false},
		{"empty version", "/static/css/a.css?v=", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := assetVersionParam(tc.url)
			if ok != tc.wantOK || got != tc.want {
				t.Fatalf("assetVersionParam(%q) = (%q, %v), want (%q, %v)", tc.url, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

// assetVersionParam returns the v parameter of one asset URL, whether or not it is
// the first parameter. The second result distinguishes "no version parameter" from
// "an empty one", which a URL with a trailing "?v=" would otherwise hide.
func assetVersionParam(rawURL string) (string, bool) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", false
	}
	versions, ok := parsed.Query()["v"]
	if !ok || len(versions) == 0 {
		return "", false
	}
	return versions[0], true
}

// assetByteFindings reports every asset reference in one rendered shell that is not
// requested under the digest of the bytes this build ships. Every reference counts —
// a stylesheet, a script and the favicon, which /static serves under the same
// one-day lifetime — and no bare form is accepted: a reference with no version is
// the defect, reported like any other identity that does not follow the bytes.
func assetByteFindings(t *testing.T, shell, markup string) []string {
	t.Helper()
	links := collectShellLinks(t, markup)
	var findings []string
	for _, ref := range links.all() {
		path, _, _ := strings.Cut(ref, "?")
		want := shippedAssetDigest(t, path)
		version, ok := assetVersionParam(ref)
		if ok && version == want {
			continue
		}
		if !ok {
			findings = append(findings, shell+": "+path+" is requested without a version parameter ("+
				quoteURL(ref)+"), so a browser keeps the predecessor copy for up to a day")
			continue
		}
		findings = append(findings, shell+": "+path+" is requested at version "+quoteURL(version)+
			", want the digest of its bytes "+quoteURL(want)+" (the URL is "+quoteURL(ref)+")")
	}
	return findings
}

func TestNoTemplateSpellsAVersionQuery(t *testing.T) {
	templates, err := web.GetTemplatesSubFS()
	if err != nil {
		t.Fatalf("GetTemplatesSubFS: %v", err)
	}
	var scanned []string
	var offenders []string
	contentAddressed := map[string]int{}
	walkErr := fs.WalkDir(templates, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".html") {
			return err
		}
		body, readErr := fs.ReadFile(templates, path)
		if readErr != nil {
			return readErr
		}
		scanned = append(scanned, path)
		contentAddressed[path] = len(assetURLAction.FindAllString(string(body), -1))
		for _, o := range versionQueryOffenders(string(body)) {
			offenders = append(offenders, path+": "+o)
		}
		return nil
	})
	if walkErr != nil {
		t.Fatalf("walk templates: %v", walkErr)
	}
	for _, shell := range []string{"base.html", "login.html", "setup.html", "change_password.html"} {
		if !slices.Contains(scanned, shell) {
			t.Fatalf("the scan did not reach %s (scanned %d files); an empty scan proves nothing", shell, len(scanned))
		}
		// The conversion is the point of this check: a shell that spells no version
		// query because it stopped linking anything would pass the scan above while
		// serving every asset bare.
		if contentAddressed[shell] == 0 {
			t.Fatalf("%s links no asset through asset_url, so the scan above found nothing to protect", shell)
		}
	}
	if len(offenders) > 0 {
		t.Fatalf("an asset URL must be derived from the asset's bytes, not from a version query: "+
			"a release constant does not move when the file changes, so a corrected asset stays "+
			"cached for up to a day; use {{ asset_url \"/static/…\" }}:\n%s", strings.Join(offenders, "\n"))
	}
}

// shellLinks are the local asset references in a rendered page. Every kind is
// collected, because every one of them is served from /static under the same
// one-day lifetime and therefore has to carry the identity of its own bytes.
type shellLinks struct {
	stylesheets []string
	scripts     []string
	// icons are the favicon references. An icon is not a code path, but it is a
	// cached /static response like the rest, and the issue's requirement is every
	// asset reference: leaving it out of the collection is exactly how it stayed
	// bare behind a green guard.
	icons []string
}

// all returns every asset reference the page makes.
func (l shellLinks) all() []string {
	refs := make([]string, 0, len(l.stylesheets)+len(l.scripts)+len(l.icons))
	refs = append(refs, l.stylesheets...)
	refs = append(refs, l.scripts...)
	return append(refs, l.icons...)
}

func collectShellLinks(t *testing.T, body string) shellLinks {
	t.Helper()
	var links shellLinks
	z := html.NewTokenizer(strings.NewReader(body))
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			return links
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		tok := z.Token()
		attrs := map[string]string{}
		for _, a := range tok.Attr {
			attrs[strings.ToLower(a.Key)] = a.Val
		}
		switch {
		case strings.EqualFold(tok.Data, "link") && strings.EqualFold(attrs["rel"], "stylesheet"):
			if strings.HasPrefix(attrs["href"], "/static/") {
				links.stylesheets = append(links.stylesheets, attrs["href"])
			}
		case strings.EqualFold(tok.Data, "link") && strings.EqualFold(attrs["rel"], "icon"):
			if strings.HasPrefix(attrs["href"], "/static/") {
				links.icons = append(links.icons, attrs["href"])
			}
		case strings.EqualFold(tok.Data, "script"):
			if strings.HasPrefix(attrs["src"], "/static/") {
				links.scripts = append(links.scripts, attrs["src"])
			}
		}
		// A controller loaded on demand is requested through a data-vpn-modules
		// attribute on the element that activates it, not through a <script> tag. It is
		// a reference this shell owns exactly like an eager one, so it is collected
		// here: a scan that read only script tags would report every deferred module as
		// unserved and let a bare or release-versioned URL hide behind the same gap.
		for _, pair := range strings.Fields(attrs["data-vpn-modules"]) {
			_, url, ok := strings.Cut(pair, "=")
			if ok && strings.HasPrefix(url, "/static/") {
				links.scripts = append(links.scripts, url)
			}
		}
	}
}

func renderLoginPage(t *testing.T) string {
	t.Helper()
	h, _, _ := setupTestHandlers(t)
	w := httptest.NewRecorder()
	h.LoginHandler(w, httptest.NewRequest(http.MethodGet, "/login", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /login = %d, want 200", w.Code)
	}
	return w.Body.String()
}

func renderSetupPage(t *testing.T) string {
	t.Helper()
	h, _, _ := setupTestHandlers(t)
	w := httptest.NewRecorder()
	h.SetupPageHandler(w, httptest.NewRequest(http.MethodGet, "/setup", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /setup on an empty database = %d, want 200", w.Code)
	}
	return w.Body.String()
}

func renderChangePasswordPage(t *testing.T) string {
	t.Helper()
	h, _, _ := setupTestHandlers(t)
	w := httptest.NewRecorder()
	h.ChangePasswordPageHandler(w, httptest.NewRequest(http.MethodGet, "/change-password", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /change-password = %d, want 200", w.Code)
	}
	return w.Body.String()
}

// renderVPNPageFor returns the VPN page through its production handler, so the
// render is the application's own path and not a test assembly.
//
// #1006 merged the three documents into one, so the page name is kept only to
// reject a caller that still believes there is more than one: the retired handlers
// answer a redirect now, and asking one of them for markup would silently assert
// against a 302 body.
func renderVPNPageFor(t *testing.T, page string) string {
	t.Helper()
	if page != "vpn" {
		t.Fatalf("renderVPNPageFor(%q): the VPN subject is one page; %q is a retired child route", page, page)
	}
	h, _, _ := setupTestHandlers(t)
	req := httptest.NewRequest(http.MethodGet, "/vpn", nil)
	ctx := middleware.WithSession(req.Context(), &models.SessionData{
		UserID: "vpn-asset-admin",
		Role:   models.RoleAdmin,
	})
	ctx = middleware.WithCSRFToken(ctx, "csrf-test-token")
	w := httptest.NewRecorder()
	h.VPNPageHandler(w, req.WithContext(ctx))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /vpn (%s) = %d, want 200", page, w.Code)
	}
	return w.Body.String()
}

// TestVPNPageServesEveryModuleUnderItsAssetBytes is the delivery check on the
// real documents: every module a VPN page loads is requested at the digest of the
// bytes this build ships, in the order the page depends on it. The reference URL
// comes from the production helper, so a template that stopped calling it fails
// here even though the template text would still name each module.
func TestVPNPageServesEveryModuleUnderItsAssetBytes(t *testing.T) {
	pages := []struct {
		name  string
		order []string
	}{
		// The rendered document's UP-FRONT chain. The section controllers are
		// declared for deferred loading on the elements that need them, and
		// TestVPNPageDefersSectionControllers asserts that half of the contract
		// against the same shipped template.
		{"vpn", []string{
			"/static/js/vpn/anchor_handoff.js",
			"/static/js/vpn/common.js",
			"/static/js/vpn/overview.js",
			"/static/js/vpn/health_problems.js",
			"/static/js/vpn/health_summary.js",
			"/static/js/vpn/page.js",
		}},
	}
	for _, page := range pages {
		t.Run(page.name, func(t *testing.T) {
			wantOrder := page.order
			assertPageLoadsModulesUnderTheirBytes(t, page.name, wantOrder)
		})
	}
}

// assertPageLoadsModulesUnderTheirBytes renders one document and checks the chain.
func assertPageLoadsModulesUnderTheirBytes(t *testing.T, page string, wantOrder []string) {
	t.Helper()
	emitted := map[string]string{}
	var gotOrder []string
	for _, src := range collectShellLinks(t, renderVPNPageFor(t, page)).scripts {
		path, _, hasQuery := strings.Cut(src, "?")
		if !slices.Contains(wantOrder, path) {
			continue
		}
		emitted[path] = src
		if !hasQuery {
			t.Errorf("%s is requested bare, so a browser that cached the predecessor copy keeps running it", path)
			continue
		}
		gotOrder = append(gotOrder, path)
	}

	if !slices.Equal(gotOrder, wantOrder) {
		t.Fatalf("the page loads %v; the modules form a synchronous chain and the page must load %v", gotOrder, wantOrder)
	}
	for _, path := range wantOrder {
		want, err := web.AssetURL(path)
		if err != nil {
			t.Fatalf("AssetURL(%s): %v", path, err)
		}
		if got := emitted[path]; got != want {
			t.Errorf("%s is served at %q, want %q", path, got, want)
		}
		if version, _ := assetVersionParam(emitted[path]); version == config.AppVersion {
			t.Errorf("%s is identified by the release version %q, which does not move with its bytes",
				path, config.AppVersion)
		}
	}
}

// TestEveryShellAssetLinkCarriesItsOwnBytes renders the four shells through their
// production handlers and requires every asset they load to be requested under the
// digest of its own bytes. The stylesheet set and order are pinned here so the
// links are shown to differ in the identity query and nothing else.
func TestEveryShellAssetLinkCarriesItsOwnBytes(t *testing.T) {
	wantStylesheets := []string{
		"/static/css/tokens.css", "/static/css/base.css", "/static/css/layout.css",
		"/static/css/components.css", "/static/css/tables.css", "/static/css/server.css",
		"/static/css/vpn.css", "/static/css/settings.css",
	}

	shells := []struct {
		name   string
		render func(t *testing.T) string
		// scripts are the script paths the shell must still load; a shell that
		// dropped one would pass the identity check by linking nothing.
		scripts []string
	}{
		{"base.html (layout, via /settings)", func(t *testing.T) string { return renderSettingsPage(t, models.RoleAdmin) },
			append([]string{"/static/js/api.js"}, settingsSurfaceControllers...)},
		{"login.html", renderLoginPage, []string{"/static/js/api.js"}},
		{"setup.html", renderSetupPage, nil},
		{"change_password.html", renderChangePasswordPage, nil},
	}

	for _, shell := range shells {
		t.Run(shell.name, func(t *testing.T) {
			body := shell.render(t)
			if strings.Contains(body, "{{") || strings.Contains(body, "&lt;no value&gt;") || strings.Contains(body, "<no value>") {
				t.Fatal("the rendered shell leaks a template action or an empty value")
			}
			links := collectShellLinks(t, body)

			var gotPaths []string
			for _, href := range links.stylesheets {
				path, _, _ := strings.Cut(href, "?")
				gotPaths = append(gotPaths, path)
			}
			if !slices.Equal(gotPaths, wantStylesheets) {
				t.Errorf("stylesheet links changed:\n got: %v\nwant: %v", gotPaths, wantStylesheets)
			}

			for _, path := range shell.scripts {
				found := false
				for _, src := range links.scripts {
					if base, _, _ := strings.Cut(src, "?"); base == path {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("%s no longer loads %s (scripts seen: %v)", shell.name, path, links.scripts)
				}
			}

			if findings := assetByteFindings(t, strings.Fields(shell.name)[0], body); len(findings) > 0 {
				t.Fatalf("every asset a shell loads must be requested under its own bytes:\n%s",
					strings.Join(findings, "\n"))
			}
		})
	}
}

// TestAssetByteCheckRejectsTheReleaseVersionAndReadsLaterParameters is the control
// for the render check above: it works on a real render, rewrites one reference,
// and requires the rule to report it. It also carries the case the check exists to
// get right — the version sitting behind another query parameter — in both
// directions, so a matcher for a leading "?v=" could not pass it.
func TestAssetByteCheckRejectsTheReleaseVersionAndReadsLaterParameters(t *testing.T) {
	const path = "/static/css/tokens.css"

	body := renderSettingsPage(t, models.RoleAdmin)
	links := collectShellLinks(t, body)
	emitted := ""
	for _, href := range links.stylesheets {
		if base, _, _ := strings.Cut(href, "?"); base == path {
			emitted = href
		}
	}
	if emitted == "" {
		t.Fatalf("the shell does not link %s, so this control has nothing to mutate", path)
	}

	// Positive control: the shipped render is accepted, so a rejection below is
	// attributable to the mutation rather than to the rule failing always.
	if findings := assetByteFindings(t, "settings.html", body); len(findings) != 0 {
		t.Fatalf("the shipped render is reported as broken, so the controls below would prove nothing: %v",
			findings)
	}

	digest := shippedAssetDigest(t, path)
	if digest == config.AppVersion {
		t.Fatalf("the digest of %s equals the release version, so this control cannot tell them apart", path)
	}

	mutations := []struct {
		name  string
		url   string
		wantF bool
	}{
		// The version behind another parameter still identifies the asset, so the
		// check has to find it: a matcher for a leading "?v=" would accept the next
		// line, which carries the release constant.
		{"digest after another parameter", path + "?theme=dark&v=" + digest, false},
		{"release version after another parameter", path + "?theme=dark&v=" + config.AppVersion, true},
		{"release version alone", path + "?v=" + config.AppVersion, true},
		{"no version at all", path, true},
	}
	for _, m := range mutations {
		t.Run(m.name, func(t *testing.T) {
			mutated := strings.Replace(body, `href="`+emitted+`"`, `href="`+m.url+`"`, 1)
			if mutated == body {
				t.Fatalf("could not rewrite the %s reference; the control would pass without exercising the rule", path)
			}
			findings := assetByteFindings(t, "settings.html", mutated)
			if m.wantF {
				if len(findings) == 0 {
					t.Fatalf("a shell requesting %s at %q was accepted; the check cannot fail on the defect "+
						"it exists to catch", path, m.url)
				}
				if !strings.Contains(strings.Join(findings, "\n"), path) {
					t.Fatalf("the finding does not name %s: %v", path, findings)
				}
				return
			}
			if len(findings) != 0 {
				t.Fatalf("%s at %q carries the right version behind another parameter, but was reported: %v",
					path, m.url, findings)
			}
		})
	}
}

// TestTemplateAssetURLFallsBackToTheUnversionedPath pins the one decision the
// template helper makes on its own. A path this build cannot read is returned as it
// was rather than failing the page render: one stale asset reference must not take
// the whole panel down, and an unversioned URL is exactly what the page emitted
// before asset_url existed. The delivery rule reports such a reference, so the
// degradation is caught in the templates rather than being invisible at runtime.
func TestTemplateAssetURLFallsBackToTheUnversionedPath(t *testing.T) {
	known, err := web.AssetURL("/static/css/tokens.css")
	if err != nil {
		t.Fatalf("AssetURL(tokens.css): %v", err)
	}
	if got := templateAssetURL("/static/css/tokens.css"); got != known {
		t.Fatalf("templateAssetURL(tokens.css) = %q, want the production URL %q", got, known)
	}

	for _, path := range []string{
		"/static/js/absent-delivery.js", // shipped path prefix, no such file
		"https://cdn.example/x.js",      // not a /static asset at all
		"",
	} {
		if got := templateAssetURL(path); got != path {
			t.Fatalf("templateAssetURL(%q) = %q, want the path unchanged so the render still "+
				"produces a page", path, got)
		}
	}
}

// TestRenderedAssetURLFollowsTheAssetBytes proves the query is an identity rather
// than a constant that happens to be right today. The shell is rendered twice with
// one converted asset's bytes changed between the renders; its URL must move, and
// an asset whose bytes did not change must keep its URL.
//
// The first half reads the production render and compares with the digest of the
// shipped bytes, so the assertion does not depend on the release version at all.
func TestRenderedAssetURLFollowsTheAssetBytes(t *testing.T) {
	const changed = "/static/js/api.js"
	const unchanged = "/static/css/tokens.css"

	body := renderLoginPage(t)
	links := collectShellLinks(t, body)
	if want := changed + "?v=" + shippedAssetDigest(t, changed); !slices.Contains(links.scripts, want) {
		t.Fatalf("the login shell requests %v, want %s at %q (the digest of the shipped bytes)",
			links.scripts, changed, want)
	}

	// The fixture renders the same template logic over a mutable copy of the bytes,
	// so one asset can change and every other reference stays shipped. The root is
	// derived from the shipped template, so it carries every asset the shell asks
	// for.
	root := deliveredStaticCopyFor(t, "base.html")
	before := renderBaseShellWithIdentityRoot(t, root)
	beforeURL := urlForAsset(t, before, changed)
	if beforeURL == "" {
		t.Fatalf("the shell does not request %s, so its cache identity is not exercised", changed)
	}
	if want := changed + "?v=" + shippedAssetDigest(t, changed); beforeURL != want {
		t.Fatalf("the shell requests %s at %q, want %q", changed, beforeURL, want)
	}

	unchangedURL := urlForAsset(t, before, unchanged)
	if unchangedURL == "" {
		t.Fatalf("the shell does not request %s, so the unchanged-URL control proves nothing", unchanged)
	}

	// Change exactly one asset's bytes, the way editing that file does.
	name := strings.TrimPrefix(changed, "/")
	root[name] = &fstest.MapFile{Data: append(append([]byte{}, root[name].Data...), []byte("\n// edited\n")...)}

	after := renderBaseShellWithIdentityRoot(t, root)
	afterURL := urlForAsset(t, after, changed)
	if afterURL == beforeURL {
		t.Fatalf("%s is requested at %q before and after its bytes changed, so the URL does not follow "+
			"the bytes and a browser keeps the predecessor copy", changed, beforeURL)
	}
	sum := sha256.Sum256(root[name].Data)
	if want := changed + "?v=" + hex.EncodeToString(sum[:]); afterURL != want {
		t.Fatalf("%s is requested at %q after its bytes changed, want %q", changed, afterURL, want)
	}
	if got := urlForAsset(t, after, unchanged); got != unchangedURL {
		t.Fatalf("%s moved from %q to %q when another asset changed; an unchanged asset must keep its "+
			"URL or every visit refetches the whole set", unchanged, unchangedURL, got)
	}
}
