package handlers

// Cache identity for the settings surface.
//
// /static is served with a one-day lifetime, so a controller whose URL does not
// change keeps running in a browser that already holds it. The resolver
// controller did exactly that: an earlier build discarded a conflicted draft and
// rewrote the alert container that now holds both fixed result regions, and a
// returning administrator reached it with no unusual input. No script or
// stylesheet a settings template loads may go without a cache identity.
//
// The release version is the identity of the whole build: it moves only on a
// release, so an asset edited between releases keeps the predecessor's
// ?v=<release> URL and a returning browser runs the old bytes against the new
// markup. A template therefore asks for the asset's URL with asset_url, whose
// query is derived from that asset's own bytes, and no settings template may
// identify an asset any other way.
//
// Three checks, because each catches what the others cannot:
//
//   - a source scan covers every settings template, including the ones no test
//     renders, names the controllers the surface must load so a rename or a
//     dropped tag cannot make an empty match look clean, and records which
//     identity form each reference declared;
//   - a render check proves the page emits the identity its template declared, so
//     the effective URL of every controller moves when that identity moves;
//   - two checks on the content-derived mechanism itself: the controller the new
//     markup expects is requested under the digest of the bytes this build ships
//     rather than under the release constant the predecessor also served, and two
//     different contents never share one identity.

import (
	"io/fs"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/devops-igor/amnezia-nexus/internal/config"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/web"
)

// settingsSurfaceControllers are the controllers the Settings page loads. The
// policy surface is the Routing page since #987, so its controllers are listed
// apart: the identity of each is pinned on the page that actually loads it, and a
// controller that moved without its tag is reported on the page that lost it. The
// hosting card's controllers are the Servers page's since the hosting block moved
// there, and that page's shell check pins them.
var settingsSurfaceControllers = []string{
	"/static/js/settings_nav.js",
	"/static/js/settings_cards.js",
	"/static/js/settings_save.js",
	"/static/js/notifications_settings.js",
	"/static/js/settings.js",
}

// routingSurfaceControllers are the controllers the Routing page loads: the shared
// save model first, then the four policy modules whose identities are derived from
// their own bytes.
var routingSurfaceControllers = []string{
	"/static/js/settings_cards.js",
	"/static/js/policy_panels.js",
	"/static/js/policy_routing.js",
	"/static/js/policy_client_diag_filter.js",
	"/static/js/policy_client_diag.js",
}

// isSettingsSurfaceTemplate reports whether a template belongs to the settings
// surface: the /settings and /routing shells, the policy sub-pages the routing page
// renders, the save controls, and the card partials under settings/. The rule is
// the name, so a template added later is scanned without an exemption list to
// maintain. routing.html is here because the policy cards and their four
// controllers belong to the surface this check exists for, whichever page renders
// them.
func isSettingsSurfaceTemplate(p string) bool {
	base := p
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	if !strings.HasSuffix(base, ".html") {
		return false
	}
	if base == "routing.html" {
		return true
	}
	return strings.HasPrefix(base, "settings") || strings.HasPrefix(p, "settings/")
}

// assetIdentity is how a settings template declares the cache identity of one
// asset. The release version is the identity of the whole build, so it moves only
// on a release; the asset's own bytes move whenever the delivered file changes.
type assetIdentity int

const (
	// identityUnversioned is the predecessor URL: no identity at all.
	identityUnversioned assetIdentity = iota
	// identityReleaseVersion is ?v={{ .app_version }}. No settings template may
	// declare it: it moves on a release, not when the asset's bytes change, so the
	// scan reports it as a defect rather than accepting it.
	identityReleaseVersion
	// identityAssetBytes is {{ asset_url "/static/…" }}.
	identityAssetBytes
)

func (id assetIdentity) String() string {
	switch id {
	case identityReleaseVersion:
		return "?v={{ .app_version }}"
	case identityAssetBytes:
		return `{{ asset_url "…" }}`
	default:
		return "no cache identity"
	}
}

// settingsAssetRef is one /static asset a settings template loads, with the
// identity mechanism the template declared for it.
type settingsAssetRef struct {
	// path is the asset path without a query, e.g. "/static/js/a.js".
	path string
	// identity is the form the template declared for this reference.
	identity assetIdentity
	// declared is the reference as the template spells it, for messages.
	declared string
}

var (
	// assetTagRef matches one script or stylesheet tag, in document order.
	assetTagRef     = regexp.MustCompile(`<script\b[^>]*>|<link\b[^>]*>`)
	scriptSrcAttr   = regexp.MustCompile(`\ssrc="([^"]*)"`)
	linkHrefAttr    = regexp.MustCompile(`\shref="([^"]*)"`)
	linkRelAttr     = regexp.MustCompile(`\srel="([^"]*)"`)
	stylesheetRelRe = regexp.MustCompile(`(^|\s)stylesheet(\s|$)`)
	// assetURLAction is the content-derived form a template may use. Its argument
	// is the asset path; the query is derived from that asset's bytes.
	assetURLAction = regexp.MustCompile(`\{\{\s*asset_url\s+"(/static/[^"]+)"\s*\}\}`)
)

// settingsSurfaceAssets returns every /static asset a settings template loads —
// the src of each script, the href of each stylesheet link — with the identity
// the template declared for it, in the order the template names them.
func settingsSurfaceAssets(src string) []settingsAssetRef {
	var refs []settingsAssetRef
	for _, tag := range assetTagRef.FindAllString(src, -1) {
		if strings.HasPrefix(tag, "<script") {
			if m := scriptSrcAttr.FindStringSubmatch(tag); m != nil {
				if ref, ok := classifyAssetRef(tag, m[1]); ok {
					refs = append(refs, ref)
				}
			}
			continue
		}
		rel := linkRelAttr.FindStringSubmatch(tag)
		href := linkHrefAttr.FindStringSubmatch(tag)
		if rel == nil || href == nil || !stylesheetRelRe.MatchString(strings.ToLower(rel[1])) {
			continue
		}
		if ref, ok := classifyAssetRef(tag, href[1]); ok {
			refs = append(refs, ref)
		}
	}
	return refs
}

// classifyAssetRef reports the local /static asset one tag's src or href names,
// and the identity the tag declared for it. The content-derived action is read
// from the whole tag, because its asset path is an argument rather than a plain
// attribute value.
func classifyAssetRef(tag, value string) (settingsAssetRef, bool) {
	if m := assetURLAction.FindStringSubmatch(tag); m != nil {
		return settingsAssetRef{path: m[1], identity: identityAssetBytes, declared: m[0]}, true
	}
	if !strings.HasPrefix(value, "/static/") {
		return settingsAssetRef{}, false
	}
	path, query, hasQuery := strings.Cut(value, "?")
	if hasQuery && versionQuery.MatchString("?"+query) {
		return settingsAssetRef{path: path, identity: identityReleaseVersion, declared: value}, true
	}
	return settingsAssetRef{path: path, identity: identityUnversioned, declared: value}, true
}

// settingsSurfaceScan is what a walk over the settings templates found.
type settingsSurfaceScan struct {
	// templates are the template paths that were read.
	templates []string
	// assets are the distinct /static assets those templates load, each with the
	// identity the first template to name it declared.
	assets []settingsAssetRef
	// unversioned are "template: reference" for every reference that declares no
	// cache identity at all.
	unversioned []string
	// releaseVersioned are "template: reference" for every reference identified by
	// the release version. That identity does not move when the asset's bytes do,
	// so it is a defect in a settings template.
	releaseVersioned []string
}

// scanSettingsSurface reads every settings template and records the assets it
// loads, so the assertions below stay separate from the walk.
func scanSettingsSurface(t *testing.T) settingsSurfaceScan {
	t.Helper()
	templates, err := web.GetTemplatesSubFS()
	if err != nil {
		t.Fatalf("GetTemplatesSubFS: %v", err)
	}
	var scan settingsSurfaceScan
	seen := map[string]bool{}
	walkErr := fs.WalkDir(templates, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !isSettingsSurfaceTemplate(p) {
			return err
		}
		body, readErr := fs.ReadFile(templates, p)
		if readErr != nil {
			return readErr
		}
		scan.templates = append(scan.templates, p)
		for _, ref := range settingsSurfaceAssets(string(body)) {
			if !seen[ref.path] {
				seen[ref.path] = true
				scan.assets = append(scan.assets, ref)
			}
			if ref.identity == identityUnversioned {
				scan.unversioned = append(scan.unversioned, p+": "+ref.declared)
			}
			if ref.identity == identityReleaseVersion {
				scan.releaseVersioned = append(scan.releaseVersioned, p+": "+ref.declared)
			}
		}
		return nil
	})
	if walkErr != nil {
		t.Fatalf("walk templates: %v", walkErr)
	}
	return scan
}

// TestSettingsAssetScannerFindsScriptsAndStylesheets keeps the scan above honest
// before it is trusted over the real templates: it must see a stylesheet link as
// well as a script, ignore a non-local or non-stylesheet reference, ignore an
// inline script that has no src at all, and report which identity each reference
// declared.
func TestSettingsAssetScannerFindsScriptsAndStylesheets(t *testing.T) {
	src := strings.Join([]string{
		`<link rel="icon" href="/static/favicon.ico">`,
		`<link rel="stylesheet" href="/static/css/settings.css?v={{ .app_version }}">`,
		`<link rel="stylesheet" href="https://cdn.example/x.css">`,
		`<script src="/static/js/a.js?v={{ .app_version }}"></script>`,
		`<script src="{{ asset_url "/static/js/b.js" }}"></script>`,
		`<script src="https://cdn.example/c.js"></script>`,
		`<script>inline()</script>`,
		`<script src="/static/js/d.js"></script>`,
	}, "\n")
	want := []settingsAssetRef{
		{path: "/static/css/settings.css", identity: identityReleaseVersion},
		{path: "/static/js/a.js", identity: identityReleaseVersion},
		{path: "/static/js/b.js", identity: identityAssetBytes},
		{path: "/static/js/d.js", identity: identityUnversioned},
	}
	got := settingsSurfaceAssets(src)
	if len(got) != len(want) {
		t.Fatalf("settingsSurfaceAssets found %d references %v, want %d", len(got), got, len(want))
	}
	for i := range want {
		if got[i].path != want[i].path || got[i].identity != want[i].identity {
			t.Errorf("reference %d = %s with %s, want %s with %s",
				i, got[i].path, got[i].identity, want[i].path, want[i].identity)
		}
	}
}

func TestSettingsTemplatesVersionEveryAsset(t *testing.T) {
	scan := scanSettingsSurface(t)

	// An empty or partial scan proves nothing, so pin the templates that must be
	// in it: both shells and the three policy sub-pages that hold the controllers.
	for _, required := range []string{
		"settings.html", "routing.html", "settings_policy.html",
		"settings_policy_client.html",
	} {
		if !slices.Contains(scan.templates, required) {
			t.Fatalf("the scan did not reach %s (scanned %v); an unversioned asset there would pass", required, scan.templates)
		}
	}
	scanned := map[string]settingsAssetRef{}
	for _, ref := range scan.assets {
		scanned[ref.path] = ref
	}
	for _, controller := range append(append([]string{}, settingsSurfaceControllers...), routingSurfaceControllers...) {
		if _, ok := scanned[controller]; !ok {
			t.Errorf("no settings or routing template loads %s; the controller list and the templates have diverged", controller)
		}
	}

	if len(scan.unversioned) > 0 {
		t.Fatalf("every script and stylesheet a settings template loads must carry the cache identity of "+
			"its own bytes: `{{ asset_url \"/static/…\" }}. Without one, a browser keeps the previous "+
			"build's copy for up to a day and runs it against this markup:\n%s",
			strings.Join(scan.unversioned, "\n"))
	}
	if len(scan.releaseVersioned) > 0 {
		t.Fatalf("a settings template identifies an asset by the release version, which does not move "+
			"when that asset's bytes change, so a returning browser keeps the predecessor copy; ask for "+
			"the asset with `{{ asset_url \"/static/…\" }} instead:\n%s",
			strings.Join(scan.releaseVersioned, "\n"))
	}
}

// expectedAssetURL is the URL the page must emit for a reference the template
// declared: the digest of the delivered bytes. A reference the template declares
// any other way fails the test instead of passing unexamined — no settings
// template may carry the release version or a bare path any more.
func expectedAssetURL(t *testing.T, ref settingsAssetRef) string {
	t.Helper()
	if ref.identity != identityAssetBytes {
		t.Fatalf("%s is declared as %s in the template (%q); a settings template must ask for the "+
			"asset's own bytes through {{ asset_url \"/static/…\" }}", ref.path, ref.identity, ref.declared)
	}
	return ref.path + "?v=" + shippedAssetDigest(t, ref.path)
}

// TestPagesLoadEveryControllerUnderItsAssetIdentity proves each page emits the
// identity its own template declared for every controller it loads, so a controller
// whose identity moves cannot stay behind a cached URL. The declared form is read
// from the shipped templates rather than from a list kept here: a second copy of
// "which controller uses which form" is the drift this check exists to prevent.
//
// The policy controllers moved to /routing (#987) with the surface they drive, so
// the check runs per page: the list each page must load is the one belonging to it,
// and a controller that left one page without arriving on the other fails there.
func TestPagesLoadEveryControllerUnderItsAssetIdentity(t *testing.T) {
	scan := scanSettingsSurface(t)
	declared := make(map[string]settingsAssetRef, len(scan.assets))
	for _, ref := range scan.assets {
		declared[ref.path] = ref
	}

	for _, page := range []struct {
		name        string
		body        string
		controllers []string
	}{
		{"/settings", renderSettingsPage(t, models.RoleAdmin), settingsSurfaceControllers},
		{"/routing", renderRoutingPage(t, models.RoleAdmin), routingSurfaceControllers},
	} {
		t.Run(page.name, func(t *testing.T) {
			links := collectShellLinks(t, page.body)

			effective := make(map[string]string, len(links.scripts))
			for _, src := range links.scripts {
				path, _, hasQuery := strings.Cut(src, "?")
				if hasQuery {
					effective[path] = src
				}
			}

			for _, controller := range page.controllers {
				ref, ok := declared[controller]
				if !ok {
					t.Errorf("no settings or routing template declares %s, so nothing pins its cache identity", controller)
					continue
				}
				want := expectedAssetURL(t, ref)
				got, ok := effective[controller]
				if !ok {
					t.Errorf("%s is served unversioned; a browser that cached the previous build's copy "+
						"runs it against this markup", controller)
					continue
				}
				if got != want {
					t.Errorf("%s carries %q, want %q (declared in the template as %s)",
						controller, got, want, ref.declared)
				}
				if strings.Contains(page.body, `src="`+controller+`"`) {
					t.Errorf("the page still emits the unversioned %s URL, which is the URL the previous "+
						"release served and a warm cache still holds", controller)
				}
			}
		})
	}
}

// TestSettingsControllerURLCarriesTheAssetBytes is the delivery regression for the
// controller this change rewrote. The release constant did not move in this
// change, so ?v=<release> is exactly the URL the predecessor served, and a
// returning browser may still hold the predecessor's eight-cell renderer under
// it. The page must therefore request the controller under the digest of the
// bytes this build ships.
func TestSettingsControllerURLCarriesTheAssetBytes(t *testing.T) {
	const controller = "/static/js/policy_client_diag.js"
	// The diagnosis controller moved to the Routing page with its card; the identity
	// requirement is about the bytes a browser caches, so it follows the page that
	// now requests it.
	body := renderRoutingPage(t, models.RoleAdmin)

	emitted := ""
	for _, src := range collectShellLinks(t, body).scripts {
		if path, _, _ := strings.Cut(src, "?"); path == controller {
			emitted = src
		}
	}

	digest := shippedAssetDigest(t, controller)
	want := controller + "?v=" + digest
	if emitted != want {
		t.Fatalf("the page requests %s at %q, want %q; a browser that cached this controller under "+
			"another URL — the release-version URL the predecessor also served, or the bare path — "+
			"keeps running the previous bytes against the new markup", controller, emitted, want)
	}
	if digest == config.AppVersion {
		t.Fatalf("the asset identity %q equals the release version, so it would follow the build "+
			"rather than the bytes", digest)
	}
}

// TestSettingsSavedJobsModuleIsRequestedUnderItsBytes is the delivery regression for
// the saved-setup module this change rewrote. The release constant did not move, so
// ?v=<release> is exactly the URL the predecessor served, and a returning browser may
// still hold the module that never re-read a paused job under it while the page it
// runs against is the new one.
//
// Two directions, because the identity and the registration are different facts:
//   - the rendered page requests the module at the digest of the bytes this build
//     ships, not at the release version;
//   - the registration is bookkeeping, not the source of the identity: withdrawing
//     it from web.DeliveredAssets leaves the page requesting the module under the
//     same digest and leaves the page accepted by the cache-identity rule. An asset
//     whose URL depended on a list could be served stale by editing that list, and
//     the registration is required only so the enumeration still reaches the asset.
func TestSettingsSavedJobsModuleIsRequestedUnderItsBytes(t *testing.T) {
	const module = "/static/js/gigahost_setup_intents.js"

	// The saved-setup list is on the Servers page with the hosting card it fills.
	h, _, _ := setupTestHandlers(t)
	body := renderServersPage(t, h)

	emitted := ""
	for _, src := range collectShellLinks(t, body).scripts {
		if path, _, _ := strings.Cut(src, "?"); path == module {
			emitted = src
		}
	}
	want := module + "?v=" + shippedAssetDigest(t, module)
	if emitted != want {
		t.Fatalf("the settings page requests %s at %q, want %q; a browser that cached the "+
			"previous module under another URL — the release-version URL the predecessor also "+
			"served, or the bare path — keeps running the module that never re-read a paused job",
			module, emitted, want)
	}
	if !slices.Contains(web.DeliveredAssets, module) {
		t.Fatalf("%s is requested under its own bytes but is absent from web.DeliveredAssets; "+
			"the shell enumeration consumes that list, so no check would notice the page losing "+
			"its identity again", module)
	}

	// Positive control: the shipped render satisfies the cache-identity rule, so the
	// comparison below is attributable to the withdrawal.
	if findings := shellAssetFindings(t, "settings.html", body); len(findings) != 0 {
		t.Fatalf("the shipped settings page is reported as broken, so the withdrawal control "+
			"below would prove nothing: %v", findings)
	}

	saved := web.DeliveredAssets
	withdrawn := make([]string, 0, len(saved))
	for _, path := range saved {
		if path != module {
			withdrawn = append(withdrawn, path)
		}
	}
	if len(withdrawn) == len(saved) {
		t.Fatalf("%s was not in web.DeliveredAssets, so removing it changed nothing", module)
	}
	web.DeliveredAssets = withdrawn
	t.Cleanup(func() { web.DeliveredAssets = saved })

	// The identity is derived from the asset's bytes, so withdrawing the
	// registration cannot withdraw it: the page still emits the same URL and the
	// rule still accepts it. A URL that a registration controlled could be made
	// stale by editing a list, which is the defect this delivery removes.
	stillEmitted := ""
	for _, src := range collectShellLinks(t, body).scripts {
		if path, _, _ := strings.Cut(src, "?"); path == module {
			stillEmitted = src
		}
	}
	if stillEmitted != want {
		t.Fatalf("with %s withdrawn from web.DeliveredAssets the page requests it at %q, want %q; "+
			"the URL must follow the bytes rather than a registration", module, stillEmitted, want)
	}
	if findings := shellAssetFindings(t, "settings.html", body); len(findings) != 0 {
		t.Fatalf("with %s withdrawn from web.DeliveredAssets the shipped page is still reported "+
			"as broken, so the withdrawal was never an input to the rule: %v", module, findings)
	}
}

// TestSettingsAssetVersionMovesWithTheAssetBytes states the property the cache
// identity rests on: one identity never covers two different contents, so no
// cached copy can be served as the other. A test that only compared the URL with
// the release constant would pass for both contents and prove nothing here.
func TestSettingsAssetVersionMovesWithTheAssetBytes(t *testing.T) {
	const name = "js/policy_client_diag.js"
	predecessor := fstest.MapFS{name: &fstest.MapFile{Data: []byte("renderEightCells();\n")}}
	current := fstest.MapFS{name: &fstest.MapFile{Data: []byte("renderFourCells();\n")}}

	before, err := web.AssetVersion(predecessor, name)
	if err != nil {
		t.Fatalf("AssetVersion(predecessor): %v", err)
	}
	after, err := web.AssetVersion(current, name)
	if err != nil {
		t.Fatalf("AssetVersion(current): %v", err)
	}
	if before == after {
		t.Fatalf("two different contents produced one identity %q, so a cached copy of either is "+
			"served as the other", before)
	}
	again, err := web.AssetVersion(current, name)
	if err != nil {
		t.Fatalf("AssetVersion(current) a second time: %v", err)
	}
	if again != after {
		t.Fatalf("the same bytes produced %q and then %q, so an unchanged asset would lose its "+
			"cached copy on every build", after, again)
	}
	if _, err := web.AssetVersion(current, "js/absent.js"); err == nil {
		t.Fatal("an asset this build does not ship produced an identity instead of an error")
	}
}
