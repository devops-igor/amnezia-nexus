package handlers

// The layout stylesheet and the modal script are part of every shell, so a
// returning browser must not keep a predecessor copy under the release-version
// query. Both are requested under the digest of their own bytes.
//
// The control is a second stylesheet: it is requested under its own digest too,
// and that digest differs from the first one. A page that emitted one constant for
// every asset, or a check that accepted any version query, would fail here.
//
// The whole-page contract — every shell, every asset — is the enumeration in
// shell_asset_delivery_test.go; this check states it for the assets the layout
// owns.

import (
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/config"
)

func TestVPNShellRequestsLayoutAndModalScriptUnderTheirBytes(t *testing.T) {
	body := renderVPNPageFor(t, "vpn")
	links := collectShellLinks(t, body)

	delivered := map[string][]string{
		"stylesheet": links.stylesheets,
		"script":     links.scripts,
	}
	digests := map[string]string{}
	for _, want := range []struct {
		kind string
		path string
	}{
		{"stylesheet", "/static/css/layout.css"},
		{"script", "/static/js/ui.js"},
		{"stylesheet", "/static/css/tokens.css"},
	} {
		wantURL := want.path + "?v=" + shippedAssetDigest(t, want.path)
		found := false
		for _, ref := range delivered[want.kind] {
			if ref == wantURL {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("%s %s is not requested under its own bytes; want %s in %v",
				want.kind, want.path, wantURL, delivered[want.kind])
		}
		// The predecessor URL must not also be emitted: a browser that cached the old
		// bytes under it would keep them.
		stale := want.path + "?v=" + config.AppVersion
		for _, ref := range delivered[want.kind] {
			if ref == stale {
				t.Errorf("%s %s is still requested under the release version %s", want.kind, want.path, config.AppVersion)
			}
		}
		if strings.Contains(body, want.path+"\"") {
			t.Errorf("%s %s is also requested bare, which has no cache identity at all", want.kind, want.path)
		}
		digests[want.path] = shippedAssetDigest(t, want.path)
	}

	// Control: every asset carries its own identity, so the version cannot be one
	// constant the page shares between files.
	if digests["/static/css/layout.css"] == digests["/static/css/tokens.css"] {
		t.Fatalf("layout.css and tokens.css carry the same identity %q, so the version is not "+
			"derived from each file's bytes", digests["/static/css/layout.css"])
	}
	for _, ref := range append(append([]string{}, links.stylesheets...), links.scripts...) {
		if version, ok := assetVersionParam(ref); ok && version == config.AppVersion {
			t.Errorf("%s is identified by the release version, which does not move with its bytes", ref)
		}
	}
}
