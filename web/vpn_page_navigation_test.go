package web

// Fragment landings and dialog focus restoration on the three VPN documents.
//
// These are the navigation guarantees the split had to keep, each asserted through
// the real landing function of the document that owns the target:
//
//	diagnostics  its own disclosure id opens the disclosure and lands on its title;
//	             a conditional target that is not rendered (the stale banner) lands
//	             on the heading that owns it instead of leaving focus on the body
//	overview     a fragment naming anything inside the endpoint dialog lands on the
//	             control that opens it, with the configuration revealed, and never
//	             opens the dialog
//	backends     the Inspect request belongs to the arrival that carried it: a failed
//	             first read does not let a later ordinary visit replay it, and the
//	             retry in the same arrival still focuses the row; a dismiss after a
//	             refresh that replaced the opener restores focus to the owner's
//	             permanent control

import (
	"regexp"
	"strings"
	"testing"
)

// TestVPNPageDiagnosticsAnchorsLandVisibly covers the disclosure's own id and the
// conditional stale banner.
func TestVPNPageDiagnosticsAnchorsLandVisibly(t *testing.T) {
	fixture := NewVPNTestFixtureForPage(t, "vpn_diagnostics")
	fixture.RequireJSDOM()

	testScript := fixture.BuildJSDOMHarness(JSDOMHarnessOptions{
		ExtraJS: `
(() => {
    const assert = require('assert');
    const panel = w.document.getElementById('vpn-diagnostics');
    const entry = w.document.getElementById('vpn-advanced-entry');
    const title = w.document.getElementById('vpn-diagnostics-title');

    // 1. The disclosure's own id opens it; focus lands on its title, which is
    //    inside the panel and therefore invisible while the panel is closed.
    assert.strictEqual(panel.hidden, true, 'the disclosure starts closed');
    w.history.replaceState(null, '', '/vpn/diagnostics#vpn-diagnostics');
    const landed = w.vpnApplyDiagnosticsAnchor();
    assert.strictEqual(landed, 'vpn-diagnostics', 'the id resolved');
    assert.strictEqual(panel.hidden, false, 'landing on the disclosure opens it');
    assert.strictEqual(entry.getAttribute('aria-expanded'), 'true', 'the entry reports the panel open');
    assert.strictEqual(w.document.activeElement, title, 'focus lands on the panel title');

    // 2. A conditional target that is not rendered lands on the heading that owns it,
    //    not on the document body.
    assert.strictEqual(w.document.getElementById('vpnSessionsStaleBanner'), null,
        'the stale banner is absent when no read has failed');
    w.history.replaceState(null, '', '/vpn/diagnostics#vpnSessionsStaleBanner');
    w.document.activeElement.blur();
    const fallbackLanded = w.vpnApplyDiagnosticsAnchor();
    assert.strictEqual(fallbackLanded, 'vpnSessionsStaleBanner', 'the id was still recognised');
    const heading = w.document.getElementById('vpn-troubleshooting-title');
    assert.strictEqual(w.document.activeElement, heading,
        'focus falls back to the heading that owns the conditional target');

    console.log('PASS_DIAGNOSTICS_ANCHORS');
})();
`,
	})

	out := fixture.RunJSDOM(testScript)
	if !strings.Contains(out, "PASS_DIAGNOSTICS_ANCHORS") {
		t.Fatalf("expected PASS_DIAGNOSTICS_ANCHORS, got:\n%s", out)
	}
}

// TestVPNPageOverviewModalAnchorLandsOnItsOpener proves a fragment never opens the
// endpoint dialog and never focuses inside it.
func TestVPNPageOverviewModalAnchorLandsOnItsOpener(t *testing.T) {
	fixture := NewVPNTestFixtureForPage(t, "vpn")
	fixture.RequireJSDOM()

	testScript := fixture.BuildJSDOMHarness(JSDOMHarnessOptions{
		ExtraJS: `
(() => {
    const assert = require('assert');
    const config = w.document.getElementById('vpn-configuration');
    const opener = w.document.getElementById('vpn-edit-endpoint-btn');
    const modal = w.document.getElementById('editEndpointModal');

    assert.ok(config, '#vpn-configuration must exist');
    if (config) config.open = false;

    for (const id of ['vpnPublicEndpointInput', 'editEndpointForm', 'editEndpointModal']) {
        config.open = false;
        w.history.replaceState(null, '', '/vpn#' + id);
        const landed = w.vpnLandOverviewAnchor();
        assert.strictEqual(landed, 'vpn-edit-endpoint-btn', id + ' canonicalises to the control that opens the dialog');
        assert.strictEqual(config.open, true, id + ' reveals the configuration that holds the opener');
        assert.strictEqual(w.document.activeElement, opener, id + ' focuses the opener');
        assert.ok(!(modal.classList && modal.classList.contains('active')), id + ' must not open the dialog');
    }

    console.log('PASS_OVERVIEW_MODAL_ANCHOR');
})();
`,
	})

	out := fixture.RunJSDOM(testScript)
	if !strings.Contains(out, "PASS_OVERVIEW_MODAL_ANCHOR") {
		t.Fatalf("expected PASS_OVERVIEW_MODAL_ANCHOR, got:\n%s", out)
	}
}

// TestVPNPageBackendsInspectArrivalIsScopedToOneNavigation proves the Inspect request
// belongs to the arrival that carried it: the failed first read takes it off tab
// storage and keeps it for the same arrival's retry, that retry reveals and focuses
// the LIVE row cell, and a fresh document - which is what an ordinary later visit is -
// finds nothing left to replay.
func TestVPNPageBackendsInspectArrivalIsScopedToOneNavigation(t *testing.T) {
	fixture := NewVPNTestFixtureForPage(t, "vpn_backends")
	fixture.RequireJSDOM()

	testScript := fixture.BuildJSDOMHarness(JSDOMHarnessOptions{
		// The real table engine: a reveal focuses the row's name cell, which only
		// the engine marks as focusable.
		IncludeNexusTable: true,
		ExtraJS: `
(async () => {
    const assert = require('assert');
    const tbody = w.document.getElementById('vpn-backends-tbody');
    const announcement = w.document.getElementById('vpn-backends-announcement');

    // The delivered row shape: the row's tunnel id is the backend's own id.
    const backends = [
        { id: 't-1', server_id: 1, endpoint: '198.51.100.1:51820', enabled: true, status: 'active' },
        { id: 't-2', server_id: 2, endpoint: '198.51.100.2:51820', enabled: true, status: 'active' }
    ];
    const rowCount = () => Array.from(tbody.children).filter(tr => !tr.classList.contains('table-empty-state')).length;

    // 1. The arrival that carries an Inspect request, whose first read fails.
    const nonce = w.vpnStoreBackendHandoff('t-2');
    w.history.replaceState(null, '', '/vpn/backends#vpn-inspect-' + nonce);
    let mode = 'reject';
    w.API = {
        get: async () => { if (mode === 'reject') throw new Error('first read refused'); return { backends: backends }; },
        post: async () => ({})
    };
    await w.vpnLoadBackends();
    assert.ok(tbody.querySelector('tr.table-empty-state'), 'the refused first read is stated');
    assert.strictEqual(announcement.textContent, '', 'a failed arrival announces nothing about a missing entity');
    assert.strictEqual(w.sessionStorage.getItem('vpn.backend-inspect.tunnel'), null,
        'the arrival took the durable request off tab storage');
    assert.strictEqual(w.location.hash, '#backends',
        'the Inspect arrival identity was retired when the request was claimed');

    // 2. The retry in the same arrival still lands: the refusal kept the request for
    //    this arrival only, and the reveal-and-focus itself names the live row cell.
    mode = 'ok';
    await w.vpnLoadBackends();
    assert.strictEqual(rowCount(), 2, 'the inventory rendered on the retry');
    const revealed = Array.from(tbody.children).find(tr => tr.getAttribute('data-tunnel-id') === 't-2');
    assert(revealed, 'the named tunnel row is rendered');
    const liveCell = revealed.querySelector('[data-backend-name]');
    assert(liveCell && liveCell.isConnected && liveCell.getAttribute('tabindex') !== null,
        'the named row cell is painted and focusable');
    assert.notStrictEqual(revealed.style.display, 'none', 'the named row is not hidden by the table');
    assert.strictEqual(w.document.activeElement, liveCell,
        'the same-arrival retry focuses the LIVE name cell of the named tunnel');
    assert.strictEqual(announcement.textContent, '', 'a revealed row announces nothing');

    // 3. An ordinary later visit is a fresh document: nothing page-local survives, and
    //    storage holds nothing to replay. The read has no one-time landing of its own
    //    to reset - filling the table is all it does, so there is nothing here that
    //    could reposition an ordinary visit.
    w.history.replaceState(null, '', '/vpn/backends');
    w.document.activeElement.blur();
    await w.vpnLoadBackends();
    assert.strictEqual(rowCount(), 2, 'the inventory is still rendered');
    assert.strictEqual(w.document.activeElement, w.document.body,
        'an ordinary visit must not focus the previous Inspect entity');
    assert.strictEqual(announcement.textContent, '', 'an ordinary visit must not announce a missing entity');

    console.log('PASS_INSPECT_SCOPED');
})().catch(e => { console.error(e); process.exit(1); });
`,
	})

	out := fixture.RunJSDOM(testScript)
	if !strings.Contains(out, "PASS_INSPECT_SCOPED") {
		t.Fatalf("expected PASS_INSPECT_SCOPED, got:\n%s", out)
	}
}

// TestVPNPageBackendsDismissRestoresFocusAfterRefresh proves a dismiss after a
// refresh that replaced the opener still returns focus to a real control.
func TestVPNPageBackendsDismissRestoresFocusAfterRefresh(t *testing.T) {
	fixture := NewVPNTestFixtureForPage(t, "vpn_backends")
	fixture.RequireJSDOM()

	testScript := fixture.BuildJSDOMHarness(JSDOMHarnessOptions{
		ExtraJS: `
(async () => {
    const assert = require('assert');
    const tbody = w.document.getElementById('vpn-backends-tbody');
    const addBtn = w.document.getElementById('vpn-add-backend-btn');
    w.NexusTable = function () { this.refresh = () => {}; };

    // The real modal manager: the behaviour under test is what it does with a saved
    // opener that the refresh has replaced.
    for (const cp of ['static/js/ui.js', 'web/static/js/ui.js']) {
        if (fs.existsSync(cp)) {
            const tag = w.document.createElement('script');
            tag.textContent = fs.readFileSync(cp, 'utf8');
            w.document.body.appendChild(tag);
            break;
        }
    }
    assert.strictEqual(typeof w.openModal, 'function', 'the real modal manager is loaded');

    let backends = [];
    w.API = { get: async () => ({ backends: backends }), post: async () => ({}) };
    await w.vpnLoadBackends();

    // The empty-state CTA opens the dialog; the refresh that follows replaces it.
    const cta = tbody.querySelector('button[data-action="vpn-open-add-backend"]');
    assert.ok(cta, 'the empty state offers the Add control');
    cta.focus();
    w.openModal('addBackendModal');

    backends = [{ tunnel_id: 't-1', server_id: 1, endpoint: '198.51.100.1:51820', enabled: true, status: 'active' }];
    await w.vpnLoadBackends();
    assert.strictEqual(w.document.contains(cta), false, 'the refresh replaced the control that opened the dialog');

    w.closeModal('addBackendModal');
    assert.strictEqual(w.document.activeElement, addBtn,
        'dismissing after a refresh returns focus to the permanent Add control');

    console.log('PASS_DISMISS_FOCUS');
})().catch(e => { console.error(e); process.exit(1); });
`,
	})

	out := fixture.RunJSDOM(testScript)
	if !strings.Contains(out, "PASS_DISMISS_FOCUS") {
		t.Fatalf("expected PASS_DISMISS_FOCUS, got:\n%s", out)
	}
}

// TestVPNPageOverviewColdSessionsFragmentFocusesANamedHeading covers the design
// re-check's cold case: the Sessions signal value is not focusable, so a fragment
// naming it must land on the heading of the section that owns it - which therefore
// has to be focusable - and focus must not stay on the document body.
//
// On the merged page that heading is the Overview H2, not the page H1: the reader
// asked for a block inside Overview, so the named destination is the section it
// belongs to, exactly as a jump rail link lands.
func TestVPNPageOverviewColdSessionsFragmentFocusesANamedHeading(t *testing.T) {
	fixture := NewVPNTestFixtureForPage(t, "vpn")
	fixture.RequireJSDOM()

	testScript := fixture.BuildJSDOMHarness(JSDOMHarnessOptions{
		ExtraJS: `
(() => {
    const assert = require('assert');
    const value = w.document.getElementById('vpn-sessions');
    const heading = w.document.getElementById('overview');
    assert.ok(value, '#vpn-sessions must exist');
    assert.ok(heading, 'the Overview section has a heading');

    // The value itself cannot take focus, so the owning section's heading is the
    // landing.
    assert.strictEqual(value.getAttribute('tabindex'), null, 'the signal value is not made focusable');
    assert.strictEqual(heading.getAttribute('tabindex'), '-1', 'the Overview heading is focusable for the landing');
    assert.strictEqual(w.document.activeElement, w.document.body, 'focus starts on the document body');

    w.history.replaceState(null, '', '/vpn#vpn-sessions');
    const landed = w.vpnLandOverviewAnchor();
    assert.strictEqual(landed, 'vpn-sessions', 'the fragment resolved');
    assert.strictEqual(w.document.activeElement, heading,
        'a cold landing on the Sessions signal focuses the Overview heading, not the body');

    console.log('PASS_OVERVIEW_COLD_SESSIONS');
})();
`,
	})

	out := fixture.RunJSDOM(testScript)
	if !strings.Contains(out, "PASS_OVERVIEW_COLD_SESSIONS") {
		t.Fatalf("expected PASS_OVERVIEW_COLD_SESSIONS, got:\n%s", out)
	}
}

// TestVPNSessionsCardHeadingCarriesTheLandingMargin covers the measured phone defect:
// a landing on #vpn-forwarder-card focuses the Health heading, so that heading needs
// the shell-chrome scroll margin the other landing targets carry. The delivered bundle
// is asserted, not the module, because the bundle is what the page links.
//
// The margin's base is `--vpn-landing-offset` alone now: the jump rail scrolls with the
// page, so the clearance is the shell's top bar plus the stylesheet's own spacing rather
// than a rectangle measured from a stuck rail. The fallback stays, because a target
// whose landing offset did not resolve must still clear the shell bar instead of
// landing at the very top of the viewport.
func TestVPNSessionsCardHeadingCarriesTheLandingMargin(t *testing.T) {
	bundle, err := StaticFS.ReadFile("static/css/style.css")
	if err != nil {
		t.Fatalf("read the delivered bundle: %v", err)
	}
	css := string(bundle)
	// The landing margin is read from the browser's fixed offset token: the assertion is
	// about which selectors carry the margin and what the margin resolves to, not about
	// the prose above the rule, so a banner marker would make a comment edit look like a
	// lost rule. The landing rule is the one that declares the margin at all.
	value, ok := cssRuleDeclares(css, ".vpn-page-title", "scroll-margin-top")
	if !ok {
		t.Fatalf("no rule declares a scroll margin on .vpn-page-title, so a landing on it sits behind the shell bar")
	}
	for _, want := range []string{".vpn-health-title", "#vpn-troubleshooting-title", "#vpn-traffic-performance-title"} {
		if _, declared := cssRuleDeclares(css, want, "scroll-margin-top"); !declared {
			t.Errorf("the landing margin rule does not cover %s, so a landing on it sits behind the shell bar", want)
		}
	}
	if !strings.Contains(value, "--vpn-landing-offset") {
		t.Errorf("the landing margin does not read the published offset: %q", value)
	}
	if !strings.Contains(value, "--shell-chrome-height") {
		t.Errorf("the landing margin lost its fallback, so an unresolved offset lands at the very top: %q", value)
	}
}

// cssRulePattern matches one style rule: its selector list, then its declarations.
// cssRuleBodies feeds it text whose at-rule preludes have been blanked.
var cssRulePattern = regexp.MustCompile(`(?s)([^{}]+)\{([^{}]*)\}`)

// atRulePreludePattern matches the `@media (...)`, `@supports (...)`, `@layer x` style
// prelude that opens an at-rule block, and the opening brace with it, so a brace walk
// over the result sees only real selectors.
var atRulePreludePattern = regexp.MustCompile(`@[a-zA-Z-][^{};]*(\s*;|{)`)

// cssRuleBodies returns the declaration bodies of every rule whose selector list
// contains selector, as an exact selector (not a substring), in source order.
//
// Comments and at-rule preludes are removed first. A rule inside `@media (...) { ... }`
// otherwise has the prelude sitting between the previous closing brace and its own
// selector, so a brace-walking reader reports `@media (max-width: 1023px)` as the
// selector and finds nothing; and a comment above a rule becomes part of that rule's
// selector head, so the same reader misses it too. Both are the failure that matters
// here: the caller's negative assertion would pass for a rule it never saw.
func cssRuleBodies(css, selector string) []string {
	css = cssCommentPattern.ReplaceAllString(css, "")
	css = atRulePreludePattern.ReplaceAllString(css, "{")
	var bodies []string
	for _, match := range cssRulePattern.FindAllStringSubmatch(css, -1) {
		for _, candidate := range strings.Split(match[1], ",") {
			if strings.TrimSpace(candidate) == selector {
				bodies = append(bodies, match[2])
				break
			}
		}
	}
	return bodies
}

// cssRuleDeclares reports whether a rule for selector declares property, and with what
// value. The last declaration wins, as it does in the cascade for equally specific
// selectors.
func cssRuleDeclares(css, selector, property string) (string, bool) {
	value, found := "", false
	for _, body := range cssRuleBodies(css, selector) {
		for _, decl := range strings.Split(body, ";") {
			name, rest, ok := strings.Cut(decl, ":")
			if !ok || strings.TrimSpace(name) != property {
				continue
			}
			value, found = strings.TrimSpace(rest), true
		}
	}
	return value, found
}

// TestVPNLandingOffsetClearsTheShellChromeAndNotTheRail pins the geometry this delivery
// changed: the clearance a landing reserves is the shell's own chrome, declared in the
// stylesheet, and NOT the jump rail. It is asserted from values rather than from a
// measured box, because a fragment link has to land correctly with the page script off.
func TestVPNLandingOffsetClearsTheShellChromeAndNotTheRail(t *testing.T) {
	vpnCSS, err := StaticFS.ReadFile("static/css/vpn.css")
	if err != nil {
		t.Fatalf("read vpn.css: %v", err)
	}
	css := string(vpnCSS)

	// The base value must not depend on the shell bar: at >=1024 the sidebar is a column
	// beside the content, so nothing of the shell covers the top of a landing. The base
	// declaration and both overrides live in tokens.css, with the value they modify.
	tokensCSS, err := StaticFS.ReadFile("static/css/tokens.css")
	if err != nil {
		t.Fatalf("read tokens.css: %v", err)
	}
	tokens := string(tokensCSS)
	baseScope := tokens
	// The base declaration is the one outside any at-rule, so an override declared inside
	// a media block can never be read as the default.
	if cut := strings.Index(tokens, "@media"); cut >= 0 {
		baseScope = tokens[:cut]
	}
	baseValue, ok := cssRuleDeclares(baseScope, ":root", "--vpn-landing-offset")
	if !ok {
		t.Fatalf("--vpn-landing-offset has no base declaration in tokens.css")
	}
	if strings.Contains(baseValue, "--topbar-height") {
		t.Errorf("the desktop landing offset is %q, but no shell bar covers the top there", baseValue)
	}
	if !strings.Contains(baseValue, "--space-md") {
		t.Errorf("the desktop landing offset is %q, want the stylesheet's landing spacing", baseValue)
	}

	// Below 1024 the shell shows its sticky top bar, so the clearance is that bar plus
	// the same spacing. The override is declared next to the rule that consumes it, in
	// vpn.css, so it is read from there; the base above must not stand in for it.
	narrowStart := strings.Index(css, "@media (max-width: 1023px)")
	if narrowStart < 0 {
		t.Fatalf("vpn.css has no max-width: 1023px block carrying the landing override")
	}
	narrowValue, ok := cssRuleDeclares(css[narrowStart:], ":root", "--vpn-landing-offset")
	if !ok {
		t.Fatalf("the narrow-width landing offset is not declared in vpn.css")
	}
	if !strings.Contains(narrowValue, "--topbar-height") || !strings.Contains(narrowValue, "--space-md") {
		t.Errorf("the narrow landing offset is %q, want the shell's top bar plus the landing spacing", narrowValue)
	}

	// The rail sits in the page, so nothing positions it - on either sheet, because
	// Settings and /vpn share the band. A `position` here is what made a measured
	// rectangle necessary in the first place.
	settingsCSS, err := StaticFS.ReadFile("static/css/settings.css")
	if err != nil {
		t.Fatalf("read settings.css: %v", err)
	}
	for _, sheet := range []struct{ name, css string }{
		{"vpn.css", css},
		{"settings.css", string(settingsCSS)},
	} {
		for _, selector := range []string{"#vpnSubnav", ".settings-subnav"} {
			if len(cssRuleBodies(sheet.css, selector)) == 0 {
				continue
			}
			for _, property := range []string{"position", "top", "z-index"} {
				if value, declared := cssRuleDeclares(sheet.css, selector, property); declared {
					t.Errorf("%s: %s declares %s: %s, so the rail is positioned outside the page flow",
						sheet.name, selector, property, value)
				}
			}
		}
	}

	// The divider survives, and only from the width where the sidebar is in flow.
	divider, ok := cssRuleDeclares(string(settingsCSS), ".settings-subnav", "border-bottom")
	if !ok {
		t.Fatalf("the rail lost its desktop divider")
	}
	if !strings.Contains(divider, "1px solid") {
		t.Errorf("the rail divider is %q, want a 1 px border", divider)
	}
	dividerAt := strings.Index(string(settingsCSS), divider)
	wideStart := strings.Index(string(settingsCSS), "@media (min-width: 1024px)")
	if wideStart < 0 || dividerAt < wideStart {
		t.Errorf("the divider is not inside the min-width: 1024px block, so the narrow rail would paint it too")
	}
}

// TestVPNRailLinksCarryTheLandingClearance pins the second consumer of the landing
// clearance: the rail links themselves.
//
// Taking the rail out of the viewport means the browser, not the page, scrolls it -
// and a focused element is scrolled to the viewport top, where the shell's sticky
// bar is. A keyboard return from a landing (Enter on a rail link, Shift+Tab back to
// the one before it) therefore put the returning link's focus ring behind that bar.
// The link carries the SAME clearance as the section it names so the engine's own
// scroll lands clear of it, which is why this asserts the value is derived from the
// published token rather than restating a number here: two literals in two places is
// the drift this check exists to prevent. The measured browser proof that the
// clearance actually clears the bar is the Playwright case; a stylesheet rule cannot
// demonstrate a scroll.
func TestVPNRailLinksCarryTheLandingClearance(t *testing.T) {
	settingsCSS, err := StaticFS.ReadFile("static/css/settings.css")
	if err != nil {
		t.Fatalf("read settings.css: %v", err)
	}
	linkMargin, ok := cssRuleDeclares(string(settingsCSS), ".settings-subnav-link", "scroll-margin-top")
	if !ok {
		t.Fatalf("the rail link declares no scroll-margin-top, so the browser scrolls a " +
			"keyboard-focused link to the viewport top and its focus ring lands behind the shell bar")
	}

	// The landing targets' own margin, from the sheet that declares it.
	vpnCSS, err := StaticFS.ReadFile("static/css/vpn.css")
	if err != nil {
		t.Fatalf("read vpn.css: %v", err)
	}
	targetMargin, ok := cssRuleDeclares(string(vpnCSS), ".vpn-page-title", "scroll-margin-top")
	if !ok {
		t.Fatalf("the landing targets declare no scroll-margin-top")
	}

	// Both READ the same published token, and a similarity check would pass a
	// copy-pasted number: the token name has to be there, with the same fallback.
	if linkMargin != targetMargin {
		t.Errorf("the rail link's clearance is %q but a landing target's is %q; the two surfaces "+
			"scroll against one line, so one of them is now derived from something else", linkMargin, targetMargin)
	}
	if !strings.Contains(linkMargin, "--vpn-landing-offset") {
		t.Errorf("the rail link's clearance is %q, want the published --vpn-landing-offset", linkMargin)
	}
	if !strings.Contains(linkMargin, "--shell-chrome-height") {
		t.Errorf("the rail link's clearance lost its fallback, so an unresolved offset puts the ring "+
			"at the very top: %q", linkMargin)
	}

	// The narrow override is what carries the shell bar's own height, and the rail is
	// on screen at those widths. A rail link reading the desktop value would clear 16 px
	// and still sit 44 px behind a 60 px bar, which is the defect restated.
	if !strings.Contains(string(vpnCSS), "calc(var(--topbar-height) + var(--space-md))") {
		t.Errorf("vpn.css no longer publishes a narrow clearance built from --topbar-height, " +
			"so the rail link under the shell bar clears nothing")
	}
}
