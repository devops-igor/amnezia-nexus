package web

// The VPN rail's section marker after the rail stopped sticking (#1018).
//
// The marker used to take its line from the stuck rail's own bottom edge. That is a
// viewport-fixed answer only while the rail is viewport-fixed: once the rail scrolls with
// the page, its bottom edge moves DOWN as the reader scrolls, and past the rail's height
// it names no section at all. The design probe recorded the visible symptom before any
// implementation existed - a jump that reached Backends and focused its heading, with
// Overview still marked.
//
// JSDOM has no layout, so the scroll positions are supplied the way the rest of this
// suite supplies them: rectangles installed on the elements, and a scrollY. The subject
// is the RULE, not the browser's layout, so a face is what makes it assertable.

import (
	"strings"
	"testing"
)

// TestVPNRailMarkerFollowsTheLandingLineNotTheRailRect covers 1018-N1's tracking half:
// the line the marker measures against is the landing clearance, and it does not move
// when the rail scrolls away.
func TestVPNRailMarkerFollowsTheLandingLineNotTheRailRect(t *testing.T) {
	fixture := NewVPNTestFixtureForPage(t, "vpn")
	fixture.RequireJSDOM()

	testScript := fixture.BuildJSDOMHarness(JSDOMHarnessOptions{
		ExtraJS: `
(() => {
    const assert = require('assert');
    const doc = w.document;
    const rail = doc.getElementById('vpnSubnav');
    assert.ok(rail, 'the rail is rendered');

    // The clearance the browser applies to a landing. It is supplied as the RESOLVED
    // margin on a landing target, because that is what the page reads: the stylesheet
    // declares the custom property with calc() below 1024, which a property substitution
    // hands back unresolved.
    const CLEARANCE = 16;
    w.document.querySelector('.vpn-page-title').style.scrollMarginTop = CLEARANCE + 'px';

    function faceBoxes(railTop, sectionTops) {
        rail.getBoundingClientRect = () => ({
            top: railTop, bottom: railTop + 57, left: 0, right: 400,
            width: 400, height: 57, x: 0, y: railTop,
        });
        // Tracking measures the element that CARRIES the section, and for Overview and
        // Diagnostics that is the region, not the heading the jump focuses.
        const regions = { overview: 'overview-region', backends: 'backends', diagnostics: 'diagnostics-region' };
        for (const name of Object.keys(regions)) {
            const el = doc.getElementById(regions[name]);
            const top = sectionTops[name];
            el.getBoundingClientRect = () => ({
                top: top, bottom: top + 300, left: 0, right: 800,
                width: 800, height: 300, x: 0, y: top,
            });
        }
    }

    // The page does not scroll: the rail sits where the document flow put it and every
    // section is below the viewport. Overview has passed nothing yet, so it is current.
    faceBoxes(140, { overview: 200, backends: 700, diagnostics: 1400 });
    w.scrollY = 0;
    assert.strictEqual(w.vpnCurrentSection(), 'overview',
        'the first section is current at the top of the page');

    // A jump to Backends. The page is now scrolled so Backends' heading sits ON the
    // landing clearance - this is exactly where a rail-derived line went wrong: the rail
    // left the viewport, so its bottom edge is far above the heading and the marker
    // stayed on Overview.
    faceBoxes(-600, { overview: -540, backends: CLEARANCE, diagnostics: 900 });
    w.scrollY = 600;
    assert.strictEqual(w.vpnCurrentSection(), 'backends',
        'a landing on Backends marks Backends, not the section the rail rect still described');

    // Scroll further: the same section stays current while its top has passed the line
    // and the next one has not reached it.
    faceBoxes(-1200, { overview: -1140, backends: -400, diagnostics: 120 });
    w.scrollY = 1200;
    assert.strictEqual(w.vpnCurrentSection(), 'backends',
        'the marker holds on the section being read');

    // And the next section takes over once its own top has passed the line.
    faceBoxes(-1800, { overview: -1740, backends: -1000, diagnostics: -40 });
    w.scrollY = 1800;
    assert.strictEqual(w.vpnCurrentSection(), 'diagnostics',
        'the marker reaches the last section');

    // The negative direction: with nothing scrolled and every section still below the
    // line, nothing but the first section is ever current. A marker that always answered
    // with the last section would pass every case above.
    faceBoxes(140, { overview: 400, backends: 700, diagnostics: 1400 });
    w.scrollY = 0;
    assert.strictEqual(w.vpnCurrentSection(), 'overview',
        'nothing below the line is current');

    console.log('PASS_1018_MARKER_LINE');
})();
`,
	})

	out := fixture.RunJSDOM(testScript)
	if !strings.Contains(out, "PASS_1018_MARKER_LINE") {
		t.Fatalf("expected PASS_1018_MARKER_LINE, got:\n%s", out)
	}
}

// TestVPNLandingLineIsThePublishedClearance covers the other half: the single line the
// jump and the marker share is the clearance the browser actually applies to a landing,
// and a document whose clearance did not resolve falls back to the shell chrome rather
// than to zero.
//
// The clearance is read from a landing target's resolved `scroll-margin-top`, not from
// the custom property. That is deliberate: the stylesheet declares the property with
// `calc()` below 1024, and a custom property is substituted verbatim, so reading it there
// yields the literal string "calc(60px + 16px)" - the bug this test now pins. JSDOM has
// no CSS engine, so the resolved margin is supplied the way layout is everywhere else in
// this suite: an inline `scroll-margin-top` on the target.
func TestVPNLandingLineIsThePublishedClearance(t *testing.T) {
	fixture := NewVPNTestFixtureForPage(t, "vpn")
	fixture.RequireJSDOM()

	testScript := fixture.BuildJSDOMHarness(JSDOMHarnessOptions{
		ExtraJS: `
(() => {
    const assert = require('assert');
    const title = w.document.querySelector('.vpn-page-title');
    assert.ok(title, 'the page title is a landing target on every width');

    // The literal a custom property hands back for the narrow-width declaration. Reading
    // it is the defect: parseFloat() of it is NaN, so the marker line would collapse to
    // the fallback.
    w.document.documentElement.style.setProperty(
        '--vpn-landing-offset', 'calc(var(--topbar-height) + var(--space-md))');
    assert.ok(isNaN(parseFloat(w.getComputedStyle(w.document.documentElement)
        .getPropertyValue('--vpn-landing-offset'))),
        'the declared custom property is the unresolved calc(), which is why it is not read');

    title.style.scrollMarginTop = '16px';
    assert.strictEqual(w.vpnLandingLine(), 16, 'the landing line is the resolved margin');

    title.style.scrollMarginTop = '76px';
    assert.strictEqual(w.vpnLandingLine(), 76, 'and it follows the narrow-width margin');

    // A landing margin that did not resolve must not place anything at the very top of
    // the viewport, where the shell bar would cover it. This is the one measurement left
    // in the clearance, so JSDOM needs the bar in the document and its rectangle
    // supplied - the same convention the rest of this suite uses for layout. The VPN
    // fixture renders the page template without the shell, so the bar is added here
    // rather than assumed present.
    title.style.scrollMarginTop = '';
    const bar = w.document.createElement('header');
    bar.className = 'mobile-topbar';
    // display is what the real function checks, and JSDOM's default viewport is wider
    // than the shell's breakpoint, so the shipped rule leaves it 'none' here. An inline
    // value wins, which is how this case supplies the state a phone would have.
    bar.style.display = 'flex';
    w.document.body.insertBefore(bar, w.document.body.firstChild);
    bar.getBoundingClientRect = () => ({
        top: 0, bottom: 60, left: 0, right: 400, width: 400, height: 60, x: 0, y: 0,
    });
    const fallback = w.vpnLandingLine();
    assert.strictEqual(fallback, 60, 'an unresolved clearance falls back to the shell bar, got ' + fallback);

    console.log('PASS_1018_LANDING_LINE');
})();
`,
	})

	out := fixture.RunJSDOM(testScript)
	if !strings.Contains(out, "PASS_1018_LANDING_LINE") {
		t.Fatalf("expected PASS_1018_LANDING_LINE, got:\n%s", out)
	}
}
