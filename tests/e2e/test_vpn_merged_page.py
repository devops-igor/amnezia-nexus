"""The merged VPN page: one document, three sections, one jump rail.

#1006 reversed the #993 split. These checks are the panel-side contract of that
reversal, and they need a real browser because every one of them is about
geometry or about a real navigation:

* the four signals and the health headline are above the fold at 1440x900 and at
  390x844, in both themes, with the disclosures closed;
* the jump rail sits in the page and scrolls away with the content it names, and
  every one of its three links still lands on the section it names with the heading
  clear of the shell bar - at both widths;
* the retired child routes redirect into the matching section by request.

Everything else about the page - the signals' own values, the health renderer, the
problem rows, the inventory and the sessions tables - is asserted in
``test_vpn_health_surface.py`` and ``test_vpn_diagnostics.py``, which run against
the same document now.
"""

import pytest
from playwright.sync_api import Page, expect

# The fold's promise is stated against the unobscured viewport, not against the
# full page: the sections below it are allowed to be long.
DESKTOP = {"width": 1440, "height": 900}
PHONE = {"width": 390, "height": 844}

# The phone shell spends these on its own sticky bars.
PHONE_TOP_BAR = 60
PHONE_BOTTOM_BAR = 60

THEMES = ("dark", "light")

# The four signals, in source order, and the headline that follows them.
SIGNAL_IDS = (
    "#vpn-signal-backends-value",
    "#vpn-sessions",
    "#vpn-signal-throughput-value",
    "#vpn-signal-transferred-value",
)


def _set_theme(page: Page, theme: str) -> None:
    page.evaluate("theme => document.documentElement.setAttribute('data-theme', theme)", theme)


def _open(
    page: Page, base_url: str, width: int, height: int, theme: str, hash_fragment: str = ""
) -> None:
    page.set_viewport_size({"width": width, "height": height})
    page.goto(f"{base_url}/vpn{hash_fragment}")
    page.wait_for_load_state("networkidle")
    _set_theme(page, theme)
    page.evaluate("window.scrollTo(0, 0)")
    expect(page.locator("#overview")).to_be_visible()


def _wait_for_scroll_settled(page: Page) -> None:
    """Block until the scroll position stops changing.

    A jump is animated unless the reader asked for reduced motion, so the only
    correct readiness signal is that scrolling has finished - not a fixed delay,
    and not a positional bound, which a mid-animation frame can already satisfy.
    """
    page.evaluate("""() => new Promise(resolve => {
            let last = window.scrollY;
            let stable = 0;
            const step = () => {
                if (window.scrollY === last) {
                    stable += 1;
                    if (stable >= 3) { resolve(true); return; }
                } else {
                    stable = 0;
                    last = window.scrollY;
                }
                requestAnimationFrame(step);
            };
            requestAnimationFrame(step);
        })""")


def _wait_for_focus_scroll(page: Page, before: float) -> None:
    """Block until the engine's own scroll for the returned link has finished.

    The browser brings a keyboard-focused element into view on a later frame than
    the focus change, and the page asks for a smooth scroll (the sub-navigation
    turns it on unless the reader prefers reduced motion), so the first frames
    after Shift+Tab still show the position the landing left behind. On the phone
    that position is the one measured here: the rail link sits 63.6 px above the
    heading, so a landing that puts the heading at its 76 px clearance leaves the
    link at 12.4 px while the shell bar ends at 60.

    A predicate that only samples the scroll position for stability cannot tell
    that window apart from a finished scroll - three unchanged frames are
    satisfied before the animation's first movement - so it reported the landing
    position as settled and the ring was measured from behind the bar. Waiting on
    the scroll itself closes it: the position has to LEAVE where the return
    started before stability counts, and `before` is read before Shift+Tab is
    dispatched, so a scroll that has already finished also counts as movement.

    This is a readiness signal and not a longer wait: a page that never scrolls
    exhausts the bound with the position unchanged and the geometry assertions
    below fail on their own numbers, which is what they are for.
    """
    page.evaluate(
        """(before) => new Promise(resolve => {
            let last = window.scrollY;
            let moved = last !== before;
            let stable = 0;
            const deadline = performance.now() + 3000;
            const step = () => {
                if (window.scrollY !== last) {
                    moved = true;
                    stable = 0;
                    last = window.scrollY;
                } else if (moved) {
                    stable += 1;
                    if (stable >= 3) { resolve(true); return; }
                }
                if (performance.now() > deadline) { resolve(false); return; }
                requestAnimationFrame(step);
            };
            requestAnimationFrame(step);
        })""",
        before,
    )


def _bottom(locator) -> float:
    box = locator.bounding_box()
    assert box is not None, "a folded surface has no box"
    return box["y"] + box["height"]


@pytest.mark.e2e
@pytest.mark.parametrize("theme", THEMES)
def test_vpn_fold_desktop_signals_and_headline(
    authenticated_page: Page, base_url: str, theme: str
) -> None:
    """At 1440x900 the four readouts and the health headline are above the fold.

    The design's desktop promise is stronger than the phone's: the Backends section
    heading and its Add Backend control are above the fold as well, so the inventory
    is clearly the next thing rather than something the reader has to discover.
    """
    page = authenticated_page
    _open(page, base_url, DESKTOP["width"], DESKTOP["height"], theme)

    # Canonical arrival: no hash, scroll at zero, both disclosures closed.
    assert "#" not in page.url
    assert page.locator("#vpn-diagnostics").is_hidden()
    assert page.locator("#vpn-configuration").evaluate("el => el.open") is False

    fold = DESKTOP["height"]
    for signal in SIGNAL_IDS:
        expect(page.locator(signal)).to_be_visible()
        assert _bottom(page.locator(signal)) <= fold, f"{signal} is below the {fold}px fold"

    headline = page.locator("#vpn-forwarder-card")
    expect(headline).to_be_visible()
    assert _bottom(headline) <= fold, "the health headline is below the fold"

    # The endpoint summary is a collapsed row above the fold, and Backends' heading
    # and its action are both in the first viewport.
    assert (
        _bottom(page.locator("#vpn-configuration")) <= fold
    ), "the collapsed endpoint summary is below the fold"
    assert _bottom(page.locator("#backends")) <= fold, "the Backends heading is below the fold"
    assert _bottom(page.locator("#vpn-add-backend-btn")) <= fold, "Add Backend is below the fold"


@pytest.mark.e2e
@pytest.mark.parametrize("theme", THEMES)
def test_vpn_fold_phone_signals_and_headline(
    authenticated_page: Page, base_url: str, theme: str
) -> None:
    """At 390x844 the four readouts and the headline fit between the shell bars.

    The phone measure is the visible band the two sticky bars leave, not the whole
    viewport height: a readout under the bottom bar is not above the fold in any
    sense the reader experiences. The jump rail has to be inside that band too, or
    the page loses the one control that reaches a section further down.
    """
    page = authenticated_page
    _open(page, base_url, PHONE["width"], PHONE["height"], theme)

    band_bottom = PHONE["height"] - PHONE_BOTTOM_BAR
    band_top = PHONE_TOP_BAR

    for signal in SIGNAL_IDS:
        expect(page.locator(signal)).to_be_visible()
        box = page.locator(signal).bounding_box()
        assert box is not None
        assert (
            box["y"] + box["height"] <= band_bottom
        ), f"{signal} falls under the bottom bar: bottom {box['y'] + box['height']:.0f} > {band_bottom}"
        assert (
            box["y"] >= band_top
        ), f"{signal} starts under the top bar: {box['y']:.0f} < {band_top}"

    headline = page.locator("#vpn-forwarder-card")
    assert _bottom(headline) <= band_bottom, "the health headline falls under the bottom bar"

    # The rail itself is reachable, in the band, and does not pan sideways.
    rail = page.locator("#vpnSubnav")
    expect(rail).to_be_visible()
    rail_box = rail.bounding_box()
    assert rail_box is not None
    assert rail_box["y"] >= band_top - 1 and rail_box["y"] + rail_box["height"] <= band_bottom
    overflow = page.evaluate(
        "() => document.documentElement.scrollWidth - document.documentElement.clientWidth"
    )
    assert overflow <= 0, f"the document pans sideways by {overflow}px"

    # The four readouts are a two-by-two grid here, in source order.
    first, second = (page.locator(s).bounding_box() for s in SIGNAL_IDS[:2])
    third, fourth = (page.locator(s).bounding_box() for s in SIGNAL_IDS[2:])
    assert first and second and third and fourth
    assert abs(first["y"] - second["y"]) < 4, "the first row of readouts is not a row"
    assert third["y"] > first["y"], "the second row of readouts does not sit below the first"
    assert abs(third["y"] - fourth["y"]) < 4, "the second row of readouts is not a row"


@pytest.mark.e2e
@pytest.mark.parametrize("theme", THEMES)
def test_vpn_jump_rail_scrolls_away_and_still_reaches_every_section(
    authenticated_page: Page, base_url: str, theme: str
) -> None:
    """The rail is page content, and its three jumps still land where they say.

    The rail used to stay at the top of the viewport, which meant a transparent band had
    to be painted with the page fill to stay readable over whatever scrolled under it.
    It is now part of the page: deep in the document it is out of view, and a reader
    chooses a section from the top. What has to survive that is the landing itself, so
    each of the three jumps is activated from the rail at the top of the page and the
    heading is required to arrive clear of the shell bar.
    """
    page = authenticated_page
    for width, height in ((DESKTOP["width"], DESKTOP["height"]), (PHONE["width"], PHONE["height"])):
        _open(page, base_url, width, height, theme)
        page.locator("#vpn-advanced-entry").click()
        expect(page.locator("#vpn-diagnostics")).to_be_visible()
        # Every band measurement below is a measurement AT THE TOP OF THE PAGE, so the
        # scroll position is established rather than assumed: clicking the disclosure
        # leaves the reader wherever that control was.
        page.evaluate("window.scrollTo(0, 0)")
        _wait_for_scroll_settled(page)

        # The rail's own box and paint, before anything scrolls: transparent, in the
        # page, and carrying only the divider at desktop width.
        band = page.evaluate("""() => {
              const rail = document.getElementById('vpnSubnav');
              const s = getComputedStyle(rail);
              const de = document.documentElement;
              const shellTopBar = document.querySelector('.mobile-topbar');
              const barShown = shellTopBar ? getComputedStyle(shellTopBar).display !== 'none' : false;
              return {
                top: rail.getBoundingClientRect().top,
                position: s.position, zIndex: s.zIndex,
                background: s.backgroundColor, backgroundImage: s.backgroundImage,
                boxShadow: s.boxShadow, backdropFilter: s.backdropFilter,
                borderBottomWidth: s.borderBottomWidth,
                clientWidth: de.clientWidth, scrollWidth: de.scrollWidth,
                barShown: barShown,
              };
            }""")
        assert band["position"] == "static", band
        assert band["zIndex"] in ("auto", "0"), band
        assert band["background"] in ("rgba(0, 0, 0, 0)", "transparent"), band
        assert band["backgroundImage"] == "none", band
        assert band["boxShadow"] == "none", band
        assert band["backdropFilter"] in ("none", ""), band
        # The divider is the desktop one; below 1024 the band carries nothing, exactly
        # like the Settings rail it shares its rule with.
        assert band["borderBottomWidth"] == ("1px" if width >= 1024 else "0px"), band
        assert band["top"] >= 0, band
        assert band["scrollWidth"] == band["clientWidth"], band

        # Jump-and-verify uses an explicit readiness predicate, never a fixed sleep:
        # the page honours reduced motion with an instant jump and animates otherwise,
        # so a duration-based wait would test the machine's speed, not the product.
        for fragment, heading_id in (
            ("#diagnostics", "diagnostics"),
            ("#backends", "backends"),
            ("#overview", "overview"),
        ):
            page.locator(f"#vpnSubnav a[href='{fragment}']").click()
            _wait_for_scroll_settled(page)
            page.wait_for_function(
                "(id) => document.activeElement && document.activeElement.id === id",
                arg=heading_id,
            )
            heading = page.locator(f"#{heading_id}").bounding_box()
            assert heading is not None
            # The landing is measured against the stylesheet's clearance - NOT against the
            # rail, which is where the reader already left. The clearance is read from the
            # landing target's RESOLVED scroll margin: below 1024 the stylesheet declares it
            # with calc(), and a custom property is substituted as written, so reading the
            # property itself yields the literal "calc(...)".
            clearance = page.evaluate(
                "() => parseFloat(getComputedStyle(document.getElementById('overview'))"
                ".scrollMarginTop) || 0"
            )
            assert clearance > 0, clearance
            assert heading["y"] >= clearance - 2, (
                f"the jump to {fragment} landed under the shell bar: "
                f"heading top {heading['y']:.1f}, clearance {clearance:.1f}"
            )
            assert (
                heading["y"] < height / 2
            ), f"the jump to {fragment} did not bring the heading into view: y={heading['y']:.0f}"
            expect(page.locator(f"#vpnSubnav a[href='{fragment}']")).to_have_attribute(
                "aria-current", "true"
            )
        assert page.url.endswith("/vpn#overview")

        # Deep in the page the rail has left with the content instead of hovering over
        # it. "Left" is measured against its own resting position, because the rail starts
        # below the page heading rather than at the viewport top; a rail still pinned to the
        # viewport would report a top near 0 here.
        page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
        _wait_for_scroll_settled(page)
        deep = page.evaluate(
            "() => ({navTop: document.getElementById('vpnSubnav').getBoundingClientRect().top,"
            " scrollY: window.scrollY})"
        )
        assert deep["scrollY"] > 100, deep
        assert (
            deep["navTop"] <= band["top"] - deep["scrollY"] + 1
        ), f"the rail is still over the content at the end of the page: {deep}, resting top {band['top']:.1f}"


def _tab_to_rail_link(page: Page, href: str, limit: int = 40) -> None:
    """Press Tab until the named rail link holds focus.

    Keyboard, not `focus()`: the subject is the scroll the BROWSER performs when a
    keyboard-focused element is brought into view, which a scripted focus can bypass.
    """
    for _ in range(limit):
        page.keyboard.press("Tab")
        current = page.evaluate(
            "() => { const a = document.activeElement;"
            " const l = a && a.closest && a.closest('.settings-subnav-link');"
            " return l ? l.getAttribute('href') : null; }"
        )
        if current == href:
            return
    raise AssertionError(f"the keyboard never reached the {href} rail link")


def _focused_rail_link_geometry(page: Page) -> dict:
    """Where the focused rail link, its focus ring and the shell bar are."""
    return page.evaluate("""() => {
          const bar = document.querySelector('.mobile-topbar');
          const barBox = bar && getComputedStyle(bar).display !== 'none'
              ? bar.getBoundingClientRect() : null;
          const active = document.activeElement;
          const link = active && active.closest ? active.closest('.settings-subnav-link') : null;
          const box = link ? link.getBoundingClientRect() : null;
          const s = link ? getComputedStyle(link) : null;
          return {
            href: link ? link.getAttribute('href') : null,
            focusVisible: link ? link.matches(':focus-visible') : false,
            top: box ? box.top : null,
            bottom: box ? box.bottom : null,
            ring: s ? (parseFloat(s.outlineWidth) || 0) + (parseFloat(s.outlineOffset) || 0) : 0,
            barShown: !!barBox,
            barBottom: barBox ? barBox.bottom : 0,
            scrollY: window.scrollY,
          };
        }""")


@pytest.mark.e2e
@pytest.mark.parametrize("theme", THEMES)
@pytest.mark.parametrize("width", (320, 390, 1023))
def test_vpn_rail_link_focus_returns_clear_of_the_shell_bar(
    authenticated_page: Page, base_url: str, width: int, theme: str
) -> None:
    """A keyboard return to the rail leaves the focused link below the shell bar.

    The rail is in the page now, so the browser is the one that scrolls it: a
    landing hands focus to the section heading, and Shift+Tab back to the preceding
    link makes the engine scroll that link into view the way it scrolls any focused
    element - to the viewport top, where the sticky header is. The rail links carry
    the same landing clearance the section targets do, so the browser's own scroll
    lands clear instead of putting the ring behind the bar.

    The assertion is on geometry produced by a real keyboard-driven scroll, not on
    a style: the focused link's box and the ring around it must sit entirely below
    the shell bar. A page that scrolls nothing fails this, so an unscrolled rail
    cannot pass it by accident.
    """
    page = authenticated_page
    _open(page, base_url, width, 640, theme)

    _tab_to_rail_link(page, "#overview")
    page.keyboard.press("Enter")
    _wait_for_scroll_settled(page)
    page.wait_for_function(
        "() => document.activeElement && document.activeElement.id === 'overview'"
    )

    # Where the return starts, read before the keypress: the scroll this step waits
    # for is the browser's own, and "it moved" is decided against this position.
    before_return = page.evaluate("() => window.scrollY")
    page.keyboard.press("Shift+Tab")
    _wait_for_focus_scroll(page, before_return)
    returned = _focused_rail_link_geometry(page)

    assert (
        returned["href"] == "#diagnostics"
    ), f"Shift+Tab must return to the link before Overview, got {returned['href']!r}"
    assert returned["focusVisible"] is True, returned
    assert returned["barShown"] is True, "the shell bar is the thing that covers the ring"
    assert returned["scrollY"] > 0, "the browser did not scroll the returned link into view"
    # The ring is drawn OUTSIDE the box, so the edge that must clear the bar is the
    # box top minus the outline's width and offset. Using the box alone would pass a
    # link whose ring is still behind the header.
    ring_edge = returned["top"] - returned["ring"]
    assert ring_edge >= returned["barBottom"], (
        f"the returned link's focus ring is behind the shell bar: "
        f"ring edge {ring_edge:.1f}, bar bottom {returned['barBottom']:.1f} "
        f"(link {returned['top']:.1f}-{returned['bottom']:.1f}, ring {returned['ring']:.0f})"
    )
    assert returned["bottom"] <= 640, returned


@pytest.mark.e2e
def test_vpn_retired_routes_redirect_into_their_section(
    authenticated_page: Page, base_url: str
) -> None:
    """The retired child routes answer with a redirect into the merged page.

    Proven by request: the redirect status and its Location are read from the
    response, not from where the browser settles afterwards, because a fragment is
    never sent to the server and a browser would hide the difference.
    """
    page = authenticated_page
    cases = (
        ("/vpn/backends", "/vpn?section=backends"),
        ("/vpn/diagnostics", "/vpn?section=diagnostics"),
    )
    for path, expected in cases:
        response = page.request.get(f"{base_url}{path}", max_redirects=0)
        assert response.status == 302, f"{path} answered {response.status}, want a 302"
        location = response.headers["location"]
        assert location == expected, f"{path} redirects to {location!r}, want {expected!r}"
        assert (
            "#" not in location
        ), "the redirect must not restate a fragment the browser would replace"

        # Following it lands on the section, and the query marker is consumed: the
        # address bar becomes the canonical shareable URL.
        page.goto(f"{base_url}{path}")
        page.wait_for_load_state("networkidle")
        assert "/vpn" in page.url
        assert (
            "section=" not in page.url
        ), f"{path} left its transient marker in the URL: {page.url}"
        section = expected.rsplit("=", 1)[1]
        assert page.url.endswith(
            f"#{section}"
        ), f"{path} landed at {page.url}, want the {section} section"
        expect(page.locator(f"#{section}")).to_be_visible()

    # A legacy deep link inherited from the retired route still resolves to its
    # block: the fragment the browser carried wins over the section marker.
    page.goto(f"{base_url}/vpn/diagnostics#vpnSessionsTable")
    page.wait_for_load_state("networkidle")
    expect(page.locator("#vpnSessionsTable")).to_be_visible()
    assert page.url.endswith(
        "#vpnSessionsTable"
    ), f"the legacy deep link was not preserved: {page.url}"


# The landing focus assertion a jump has to satisfy: the heading must own focus (a keyboard
# reader has to keep their place) and must paint no visible ring. The check reads the
# browser's resolved style rather than a class name, so removing or adding a marker class
# cannot satisfy it while the outline is still painted.
FOCUS_TREATMENT = """() => {
  const el = document.activeElement;
  if (!el || el === document.body || el === document.documentElement) return null;
  const style = getComputedStyle(el);
  const box = el.getBoundingClientRect();
  return {
    tag: el.tagName.toLowerCase(),
    id: el.id || '',
    outlineStyle: style.outlineStyle,
    outlineWidth: style.outlineWidth,
    outlineColor: style.outlineColor,
    boxShadow: style.boxShadow,
    focusVisible: el.matches(':focus-visible'),
    className: typeof el.className === 'string' ? el.className : '',
    inViewport: box.top < window.innerHeight && box.bottom > 0,
  };
}"""


def _land_via_rail(page: Page, fragment: str) -> None:
    """Activate one jump-rail destination and wait for the landing to complete."""
    page.locator(f"#vpnSubnav a[href='{fragment}']").click()
    _wait_for_scroll_settled(page)
    # The landing mounts the section first, so the readiness predicate is that the heading
    # is both focused and on screen - not a fixed delay.
    page.wait_for_function(
        "(id) => { const a = document.activeElement;"
        " return !!a && a.id === id"
        " && a.getBoundingClientRect().top < window.innerHeight; }",
        arg=fragment.lstrip("#"),
    )


def _no_ring(got: dict) -> None:
    """A landing leaves no visible focus treatment on the heading it moved focus to.

    The assertion is on outline-STYLE, which is what makes a ring visible. Chromium keeps
    resolving a width/colour for the shutter declaration, so asserting them at zero would
    report a ring that is not painted.
    """
    assert got is not None, "the landing left focus on no element at all"
    assert got["outlineStyle"] in ("none", "hidden"), got
    assert got["boxShadow"] in ("none", ""), got


@pytest.mark.e2e
@pytest.mark.parametrize("theme", THEMES)
def test_vpn_jump_rail_scrolls_without_highlighting_the_heading(
    authenticated_page: Page, base_url: str, theme: str
) -> None:
    """The rail scrolls and nothing else: focus moves, the heading gains no ring or highlight.

    Scrolling is the whole interaction, so a heading that takes a focus ring looks like a
    form control that got selected. Keyboard activation still has to move focus - a reader
    who used the keyboard must not lose their place - so both facts are asserted on the same
    activation: the heading IS document.activeElement, and it paints no visible treatment.

    Both activation routes are covered, because they are different code paths and the defect
    could survive in either: a real mouse click, and a real Enter press on the focused link.
    """
    page = authenticated_page
    for width, height in ((DESKTOP["width"], DESKTOP["height"]), (PHONE["width"], PHONE["height"])):
        _open(page, base_url, width, height, theme)

        for fragment in ("#overview", "#backends", "#diagnostics"):
            # A deep scroll first, so "the jump happened" is observable rather than trivially
            # true because the reader was already there.
            page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
            _wait_for_scroll_settled(page)

            _land_via_rail(page, fragment)
            heading_id = fragment.lstrip("#")
            got = page.evaluate(FOCUS_TREATMENT)
            # Keyboard/AT contract: focus really moved to the destination heading itself.
            assert got is not None and got["id"] == heading_id, (fragment, got)
            assert got["tag"] in ("h1", "h2", "h3"), (fragment, got)
            # Visual contract: no highlight and no focus ring.
            _no_ring(got)

        # The keyboard route to the same place. The rail link takes focus first, exactly as
        # Tab would give it, and Enter is pressed on it for real.
        page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
        _wait_for_scroll_settled(page)
        page.locator("#vpnSubnav a[href='#overview']").focus()
        page.keyboard.press("Enter")
        _wait_for_scroll_settled(page)
        page.wait_for_function(
            "() => document.activeElement && document.activeElement.id === 'overview'"
        )
        got = page.evaluate(FOCUS_TREATMENT)
        assert got is not None and got["id"] == "overview", got
        _no_ring(got)


@pytest.mark.e2e
def test_vpn_deep_link_lands_without_highlighting_the_heading(
    authenticated_page: Page, base_url: str
) -> None:
    """A shared fragment lands in the same place with the same absence of highlight.

    The cold arrival is a different path from a rail click - the boot waits for the first
    tick and then resolves the fragment - so "no ring" has to hold there too, and it has to
    hold for a section AND for a legacy id whose node is now a heading.
    """
    page = authenticated_page
    for fragment in ("#overview", "#backends", "#diagnostics"):
        page.set_viewport_size({"width": DESKTOP["width"], "height": DESKTOP["height"]})
        page.goto(f"{base_url}/vpn{fragment}")
        page.wait_for_load_state("networkidle")
        heading_id = fragment.lstrip("#")
        page.wait_for_function(
            "(id) => document.activeElement && document.activeElement.id === id",
            arg=heading_id,
        )
        got = page.evaluate(FOCUS_TREATMENT)
        assert got is not None and got["id"] == heading_id, (fragment, got)
        assert got["inViewport"], (fragment, got)
        _no_ring(got)


@pytest.mark.e2e
def test_vpn_tab_focus_keeps_a_visible_ring_on_the_rail(
    authenticated_page: Page, base_url: str
) -> None:
    """The control is unchanged where a keyboard reader needs it: the rail link keeps its ring.

    This is the control for the case above. Suppressing the ring everywhere would satisfy the
    landing assertions and break the thing a keyboard reader depends on, so the rail's own
    focus treatment is measured here on the same page, in the same run.
    """
    page = authenticated_page
    _open(page, base_url, DESKTOP["width"], DESKTOP["height"], "dark")
    link = page.locator("#vpnSubnav a[href='#backends']")
    link.focus()
    # The focused element is the anchor, so read its own ring. Keyboard focus is simulated
    # by a real Tab press into the rail, because :focus-visible is what grants the ring and
    # it is the browser - not this test - that decides when it applies.
    page.keyboard.press("Shift+Tab")
    page.keyboard.press("Tab")
    ring = page.evaluate("""() => {
          const el = document.activeElement;
          if (!el || !el.matches('.settings-subnav-link')) return null;
          const style = getComputedStyle(el);
          return {
            href: el.getAttribute('href'),
            outlineStyle: style.outlineStyle,
            outlineWidth: style.outlineWidth,
            outlineColor: style.outlineColor,
            focusVisible: el.matches(':focus-visible'),
          };
        }""")
    assert ring is not None, "the rail link could not take focus"
    assert ring["focusVisible"] is True, ring
    assert ring["outlineStyle"] == "solid", ring
    assert ring["outlineWidth"] not in ("0px", "0"), ring


@pytest.mark.e2e
def test_vpn_shell_offers_one_entry_and_no_retired_link(
    authenticated_page: Page, base_url: str
) -> None:
    """The shell has exactly one VPN entry, and nothing links a retired route."""
    page = authenticated_page
    page.goto(f"{base_url}/vpn")
    page.wait_for_load_state("networkidle")

    sidebar = page.locator(".sidebar-nav a[href^='/vpn']")
    expect(sidebar).to_have_count(1)
    expect(sidebar.first).to_have_attribute("href", "/vpn")
    expect(sidebar.first).to_have_attribute("aria-current", "page")

    for retired in ("a[href='/vpn/backends']", "a[href='/vpn/diagnostics']"):
        expect(page.locator(retired)).to_have_count(0)

    # The tab title uses the normal site-title format: "<site title> - VPN".
    import re as _re

    expect(page).to_have_title(_re.compile(r".*\bVPN$"))
