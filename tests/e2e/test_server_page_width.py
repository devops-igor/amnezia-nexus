"""The server page must fit the viewport it is rendered in (#975).

At 390 px the page tabs kept a single line, so the row measured wider than
the page and the document scrolled sideways with the last label wholly off
screen. The Management panel added a second, independent overflow: its grid track
had an unconditional 400 px minimum, wider than the 358 px content area.

This suite measures the document the browser laid out — every panel, both themes,
the phone widths (390 and a narrower 320 where labels take extra lines), the five
shipped locales, and the desktop widths — because a stylesheet or selector
assertion cannot show that the labels are on screen, that the row stopped
scrolling, or that the desktop treatment is still the one the page shipped with.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from playwright.sync_api import Page

from tests.e2e import contrast

PHONE = (390, 844)
SHORT_PHONE = (390, 568)
NARROW_PHONE = (320, 640)
WIDE = [(1024, 768), (1440, 900)]
VIEWPORTS = [PHONE, NARROW_PHONE, *WIDE]

PANELS = ("protocols", "management")
THEMES = ("dark", "light")
LOCALES = ("en", "ru", "fr", "zh", "fa")

TRANSLATIONS_DIR = Path(__file__).resolve().parents[2] / "web" / "translations"

# The target floor the phone treatment keeps: the measured current height and
# the Settings in-page navigation's resolved control step, not a reduction.
MIN_TARGET = 40
# Two 4 px focus envelopes must not overlap, so boxes keep at least 8 px.
MIN_GAP = 8
# The desktop row is unchanged by this work: its gaps and control paddings.
WIDE_GAP = 16
WIDE_PADDING_INLINE = 16
# Outline (2 px) plus its offset (2 px), the envelope a focus ring paints.
FOCUS_ENVELOPE = 4

RECT_TOLERANCE = 0.5

# One probe for every measurement the cases need. It reports the laid-out
# document, the row the tabs live in and each button's own box, text-node
# rectangles (so a label counts as visible only where it is painted), icon box,
# computed state and a hit test at each button's centre. The caller scrolls the
# row into view first, because a hit test outside the viewport answers nothing.
ROW_PROBE = r"""() => {
  const docEl = document.documentElement;
  const body = document.body;
  const firstTab = document.getElementById('tab-protocols');
  if (!firstTab) return { error: 'the page has no #tab-protocols button' };
  const row = firstTab.parentElement;

  const countIds = new Set([...row.querySelectorAll('[id$="-count"]')].map(el => el.id));
  const textRects = (el) => {
    const out = [];
    const walker = document.createTreeWalker(el, NodeFilter.SHOW_TEXT);
    let node;
    while ((node = walker.nextNode())) {
      const text = (node.nodeValue || '').trim();
      if (!text) continue;
      const parent = node.parentElement;
      const range = document.createRange();
      range.selectNodeContents(node);
      for (const rect of range.getClientRects()) {
        if (rect.width === 0 && rect.height === 0) continue;
        out.push({
          text: text,
          count: !!(parent && countIds.has(parent.id)),
          left: rect.left, right: rect.right, top: rect.top, bottom: rect.bottom,
        });
      }
    }
    return out;
  };

  const buttons = [...row.querySelectorAll('button')].map(btn => {
    const rect = btn.getBoundingClientRect();
    const style = getComputedStyle(btn);
    const icon = btn.querySelector('svg.icon');
    const iconRect = icon ? icon.getBoundingClientRect() : null;
    let labelText = '';
    const labelWalker = document.createTreeWalker(btn, NodeFilter.SHOW_TEXT);
    let labelNode;
    while ((labelNode = labelWalker.nextNode())) {
      if (labelNode.parentElement && countIds.has(labelNode.parentElement.id)) continue;
      labelText += labelNode.nodeValue || '';
    }
    return {
      id: btn.id,
      active: btn.classList.contains('active'),
      ariaCurrent: btn.getAttribute('aria-current'),
      labelText: labelText.replace(/\s+/g, ' ').trim(),
      left: rect.left, right: rect.right, top: rect.top, bottom: rect.bottom,
      width: rect.width, height: rect.height,
      fontWeight: style.fontWeight,
      color: style.color,
      backgroundImage: style.backgroundImage,
      boxShadow: style.boxShadow,
      borderRadius: style.borderRadius,
      borderBottomWidth: style.borderBottomWidth,
      borderBottomColor: style.borderBottomColor,
      paddingLeft: style.paddingLeft,
      paddingRight: style.paddingRight,
      texts: textRects(btn),
      icon: iconRect
        ? { left: iconRect.left, right: iconRect.right, top: iconRect.top,
            bottom: iconRect.bottom, width: iconRect.width, height: iconRect.height }
        : null,
    };
  });

  const hits = buttons.map(b => {
    const x = (b.left + b.right) / 2;
    const y = (b.top + b.bottom) / 2;
    const el = document.elementFromPoint(x, y);
    const owner = el && el.closest ? el.closest('button') : null;
    return { id: b.id, hit: !!(owner && owner.id === b.id) };
  });

  const rowRect = row.getBoundingClientRect();
  const rowStyle = getComputedStyle(row);

  let grid = null;
  const management = document.getElementById('management-grid');
  if (management && !management.classList.contains('hidden')) {
    const gRect = management.getBoundingClientRect();
    const card = management.querySelector('.card');
    const cRect = card ? card.getBoundingClientRect() : null;
    grid = {
      left: gRect.left, right: gRect.right, width: gRect.width,
      clientWidth: management.clientWidth, scrollWidth: management.scrollWidth,
      tracks: getComputedStyle(management).gridTemplateColumns,
      card: cRect
        ? { left: cRect.left, right: cRect.right, width: cRect.width }
        : null,
    };
  }

  return {
    viewport: docEl.clientWidth,
    innerWidth: window.innerWidth,
    scrollX: window.scrollX,
    docClient: docEl.clientWidth,
    docScroll: docEl.scrollWidth,
    bodyClient: body.clientWidth,
    bodyScroll: body.scrollWidth,
    lang: docEl.getAttribute('lang'),
    theme: docEl.getAttribute('data-theme'),
    dir: docEl.getAttribute('dir') || 'ltr',
    row: {
      left: rowRect.left, right: rowRect.right, width: rowRect.width,
      flexWrap: rowStyle.flexWrap, gap: rowStyle.gap,
      borderBottomWidth: rowStyle.borderBottomWidth,
      paddingBottom: rowStyle.paddingBottom,
      clientWidth: row.clientWidth, scrollWidth: row.scrollWidth,
    },
    buttons: buttons,
    hits: hits,
    grid: grid,
    activeCount: row.querySelectorAll('button.active').length,
    currentCount: row.querySelectorAll('[aria-current="true"]').length,
    visiblePanels: ['protocols-grid', 'management-grid']
      .filter(id => {
        const el = document.getElementById(id);
        return el && !el.classList.contains('hidden');
      }),
  };
}"""


def open_server_page(page: Page, base_url: str, lang: str = "") -> None:
    """Log in (through the fixture) and load the seeded server's own page."""
    suffix = f"?lang={lang}" if lang else ""
    page.goto(f"{base_url}/server/1{suffix}")
    page.wait_for_selector("#tab-protocols")
    page.wait_for_function(
        "() => document.styleSheets.length >= 8 && document.getElementById('tab-protocols')"
        " && getComputedStyle(document.getElementById('tab-protocols')).display !== 'none'"
    )


def select_panel(page: Page, panel: str) -> None:
    """Activate one panel the way an operator does, and wait for the switch."""
    page.click(f"#tab-{panel}")
    page.wait_for_function(
        "panel => {"
        "  const grid = document.getElementById(panel + '-grid');"
        "  const tab = document.getElementById('tab-' + panel);"
        "  return !!grid && !grid.classList.contains('hidden')"
        "    && tab.classList.contains('active');"
        "}",
        arg=panel,
    )


def apply_theme(page: Page, theme: str) -> None:
    page.evaluate("t => document.documentElement.setAttribute('data-theme', t)", theme)


def settle(page: Page) -> None:
    """Wait for an earlier switch's transitions to finish.

    The shared tab transition is 0.15 s long, so a sample taken straight after a
    selection reports the tail of that selection — a `before` style that no
    reader rests on. This waits for the layout's own animations rather than
    sleeping for a guessed duration.
    """
    page.wait_for_function("() => document.getAnimations().every(a => a.playState !== 'running')")


def measure(page: Page) -> dict:
    """Scroll the tab row into view without panning, then measure the page."""
    page.evaluate(
        "() => document.getElementById('tab-protocols').parentElement"
        ".scrollIntoView({block: 'center', inline: 'nearest'})"
    )
    settle(page)
    return page.evaluate(ROW_PROBE)


def translations(locale: str) -> dict[str, str]:
    """The shipped tab labels, read from the locale bundle rather than pinned here."""
    bundle = json.loads((TRANSLATIONS_DIR / f"{locale}.json").read_text(encoding="utf-8"))
    return {name: bundle[name] for name in PANELS}


def assert_shipped_tab_row(measurement: dict, where: str) -> list[dict]:
    """Assert the row is exactly the shipped tabs, and return its buttons.

    The claim is the ordered (id, label) pairs, joined from the panels the page
    hosts and the labels its bundle ships for the language the page rendered in.
    A bare count passes for a row that lost one tab and gained an unrelated one,
    and cannot say which tab is missing when it fails; the pair comparison names
    both what was expected and what was seen, so a tab that disappears for the
    wrong reason is a diagnosis rather than a number.
    """
    labels = translations(measurement.get("lang") or "en")
    expected = [(f"tab-{panel}", labels[panel]) for panel in PANELS]
    seen = [(button["id"], button["labelText"]) for button in measurement["buttons"]]
    assert (
        seen == expected
    ), f"{where}: the tab row is not the shipped one; expected {expected}, saw {seen}"
    return measurement["buttons"]


def rgb(hex_colour: str) -> str:
    value = hex_colour.lstrip("#")
    vertices = [int(value[i : i + 2], 16) for i in (0, 2, 4)]
    return "rgb({}, {}, {})".format(*vertices)


def darken(hex_colour: str, factor: float) -> str:
    """A hex colour with every channel scaled, as an 8% black layer does."""
    value = hex_colour.lstrip("#")
    vertices = [int(int(value[i : i + 2], 16) * factor) for i in (0, 2, 4)]
    return "#{:02x}{:02x}{:02x}".format(*vertices)


def accent_gradient_stops(theme: str) -> tuple[dict[str, str], list[str]]:
    tokens = contrast.theme_tokens(theme)
    stops = re.findall(r"#[0-9a-fA-F]{6}", tokens["accent-gradient"])
    assert len(stops) == 2, f"{theme}: the accent gradient no longer has two stops: {stops}"
    return tokens, stops


def horizontal_offsets(buttons: list[dict]) -> list[float]:
    """The space between the boxes of each pair of neighbours, in DOM order.

    Direction-agnostic: a row laid out right to left puts the next button on the
    other side, so the distance is the larger of the two edges' separations.
    """
    offsets = []
    for first, second in zip(buttons, buttons[1:]):
        same_line = abs(first["top"] - second["top"]) <= RECT_TOLERANCE
        if same_line:
            offsets.append(max(second["left"] - first["right"], first["left"] - second["right"]))
        else:
            offsets.append(max(second["top"] - first["bottom"], first["top"] - second["bottom"]))
    return offsets


def overflow_row(measurement: dict) -> dict:
    """The parts of a measurement that describe a document wider than its viewport."""
    return {
        "theme": measurement["theme"],
        "panels": measurement["visiblePanels"],
        "docClient": measurement["docClient"],
        "docScroll": measurement["docScroll"],
        "bodyScroll": measurement["bodyScroll"],
        "rowClient": measurement["row"]["clientWidth"],
        "rowScroll": measurement["row"]["scrollWidth"],
        "scrollX": measurement["scrollX"],
    }


@pytest.mark.e2e
@pytest.mark.parametrize("width,height", VIEWPORTS)
def test_server_page_has_no_horizontal_overflow(
    authenticated_page: Page, base_url: str, width: int, height: int
) -> None:
    """No selected panel, in either theme, may make the document wider than the page."""
    page = authenticated_page
    page.set_viewport_size({"width": width, "height": height})
    open_server_page(page, base_url)

    failures = []
    for theme in THEMES:
        apply_theme(page, theme)
        for panel in PANELS:
            select_panel(page, panel)
            measurement = measure(page)
            if measurement["docScroll"] > measurement["docClient"] + RECT_TOLERANCE:
                failures.append(overflow_row(measurement))
            if measurement["bodyScroll"] > measurement["docClient"] + RECT_TOLERANCE:
                failures.append(overflow_row(measurement))
            if (
                measurement["row"]["scrollWidth"]
                > measurement["row"]["clientWidth"] + RECT_TOLERANCE
            ):
                failures.append(overflow_row(measurement))
            if width <= PHONE[0]:
                # Nothing may pan: an operator who scrolls sideways finds one
                # label and loses another, so fit is not a substitute here.
                page.evaluate("() => window.scrollTo(120, window.scrollY)")
                if page.evaluate("() => window.scrollX") != 0:
                    failures.append(overflow_row(measure(page)))
    assert not failures, f"the document is wider than its {width} px viewport: {failures}"


@pytest.mark.e2e
def test_server_tabs_keep_every_label_visible_and_switchable(
    authenticated_page: Page, base_url: str
) -> None:
    """At 390 every shipped tab stays readable, target-sized and operable as a button."""
    page = authenticated_page
    page.set_viewport_size({"width": PHONE[0], "height": PHONE[1]})
    open_server_page(page, base_url)

    for theme in THEMES:
        apply_theme(page, theme)
        for panel in PANELS:
            select_panel(page, panel)
            m = measure(page)
            where = f"{theme}/{panel}"
            assert m.get("error") is None, m
            assert m["scrollX"] == 0, f"{where}: measuring must not pan the page: {m['scrollX']}"
            assert_shipped_tab_row(m, where)
            assert m["visiblePanels"] == [
                f"{panel}-grid"
            ], f"{where}: exactly the selected panel renders: {m['visiblePanels']}"

            # Exactly one current tab, painted and announced the same way.
            assert m["activeCount"] == 1, f"{where}: {m['activeCount']} buttons carry .active"
            assert (
                m["currentCount"] == 1
            ), f"{where}: {m['currentCount']} buttons carry aria-current"
            active = [b for b in m["buttons"] if b["active"]]
            current = [b for b in m["buttons"] if b["ariaCurrent"] == "true"]
            assert active and current and active[0]["id"] == current[0]["id"], where

            for button in m["buttons"]:
                label = f"{where}/{button['id']}"
                # The target floor and the space between neighbours.
                assert button["height"] >= MIN_TARGET, f"{label}: height {button['height']}"
                assert button["width"] >= MIN_TARGET, f"{label}: width {button['width']}"
                assert (
                    button["right"] <= m["docClient"] + RECT_TOLERANCE
                ), f"{label}: the button ends at {button['right']} on a {m['docClient']} px page"
                assert (
                    button["left"] >= -RECT_TOLERANCE
                ), f"{label}: the button starts at {button['left']}"

                # Every painted part of the button is inside its own box and on
                # screen: nothing here is clipped, ellipsised or pushed aside.
                assert button["texts"], f"{label}: no label text is rendered"
                assert button["icon"] and button["icon"]["width"] > 0, f"{label}: no icon"
                for part in (*button["texts"], button["icon"]):
                    assert (
                        part["left"] >= button["left"] - RECT_TOLERANCE
                    ), f"{label}: clipped at start"
                    assert (
                        part["right"] <= button["right"] + RECT_TOLERANCE
                    ), f"{label}: clipped at end"
                    assert part["top"] >= button["top"] - RECT_TOLERANCE, f"{label}: clipped at top"
                    assert (
                        part["bottom"] <= button["bottom"] + RECT_TOLERANCE
                    ), f"{label}: clipped at bottom"
                    assert part["left"] >= -RECT_TOLERANCE, f"{label}: off screen at start"
                    assert part["right"] <= m["docClient"] + RECT_TOLERANCE, (
                        f"{label}: {part['text']!r} ends at {part['right']} on a "
                        f"{m['docClient']} px page"
                    )
                counts = [part for part in button["texts"] if part["count"]]
                for count in counts:
                    assert count["text"], f"{label}: a count renders no text"

            for offset in horizontal_offsets(m["buttons"]):
                assert (
                    offset >= MIN_GAP - RECT_TOLERANCE
                ), f"{where}: the boxes are {offset} px apart, under the {MIN_GAP} px floor"
            for hit in m["hits"]:
                assert hit["hit"], f"{where}: {hit['id']} is not hit-testable at its centre"

            # The current tab is told apart by shape and weight, not by hue.
            for button in m["buttons"]:
                label = f"{where}/{button['id']}"
                if button["active"]:
                    assert "linear-gradient" in button["backgroundImage"], label
                    assert button["boxShadow"] not in ("none", ""), label
                    assert button["color"] == "rgb(255, 255, 255)", label
                    assert button["fontWeight"] == "600", label
                else:
                    assert button["backgroundImage"] == "none", label
                    assert button["boxShadow"] == "none", label
                    assert button["fontWeight"] == "500", label

    # The labels are read against the surfaces the tokens paint behind them.
    for theme in THEMES:
        tokens, stops = accent_gradient_stops(theme)
        assert contrast.ratio("#ffffff", darken(stops[0], 0.92)) >= contrast.AA_TEXT, theme
        assert contrast.ratio("#ffffff", darken(stops[1], 0.92)) >= contrast.AA_TEXT, theme
        assert (
            contrast.ratio(tokens["text-secondary"], tokens["bg-primary"]) >= contrast.AA_TEXT
        ), theme


@pytest.mark.e2e
def test_server_management_panel_fits_its_container(
    authenticated_page: Page, base_url: str
) -> None:
    """The Management grid is bounded by the column it sits in, not by a 400 px floor."""
    page = authenticated_page
    page.set_viewport_size({"width": PHONE[0], "height": PHONE[1]})
    open_server_page(page, base_url)

    for theme in THEMES:
        apply_theme(page, theme)
        select_panel(page, "management")
        m = measure(page)
        assert m["grid"] is not None, f"{theme}: the Management grid is not rendered"
        grid = m["grid"]
        assert grid["right"] <= m["docClient"] + RECT_TOLERANCE, f"{theme}: {grid}"
        assert (
            grid["card"] and grid["card"]["right"] <= m["docClient"] + RECT_TOLERANCE
        ), f"{theme}: the card ends at {grid['card']} on a {m['docClient']} px page"
        assert grid["scrollWidth"] <= grid["clientWidth"] + RECT_TOLERANCE, f"{theme}: {grid}"
        assert grid["tracks"].strip(), f"{theme}: the grid declares no track"


@pytest.mark.e2e
@pytest.mark.parametrize("locale", LOCALES)
def test_server_tabs_fit_a_phone_in_every_locale(
    authenticated_page: Page, base_url: str, locale: str
) -> None:
    """Longer translations take another line instead of widening the page."""
    page = authenticated_page
    page.set_viewport_size({"width": PHONE[0], "height": PHONE[1]})
    open_server_page(page, base_url, lang=locale)
    labels = translations(locale)

    assert page.evaluate("() => document.documentElement.getAttribute('dir')") == (
        "rtl" if locale == "fa" else None
    )

    for panel in PANELS:
        select_panel(page, panel)
        m = measure(page)
        assert (
            m["docScroll"] <= m["docClient"] + RECT_TOLERANCE
        ), f"{locale}/{panel}: {overflow_row(m)}"
        assert (
            m["bodyScroll"] <= m["docClient"] + RECT_TOLERANCE
        ), f"{locale}/{panel}: {overflow_row(m)}"
        for button in m["buttons"]:
            name = button["id"].replace("tab-", "")
            label = f"{locale}/{panel}/{name}"
            # The shipped translation, not a shortened copy of it.
            assert button["labelText"] == labels[name], f"{label}: {button['labelText']!r}"
            assert button["height"] >= MIN_TARGET, label
            for part in (*button["texts"], button["icon"]):
                assert part["left"] >= button["left"] - RECT_TOLERANCE, f"{label}: clipped at start"
                assert part["right"] <= button["right"] + RECT_TOLERANCE, f"{label}: clipped at end"
                assert part["left"] >= -RECT_TOLERANCE, f"{label}: off screen"
                assert part["right"] <= m["docClient"] + RECT_TOLERANCE, f"{label}: off screen"
        for offset in horizontal_offsets(m["buttons"]):
            assert offset >= MIN_GAP - RECT_TOLERANCE, f"{locale}/{panel}: {offset} px apart"


@pytest.mark.e2e
@pytest.mark.parametrize("width,height", WIDE)
def test_server_tab_row_keeps_the_desktop_treatment(
    authenticated_page: Page, base_url: str, width: int, height: int
) -> None:
    """At 1024 and 1440 the row is still the single line of underlined tabs."""
    page = authenticated_page
    page.set_viewport_size({"width": width, "height": height})
    open_server_page(page, base_url)

    tokens = contrast.theme_tokens("dark")
    accent = rgb(tokens["accent"])

    for theme in THEMES:
        apply_theme(page, theme)
        select_panel(page, "protocols")
        m = measure(page)
        where = f"{width}/{theme}"
        assert m["docScroll"] <= m["docClient"] + RECT_TOLERANCE, f"{where}: {overflow_row(m)}"
        buttons = assert_shipped_tab_row(m, where)

        # One line: every button shares the row's baseline and height.
        tops = {round(button["top"], 2) for button in buttons}
        assert len(tops) == 1, f"{where}: the row wrapped to {tops}"
        for button in buttons:
            assert button["height"] >= MIN_TARGET, f"{where}/{button['id']}: {button['height']}"
            assert button["paddingLeft"] == f"{WIDE_PADDING_INLINE}px", f"{where}/{button['id']}"
            assert button["paddingRight"] == f"{WIDE_PADDING_INLINE}px", f"{where}/{button['id']}"
        for offset in horizontal_offsets(buttons):
            assert (
                abs(offset - WIDE_GAP) <= RECT_TOLERANCE
            ), f"{where}: the desktop gap became {offset} px"

        # The desktop current state is the underline, not the phone pill.
        for button in buttons:
            label = f"{where}/{button['id']}"
            assert button["borderRadius"] == "0px", f"{label}: radius {button['borderRadius']}"
            assert button["backgroundImage"] == "none", label
            if button["active"]:
                assert button["borderBottomWidth"] == "2px", label
                assert (
                    button["borderBottomColor"] == accent
                ), f"{label}: {button['borderBottomColor']}"
                assert button["fontWeight"] == "600", label
            else:
                assert button["borderBottomWidth"] == "2px", label
                assert button["fontWeight"] == "500", label
            for part in (*button["texts"], button["icon"]):
                assert part["right"] <= m["docClient"] + RECT_TOLERANCE, f"{label}: off screen"


@pytest.mark.e2e
def test_server_focused_tab_stays_clear_of_the_shell_bars(
    authenticated_page: Page, base_url: str
) -> None:
    """On a short phone viewport focus brings each tab clear of both shell bars."""
    page = authenticated_page
    page.set_viewport_size({"width": SHORT_PHONE[0], "height": SHORT_PHONE[1]})
    open_server_page(page, base_url)

    bars = page.evaluate(
        "() => {"
        "  const top = document.querySelector('.mobile-topbar');"
        "  const bottom = document.querySelector('.mobile-bottom-bar');"
        "  return {"
        "    top: top ? top.getBoundingClientRect().bottom : 0,"
        "    bottom: bottom ? bottom.getBoundingClientRect().top : window.innerHeight,"
        "  };"
        "}"
    )
    assert (
        bars["top"] > 0 and bars["bottom"] < SHORT_PHONE[1]
    ), f"the shell bars are not rendered: {bars}"

    for tab in PANELS:
        page.focus(f"#tab-{tab}")
        page.wait_for_function(
            "id => document.activeElement && document.activeElement.id === id",
            arg=f"tab-{tab}",
        )
        box = page.evaluate(
            "id => {"
            "  const r = document.getElementById(id).getBoundingClientRect();"
            "  return {top: r.top, bottom: r.bottom, left: r.left, right: r.right};"
            "}",
            f"tab-{tab}",
        )
        assert (
            box["top"] - FOCUS_ENVELOPE >= bars["top"]
        ), f"{tab}: under the top bar: {box} vs {bars}"
        assert (
            box["bottom"] + FOCUS_ENVELOPE <= bars["bottom"]
        ), f"{tab}: under the bottom bar: {box} vs {bars}"

    # Enter and Space select the focused tab and leave focus on the control.
    for key, expected in (("Enter", "management"), (" ", "protocols")):
        page.focus(f"#tab-{expected}")
        page.keyboard.press(key)
        page.wait_for_function(
            "panel => {"
            "  const grid = document.getElementById(panel + '-grid');"
            "  return !!grid && !grid.classList.contains('hidden');"
            "}",
            arg=expected,
        )
        assert page.evaluate("() => document.activeElement.id") == f"tab-{expected}"
        assert (
            page.evaluate("() => document.querySelectorAll('[aria-current=\"true\"]').length") == 1
        )


# The two R2 findings: motion and decorative-icon semantics.

# A synchronous sample in one task. `before` is the resting state, `immediate` is
# read in the same task as the click — a running transition reports its START
# value there, an immediate change reports the settled one — and `settled` is read
# after the tabs stop animating. `running` is counted before the first await, so
# it is the number of transitions the click actually created.
SWITCH_PROBE = r"""async (id) => {
  const tabs = () => [...document.querySelectorAll('.nav-tab')];
  const read = () => {
    const s = getComputedStyle(document.getElementById(id));
    return {
      fontWeight: s.fontWeight,
      color: s.color,
      boxShadow: s.boxShadow,
      borderBottomColor: s.borderBottomColor,
      backgroundImage: s.backgroundImage,
    };
  };
  const before = read();
  document.getElementById(id).click();
  const immediate = read();
  const running = tabs()
    .flatMap(tab => tab.getAnimations())
    .filter(animation => animation.playState === 'running').length;
  const started = performance.now();
  while (
    tabs().some(tab => tab.getAnimations().some(a => a.playState === 'running')) &&
    performance.now() - started < 2000
  ) {
    await new Promise(resolve => requestAnimationFrame(resolve));
  }
  return {
    before: before,
    immediate: immediate,
    settled: read(),
    running: running,
    reducedMotion: matchMedia('(prefers-reduced-motion: reduce)').matches,
    panelVisible: !document
      .getElementById(id.replace('tab-', '') + '-grid')
      .classList.contains('hidden'),
  };
}"""

# What one tab button renders and what it is called, without touching semantics.
TAB_A11Y_PROBE = r"""(id) => {
  const btn = document.getElementById(id);
  const count = btn.querySelector('[id$="-count"]');
  const icon = btn.querySelector('svg.icon');
  const box = icon ? icon.getBoundingClientRect() : null;
  let label = '';
  const walker = document.createTreeWalker(btn, NodeFilter.SHOW_TEXT);
  let node;
  while ((node = walker.nextNode())) {
    if (node.parentElement && /-count$/.test(node.parentElement.id || '')) continue;
    label += node.nodeValue || '';
  }
  return {
    label: label.replace(/\s+/g, ' ').trim(),
    count: count ? count.textContent.trim() : '',
    iconWidth: box ? box.width : 0,
    iconHeight: box ? box.height : 0,
  };
}"""

# Chromium exposes a bare decorative `<svg>` as an unnamed graphic; a fix that
# hides it must leave no such child in the button's accessibility subtree.
GRAPHIC_ROLES = frozenset({"image", "img", "SvgRoot"})

# Per width, the state a switch must produce. The two treated widths are the
# phone pill and the desktop underline; 1440 shares the desktop treatment.
EXPECTED_STATE = {
    390: {"fontWeight": "600", "color": "rgb(255, 255, 255)"},
    1024: {"fontWeight": "600"},
}


def accessibility_subtree(page: Page, selector: str) -> list[dict]:
    """The non-ignored and ignored accessibility nodes of one element's subtree.

    Read through CDP because the question is what the accessibility tree holds,
    not what the DOM says: an `aria-hidden` subtree is invisible to a screen
    reader while its markup is unchanged, and only the tree shows that.
    """
    client = page.context.new_cdp_session(page)
    try:
        client.send("Accessibility.enable")
        document = client.send("DOM.getDocument", {"depth": 0})
        found = client.send(
            "DOM.querySelector", {"nodeId": document["root"]["nodeId"], "selector": selector}
        )
        assert found["nodeId"], f"{selector} is not in the document"
        tree = client.send("Accessibility.queryAXTree", {"nodeId": found["nodeId"]})
    finally:
        client.detach()
    return [
        {
            "role": (node.get("role") or {}).get("value", ""),
            "name": (node.get("name") or {}).get("value", ""),
            "ignored": bool(node.get("ignored")),
        }
        for node in tree["nodes"]
    ]


@pytest.mark.e2e
@pytest.mark.parametrize("width,height", [PHONE, WIDE[0]])
def test_server_tab_state_change_is_immediate_under_reduced_motion(
    authenticated_page: Page, base_url: str, width: int, height: int
) -> None:
    """A reader who asked for less motion gets the new tab state without a fade."""
    page = authenticated_page
    page.set_viewport_size({"width": width, "height": height})

    # The control first: with motion allowed, the same probe must SEE a
    # transition. Without it, "no transition" below could just mean an oracle
    # that cannot detect one.
    page.emulate_media(reduced_motion="no-preference")
    open_server_page(page, base_url)
    settle(page)
    allowed = page.evaluate(SWITCH_PROBE, "tab-management")
    assert allowed["reducedMotion"] is False, allowed
    assert allowed["panelVisible"] is True, allowed
    assert allowed["before"]["fontWeight"] != allowed["settled"]["fontWeight"], allowed
    assert allowed["running"] > 0, f"the ordinary transition is gone: {allowed}"
    assert (
        allowed["immediate"] != allowed["settled"]
    ), f"the probe read the settled state before the transition ran: {allowed}"

    page.emulate_media(reduced_motion="reduce")
    for tab in PANELS:
        open_server_page(page, base_url)  # a fresh page rests on Protocols
        if tab == "protocols":
            select_panel(page, "management")  # so the probe starts from a resting tab
        settle(page)
        probe = page.evaluate(SWITCH_PROBE, f"tab-{tab}")
        where = f"{width}/{tab}"
        assert probe["reducedMotion"] is True, f"{where}: reduced motion was not emulated: {probe}"
        assert probe["panelVisible"] is True, f"{where}: the tab did not select its panel: {probe}"
        assert (
            probe["before"]["fontWeight"] != probe["settled"]["fontWeight"]
        ), f"{where}: the tab was already current, so there was no state change: {probe}"
        assert (
            probe["running"] == 0
        ), f"{where}: {probe['running']} transition(s) still started under reduced motion: {probe}"
        assert probe["immediate"] == probe["settled"], (
            f"{where}: the state change was not immediate: immediate "
            f"{probe['immediate']} vs settled {probe['settled']}"
        )
        for prop, expected in EXPECTED_STATE[width].items():
            assert (
                probe["settled"][prop] == expected
            ), f"{where}: {prop} is {probe['settled'][prop]}"


@pytest.mark.e2e
@pytest.mark.parametrize("theme", THEMES)
def test_server_tab_icons_are_decorative_in_the_accessibility_tree(
    authenticated_page: Page, base_url: str, theme: str
) -> None:
    """Each tab is one named button; its icon is painted but not announced."""
    page = authenticated_page
    page.set_viewport_size({"width": PHONE[0], "height": PHONE[1]})
    open_server_page(page, base_url)
    apply_theme(page, theme)

    for tab in PANELS:
        select_panel(page, tab)
        details = page.evaluate(TAB_A11Y_PROBE, f"tab-{tab}")
        label = f"{theme}/{tab}"
        # The icon is still drawn — hiding it from the tree is not removing it.
        assert details["iconWidth"] > 0 and details["iconHeight"] > 0, f"{label}: {details}"
        nodes = accessibility_subtree(page, f"#tab-{tab}")
        live = [node for node in nodes if not node["ignored"]]
        buttons = [node for node in live if node["role"] == "button"]
        assert len(buttons) == 1, f"{label}: expected one button in the subtree: {nodes}"
        name = buttons[0]["name"]
        assert (
            details["label"] and details["label"] in name
        ), f"{label}: the accessible name {name!r} lost the visible label {details['label']!r}"
        if details["count"]:
            assert (
                details["count"] in name
            ), f"{label}: the accessible name {name!r} lost the visible count {details['count']!r}"
        graphics = [node for node in live if node["role"] in GRAPHIC_ROLES]
        assert (
            not graphics
        ), f"{label}: the decorative icon is still in the accessibility tree: {graphics}"


# ---------------------------------------------------------------------------
# The Hosting card's association controls at the 320 CSS px review floor.
#
# The verdict measured the Russian preview control running past its card: at 320 the
# document widened to 328 px, the card ended at 304 and the button at 327.94, so its right
# edge was 7.94 px past the viewport. English, French, Chinese and Persian all fitted at 320,
# and every locale fitted at 343. The cause is the shared .btn rule's white-space: nowrap on
# a label that is a whole sentence in some locales, so the control grew past the card rather
# than letting the label take a second line.
#
# The fix is that wrap, scoped to this one section: nothing is hidden, and the label's size
# is still the card's button scale.
# ---------------------------------------------------------------------------

HOSTING_CARD = "#gigahostCard"
ASSOCIATION_SECTION = "#gigahostAssociationSection"

# Every control in the section whose label is a phrase rather than a word. All three are
# measured, because the revealed ones are as likely to overflow as the always-visible one
# and a test that only measured the preview would miss them.
ASSOCIATION_CONTROLS = (
    "btnGigahostAssociationPreview",
    "gigahostAssociationUnlistedChoice",
    "btnGigahostAssociationConfirm",
)

# The floor this case holds, and the width the defect was measured at.
REFLOW_FLOOR = 320
# A width at which no association label is constrained, used as the size reference: the
# contract is that a narrow viewport reflows this text and does not shrink it.
REFERENCE_WIDTH = 1440

ASSOCIATION_PROBE = """() => {
  const box = el => {
    if (!el) return null;
    const r = el.getBoundingClientRect();
    return {left: r.left, right: r.right, top: r.top, bottom: r.bottom,
            width: r.width, height: r.height};
  };
  const section = document.querySelector('#gigahostAssociationSection');
  const card = document.querySelector('#gigahostCard');
  const control = (id) => {
    const el = document.getElementById(id);
    if (!el) return null;
    const style = getComputedStyle(el);
    const b = box(el);
    return {
      box: b,
      whiteSpace: style.whiteSpace,
      fontSize: style.fontSize,
      // How many line boxes the control's own text occupies.
      lines: (() => {
        const range = document.createRange();
        range.selectNodeContents(el);
        return new Set([...range.getClientRects()].filter(r => r.width || r.height)
          .map(r => Math.round(r.top))).size;
      })(),
      label: (el.textContent || '').trim(),
    };
  };
  const label = document.querySelector('#btnGigahostAssociationPreview > span');
  const labelRects = [];
  if (label) {
    const range = document.createRange();
    range.selectNodeContents(label);
    for (const r of range.getClientRects()) {
      if (r.width || r.height) labelRects.push({top: r.top, bottom: r.bottom, right: r.right});
    }
  }
  return {
    docScroll: document.documentElement.scrollWidth,
    docClient: document.documentElement.clientWidth,
    bodyScroll: document.body.scrollWidth,
    card: box(card),
    section: box(section),
    previewLabelRects: labelRects,
    controls: Object.fromEntries(
      ['btnGigahostAssociationPreview','gigahostAssociationUnlistedChoice','btnGigahostAssociationConfirm']
        .map(id => [id, control(id)])),
  };
}"""


def open_servers_page(page: Page, base_url: str, lang: str, width: int) -> None:
    """Load the Servers page at one width and locale, with the Hosting card present."""
    page.set_viewport_size({"width": width, "height": 1000})
    page.goto(f"{base_url}/?lang={lang}")
    page.wait_for_selector(HOSTING_CARD)
    page.wait_for_function("() => document.styleSheets.length >= 8")
    # The association card is administrator-only, so its absence here would make every
    # measurement below vacuous rather than failing.
    assert (
        page.locator(ASSOCIATION_SECTION).count() == 1
    ), "the association section is not on the page; this case would measure nothing"


@pytest.mark.e2e
@pytest.mark.parametrize("locale", LOCALES)
def test_hosting_association_controls_fit_the_reflow_floor(
    authenticated_page: Page, base_url: str, locale: str
) -> None:
    """Every locale's association controls fit inside the card at 320 CSS px.

    The controls are measured with the optional choice and the confirm control revealed,
    because those are the states the preview step puts the operator in and they carry the
    longest labels in the section.
    """
    page = authenticated_page
    open_servers_page(page, base_url, locale, REFLOW_FLOOR)
    # Reveal the two post-preview controls through their own class, which is the state the
    # preview step produces; the reveal behaviour itself is covered elsewhere.
    page.evaluate(
        "() => { for (const id of ['gigahostAssociationUnlistedChoice', 'btnGigahostAssociationConfirm']) {"
        " const el = document.getElementById(id); if (el) el.classList.remove('hidden'); } }"
    )
    m = page.evaluate(ASSOCIATION_PROBE)

    # The same controls at a width where no label was ever constrained, which is the size
    # reference: a narrow viewport may reflow this text, it may not shrink it.
    page.set_viewport_size({"width": REFERENCE_WIDTH, "height": 1000})
    page.wait_for_function("() => document.getAnimations().every(a => a.playState !== 'running')")
    page.evaluate(
        "() => { for (const id of ['gigahostAssociationUnlistedChoice', 'btnGigahostAssociationConfirm']) {"
        " const el = document.getElementById(id); if (el) el.classList.remove('hidden'); } }"
    )
    reference = page.evaluate(ASSOCIATION_PROBE)
    page.set_viewport_size({"width": REFLOW_FLOOR, "height": 1000})
    page.wait_for_function("() => document.getAnimations().every(a => a.playState !== 'running')")

    # No horizontal document scroll: the defect widened the document to 328 for Russian.
    assert m["docScroll"] <= m["docClient"] + RECT_TOLERANCE, (
        f"{locale}: the document scrolls sideways at {REFLOW_FLOOR}: "
        f"{m['docScroll']} > {m['docClient']}"
    )
    assert m["bodyScroll"] <= m["docClient"] + RECT_TOLERANCE, (
        f"{locale}: the body scrolls sideways at {REFLOW_FLOOR}: "
        f"{m['bodyScroll']} > {m['docClient']}"
    )

    card, section = m["card"], m["section"]
    assert card and section, f"{locale}: the Hosting card or its section is missing"
    for control_id in ASSOCIATION_CONTROLS:
        got = m["controls"].get(control_id)
        assert got and got["box"], f"{locale}/{control_id}: the control is not on the page"
        label = f"{locale}/{control_id}"
        # Inside the card it belongs to, measured with a sub-pixel tolerance.
        assert (
            got["box"]["left"] >= card["left"] - RECT_TOLERANCE
        ), f"{label}: starts left of the card"
        assert (
            got["box"]["right"] <= card["right"] + RECT_TOLERANCE
        ), f"{label}: ends {got['box']['right'] - card['right']:.2f} px past the card"
        # And on screen, which is the defect the verdict measured.
        assert (
            got["box"]["right"] <= m["docClient"] + RECT_TOLERANCE
        ), f"{label}: ends {got['box']['right'] - m['docClient']:.2f} px past the viewport"
        assert got["box"]["left"] >= -RECT_TOLERANCE, f"{label}: starts off screen"
        # The wrap is allowed but nothing is shrunk to make it fit. The size is compared
        # with the size this control has at a width where it was never constrained, which
        # is the contract: a narrower viewport may reflow text, it may not shrink it.
        reference_control = reference["controls"].get(control_id)
        assert reference_control, f"{label}: the reference width did not render this control"
        assert got["fontSize"] == reference_control["fontSize"], (
            f"{label}: the label was resized from {reference_control['fontSize']} to "
            f"{got['fontSize']} to make it fit, which the reflow contract forbids"
        )
        # A control that wraps grows taller; one that fits keeps its single-line height.
        # Neither may collapse, which is what a squeezed control does.
        assert got["box"]["height"] >= reference_control["box"]["height"] - RECT_TOLERANCE, (
            f"{label}: the control shrank from {reference_control['box']['height']:.1f} px to "
            f"{got['box']['height']:.1f} px"
        )

    # A wrapped label must be painted inside its own control, not clipped by it.
    preview = m["controls"]["btnGigahostAssociationPreview"]["box"]
    for rect in m["previewLabelRects"]:
        assert (
            rect["right"] <= preview["right"] + RECT_TOLERANCE
        ), f"{locale}: the preview label is clipped at its right edge: {rect} vs {preview}"
        assert (
            rect["top"] >= preview["top"] - RECT_TOLERANCE
        ), f"{locale}: the preview label is clipped at the top: {rect} vs {preview}"
        assert (
            rect["bottom"] <= preview["bottom"] + RECT_TOLERANCE
        ), f"{locale}: the preview label is clipped at the bottom: {rect} vs {preview}"


@pytest.mark.e2e
def test_russian_hosting_fits_at_the_floor_it_used_to_need_343_for(
    authenticated_page: Page, base_url: str
) -> None:
    """The measured comparison for this fix, on the locale that failed.

    Russian required 343 px before this change and fitted at nothing narrower. This case
    asserts the two facts that make the fix real rather than a tolerance change: at 320 the
    document does not scroll, and every control stays inside the card - and the label really
    did wrap, so the fit did not come from hiding or shrinking text.
    """
    page = authenticated_page
    open_servers_page(page, base_url, "ru", REFLOW_FLOOR)
    m = page.evaluate(ASSOCIATION_PROBE)

    assert (
        m["docScroll"] <= m["docClient"] + RECT_TOLERANCE
    ), f"ru at {REFLOW_FLOOR} still scrolls sideways: {m['docScroll']} > {m['docClient']}"
    preview = m["controls"]["btnGigahostAssociationPreview"]
    assert (
        preview["box"]["right"] <= m["card"]["right"] + RECT_TOLERANCE
    ), f"ru: the preview ends {preview['box']['right'] - m['card']['right']:.2f} px past the card"
    assert preview["whiteSpace"] == "normal", (
        f"ru: the preview keeps the shared nowrap rule ({preview['whiteSpace']}), "
        "so a sentence-sized label cannot wrap"
    )
    assert preview["lines"] >= 2, (
        f"ru: this locale's label fits one line at {REFLOW_FLOOR} ({preview['label']!r}), "
        "so the measurement is no longer exercising the wrap"
    )
