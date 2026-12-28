"""Read-only E2E checks for the VPN health surface and its diagnostics disclosure.

#1006 merged the VPN overview, inventory and diagnostics back into one page at
/vpn, so the health headline and the four signals are two surfaces of one
document: the headline sits with the operational picture above the fold, and the
actionable problem rows belong to the Diagnostics section. The neighbouring
``test_vpn_diagnostics.py`` suite keeps the lifecycle, historical-chart and API
coverage, and supplies the disclosure opener used here.
"""

import re

import pytest
from playwright.sync_api import Page, expect

from tests.e2e.conftest import api_get
from tests.e2e.test_vpn_diagnostics import _ensure_diagnostics_open


@pytest.mark.e2e
def test_vpn_dashboard_navigation_and_banner(authenticated_page: Page, base_url: str) -> None:
    """Navigate to Diagnostics -> sees headline forwarder health status banner."""
    page = authenticated_page
    page.goto(f"{base_url}/vpn#diagnostics")
    page.wait_for_load_state("networkidle")

    # Verify not redirected to login, and that the arrival is the section it named.
    assert "/login" not in page.url
    assert page.url.endswith("/vpn#diagnostics")

    # One visible health status. The four signals are one row of the same document,
    # so they are counted once rather than asserted absent.
    expect(page.locator("[data-signal]")).to_have_count(4)
    for loc in ("#vpn-fwd-status-badge", "#vpn-fwd-status-text", "#vpn-fwd-headline-summary"):
        expect(page.locator(loc)).to_be_visible()
    expect(page.locator("#vpn-forwarder-card #vpn-kpi-throughput")).to_have_count(0)
    expect(page.locator("#vpn-fwd-tech-details")).to_have_count(0)
    expect(page.locator("#vpn-fwd-summary-header")).to_have_count(0)
    expect(page.locator("#vpn-active-tunnels")).to_have_count(0)


@pytest.mark.e2e
def test_vpn_overview_signals(authenticated_page: Page, base_url: str) -> None:
    """Navigate to /vpn -> exactly four overview signals, no duplicated KPI tiles."""
    page = authenticated_page
    page.goto(f"{base_url}/vpn")
    page.wait_for_load_state("networkidle")

    signals = page.locator("[data-signal]")
    expect(signals).to_have_count(4)
    # The merge puts the health headline and the four signals in one Overview, and
    # the Advanced Diagnostics panel in Diagnostics: both render exactly once, and the
    # panel is closed on arrival rather than duplicating the headline.
    expect(page.locator("#vpn-forwarder-card")).to_have_count(1)
    expect(page.locator("#vpn-diagnostics")).to_have_count(1)
    expect(page.locator("#vpn-diagnostics")).to_be_hidden()
    assert ["backends", "sessions", "throughput", "transferred"] == [
        signals.nth(i).get_attribute("data-signal") for i in range(4)
    ]
    # The fourth card is Transferred; the retired Dataplane drops card and its
    # nodes must not render anywhere on the page.
    expect(page.locator('[data-signal="drops"]')).to_have_count(0)
    expect(page.locator("#vpn-signal-drops-value")).to_have_count(0)
    expect(page.locator("#vpn-signal-drops-sub")).to_have_count(0)

    # No retired KPI tile survives.
    for key in (
        "throughput routes-sessions queue-pressure packet-loss "
        "client-engine peer-sync backends slow-writes"
    ).split():
        expect(page.locator(f"#vpn-kpi-{key}")).to_have_count(0)

    # The Sessions signal is the LIVE count; configured/synchronized peers are a
    # different population and must never be substituted for it.
    status_data = api_get(page, "/api/vpn/status")
    live = status_data.get("connected_sessions")
    sessions_value = page.locator("#vpn-sessions")
    if isinstance(live, int):
        expect(sessions_value).to_have_text(str(live))
    else:
        expect(sessions_value).to_have_text("Not measured")

    # An unmeasured value reads as text, never a numeric zero or a healthy badge.
    throughput_text = page.locator("#vpn-signal-throughput-value").inner_text().strip()
    rates = status_data.get("rates") or {}
    if rates.get("available") is not True:
        assert throughput_text == "Not measured"

    # The fourth Overview card is Transferred: the cumulative both-direction total
    # from the status sample, formatted by the shipped byte formatter, or the
    # explicit not-measured state when no usable counters are present.
    expect(page.locator('[data-signal="transferred"] .stat-card-title')).to_have_text("Transferred")
    transferred_value = page.locator("#vpn-signal-transferred-value")
    rx_bytes = status_data.get("rx_bytes")
    tx_bytes = status_data.get("tx_bytes")
    if (
        status_data.get("forwarder_available") is False
        or not isinstance(rx_bytes, int)
        or not isinstance(tx_bytes, int)
    ):
        expect(transferred_value).to_have_text("Not measured")
    else:
        expected = page.evaluate("(n) => Telemetry.formatBytes(n)", rx_bytes + tx_bytes)
        expect(transferred_value).to_have_text(expected)


@pytest.mark.e2e
def test_vpn_diagnostic_panels(authenticated_page: Page, base_url: str) -> None:
    """Navigate to Diagnostics -> verifies diagnostic telemetry panel fields."""
    page = authenticated_page
    page.goto(f"{base_url}/vpn#diagnostics")
    page.wait_for_load_state("networkidle")

    # Closed by default: nothing opens it for the operator.
    expect(page.locator("#vpn-diagnostics")).to_be_hidden()
    expect(page.locator("#vpn-advanced-entry")).to_have_attribute("aria-expanded", "false")
    _ensure_diagnostics_open(page)

    # One disclosure with three ordered sections.
    for section in ("#vpn-traffic-performance", "#vpn-routing-drops", "#vpn-runtime-details"):
        expect(page.locator(section)).to_be_visible()
    boxes = [
        page.locator(s).bounding_box()
        for s in ("#vpn-traffic-performance", "#vpn-routing-drops", "#vpn-runtime-details")
    ]
    assert boxes[0] is not None and boxes[1] is not None and boxes[2] is not None
    assert boxes[0]["y"] < boxes[1]["y"] < boxes[2]["y"]

    # The default percentile is the recent forward-write reservoir, not the
    # historical global one; #vpn-diag-lat-max is a DIFFERENT row that carries the
    # aggregate maximum write duration and is expected to be present.
    expect(page.locator("#vpn-diag-lat-max")).to_be_visible()

    diag_fields = (
        "throughput packet-rate ewma5m ewma1h lat-percentiles lat-max queue-occ "
        "queue-peak queue-dwell drops-client drops-return drops-total engine-status "
        "peers-status hs-freshness routing-counts res-cpu res-mem res-fd "
        "write-stalls-recent write-stalls-total"
    ).split()
    for f in diag_fields:
        expect(page.locator(f"#vpn-diag-{f}")).to_be_visible()

    # The four aggregate values the compact redesign had left without a surface.
    # Each must show a real value or the explicit not-measured text, never a blank.
    status = api_get(page, "/api/vpn/status")
    rates = status.get("rates") or {}
    latency = status.get("forward_latency") or {}
    queue = status.get("queue_pressure") or {}

    pps_text = page.locator("#vpn-diag-packet-rate").inner_text().strip()
    pps_ok = (
        rates.get("available") is True
        and isinstance(rates.get("rx_pps"), (int, float))
        and isinstance(rates.get("tx_pps"), (int, float))
    )
    if pps_ok:
        assert re.search(r"\d", pps_text), f"aggregate packet rate missing a value: {pps_text!r}"
        assert "pps" in pps_text, f"aggregate packet rate missing its unit: {pps_text!r}"
    else:
        assert pps_text == "Not measured", f"unavailable rate must read not measured: {pps_text!r}"

    dwell_text = page.locator("#vpn-diag-queue-dwell").inner_text().strip()
    if isinstance(queue.get("total_seconds_above_50"), (int, float)):
        assert re.search(r"\d", dwell_text), f"queue dwell missing a value: {dwell_text!r}"
    else:
        assert dwell_text == "Not measured", f"absent dwell must read not measured: {dwell_text!r}"

    total_text = page.locator("#vpn-diag-write-stalls-total").inner_text().strip()
    if isinstance(latency.get("stalls"), (int, float)):
        assert re.search(r"\d", total_text), f"cumulative stalls missing a value: {total_text!r}"
    else:
        assert (
            total_text == "Not measured"
        ), f"absent cumulative stalls must read not measured: {total_text!r}"

    max_text = page.locator("#vpn-diag-lat-max").inner_text().strip()
    max_ms = latency.get("max_ms")
    if isinstance(max_ms, (int, float)) and max_ms > 0:
        assert re.search(r"\d", max_text), f"aggregate max duration missing a value: {max_text!r}"
    else:
        # max_ms is the max over completed writes and starts at 0, so 0 is not a
        # measurement and must not be printed as a sampled zero.
        assert max_text == "Not measured", f"unprovable max must read not measured: {max_text!r}"

    # The retired slow-write tile's raw value survives here: an aggregate recent
    # stall count with the horizon it covers. A bare label is not a value, so the
    # copy must carry a number (or the explicit not-measured text).
    stall_text = page.locator("#vpn-diag-write-stalls-recent").inner_text().strip()
    stall_window = (api_get(page, "/api/vpn/status").get("forward_latency") or {}).get(
        "stalls_window_sec"
    )
    if isinstance(stall_window, (int, float)) and stall_window > 0:
        assert re.search(
            r"\d", stall_text
        ), f"aggregate stall count missing a value: {stall_text!r}"
    else:
        assert (
            stall_text == "Not measured"
        ), f"stall count with no horizon must read not measured: {stall_text!r}"

    # An unsampled percentile must read as not measured, never 0.0 ms.
    lat_text = page.locator("#vpn-diag-lat-percentiles").inner_text().strip()
    p95_samples = (api_get(page, "/api/vpn/status").get("forward_latency") or {}).get(
        "p95_health_samples"
    )
    if not isinstance(p95_samples, int) or p95_samples <= 0:
        assert lat_text == "Not measured"

    for obsolete in (
        "#vpn-diag-packets",
        "#vpn-diag-res-goroutines",
        "#vpn-diag-res-gc",
    ):
        expect(page.locator(obsolete)).to_have_count(0)


@pytest.mark.e2e
def test_vpn_route_disclosure_badge_names_its_population(
    authenticated_page: Page, base_url: str
) -> None:
    """The route fold's badge names the population it counted, in both toggle states.

    Issue #1016 (second half). The disclosure heading names problem routes, while the
    badge beside it changed population with the toggle: problem routes by default and
    every route once "Show All Routes" is on. On a healthy fleet it therefore rendered
    a bare total-route count directly beside a heading about problems, which reads as
    "22 problems" over an empty problem list.

    This check supplies 22 healthy routes and no problem route at the status boundary,
    so the two populations differ in a way the assertions can tell apart, then drives
    the real toggle. Both states must carry a labelled count, the two labels must
    differ, and neither may be a bare numeral.
    """
    page = authenticated_page

    def healthy_routes(n: int) -> list[dict]:
        return [
            {
                "peer_key": f"peer{i:02d}…",
                "assigned_ip": f"10.8.0.{(i % 250) + 2}",
                "occupancy": 3 + (i % 7),
                "capacity": 1024,
                "high_water": 12,
                "drops": 0,
                "queue_full_drops_recent": 0,
                "write_errors_recent": 0,
                "write_stalls_recent": 0,
                "p95_write_ms": 2.5,
                "p95_write_samples": 40,
                "write_count": 1200 + i,
                "has_pressure": False,
                "pressure_note": "",
                "traffic": {"available": True, "rx_bps": 120000 + i, "tx_bps": 90000 + i},
            }
            for i in range(n)
        ]

    routes = healthy_routes(22)
    page.route(
        "**/api/vpn/status",
        lambda route: route.fulfill(
            json={
                "forwarder_available": True,
                "listener_running": True,
                "forwarder_queue_capacity": 1024,
                "all_routes": routes,
                "problem_routes": [],
                "health_assessment": {
                    "status": "HEALTHY",
                    "summary_key": "vpn_diag_summary_healthy",
                    "actionable_problems": [],
                    "conditions": [],
                },
            }
        ),
    )

    page.goto(f"{base_url}/vpn#diagnostics")
    page.wait_for_load_state("networkidle")
    # Readiness is about the SAMPLE having landed, not about this change's attributes:
    # a predicate on the new labels would time out on the pre-fix build instead of
    # letting the label assertion below report the defect.
    page.wait_for_function(
        "() => { const s = vpnCurrentStatusSample();"
        " return !!s && Array.isArray(s.all_routes) && s.all_routes.length === 22; }"
    )
    _ensure_diagnostics_open(page)

    fold = page.locator("#vpn-fwd-routes-details")
    if not fold.evaluate("el => el.open"):
        # The "Show All Routes" control lives INSIDE the summary, so a centre click
        # lands on it, toggles the population and leaves the fold closed. Click the
        # summary's leading edge, which belongs to the disclosure itself.
        fold.locator("summary").click(position={"x": 8, "y": 8})
    expect(fold).to_have_js_property("open", True)

    badge = page.locator("#vpn-fwd-routes-badge")
    toggle = page.locator("#vpn-routes-toggle-all-btn")

    def assert_labelled(state: str) -> str:
        text = badge.inner_text().strip()
        assert not re.fullmatch(
            r"\d+", text
        ), f"the route badge rendered a bare numeral in the {state} state: {text!r}"
        assert re.search(
            r"\d", text
        ), f"the labelled badge lost its measured count in the {state} state: {text!r}"
        return text

    # Default state: the problem-route population the heading names.
    problem_text = assert_labelled("problem-routes")
    assert problem_text.endswith(
        "0"
    ), f"no problem route exists here, so the problem count must be 0: {problem_text!r}"
    expect(badge).to_have_attribute("data-count-population", "problem")

    # The reported state: "Show All Routes" selected on a healthy fleet.
    toggle.click()
    all_text = assert_labelled("all-routes")
    expect(badge).to_have_attribute("data-count-population", "all")
    assert all_text.endswith("22"), f"the all-routes state must count every route: {all_text!r}"
    assert all_text != problem_text, (
        "the two states mean different things and must not read the same: "
        f"{all_text!r} vs {problem_text!r}"
    )

    # Back to the problem list: the labelled form returns with the population.
    toggle.click()
    expect(badge).to_have_attribute("data-count-population", "problem")
    assert assert_labelled("problem-routes again") == problem_text

    # The heading is untouched: this names the number, it does not rename the fold.
    heading = fold.locator("summary .vpn-fold-label > span").first
    expect(heading).not_to_be_empty()
