"""Drive the deferred VPN charts in the pull request's panel-only browser job."""

from urllib.parse import urlsplit

import pytest
from playwright.sync_api import Page, expect


@pytest.mark.e2e
def test_opening_diagnostics_loads_charts_and_switches_history_range(
    authenticated_page: Page, base_url: str
) -> None:
    page = authenticated_page
    # Supply measured history at the status API boundary, not by calling a chart
    # global. The real page must load charts.js and paint the held status sample.
    points = [
        {"t": 1_700_000_000_000 + 15_000 * i, "traffic_available": True, "rx_bps": bps}
        for i, bps in enumerate((800, 1600, 2400))
    ]
    page.route(
        "**/api/vpn/status",
        lambda route: route.fulfill(
            json={
                "forwarder_available": True,
                "historical_series": {"window_15m": points[:2], "window_1h": points},
            }
        ),
    )

    def is_chart_module(url: str) -> bool:
        return urlsplit(url).path == "/static/js/vpn/charts.js"

    requests: list[str] = []
    page.on("request", lambda request: requests.append(request.url))
    page.goto(f"{base_url}/vpn")
    page.wait_for_function(
        "() => vpnCurrentStatusSample()?.historical_series?.window_15m.length === 2"
    )
    panel = page.locator("#vpn-diagnostics")
    expect(panel).to_be_hidden()
    assert not any(is_chart_module(url) for url in requests)

    with page.expect_response(
        lambda response: is_chart_module(response.url), timeout=5000
    ) as asset:
        page.locator("#vpn-advanced-entry").click()
    assert asset.value.ok
    expect(panel).to_be_visible()
    expect(panel.locator("#vpn-chart-throughput svg path").first).to_be_visible()
    badge = panel.locator("#vpn-chart-throughput-badges")
    expect(badge).to_have_text("Current: 200 B/s | Peak: 200 B/s")

    hour = panel.get_by_role("button", name="1h", exact=True)
    hour.click()
    expect(hour).to_have_attribute("aria-pressed", "true")
    expect(badge).to_have_text("Current: 300 B/s | Peak: 300 B/s")
