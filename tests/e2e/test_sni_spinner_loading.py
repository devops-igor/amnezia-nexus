"""Visible busy spinner for the Find Best SNIs panel (issue #1191): one decorative ring."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from playwright.sync_api import Page, Route, expect

TR = Path(__file__).resolve().parents[2] / "web" / "translations"
LABELS = {loc: json.loads((TR / f"{loc}.json").read_text(encoding="utf-8")) for loc in ("en", "fa")}
SNAP = (
    '{"month":"202611","stale":false,"freshness_known":true,"source_url":"https://x.invalid/c",'
    '"imported_at":"2026-11-05T00:00:00Z","attribution":"Chrome UX Report"}'
)
WORKFLOW = '{"server_name":"e2e","country":"@COUNTRY@","snapshot":@SNAP@,"refresh_enabled":true}'
BATCH = (
    '{"server_name":"e2e","run_id":"e2e-spinner-run","country":"us","snapshot":@SNAP@,'
    '"snapshot_refreshed":false,"blocked":false,"blocked_reason":"","batch_size":10,'
    '"max_batches":10,"max_candidates":100,"remaining":0,"exhausted":true,'
    '"batch":["ok-one.example.net"],"attempted":["ok-one.example.net"],"failures":[],'
    '"recommended":["ok-one.example.net"],"report":{"outcome":"measured",'
    '"scope":"deployment_host_native","scanned_at":"@SCANNED@",'
    '"results":[{"domain":"ok-one.example.net","status":"ok","compatibility":"compatible",'
    '"recommended":true}]}}'
)
PROBE = """() => {
  const p = document.getElementById('vlessSniPanel'), s = document.getElementById('vlessSniPanelStatus');
  const r = p.querySelector('.sni-workflow-status-row'), w = p.querySelector('.loading-spinner');
  const h = p.querySelector('.sni-workflow-header'), e = document.getElementById('vlessSniError');
  const cs = getComputedStyle(w), rs = getComputedStyle(r), at = (n) => w.getAttribute(n);
  const b = (el) => { const q = el.getBoundingClientRect();
    return { top: q.top, bottom: q.bottom, left: q.left, right: q.right, width: q.width, height: q.height }; };
  return {
    meta: [p.dataset.state, p.getAttribute('aria-busy'), rs.direction],
    counts: [p.querySelectorAll('.loading-spinner').length, p.querySelectorAll('[role="status"]').length],
    status: [s.textContent, s.getAttribute('role'), s.getAttribute('aria-live'),
             s.getAttribute('aria-atomic')],
    style: [cs.display, cs.width, cs.height, cs.borderRadius, cs.animationName, cs.animationDuration,
            cs.animationIterationCount, [cs.borderTopWidth, cs.borderRightWidth, cs.borderBottomWidth,
            cs.borderLeftWidth]],
    attrs: [at('aria-hidden'), at('role'), at('aria-label'), at('title'), at('tabindex'), w.textContent],
    nested: [s.contains(w), w.contains(s)], rowStyle: [rs.display, rs.gap, rs.alignItems],
    rowMargin: rs.marginBottom, header: b(h), alert: b(e), alertHidden: e.hidden,
    p: b(p), row: b(r), s: b(s), wbox: [w.offsetWidth, w.offsetHeight], wx: (w.getBoundingClientRect().left + w.getBoundingClientRect().right) / 2,
    overflow: [p.scrollWidth - p.clientWidth, document.documentElement.scrollWidth -
               document.documentElement.clientWidth],
  };
}"""


def _workflow_state(country: str) -> dict[str, Any]:
    return json.loads(WORKFLOW.replace("@COUNTRY@", country).replace("@SNAP@", SNAP))


def _auto_batch() -> dict[str, Any]:
    scanned = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return json.loads(BATCH.replace("@SCANNED@", scanned).replace("@SNAP@", SNAP))


def _open_panel(page: Page, base_url: str, lang: str) -> tuple[list[Route], list[Route]]:
    workflow: list[Route] = []
    scan: list[Route] = []
    page.route("**/api/servers/1/reality/sni-workflow", lambda route: workflow.append(route))
    page.route("**/api/servers/1/reality/auto-scan", lambda route: scan.append(route))
    page.goto(f"{base_url}/server/1?lang={lang}")
    page.wait_for_selector("#tab-protocols")
    page.evaluate("openInstallModal('vless')")
    modal = page.locator("#installModal .modal")
    expect(modal).to_have_css("transform", "matrix(1, 0, 0, 1, 0, 0)")
    expect(page.locator("#vlessScanBtn")).to_be_visible()
    page.click("#vlessScanBtn")
    page.wait_for_selector("#vlessSniPanel[data-state='loading'][aria-busy='true']")
    return workflow, scan


def _take(page: Page, queue: list[Route]) -> Route:
    for _ in range(100):
        if queue:
            return queue.pop(0)
        page.wait_for_timeout(50)
    raise AssertionError("the panel never dispatched the expected request")


def _assert_busy_spinner(v: dict[str, Any], loading: str) -> None:
    assert v["counts"] == [1, 2] and max(v["overflow"]) <= 0
    assert v["status"] == [loading, "status", "polite", "true"]
    assert v["style"][:4] == ["block", "20px", "20px", "50%"]
    assert v["style"][7] == ["2px", "2px", "2px", "2px"]
    assert v["attrs"] == ["true", None, None, None, None, ""]
    assert v["nested"] == [False, False] and v["rowStyle"] == ["flex", "8px", "center"]
    assert v["rowMargin"] == "4px", "a busy row keeps its trailing 4px margin"
    assert abs(v["row"]["top"] - v["header"]["bottom"] - 4) <= 0.5, "header to row gap 4px"
    assert v["wbox"] == [20, 20] and v["p"]["left"] <= v["wx"] <= v["p"]["right"]


def _assert_empty_status_settle(v: dict[str, Any], state: str) -> None:
    assert v["meta"][:2] == [state, "false"] and v["status"][0] == "", f"{state}: status is empty"
    assert v["rowMargin"] == "0px" and v["row"]["height"] == 0, f"{state}: empty row takes no space"
    assert v["alertHidden"] is False and v["alert"]["height"] > 0, f"{state}: alert is visible"
    gap = v["alert"]["top"] - v["header"]["bottom"]
    assert abs(gap - 4) <= 0.5, f"{state}: header to alert gap {gap}, want 4px"


def test_spinner_through_run_and_ready_settle(authenticated_page: Page, base_url: str) -> None:
    page = authenticated_page
    page.set_viewport_size({"width": 390, "height": 844})
    workflow, scan = _open_panel(page, base_url, "en")
    view = page.evaluate(PROBE)
    _assert_busy_spinner(view, LABELS["en"]["policy_panel_loading"])
    assert view["style"][4:7] == ["spin", "0.8s", "infinite"]
    assert abs(view["s"]["left"] - view["wx"] - view["wbox"][0] / 2 - 8) <= 0.5, "8px gap"
    _take(page, workflow).fulfill(status=200, json=_workflow_state("us"))
    pending_scan = _take(page, scan)
    running = page.evaluate(PROBE)
    _assert_busy_spinner(running, LABELS["en"]["policy_panel_loading"])
    assert running["meta"][1] == "true" and running["style"][4] == "spin"
    pending_scan.fulfill(status=200, json=_auto_batch())
    expect(page.locator("#vlessSniPanel")).to_have_attribute("data-state", "ready")
    settled = page.evaluate(PROBE)
    assert settled["meta"][:2] == ["ready", "false"] and settled["wbox"][0] == 0
    assert settled["counts"][0] == 1 and settled["style"][0] == "none"
    found = LABELS["en"]["sni_auto_found"].replace("{count}", "1").replace("{checked}", "1")
    assert settled["status"][0] == found
    assert settled["p"]["width"] == view["p"]["width"]
    assert abs(settled["s"]["left"] - settled["row"]["left"]) <= 0.5, "spinner takes no space"
    assert settled["rowMargin"] == "4px", "a non-empty settled status keeps the trailing margin"
    assert abs(settled["row"]["top"] - settled["header"]["bottom"] - 4) <= 0.5, "row gap 4px"


def test_rtl_spinner_and_blocked_settle(authenticated_page: Page, base_url: str) -> None:
    page = authenticated_page
    page.set_viewport_size({"width": 320, "height": 640})
    workflow, _ = _open_panel(page, base_url, "fa")
    view = page.evaluate(PROBE)
    _assert_busy_spinner(view, LABELS["fa"]["policy_panel_loading"])
    assert view["style"][4:7] == ["spin", "0.8s", "infinite"]
    assert abs(view["wx"] - view["wbox"][0] / 2 - view["s"]["right"] - 8) <= 0.5, "inline-start"
    assert view["s"]["height"] <= 22.5, "the loading label stays on one line at 320"
    _take(page, workflow).fulfill(status=200, json=_workflow_state(""))
    expect(page.locator("#vlessSniPanel")).to_have_attribute("data-state", "blocked")
    settled = page.evaluate(PROBE)
    assert settled["meta"][:2] == ["blocked", "false"] and settled["style"][0] == "none"
    assert settled["wbox"][0] == 0 and settled["counts"][0] == 1
    _assert_empty_status_settle(settled, "blocked")


def test_reduced_motion_spinner_and_error_settle(authenticated_page: Page, base_url: str) -> None:
    page = authenticated_page
    page.emulate_media(reduced_motion="reduce")
    workflow, _ = _open_panel(page, base_url, "en")
    view = page.evaluate(PROBE)
    _assert_busy_spinner(view, LABELS["en"]["policy_panel_loading"])
    assert view["style"][4] == "none", "reduced motion keeps the ring visible without animation"
    _take(page, workflow).fulfill(
        status=500, json={"error": "database_error", "detail": "db closed"}
    )
    expect(page.locator("#vlessSniPanel")).to_have_attribute("data-state", "error")
    settled = page.evaluate(PROBE)
    assert settled["meta"][:2] == ["error", "false"] and settled["style"][0] == "none"
    assert settled["wbox"][1] == 0 and settled["counts"][0] == 1
    _assert_empty_status_settle(settled, "error")
