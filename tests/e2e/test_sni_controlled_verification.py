"""Controlled SNI finder verification against a real deployment (issue #1135).

Runs on the ephemeral hosted Lifecycle E2E runner, where ``tests/e2e/sni_fixture.py``
provides the authorized target: an authoritative ``sni-fixture.test`` zone and
TLS responders on locally bound literals. Every assertion is against the real
panel and its deployment host; only the workflow state read in the UI selection
case is stubbed so its scan run control is enabled without a retained catalog
snapshot, and no public target is contacted. The pure fixture cases at the end
need no browser or runner state.
"""

from __future__ import annotations

import contextlib
import json
import os
import socket
import struct
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest
from playwright.sync_api import Page, Route, expect

from tests.e2e import sni_fixture as fixture
from tests.e2e import sni_status
from tests.e2e.conftest import api_get, api_post

REPO_ROOT = Path(__file__).resolve().parents[2]
EVIDENCE_DIR = Path(
    os.environ.get("E2E_SNI_EVIDENCE_DIR", str(REPO_ROOT / "test-artifacts" / "sni-verification"))
)
EVIDENCE_PATH = EVIDENCE_DIR / "evidence.json"


def _fixture_ownership(state_dir: Path, *claimed: str) -> Path:
    """Write valid fixture ownership metadata inside one temp state directory."""
    path = state_dir / "ownership.json"
    data = {
        "schema": 1,
        "fixture": fixture.OWNERSHIP_TAG,
        "state_dir": str(state_dir),
        "interface": fixture.INTERFACE,
        "addresses": list(fixture.LOCAL_ADDRESSES),
        "host_ca": fixture.HOST_CA_CERT,
        "claimed": {name: name in claimed for name in fixture.OWNED_RESOURCES},
    }
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


SCAN_FIELDS = (
    "domain",
    "status",
    "compatibility",
    "resolved_ips",
    "scope",
    "engine_profile",
    "scanned_at",
    "measured_at",
    "expires_at",
    "tls13",
    "alpn",
    "alpn_h2",
    "x25519",
    "cert_chain_bytes",
    "reason",
    "sample_count",
    "observation_count",
    "success_count",
)


def _iso(moment: datetime) -> str:
    """Format one UTC instant in the RFC 3339 form the API emits."""
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _ts(value: str) -> datetime:
    """Parse one API RFC 3339 timestamp."""
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def _code(body: Any) -> str:
    """Return the structured error code of one API response body."""
    return str(body.get("error") or "") if isinstance(body, dict) else ""


def _detail(body: Any) -> str:
    """Return the operator-visible detail of one API error body."""
    return str(body.get("detail") or "") if isinstance(body, dict) else ""


def _evidence_add(test: str, **fields: Any) -> None:
    """Merge one check's closed, non-secret result fields into the evidence file."""
    data: Dict[str, Any] = {}
    if EVIDENCE_PATH.is_file():
        try:
            data = json.loads(EVIDENCE_PATH.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
    entry = {"test": test, "recorded_at": _iso(datetime.now(timezone.utc))}
    entry.update(fields)
    data["zone"] = fixture.ZONE
    data["checks"] = [c for c in data.get("checks", []) if c.get("test") != test] + [entry]
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    temp = EVIDENCE_PATH.with_suffix(".tmp")
    temp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temp, EVIDENCE_PATH)


def _report_subset(report: Any) -> Dict[str, Any]:
    """Return only the closed allowlist of scan-report fields for evidence."""
    if not isinstance(report, dict):
        return {}
    subset = {k: report[k] for k in ("outcome", "reason", "scope", "engine_profile") if k in report}
    subset["results"] = [
        {k: row[k] for k in SCAN_FIELDS if k in row}
        for row in report.get("results") or []
        if isinstance(row, dict)
    ]
    return subset


def _server_id(page: Page) -> int:
    """Return the deployed server's id; a missing server fails the run."""
    result = api_get(page, "/api/servers")
    servers = result if isinstance(result, list) else (result or {}).get("servers", [])
    assert servers, "GET /api/servers returned no server; the controlled scan needs one"
    return int(servers[0]["id"])


def _scan(page: Page, token: str, sid: int, domains: Any = None) -> Tuple[int, Any]:
    """POST one scan request; ``domains is None`` scans the configured inventory."""
    payload: Dict[str, Any] = {} if domains is None else {"domains": domains}
    result = api_post(page, f"/api/servers/{sid}/reality/scan-sni", payload, token, timeout=120_000)
    return result["status"], result["body"]


def _row(report: Any, domain: str) -> Dict[str, Any]:
    """Return one candidate's row from a scan report, failing when it is absent."""
    rows = {
        str(row.get("domain", "")).lower(): row
        for row in (report or {}).get("results") or []
        if isinstance(row, dict)
    }
    assert domain in rows, f"scan report carries no result for {domain}: {sorted(rows)}"
    return rows[domain]


def _evidence_from_report(report: Dict[str, Any], domain: str) -> Dict[str, Any]:
    """Build the install evidence exactly as the server page's JS does."""
    row = _row(report, domain)
    evidence: Dict[str, Any] = {
        "domain": row["domain"],
        "resolved_ips": list(row.get("resolved_ips") or []),
        "scanned_at": report.get("scanned_at") or "",
        "scope": report.get("scope") or "",
        "status": row["status"],
        "tls13": row.get("tls13") is True,
        "x25519": row.get("x25519") is True,
        "alpn_h2": row.get("alpn_h2") is True,
        "negotiation_measured": row.get("negotiation_measured") is True,
        "compatibility": row.get("compatibility") or "",
        "engine_profile": row.get("engine_profile") or report.get("engine_profile") or "",
    }
    for key in ("measured_at", "expires_at"):
        if row.get(key):
            evidence[key] = row[key]
    for key in ("observation_count", "success_count", "median_ms", "min_ms", "max_ms"):
        if isinstance(row.get(key), (int, float)):
            evidence[key] = row[key]
    if isinstance(row.get("success_rate"), (int, float)):
        evidence["success_rate"] = row["success_rate"]
    if isinstance(row.get("cert_chain_bytes"), int) and row["cert_chain_bytes"] > 0:
        evidence["cert_chain_bytes"] = row["cert_chain_bytes"]
    return evidence


def _install_body(server_name: str, evidence: Dict[str, Any]) -> Dict[str, Any]:
    """Return the VLESS install body carrying one scan evidence record."""
    options: Dict[str, Any] = {
        "server_name": server_name,
        "port": "443",
        "flow": "xtls-rprx-vision",
        "scan_evidence": evidence,
    }
    return {"protocol": "vless", "port": "443", "vless_options": options}


def _install(page: Page, token: str, sid: int, body: Dict[str, Any]) -> Tuple[int, Any]:
    """POST one install request for the deployed server."""
    result = api_post(page, f"/api/servers/{sid}/install", body, token, timeout=180_000)
    return result["status"], result["body"]


def _uninstall(page: Page, token: str, sid: int) -> Tuple[int, Any]:
    """POST one VLESS uninstall request for the deployed server."""
    result = api_post(
        page, f"/api/servers/{sid}/uninstall", {"protocol": "vless"}, token, timeout=180_000
    )
    return result["status"], result["body"]


def _protocols(page: Page, token: str, sid: int) -> Dict[str, Any]:
    """Return the deployment host's fresh per-protocol container state."""
    result = api_post(page, f"/api/servers/{sid}/check", {}, token, timeout=60_000)
    body = result["body"]
    assert result["status"] == 200 and isinstance(body, dict), f"check failed: {result}"
    return body.get("protocols") or {}


def _awg_healthy(page: Page, token: str, sid: int) -> None:
    """Assert the unrelated AWG protocol still runs on the deployment host."""
    awg = _protocols(page, token, sid).get("awg") or {}
    assert awg.get("container_running") is True, f"unrelated AWG protocol is down: {awg!r}"


def _xray_observation(page: Page, token: str, sid: int) -> Dict[str, Any]:
    """Observe ``/check`` once and return the closed Xray state record."""
    return sni_status.xray_observation(_protocols(page, token, sid))


def _require_xray_absent(observation: Dict[str, Any], where: str) -> None:
    """Fail unless the retained observation is an explicit absent Xray state."""
    sni_status.require_xray_absent(observation, where=where)


@pytest.mark.e2e
def test_protocol_baseline_has_no_xray(
    authenticated_page: Page, csrf_token: str, live_fixture: Any
) -> None:
    """Start from no Xray container whether or not an earlier Stage 3 suite installed VLESS."""
    live_fixture.phase_guard()
    page, sid = authenticated_page, _server_id(authenticated_page)
    before_protocols = _protocols(page, csrf_token, sid)
    before_state = sni_status.xray_state(before_protocols)
    before = sni_status.xray_summary(before_protocols)
    action = sni_status.baseline_action(before_protocols)
    if action == "refused_unknown":
        _evidence_add(
            "protocol_baseline",
            action=action,
            before_state=before_state,
            before=before,
            after_state=None,
            uninstall_http_status=None,
            uninstall_error="",
        )
        raise AssertionError(
            f"/check did not observe a known Xray state; refusing to uninstall: {before!r}"
        )
    uninstall_status, uninstall_body = None, None
    if action == "uninstall_vless":
        uninstall_status, uninstall_body = _uninstall(page, csrf_token, sid)
    after_protocols = _protocols(page, csrf_token, sid)
    after_state = sni_status.xray_state(after_protocols)
    after = sni_status.xray_summary(after_protocols)
    _evidence_add(
        "protocol_baseline",
        action=action,
        before_state=before_state,
        after_state=after_state,
        uninstall_http_status=uninstall_status,
        uninstall_error=_code(uninstall_body),
        before=before,
        after=after,
    )
    if action == "uninstall_vless":
        assert (
            uninstall_status == 200
        ), f"baseline VLESS uninstall failed: {uninstall_status} {uninstall_body}"
    assert after_state == "absent", f"Xray absence was not observed after baseline: {after!r}"
    _awg_healthy(page, csrf_token, sid)


@pytest.fixture(scope="module")
def live_fixture() -> Any:
    """Own the runner resolver for this module and restore everything after."""
    try:
        fixture.require_prepared()
        resolver = fixture.stub_resolv_conf()
        routes = fixture.phase_guard()
        fixture.assert_host_resolution()
        fixture.write_records(fixture.default_records())
    except Exception as exc:
        # A setup failure is never hidden: record what teardown restored and
        # why setup stopped, then let the fixture error as before. Incomplete
        # restoration keeps its recovery state for the workflow retry and is
        # surfaced on the original error.
        steps = fixture.cleanup()
        incomplete = fixture.cleanup_failures(steps)
        with contextlib.suppress(OSError):
            _evidence_add(
                "teardown",
                steps=steps,
                cleanup_incomplete=incomplete,
                setup_error=f"{type(exc).__name__}: {exc}"[:300],
            )
        if incomplete:
            exc.add_note(f"controlled SNI fixture cleanup is incomplete: {incomplete}: {steps}")
        raise
    _evidence_add(
        "fixture",
        hosts=list(fixture.FIXTURE_HOSTS),
        records=fixture.read_records(),
        routes=routes,
        resolver=resolver,
        local_addresses=list(fixture.LOCAL_ADDRESSES),
        negative_control=fixture.REFUSED_ADDRESS,
        tested_source_sha=os.environ.get("E2E_TESTED_SOURCE_SHA", ""),
        tested_image=os.environ.get("E2E_TESTED_IMAGE_LABEL", ""),
        github_run_id=os.environ.get("GITHUB_RUN_ID", ""),
    )
    try:
        yield fixture
    finally:
        steps = fixture.cleanup()
        incomplete = fixture.cleanup_failures(steps)
        _evidence_add("teardown", steps=steps, cleanup_incomplete=incomplete)
        fixture.assert_cleanup_complete(steps)


@pytest.mark.e2e
def test_scan_positive_from_deployment_host(
    authenticated_page: Page, csrf_token: str, live_fixture: Any
) -> None:
    """A real scan of the controlled target carries deployment-host evidence."""
    live_fixture.phase_guard()
    page, sid = authenticated_page, _server_id(authenticated_page)
    status, report = _scan(page, csrf_token, sid, [fixture.OK_HOST])
    _evidence_add(
        "scan_positive", http_status=status, error=_code(report), report=_report_subset(report)
    )
    assert status == 200, f"scan returned {status}: {report}"
    assert (report["outcome"], report["scope"], report["engine_profile"]) == (
        "measured",
        "deployment_host_native",
        "legacy",
    ), report
    now, scanned_at = datetime.now(timezone.utc), _ts(report["scanned_at"])
    assert abs((now - scanned_at).total_seconds()) < 300, report["scanned_at"]
    row = _row(report, fixture.OK_HOST)
    assert row["resolved_ips"] == [fixture.OK_ADDRESS], row
    assert (row["status"], row["compatibility"]) == ("ok", "compatible"), row
    assert row["negotiation_measured"] and row["tls13"] is True, row
    assert (row["alpn"], row["alpn_h2"], row["x25519"]) == ("h2", True, True), row
    assert row["sample_count"] >= 1 and row["observation_count"] >= 1, row
    assert 1 <= row["success_count"] <= row["observation_count"], row
    assert abs((now - _ts(row["measured_at"])).total_seconds()) < 300, row
    expires_at = _ts(row["expires_at"])
    assert expires_at > now and (expires_at - scanned_at).total_seconds() <= 605, row
    origin = row["addresses"][0]["origin"]
    assert origin == "deployment_host", f"measurement origin is {origin!r}"
    persisted = api_get(page, f"/api/servers/{sid}/reality/scan-evidence")
    assert (persisted.get("cached"), persisted.get("outcome")) == (True, "measured"), persisted
    cached = _row(persisted, fixture.OK_HOST)
    for key in ("status", "compatibility", "resolved_ips", "tls13", "alpn", "alpn_h2", "x25519"):
        assert cached.get(key) == row.get(key), f"persisted evidence changed {key}"
    assert cached["observation_count"] >= 1 and cached["success_count"] >= 1, cached
    assert _ts(cached["expires_at"]) > now, cached


@pytest.mark.e2e
def test_scan_reports_refusals_and_failures_honestly(
    authenticated_page: Page, csrf_token: str, live_fixture: Any
) -> None:
    """Every fixture name is classified, and an unmeasured value stays absent."""
    live_fixture.phase_guard()
    page, sid = authenticated_page, _server_id(authenticated_page)
    status, report = _scan(page, csrf_token, sid)
    _evidence_add(
        "scan_classification",
        http_status=status,
        error=_code(report),
        report=_report_subset(report),
    )
    assert status == 200 and report["outcome"] == "partial", report
    assert report["scope"] == "deployment_host_native", report
    scanned = {row["domain"] for row in report["results"]}
    assert scanned == set(fixture.FIXTURE_HOSTS), f"inventory mismatch: {sorted(scanned)}"
    assert _row(report, fixture.OK_HOST)["compatibility"] == "compatible"
    assert _row(report, fixture.MOVED_HOST)["status"] == "ok"
    bad = _row(report, fixture.BADCERT_HOST)
    assert (bad["status"], bad["compatibility"]) == ("tls_failed", "certificate_failure"), bad
    assert bad.get("cert_failure_kind") == "hostname" and not bad.get("negotiation_measured"), bad
    dead = _row(report, fixture.DEAD_HOST)
    assert (dead["status"], dead["compatibility"]) == ("tls_failed", "transport_failure"), dead
    assert not dead.get("negotiation_measured"), dead
    refused = _row(report, fixture.REFUSED_HOST)
    assert refused["status"] == "rejected_destination", refused
    assert "not permitted" in refused.get("reason", "").lower(), refused
    assert not refused.get("compatibility"), refused
    for row in (bad, dead, refused):
        for absent in ("rtt_ms", "median_ms", "min_ms", "max_ms", "alpn"):
            assert absent not in row, f"{row['domain']} reported unmeasured {absent}: {row}"
    assert bad["sample_count"] >= 1 and dead["sample_count"] >= 1
    status, empty = _scan(page, csrf_token, sid, [])
    _evidence_add("scan_empty_inventory", http_status=status, report=_report_subset(empty))
    assert status == 200 and empty["outcome"] == "unavailable", empty
    assert (empty["reason"], empty["results"]) == ("no_authorized_targets", []), empty


@pytest.mark.e2e
def test_catalog_is_reference_only_and_cannot_authorize(
    authenticated_page: Page, base_url: str, csrf_token: str, live_fixture: Any
) -> None:
    """Browsing and searching the catalog probes nothing and authorizes nothing."""
    live_fixture.phase_guard()
    page, sid = authenticated_page, _server_id(authenticated_page)
    requests: List[str] = []
    page.on("request", lambda request: requests.append(request.url))
    page.goto(f"{base_url}/sni-catalog")
    page.wait_for_load_state("networkidle")
    card = page.locator("#sniCatalogCard")
    expect(card).to_have_attribute("data-reference-only", "true")
    # The shipped default enables the refresh source, so the page offers the
    # operator's refresh control; browsing it still downloads and probes nothing.
    expect(card).to_have_attribute("data-refresh-enabled", "true")
    expect(page.locator("#sniCatalogRefreshBtn")).to_be_enabled()
    expect(page.locator("#sniCatalogRefreshDisabledHint")).to_be_hidden()
    expect(card).not_to_contain_text("Use this target")
    page.fill("#sniCatalogQuery", fixture.OK_HOST)
    page.click("#sniCatalogSearchBtn")
    page.wait_for_function(
        "() => { const s = document.getElementById('sniCatalogResults').getAttribute('data-state');"
        " return s !== 'idle' && s !== 'loading'; }"
    )
    api_calls = [url for url in requests if "/api/" in url]
    assert api_calls, "the catalog search form issued no request"
    for url in api_calls:
        assert "/api/admin/sni-catalog/search" in url, f"unexpected catalog API call: {url}"
    for url in requests:
        assert "scan-sni" not in url and "install" not in url, f"catalog page probed: {url}"
        assert "sni-catalog/refresh" not in url, f"catalog page downloaded a snapshot: {url}"
    search = api_get(page, f"/api/admin/sni-catalog/search?q={fixture.OK_HOST}")
    assert (search.get("reference_only"), search.get("entries")) == (True, []), search
    status, body = _scan(page, csrf_token, sid, ["not-authorized.sni-fixture.test"])
    _evidence_add("unauthorized_target", http_status=status, error=_code(body))
    assert status == 403 and _code(body) == "unauthorized_scan_target", body


@pytest.mark.e2e
@pytest.mark.e2e
@pytest.mark.e2e
def test_ui_selection_and_manual_value_preservation_live(
    authenticated_page: Page, base_url: str, live_fixture: Any
) -> None:
    """The automatic panel offers recommended rows explicitly and keeps a manual target."""
    live_fixture.phase_guard()
    page, sid = authenticated_page, _server_id(authenticated_page)
    auto_posts: List[Any] = []
    installs: List[str] = []

    def record(request: Any) -> None:
        if request.method != "POST":
            return
        if request.url.endswith("/reality/auto-scan"):
            auto_posts.append(request.post_data_json)
        elif request.url.split("/")[-1] == "install":
            installs.append(request.url)

    page.on("request", record)
    scanned_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    snapshot = {
        "month": "202611",
        "stale": False,
        "freshness_known": True,
        "source_url": "https://example.invalid/data/country/us/202611.csv.gz",
        "imported_at": "2026-11-05T00:00:00Z",
        "attribution": "Chrome UX Report",
    }
    ok_hosts = (fixture.OK_HOST, fixture.MOVED_HOST)
    results: List[Dict[str, Any]] = [
        {
            "domain": host,
            "resolved_ips": [fixture.OK_ADDRESS],
            "status": "ok",
            "rtt_ms": 12,
            "country": "US",
            "asn": 714,
            "negotiation_measured": True,
            "tls13": True,
            "x25519": True,
            "alpn": "h2",
            "alpn_h2": True,
            "compatibility": "compatible",
            "engine_profile": "legacy",
            "cert_chain_bytes": 1200,
            "sample_count": 1,
            "recommended": True,
        }
        for host in ok_hosts
    ] + [
        {
            "domain": fixture.DEAD_HOST,
            "status": "tls_failed",
            "compatibility": "transport_failure",
            "recommended": False,
            "sample_count": 1,
            "reason": "tcp dial failed",
        }
    ]
    workflow_body = {
        "server_name": "e2e-sni-verification",
        "server_host": "172.17.0.1",
        "host_fingerprint": "SHA256:e2e-sni-fixture",
        "country": "us",
        "snapshot": snapshot,
        "refresh_enabled": True,
        "candidates": [],
        "count": 0,
        "total": 0,
        "limit": 50,
        "authorized": [],
        "global_authorized_count": 0,
        "scan_eligible": False,
    }
    hosts = [row["domain"] for row in results]
    batch_body = {
        "server_name": "e2e-sni-verification",
        "run_id": "e2e-auto-run-1",
        "country": "us",
        "snapshot": snapshot,
        "snapshot_refreshed": False,
        "blocked": False,
        "batch": hosts,
        "attempted": sorted(hosts),
        "batch_size": 10,
        "max_batches": 10,
        "max_candidates": 100,
        "remaining": 0,
        "exhausted": True,
        "recommended": list(ok_hosts),
        "failures": [
            {"hostname": fixture.DEAD_HOST, "reason": "unreachable", "detail": "tcp dial failed"}
        ],
        "report": {
            "outcome": "partial",
            "scope": "deployment_host_native",
            "engine_profile": "legacy",
            "scanned_at": scanned_at,
            "server_ip": "172.17.0.1",
            "server_country": "US",
            "server_asn": 714,
            "results": results,
        },
    }

    def handle_workflow_request(route: Route) -> None:
        route.fulfill(status=200, content_type="application/json", body=json.dumps(workflow_body))

    def handle_auto_scan_request(route: Route) -> None:
        route.fulfill(status=200, content_type="application/json", body=json.dumps(batch_body))

    page.route(f"**/api/servers/{sid}/reality/sni-workflow", handle_workflow_request)
    page.route(f"**/api/servers/{sid}/reality/auto-scan", handle_auto_scan_request)
    page.goto(f"{base_url}/server/{sid}")
    page.wait_for_load_state("networkidle")
    page.evaluate("openInstallModal('vless')")
    modal = page.locator("#installModal")
    expect(modal).to_be_visible()
    panel = modal.locator("#vlessSniPanel")
    sni_input = modal.locator("#installVlessSni")
    ok_row = modal.locator(f'#vlessScanResults li[data-domain="{fixture.OK_HOST}"]')
    expect(sni_input).to_have_value("gateway.icloud.com")
    try:
        modal.locator("#vlessScanBtn").click()
        expect(panel).to_have_attribute("data-state", "ready", timeout=30_000)
        expect(modal.locator("#vlessScanRegion")).to_have_attribute("data-state", "complete")
        assert auto_posts == [{"new_run": True}], auto_posts
        expect(modal.locator("#vlessScanRunBtn")).to_have_count(0)
        expect(sni_input).to_have_value("gateway.icloud.com")
        expect(modal.locator("#vlessScanResults li.sni-scan-item")).to_have_count(2)
        expect(modal.locator("#vlessScanResults button[data-sni-select]")).to_have_count(2)
        expect(modal.locator("#vlessSniBatchLog")).to_have_count(0)
        expect(modal.locator("#vlessScanResults li.sni-scan-item details")).to_have_count(0)
        expect(modal.locator("#vlessScanResults")).not_to_contain_text(fixture.DEAD_HOST)
        modal.locator("#installBtn").click()
        expect(modal.locator("#installForm")).to_be_visible()
        assert installs == [], "an untouched prefill dispatched an install request"
        modal.locator(f'button[data-sni-select="{fixture.OK_HOST}"]').click()
        expect(sni_input).to_have_value(fixture.OK_HOST)
        expect(ok_row).to_have_attribute("data-selected", "true")
        sni_input.fill("manual.sni-fixture.test")
        expect(ok_row).to_have_attribute("data-selected", "false")
        expect(sni_input).to_have_value("manual.sni-fixture.test")
        assert installs == [], "selection dispatched an install request"
        _evidence_add("ui_selection", auto_batches=len(auto_posts), manual_value_kept=True)
    finally:
        page.unroute(f"**/api/servers/{sid}/reality/sni-workflow")
        page.unroute(f"**/api/servers/{sid}/reality/auto-scan")
        modal.locator(".modal-close").click()
        expect(modal).not_to_be_visible()


@pytest.mark.e2e
def test_preflight_refuses_changed_dns(
    authenticated_page: Page, csrf_token: str, live_fixture: Any
) -> None:
    """A record flipped after the scan makes the install refuse safely."""
    live_fixture.phase_guard()
    page, sid = authenticated_page, _server_id(authenticated_page)
    status, report = _scan(page, csrf_token, sid, [fixture.MOVED_HOST])
    assert status == 200 and report["outcome"] == "measured", report
    evidence = _evidence_from_report(report, fixture.MOVED_HOST)
    assert evidence["resolved_ips"] == [fixture.OK_ADDRESS], evidence
    assert evidence["compatibility"] == "compatible", evidence
    fixture.flip_record(fixture.MOVED_HOST, fixture.DEAD_ADDRESS)
    try:
        status, body = _install(page, csrf_token, sid, _install_body(fixture.MOVED_HOST, evidence))
    finally:
        fixture.flip_record(fixture.MOVED_HOST, fixture.OK_ADDRESS)
    post_refusal = _xray_observation(page, csrf_token, sid)
    _evidence_add(
        "changed_dns_refusal",
        http_status=status,
        error=_code(body),
        detail=_detail(body)[:240],
        report=_report_subset(report),
        post_refusal=post_refusal,
    )
    assert (status, _code(body)) == (409, "target_revalidation_failed"), body
    detail = _detail(body)
    assert fixture.MOVED_HOST in detail, f"refusal detail does not name the target: {detail!r}"
    assert any(
        marker in detail
        for marker in ("changed since the scan", "resolved address set changed", "incompatible")
    ), detail
    _require_xray_absent(post_refusal, "after the changed-DNS refusal")
    _awg_healthy(page, csrf_token, sid)
    restored_status, restored = _scan(page, csrf_token, sid, [fixture.MOVED_HOST])
    assert restored_status == 200, restored
    assert _row(restored, fixture.MOVED_HOST)["resolved_ips"] == [fixture.OK_ADDRESS], restored


def _evidence_variants(base: Dict[str, Any]) -> List[Tuple[str, Dict[str, Any], str]]:
    """Return (variant, evidence, expected detail phrase) for each A7 case."""
    stale = {k: v for k, v in base.items() if k not in ("expires_at", "measured_at")}
    stale["scanned_at"] = _iso(datetime.now(timezone.utc) - timedelta(minutes=30))
    return [
        ("partial", {**base, "partial": True}, "partial"),
        (
            "scope",
            {**base, "scope": "panel_side_proximity"},
            "not measured from the deployment host",
        ),
        ("stale", stale, "stale"),
        (
            "no_positive_sample",
            {**base, "observation_count": 1, "success_count": 0},
            "positive observation sample",
        ),
        (
            "compatibility",
            {**base, "compatibility": "protocol_incompatible"},
            "compatibility class",
        ),
        ("empty_resolved_ips", {**base, "resolved_ips": []}, "no resolved address set"),
    ]


@pytest.mark.e2e
def test_preflight_refuses_unknown_evidence(
    authenticated_page: Page, csrf_token: str, live_fixture: Any
) -> None:
    """Every crafted evidence variant is refused with its named reason."""
    live_fixture.phase_guard()
    page, sid = authenticated_page, _server_id(authenticated_page)
    status, report = _scan(page, csrf_token, sid, [fixture.OK_HOST])
    assert status == 200 and report["outcome"] == "measured", report
    base = _evidence_from_report(report, fixture.OK_HOST)
    outcomes: List[Dict[str, Any]] = []
    for name, evidence, expected in _evidence_variants(base):
        status, body = _install(page, csrf_token, sid, _install_body(fixture.OK_HOST, evidence))
        outcomes.append(
            {
                "variant": name,
                "http_status": status,
                "error": _code(body),
                "detail": _detail(body)[:200],
            }
        )
        assert (status, _code(body)) == (409, "target_revalidation_failed"), f"{name}: {body}"
        assert expected in _detail(body).lower(), f"{name}: detail {_detail(body)!r}"
    post_refusal = _xray_observation(page, csrf_token, sid)
    _evidence_add(
        "unknown_evidence_matrix",
        variants=outcomes,
        report=_report_subset(report),
        post_refusal=post_refusal,
    )
    _require_xray_absent(post_refusal, "after the unknown-evidence refusals")
    _awg_healthy(page, csrf_token, sid)


@pytest.mark.e2e
def test_controlled_target_installs_and_unrelated_protocol_survives(
    authenticated_page: Page, csrf_token: str, live_fixture: Any
) -> None:
    """The controlled target installs, AWG keeps running, then it is removed."""
    live_fixture.phase_guard()
    page, sid = authenticated_page, _server_id(authenticated_page)
    _awg_healthy(page, csrf_token, sid)
    status, report = _scan(page, csrf_token, sid, [fixture.OK_HOST])
    assert status == 200 and report["outcome"] == "measured", report
    evidence = _evidence_from_report(report, fixture.OK_HOST)
    installed = False
    try:
        status, body = _install(page, csrf_token, sid, _install_body(fixture.OK_HOST, evidence))
        _evidence_add(
            "positive_install",
            http_status=status,
            error=_code(body),
            detail=_detail(body)[:240],
            report=_report_subset(report),
        )
        assert status == 200, f"the controlled target was not installed: {status} {body}"
        installed = True
        vless = _protocols(page, csrf_token, sid).get("vless") or {}
        assert vless.get("container_running") is True, f"installed Xray is not running: {vless!r}"
        _awg_healthy(page, csrf_token, sid)
    finally:
        if installed:
            removed_status, removed_body = _uninstall(page, csrf_token, sid)
            post_uninstall = _xray_observation(page, csrf_token, sid)
            _evidence_add(
                "positive_uninstall",
                http_status=removed_status,
                error=_code(removed_body),
                post_uninstall=post_uninstall,
            )
            assert removed_status == 200, f"uninstall failed: {removed_status} {removed_body}"
            _require_xray_absent(post_uninstall, "after the VLESS uninstall")
    _awg_healthy(page, csrf_token, sid)


def _query(name: str, qtype: int) -> bytes:
    """Build one DNS query packet for an absolute name and type."""
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\x00"
    return (
        struct.pack("!HHHHHH", 0x4242, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", qtype, 1)
    )


def _read_name(data: bytes, offset: int) -> Tuple[str, int]:
    """Decode one uncompressed DNS name and return it with the next offset."""
    labels = []
    while data[offset]:
        length = data[offset]
        labels.append(data[offset + 1 : offset + 1 + length].decode("ascii"))
        offset += 1 + length
    return ".".join(labels) + ".", offset + 1


def _parse_reply(reply: bytes) -> Tuple[int, int, int, List[Tuple[str, int, bytes]]]:
    """Return (flags, question_count, answer_count, records) of one reply."""
    _qid, flags, questions, answers, authority, _extra = struct.unpack("!HHHHHH", reply[:12])
    offset = _read_name(reply, 12)[1] + 4
    records = []
    for _ in range(answers + authority):
        owner, offset = _read_name(reply, offset)
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", reply[offset : offset + 10])
        records.append((owner, rtype, reply[offset + 10 : offset + 10 + rdlen]))
        offset += 10 + rdlen
    return flags, questions, answers, records


def _reply(name: str, qtype: int, records: Dict[str, List[str]]) -> bytes:
    """Build the fixture's reply for one query and require that it answered."""
    reply = fixture.build_dns_reply(_query(name, qtype), records)
    assert reply is not None, f"no reply was built for {name}"
    return reply


def test_fixture_dns_answers_only_locals_and_proves_aaaa_negative() -> None:
    """The zone answers A locally, AAAA with an SOA, and refuses foreign names."""
    records = fixture.default_records()
    flags, questions, answers, rows = _parse_reply(_reply(fixture.OK_HOST, 1, records))
    assert flags & 0x8400 == 0x8400 and questions == 1 and answers == 1 and len(rows) == 1
    assert (rows[0][0], rows[0][1]) == (fixture.OK_HOST + ".", 1)
    assert socket.inet_ntoa(rows[0][2]) == fixture.OK_ADDRESS
    flags, _q, answers, rows = _parse_reply(_reply(fixture.OK_HOST, 28, records))
    assert (
        flags & 0x000F == 0 and answers == 0 and (rows[0][0], rows[0][1]) == (fixture.ZONE + ".", 6)
    )
    flags, _q, answers, rows = _parse_reply(_reply("unknown." + fixture.ZONE, 1, records))
    assert flags & 0x000F == 3 and answers == 0 and rows[0][1] == 6
    with pytest.raises(LookupError):
        fixture.build_dns_reply(_query("elsewhere.example.com", 1), records)


def test_fixture_records_refuse_answers_off_the_local_set() -> None:
    """Only the local literals and the one negative control may be answered."""
    default = fixture.default_records()
    assert fixture.validate_records(default) == default
    cases: List[Dict[str, List[str]]] = [
        {fixture.OK_HOST: ["8.8.8.8"]},
        {fixture.DEAD_HOST: [fixture.REFUSED_ADDRESS]},
        {fixture.REFUSED_HOST: ["198.51.100.10"]},
        {"host.example.com": [fixture.OK_ADDRESS]},
        {fixture.OK_HOST: []},
    ]
    for bad in cases:
        with pytest.raises(ValueError):
            fixture.validate_records(bad)
    flipped = {**default, fixture.MOVED_HOST: [fixture.DEAD_ADDRESS]}
    assert fixture.validate_records(flipped)[fixture.MOVED_HOST] == [fixture.DEAD_ADDRESS]


def test_fixture_route_guard_and_tools_fail_closed(monkeypatch: Any) -> None:
    """A non-local literal or a missing tool stops the fixture, never weakens it."""

    class _Out:
        def __init__(self, text: str) -> None:
            self.returncode, self.stdout, self.stderr = 0, text, ""

    def local(cmd: List[str], check: bool = True) -> _Out:
        return _Out(f"local {cmd[-1]} dev nexus-sni0 table local")

    def routed(cmd: List[str], check: bool = True) -> _Out:
        if cmd[-1] == fixture.DEAD_ADDRESS:
            return _Out("via 10.0.0.1 dev eth0 src 10.0.0.5 uid 1000")
        return _Out(f"local {cmd[-1]} dev nexus-sni0 table local")

    monkeypatch.setattr(fixture, "_run", local)
    assert set(fixture.assert_local_routes()) == set(fixture.LOCAL_ADDRESSES)
    monkeypatch.setattr(fixture, "_run", routed)
    with pytest.raises(fixture.FixtureUnavailable):
        fixture.assert_local_routes()
    monkeypatch.setattr(fixture.shutil, "which", lambda name: None)
    with pytest.raises(fixture.FixtureUnavailable):
        fixture.require_runner()


def test_fixture_resolver_layout_yields_a_forwardable_upstream() -> None:
    """A loopback-only runner resolver resolves its real upstream; gaps fail closed."""
    stub = "nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch .\n"
    files = {fixture.SYSTEMD_UPSTREAM_FILE: "nameserver 168.63.129.16\nsearch openstacklocal\n"}
    assert fixture.resolver_upstreams(stub, files.get) == ["168.63.129.16", "127.0.0.53"]
    assert fixture.resolver_upstreams(stub, lambda _path: None) == ["127.0.0.53"]
    assert fixture.resolver_upstreams(stub, lambda _path: "nameserver 127.0.0.53\n") == [
        "127.0.0.53"
    ]
    real = "nameserver 198.51.100.53\nnameserver 198.51.100.54\n"
    assert fixture.resolver_upstreams(real, files.get) == ["198.51.100.53", "198.51.100.54"]
    mixed = f"nameserver {fixture.DNS_ADDRESS}\n{stub}"
    assert fixture.resolver_upstreams(mixed, files.get) == ["168.63.129.16", "127.0.0.53"]
    for content in (
        "",
        "nameserver ::1\n",
        "nameserver 127.0.0.1\n",
        f"nameserver {fixture.DNS_ADDRESS}\n",
    ):
        assert fixture.resolver_upstreams(content, files.get) == [], content


def test_fixture_stub_resolv_conf_refuses_without_a_forwarder(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """Nothing is written and no host command runs when no upstream exists."""
    resolv = tmp_path / "resolv.conf"
    resolv.write_text("nameserver 127.0.0.1\n", encoding="utf-8")
    monkeypatch.setattr(fixture, "NAMESERVER_FILE", str(resolv))
    monkeypatch.setattr(fixture, "BACKUP_PATH", tmp_path / "resolv.conf.bak")
    monkeypatch.setattr(fixture, "STATE_DIR", tmp_path)
    monkeypatch.setattr(fixture, "_read_text", lambda _path: None)

    def forbidden(cmd: List[str], check: bool = True) -> Any:
        raise AssertionError(f"no host command may run before the check: {cmd}")

    monkeypatch.setattr(fixture, "_sudo", forbidden)
    with pytest.raises(fixture.FixtureUnavailable) as raised:
        fixture.stub_resolv_conf()
    assert "127.0.0.1" in str(raised.value)
    assert not (tmp_path / "resolv.conf.bak").exists()
    assert resolv.read_text(encoding="utf-8") == "nameserver 127.0.0.1\n"


def test_fixture_cleanup_signals_a_sudo_owned_responder(monkeypatch: Any, tmp_path: Path) -> None:
    """Teardown stops a root responder through sudo and reports how it did."""
    pid_file = tmp_path / "serve.pid"
    pid_file.write_text("4321\n", encoding="utf-8")
    monkeypatch.setattr(fixture, "PID_PATH", pid_file)
    monkeypatch.setattr(fixture, "STATE_DIR", tmp_path)
    monkeypatch.setattr(fixture, "OWNERSHIP_PATH", _fixture_ownership(tmp_path, "responder"))
    monkeypatch.setattr(
        fixture, "_pid_cmdline", lambda pid: ["python3", "-m", "tests.e2e.sni_fixture", "serve"]
    )
    monkeypatch.setattr(fixture, "RESPONDER_TERM_TIMEOUT", 0.05)
    monkeypatch.setattr(fixture, "RESPONDER_KILL_TIMEOUT", 0.05)
    alive = {"value": True}
    sudo_calls: List[List[str]] = []

    def send(pid: int, signum: int) -> None:
        if not alive["value"]:
            raise ProcessLookupError(pid)
        raise PermissionError(1, "Operation not permitted")

    def sudo(cmd: List[str], check: bool = True) -> subprocess.CompletedProcess:
        sudo_calls.append(cmd)
        if cmd[:2] == ["kill", "-TERM"]:
            alive["value"] = False
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(fixture, "_send_signal", send)
    monkeypatch.setattr(fixture, "_sudo", sudo)
    assert fixture._terminate_responders() == "terminated:4321:sudo"
    assert sudo_calls == [["kill", "-TERM", "4321"]]
    assert not pid_file.exists()


def test_fixture_cleanup_keeps_the_pid_file_when_sudo_cannot_signal(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """A failed sudo kill is reported as an error and can be retried."""
    pid_file = tmp_path / "serve.pid"
    pid_file.write_text("4321\n", encoding="utf-8")
    monkeypatch.setattr(fixture, "PID_PATH", pid_file)
    monkeypatch.setattr(fixture, "STATE_DIR", tmp_path)
    monkeypatch.setattr(fixture, "OWNERSHIP_PATH", _fixture_ownership(tmp_path, "responder"))
    monkeypatch.setattr(
        fixture,
        "_pid_cmdline",
        lambda pid: ["python3", "-m", "tests.e2e.sni_fixture", "serve"],
    )
    monkeypatch.setattr(fixture, "RESPONDER_TERM_TIMEOUT", 0.05)

    def send(pid: int, signum: int) -> None:
        raise PermissionError(1, "Operation not permitted")

    def sudo(cmd: List[str], check: bool = True) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(cmd, 1, "", "sudo: a password is required\n")

    monkeypatch.setattr(fixture, "_send_signal", send)
    monkeypatch.setattr(fixture, "_sudo", sudo)
    result = fixture._terminate_responders()
    assert result.startswith("error:sudo-kill-TERM:sudo: a password is required"), result
    assert pid_file.exists(), "the pid file must stay so a later cleanup can retry"


def test_fixture_cleanup_never_signals_a_reused_pid(monkeypatch: Any, tmp_path: Path) -> None:
    """A pid file whose pid is not the responder is dropped, not signalled."""
    pid_file = tmp_path / "serve.pid"
    pid_file.write_text("4321\n", encoding="utf-8")
    monkeypatch.setattr(fixture, "PID_PATH", pid_file)
    monkeypatch.setattr(fixture, "STATE_DIR", tmp_path)
    monkeypatch.setattr(fixture, "OWNERSHIP_PATH", _fixture_ownership(tmp_path, "responder"))
    monkeypatch.setattr(fixture, "_pid_cmdline", lambda pid: ["/usr/bin/python3", "something"])

    def forbidden(pid: int, signum: int) -> None:
        raise AssertionError(f"no signal may be sent to a reused pid ({pid}, {signum})")

    monkeypatch.setattr(fixture, "_send_signal", forbidden)
    assert fixture._terminate_responders() == "stale-pid:4321"
    assert not pid_file.exists()


def test_fixture_cleanup_refuses_unverified_responder_pid(monkeypatch: Any, tmp_path: Path) -> None:
    """An alive pid whose argv cannot be verified is never signalled."""
    pid_file = tmp_path / "serve.pid"
    pid_file.write_text("4321\n", encoding="utf-8")
    monkeypatch.setattr(fixture, "PID_PATH", pid_file)
    monkeypatch.setattr(fixture, "STATE_DIR", tmp_path)
    monkeypatch.setattr(fixture, "OWNERSHIP_PATH", _fixture_ownership(tmp_path, "responder"))
    monkeypatch.setattr(fixture, "_pid_cmdline", lambda pid: None)
    probes: List[int] = []

    def send(pid: int, signum: int) -> None:
        probes.append(signum)
        if signum == 0:
            raise PermissionError(1, "Operation not permitted")
        raise AssertionError(f"unverified responder must not be signalled ({pid}, {signum})")

    monkeypatch.setattr(fixture, "_send_signal", send)
    assert fixture._terminate_responders() == "unverified-pid:4321"
    assert probes == [0]
    assert pid_file.exists(), "the pid file stays so a verified retry can stop the responder"


def test_fixture_cleanup_main_reports_failed_restoration(
    monkeypatch: Any, tmp_path: Path, capsys: Any
) -> None:
    """The CLI exit code reflects a restoration failure; no host state is read."""
    pid_file = tmp_path / "serve.pid"
    pid_file.write_text("4321\n", encoding="utf-8")
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    monkeypatch.setattr(fixture, "PID_PATH", pid_file)
    monkeypatch.setattr(fixture, "STATE_DIR", state_dir)
    monkeypatch.setattr(fixture, "OWNERSHIP_PATH", _fixture_ownership(state_dir, "responder"))
    monkeypatch.setattr(
        fixture,
        "_pid_cmdline",
        lambda pid: ["python3", "-m", "tests.e2e.sni_fixture", "serve"],
    )
    monkeypatch.setattr(fixture, "RESPONDER_TERM_TIMEOUT", 0.05)

    def send(pid: int, signum: int) -> None:
        raise PermissionError(1, "Operation not permitted")

    def sudo(cmd: List[str], check: bool = True) -> subprocess.CompletedProcess:
        if cmd[0] == "kill":
            return subprocess.CompletedProcess(cmd, 1, "", "denied\n")
        raise fixture.FixtureUnavailable(f"sudo command failed: {cmd}")

    monkeypatch.setattr(fixture, "_send_signal", send)
    monkeypatch.setattr(fixture, "_sudo", sudo)
    monkeypatch.setattr(fixture, "restore_resolv_conf", lambda: "already-restored")
    monkeypatch.setattr(
        fixture, "_run", lambda cmd, check=True: subprocess.CompletedProcess(cmd, 1)
    )

    assert fixture.main(["sni_fixture", "cleanup"]) == 1
    written = capsys.readouterr().out
    assert "error:sudo-kill-TERM" in written and '"cleanup"' in written
