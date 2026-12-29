"""E2E Playwright test suite for multi-protocol server management and RBAC.

Covers:
- Admin RBAC enforcement on multi-protocol management endpoints (/install, /uninstall, /scan-sni)
- VLESS+REALITY installation modal UI flow and defaults
- REALITY SNI scanner evidence, explicit target selection and scan states
- NaiveProxy installation modal UI flow, custom port, decoy templates, and submission
- Protocol uninstallation confirmation modal flow and card state transitions
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
from typing import Any, Dict
import uuid

import pytest
from playwright.sync_api import Page, Request, Route, expect

from tests.e2e.conftest import (
    _do_login,
    _get_csrf_cookie,
    api_get,
    api_post,
)
from tests.e2e.prerequisites import require

logger = logging.getLogger(__name__)


def _utc_now_iso() -> str:
    """Return the current UTC time in the RFC 3339 form the scan API emits."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _sni_ok_result(domain: str, **overrides: Any) -> Dict[str, Any]:
    """Build one compatible scan candidate in the API's response shape."""
    result: Dict[str, Any] = {
        "domain": domain,
        "resolved_ips": ["198.51.100.10"],
        "status": "ok",
        "rtt_ms": 14,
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
        "reason": "country match (US)",
    }
    result.update(overrides)
    return result


def _sni_classified_result(
    domain: str, status: str, compatibility: str, reason: str, **overrides: Any
) -> Dict[str, Any]:
    """Build one classified candidate using the landed compatibility vocabulary."""
    result: Dict[str, Any] = {
        "domain": domain,
        "status": status,
        "compatibility": compatibility,
        "sample_count": 1,
        "reason": reason,
    }
    result.update(overrides)
    return result


def _sni_workflow_state(server_name: str) -> Dict[str, Any]:
    """Build one scan-eligible workflow read for the mocked server dialog."""
    return {
        "server_name": server_name,
        "server_host": "198.51.100.10",
        "host_fingerprint": "SHA256:fixture",
        "country": "us",
        "snapshot": {
            "month": "202611",
            "stale": False,
            "freshness_known": True,
            "source_url": "https://example.invalid/data/country/us/202611.csv.gz",
            "imported_at": "2026-11-05T00:00:00Z",
            "attribution": "Chrome UX Report",
        },
        "refresh_enabled": True,
        "candidates": [
            {
                "hostname": "example.net",
                "origin": "https://example.net",
                "popularity_bucket": 1000,
                "snapshot": "202611",
                "authorized": True,
                "global_authorized": False,
            },
        ],
        "count": 1,
        "total": 1,
        "limit": 50,
        "authorized": [
            {
                "server_id": 1,
                "domain": "example.net",
                "country": "us",
                "snapshot": "202611",
                "authorized_at": "2026-11-05T00:00:00Z",
            },
        ],
        "global_authorized_count": 0,
        "scan_eligible": True,
    }


def _sni_auto_batch(
    results: list[Dict[str, Any]],
    failures: list[Dict[str, Any]],
    recommended: list[str],
    scanned_at: str = "",
    **overrides: Any,
) -> Dict[str, Any]:
    """Build one automatic Find Best SNIs batch response for the mocked panel."""
    hosts = [row["domain"] for row in results]
    payload: Dict[str, Any] = {
        "server_name": "e2e-sni-server",
        "run_id": "e2e-auto-run-1",
        "country": "us",
        "snapshot": {
            "month": "202611",
            "stale": False,
            "freshness_known": True,
            "source_url": "https://example.invalid/data/country/us/202611.csv.gz",
            "imported_at": "2026-11-05T00:00:00Z",
            "attribution": "Chrome UX Report",
        },
        "snapshot_refreshed": False,
        "blocked": False,
        "batch": hosts,
        "attempted": sorted(hosts),
        "batch_size": 10,
        "max_batches": 10,
        "max_candidates": 100,
        "remaining": 0,
        "exhausted": True,
        "recommended": recommended,
        "failures": failures,
        "report": {
            "outcome": "measured" if not failures else "partial",
            "scope": "deployment_host_native",
            "engine_profile": "legacy",
            "scanned_at": scanned_at or _utc_now_iso(),
            "server_ip": "198.51.100.1",
            "server_country": "US",
            "server_asn": 714,
            "results": results,
        },
    }
    payload.update(overrides)
    return payload


def _create_scoped_user(
    page: Page,
    csrf_token: str,
    username: str,
    role: str = "user",
) -> Dict[str, Any]:
    """Create a scoped test user via the admin API.

    Fails closed: asserts that the user creation endpoint returns 200 and that
    the user appears in the user inventory, raising AssertionError if either check fails.

    Args:
        page: Authenticated admin Playwright page.
        csrf_token: Admin CSRF token string.
        username: Desired username.
        role: User role ('user', 'support', 'admin').

    Returns:
        User dictionary from the user inventory.

    Raises:
        AssertionError: If user creation returns non-200 or user is not found.
    """
    add_result = api_post(
        page,
        "/api/users/add",
        {
            "username": username,
            "password": "TestPass123!",
            "role": role,
            "enabled": True,
        },
        csrf_token,
    )
    assert (
        add_result.get("status") == 200
    ), f"Failed to create scoped user {username} with role {role}: {add_result}"

    users_result = api_get(page, "/api/users/?size=100")
    users = users_result if isinstance(users_result, list) else users_result.get("users", [])
    user_record = next((u for u in users if u.get("username") == username), None)
    assert (
        user_record is not None
    ), f"Scoped user {username} not found in user inventory after creation"
    return user_record


def _delete_scoped_user(page: Page, user_id: str, csrf_token: str) -> None:
    """Delete a test user via the admin API."""
    if user_id:
        api_post(page, f"/api/users/{user_id}/delete", {}, csrf_token)


def _get_target_server_id(page: Page) -> int:
    """Retrieve an active server ID or fallback to default ID 1.

    Args:
        page: Authenticated Playwright page.

    Returns:
        First existing server's ID, or fallback integer 1.
    """
    result = api_get(page, "/api/servers")
    servers = result if isinstance(result, list) else result.get("servers", [])
    if servers and isinstance(servers, list):
        first = servers[0]
        if isinstance(first, dict) and "id" in first:
            return int(first["id"])
    return 1


@pytest.mark.e2e
def test_multiprotocol_admin_rbac(
    authenticated_page: Page,
    base_url: str,
    csrf_token: str,
) -> None:
    """Verify admin RBAC enforcement on multi-protocol management endpoints.

    Tests that:
    1. Unauthenticated requests to /install, /uninstall, /scan-sni return 401 or 403.
    2. Regular user (role='user') requests return 403 Forbidden on all endpoints.
    3. Support role (role='support') requests return 403 Forbidden on /install,
       /uninstall, and /reality/scan-sni (management endpoints are strictly admin-only).
    """
    server_id = _get_target_server_id(authenticated_page)
    browser = authenticated_page.context.browser
    if not browser:
        pytest.skip("Browser instance not available on page context")

    install_url = f"{base_url}/api/servers/{server_id}/install"
    uninstall_url = f"{base_url}/api/servers/{server_id}/uninstall"
    scan_sni_url = f"{base_url}/api/servers/{server_id}/reality/scan-sni"

    # Step 1: Unauthenticated request verification
    unauth_context = browser.new_context()
    try:
        unauth_page = unauth_context.new_page()
        for endpoint, payload in [
            (install_url, {"protocol": "vless", "port": "443"}),
            (uninstall_url, {"protocol": "vless"}),
            (scan_sni_url, {}),
        ]:
            resp = unauth_page.request.post(
                endpoint,
                data=payload,
                headers={"Content-Type": "application/json"},
            )
            assert resp.status in (
                401,
                403,
            ), f"Unauthenticated request to {endpoint} returned {resp.status}, expected 401/403"
    finally:
        unauth_context.close()

    # Step 2: Regular user (role='user') RBAC verification
    test_user_name = f"e2e_rbac_user_{uuid.uuid4().hex[:8]}"
    user_record = _create_scoped_user(authenticated_page, csrf_token, test_user_name, role="user")
    user_id = str(user_record["id"])

    try:
        user_context = browser.new_context()
        try:
            user_page = user_context.new_page()
            _do_login(user_page, base_url, test_user_name, "TestPass123!")
            user_csrf = _get_csrf_cookie(user_page)

            for endpoint, payload in [
                (install_url, {"protocol": "vless", "port": "443"}),
                (uninstall_url, {"protocol": "vless"}),
                (scan_sni_url, {}),
            ]:
                resp = user_page.request.post(
                    endpoint,
                    data=payload,
                    headers={
                        "Content-Type": "application/json",
                        "X-CSRF-Token": user_csrf,
                    },
                )
                assert resp.status == 403, (
                    f"User role request to {endpoint} returned {resp.status}, "
                    f"expected 403 Forbidden"
                )
        finally:
            user_context.close()
    finally:
        _delete_scoped_user(authenticated_page, user_id, csrf_token)

    # Step 3: Support role (role='support') RBAC verification (install, uninstall, scan-sni)
    test_support_name = f"e2e_rbac_support_{uuid.uuid4().hex[:8]}"
    support_record = _create_scoped_user(
        authenticated_page, csrf_token, test_support_name, role="support"
    )
    support_id = str(support_record["id"])

    try:
        support_context = browser.new_context()
        try:
            support_page = support_context.new_page()
            _do_login(support_page, base_url, test_support_name, "TestPass123!")
            support_csrf = _get_csrf_cookie(support_page)

            # Support role is forbidden from installing, uninstalling, and scanning SNI
            for endpoint, payload in [
                (install_url, {"protocol": "vless", "port": "443"}),
                (uninstall_url, {"protocol": "vless"}),
                (scan_sni_url, {}),
            ]:
                resp = support_page.request.post(
                    endpoint,
                    data=payload,
                    headers={
                        "Content-Type": "application/json",
                        "X-CSRF-Token": support_csrf,
                    },
                )
                assert resp.status == 403, (
                    f"Support role request to {endpoint} returned {resp.status}, "
                    f"expected 403 Forbidden"
                )
        finally:
            support_context.close()
    finally:
        _delete_scoped_user(authenticated_page, support_id, csrf_token)


@pytest.mark.e2e
def test_vless_reality_install_modal_ui(
    authenticated_page: Page,
    base_url: str,
) -> None:
    """Verify VLESS+REALITY installation modal UI flow and defaults.

    Validates that:
    - Opening the VLESS install modal displays #vlessOptions and hides other protocols.
    - Default port is 443 TCP.
    - Default flow selector has 'xtls-rprx-vision' selected.
    - Camouflage SNI input is pre-populated with 'gateway.icloud.com'.
    - REALITY scan trigger button is visible.
    - Submitting installation dispatches expected payload (server_name, port, flow).
    - Progress log and completion flow dismisses modal cleanly.
    """
    page = authenticated_page
    result = api_get(page, "/api/servers")
    servers = result if isinstance(result, list) else result.get("servers", [])
    require(servers, "No servers available to test VLESS installation modal")

    server_id = servers[0]["id"]
    page.goto(f"{base_url}/server/{server_id}")
    page.wait_for_load_state("networkidle")

    # Locate VLESS protocol card
    card = page.locator("#proto-vless")
    expect(card).to_be_visible()

    # Trigger install modal via button or global helper
    install_btn = page.locator("#vless-install-btn")
    if install_btn.is_visible():
        install_btn.click()
    else:
        page.evaluate("openInstallModal('vless')")

    modal = page.locator("#installModal")
    expect(modal).to_be_visible()

    # Verify modal header and protocol-specific sections
    title_el = modal.locator("#installModalTitle")
    expect(title_el).to_be_visible()

    vless_opts = modal.locator("#vlessOptions")
    expect(vless_opts).to_be_visible()

    naive_opts = modal.locator("#naiveOptions")
    expect(naive_opts).not_to_be_visible()

    telemt_opts = modal.locator("#telemtOptions")
    expect(telemt_opts).not_to_be_visible()

    awg_opts = modal.locator("#awgOptions")
    expect(awg_opts).not_to_be_visible()

    # Verify port input and default
    port_input = modal.locator("#installPort")
    expect(port_input).to_be_visible()
    expect(port_input).to_have_value("443")

    # Verify flow selector and default option
    flow_select = modal.locator("#installVlessFlow")
    expect(flow_select).to_be_visible()
    expect(flow_select).to_have_value("xtls-rprx-vision")

    # Verify camouflage SNI input and default domain
    sni_input = modal.locator("#installVlessSni, #vlessSni").first
    expect(sni_input).to_be_visible()
    expect(sni_input).to_have_value("gateway.icloud.com")

    # Verify REALITY scanner button presence
    scan_btn = modal.locator(
        "#vlessScanBtn, #realityScanBtn, [data-action='scan-reality-sni']"
    ).first
    expect(scan_btn).to_be_visible()

    captured_install: Dict[str, Any] = {}

    def handle_install(route: Route, request: Request) -> None:
        nonlocal captured_install
        captured_install = request.post_data_json or {}
        route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps(
                {
                    "status": "ok",
                    "log": [
                        "Configuring Xray environment",
                        "Setting up REALITY camouflage",
                        "VLESS+REALITY container ready",
                    ],
                }
            ),
        )

    page.route("**/api/servers/*/install", handle_install)

    try:
        # The untouched prefill is not an explicit SNI choice: Install must be
        # refused before any request or progress, and the form stays visible.
        submit_btn = modal.locator("#installBtn")
        expect(submit_btn).to_be_visible()
        submit_btn.click()
        expect(modal.locator("#installForm")).to_be_visible()
        assert (
            not captured_install
        ), "an untouched prefilled SNI must not dispatch an install request"

        # Enter the target explicitly, then install.
        sni_input.fill("")
        sni_input.fill("gateway.icloud.com")
        expect(sni_input).to_have_value("gateway.icloud.com")
        submit_btn.click()

        # Progress view should replace form
        progress_div = modal.locator("#installProgress")
        expect(progress_div).to_be_visible()
        expect(modal.locator("#installForm")).not_to_be_visible()

        # Log output should show completion lines
        log_div = modal.locator("#installLog")
        expect(log_div).to_contain_text("VLESS+REALITY container ready")

        # Verify dispatched payload structure including server_name, port, flow
        assert captured_install.get("protocol") == "vless"
        assert str(captured_install.get("port")) == "443"
        vless_opts = captured_install.get("vless_options", {})
        assert vless_opts.get("server_name") == "gateway.icloud.com"
        assert str(vless_opts.get("port")) == "443"
        assert vless_opts.get("flow") == "xtls-rprx-vision"

        # Complete installation via Done button
        done_div = modal.locator("#installDone")
        expect(done_div).to_be_visible()
        done_div.locator("button").click()
        expect(modal).not_to_be_visible()
    finally:
        page.unroute("**/api/servers/*/install")


@pytest.mark.e2e
@pytest.mark.e2e
def test_reality_sni_scanner_ui_flow(
    authenticated_page: Page,
    base_url: str,
) -> None:
    """Verify the automatic Find Best SNIs panel's recommendation and selection.

    The panel is driven against one mocked automatic batch: recommended non-CDN
    compatible candidates are shown with the existing evidence renderer and
    explicit selection, every unsuitable candidate is reported in the batch log
    with its failure reason, and the prefilled target is never overwritten.
    """
    page = authenticated_page
    result = api_get(page, "/api/servers")
    servers = result if isinstance(result, list) else result.get("servers", [])
    require(servers, "No servers available to test REALITY SNI scanner UI")

    server_id = servers[0]["id"]
    page.goto(f"{base_url}/server/{server_id}")
    page.wait_for_load_state("networkidle")

    # Open VLESS install modal
    page.evaluate("openInstallModal('vless')")
    modal = page.locator("#installModal")
    expect(modal).to_be_visible()

    scanned_at = _utc_now_iso()
    results = [
        _sni_ok_result("ok-one.example.net", recommended=True),
        _sni_ok_result(
            "ok-two.example.net",
            rtt_ms=26,
            country="DE",
            asn=15169,
            recommended=True,
            reason="server country=US (AS714), candidate country=DE (AS15169), non-CDN ASN",
        ),
        _sni_classified_result(
            "bad-tls.example.net",
            "tls_failed",
            "protocol_incompatible",
            "requires ALPN h2 negotiation",
            recommended=False,
            rtt_ms=22,
            country="US",
            asn=714,
            tls13=True,
            x25519=True,
            alpn="http/1.1",
            alpn_h2=False,
            negotiation_measured=True,
        ),
        {
            "domain": "destination-rejected.example.net",
            "status": "rejected_destination",
            "recommended": False,
            "reason": "destination address is not permitted",
        },
        _sni_classified_result(
            "timeout.example.net",
            "tls_failed",
            "transport_failure",
            "tcp dial failed",
            recommended=False,
        ),
    ]
    batch_body = _sni_auto_batch(
        results,
        failures=[
            {
                "hostname": "bad-tls.example.net",
                "reason": "incompatible",
                "detail": "requires ALPN h2 negotiation",
            },
            {
                "hostname": "destination-rejected.example.net",
                "reason": "disallowed",
                "detail": "destination address is not permitted",
            },
            {
                "hostname": "timeout.example.net",
                "reason": "unreachable",
                "detail": "tcp dial failed",
            },
        ],
        recommended=["ok-one.example.net", "ok-two.example.net"],
        scanned_at=scanned_at,
    )

    auto_intercepted = False

    def handle_auto_scan_request(route: Route) -> None:
        nonlocal auto_intercepted
        auto_intercepted = True
        route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps(batch_body),
        )

    page.route("**/api/servers/*/reality/auto-scan", handle_auto_scan_request)

    sni_workflow_body = _sni_workflow_state("e2e-sni-server")

    def handle_sni_workflow_request(route: Route) -> None:
        route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps(sni_workflow_body),
        )

    page.route(f"**/api/servers/{server_id}/reality/sni-workflow", handle_sni_workflow_request)

    install_requests: list[Dict[str, Any]] = []

    def handle_install_probe(route: Route, request: Request) -> None:
        install_requests.append(request.post_data_json or {})
        route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps({"status": "ok", "log": ["unexpected install"]}),
        )

    page.route("**/api/servers/*/install", handle_install_probe)

    try:
        opener = modal.locator("#vlessScanBtn")
        expect(opener).to_be_visible()

        sni_input = modal.locator("#installVlessSni")
        expect(sni_input).to_be_visible()
        expect(sni_input).to_have_value("gateway.icloud.com")

        # One click starts the automatic run: the panel reads the workflow and
        # checks its first batch without any separate scan control.
        opener.click()
        panel = modal.locator("#vlessSniPanel")
        expect(panel).to_be_visible()
        expect(panel).to_have_attribute("data-state", "ready")
        expect(modal.locator("#vlessScanRunBtn")).to_have_count(0)

        region = modal.locator("#vlessScanRegion")
        expect(region).to_be_visible()
        expect(region).to_have_attribute("data-state", "complete")

        # The prefilled target is neither replaced nor applied silently.
        expect(sni_input).to_have_value("gateway.icloud.com")

        # Run plus an untouched prefill must not install: the submit is refused
        # before any install request and the form stays visible.
        modal.locator("#installBtn").click()
        expect(modal.locator("#installForm")).to_be_visible()
        assert install_requests == [], "automatic run plus untouched prefill dispatched an install"

        # Metadata lives in panel Details; the complete counts sentence is gone.
        meta = modal.locator("#vlessScanMeta")
        expect(meta).to_contain_text("Measured natively on the deployment host")
        expect(meta).to_contain_text("connect and TLS durations are observed there")
        expect(meta).not_to_contain_text("Measured from the panel host")
        expect(meta).to_contain_text("Address: 198.51.100.1")
        expect(meta.locator("time")).to_have_attribute("datetime", scanned_at)
        expect(region).not_to_contain_text("2 compatible, 0 rejected, 0 inconclusive")
        expect(region).to_contain_text("Probe attempts: 1")
        expect(region).to_contain_text("candidate country=DE (AS15169)")

        expect(modal.locator("#vlessScanResults li.sni-scan-item")).to_have_count(2)
        expect(modal.locator("#vlessScanResults button[data-sni-select]")).to_have_count(2)
        expect(modal.locator('#vlessScanResults li[data-recommended="true"]')).to_have_count(2)

        # Every unsuitable candidate and its failure reason is reported in the
        # per-batch log and the cumulative summary.
        log = modal.locator("#vlessSniBatchLog")
        expect(log.locator("li.sni-auto-failure")).to_have_count(3)
        bad_row = log.locator('li[data-domain="bad-tls.example.net"]')
        expect(bad_row).to_have_attribute("data-reason", "incompatible")
        expect(bad_row.locator(".badge")).to_have_text("Incompatible protocol")
        expect(bad_row).to_contain_text("requires ALPN h2 negotiation")
        rejected_row = log.locator('li[data-domain="destination-rejected.example.net"]')
        expect(rejected_row).to_have_attribute("data-reason", "disallowed")
        expect(rejected_row.locator(".badge")).to_have_text("Destination not permitted")
        timeout_row = log.locator('li[data-domain="timeout.example.net"]')
        expect(timeout_row).to_have_attribute("data-reason", "unreachable")
        expect(timeout_row.locator(".badge")).to_have_text("Unreachable")
        expect(timeout_row).to_contain_text("tcp dial failed")
        expect(modal.locator("#vlessSniFailureSummary")).to_contain_text("Checked 5 candidates")
        expect(modal.locator("#vlessSniFailureSummary")).to_contain_text("Incompatible protocol: 1")
        expect(modal.locator("#vlessSniFailureSummary")).to_contain_text("Unreachable: 1")

        # Selecting a candidate is an explicit click.
        modal.locator('button[data-sni-select="ok-two.example.net"]').click()
        expect(sni_input).to_have_value("ok-two.example.net")
        expect(
            modal.locator('#vlessScanResults li[data-domain="ok-two.example.net"]')
        ).to_have_attribute("data-selected", "true")
        expect(region).to_contain_text("Selected ok-two.example.net as the target.")

        # A manually typed target is preserved across a rerun triggered from the
        # evidence region's own retry control.
        sni_input.fill("manual.example.com")
        expect(
            modal.locator('#vlessScanResults li[data-domain="ok-two.example.net"]')
        ).to_have_attribute("data-selected", "false")
        modal.locator("#vlessScanRetryBtn").click()
        expect(panel).to_have_attribute("data-state", "ready")
        expect(region).to_have_attribute("data-state", "complete")
        expect(sni_input).to_have_value("manual.example.com")

        # Choosing after the rerun is again explicit.
        modal.locator('button[data-sni-select="ok-one.example.net"]').click()
        expect(sni_input).to_have_value("ok-one.example.net")

        assert auto_intercepted, "REALITY automatic batch route was not triggered by the opener"
    finally:
        page.unroute("**/api/servers/*/reality/auto-scan")
        page.unroute(f"**/api/servers/{server_id}/reality/sni-workflow")
        page.unroute("**/api/servers/*/install")
        modal.locator(".modal-close").click()
        expect(modal).not_to_be_visible()


@pytest.mark.e2e
@pytest.mark.e2e
def test_reality_sni_scan_evidence_states(
    authenticated_page: Page,
    base_url: str,
) -> None:
    """Automatic failure reporting, exhaustion, retry and the refresh gate.

    Every failure reason is reported with its own label, an exhausted run
    offers no selectable candidate and a Retry, and a disabled snapshot source
    names the exact switch without a blind retry.
    """
    page = authenticated_page
    result = api_get(page, "/api/servers")
    servers = result if isinstance(result, list) else result.get("servers", [])
    require(servers, "No servers available to test REALITY SNI scan states")

    server_id = servers[0]["id"]
    page.goto(f"{base_url}/server/{server_id}")
    page.wait_for_load_state("networkidle")

    page.evaluate("openInstallModal('vless')")
    modal = page.locator("#installModal")
    expect(modal).to_be_visible()

    state: Dict[str, Any] = {"body": {}}

    def handle_auto_scan_request(route: Route) -> None:
        route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps(state["body"]),
        )

    page.route("**/api/servers/*/reality/auto-scan", handle_auto_scan_request)

    sni_workflow_body = _sni_workflow_state("e2e-sni-states-server")

    def handle_sni_workflow_request(route: Route) -> None:
        route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps(sni_workflow_body),
        )

    page.route(f"**/api/servers/{server_id}/reality/sni-workflow", handle_sni_workflow_request)

    try:
        opener = modal.locator("#vlessScanBtn")
        panel = modal.locator("#vlessSniPanel")
        region = modal.locator("#vlessScanRegion")
        sni_input = modal.locator("#installVlessSni")
        sni_input.fill("typed.example.com")

        failures = [
            {
                "hostname": "cert-failed.example.net",
                "reason": "incompatible",
                "detail": "certificate verification failed",
            },
            {
                "hostname": "tls-failed.example.net",
                "reason": "incompatible",
                "detail": "requires X25519 key exchange",
            },
            {
                "hostname": "timeout.example.net",
                "reason": "unreachable",
                "detail": "tcp dial failed",
            },
            {
                "hostname": "unknown.example.net",
                "reason": "unknown",
                "detail": "required handshake evidence was not measured",
            },
            {
                "hostname": "dns-failed.example.net",
                "reason": "dns",
                "detail": "DNS resolution failed",
            },
            {
                "hostname": "many.example.net",
                "reason": "too_many_addresses",
                "detail": "DNS resolution returned too many addresses",
            },
        ]
        results = [
            _sni_classified_result(
                "cert-failed.example.net",
                "tls_failed",
                "certificate_failure",
                "certificate verification failed",
                recommended=False,
                cert_failure_kind="hostname",
            ),
            _sni_classified_result(
                "tls-failed.example.net",
                "tls_failed",
                "protocol_incompatible",
                "requires X25519 key exchange",
                recommended=False,
                rtt_ms=31,
                negotiation_measured=True,
                tls13=True,
                x25519=False,
                alpn="h2",
                alpn_h2=True,
            ),
            _sni_classified_result(
                "timeout.example.net",
                "tls_failed",
                "transport_failure",
                "tcp dial failed",
                recommended=False,
            ),
            _sni_classified_result(
                "unknown.example.net",
                "measurement_unavailable",
                "unknown_capability",
                "required handshake evidence was not measured",
                recommended=False,
            ),
            {
                "domain": "dns-failed.example.net",
                "status": "dns_failed",
                "recommended": False,
                "reason": "DNS resolution failed",
            },
            {
                "domain": "many.example.net",
                "status": "dns_failed",
                "recommended": False,
                "reason": "DNS resolution returned too many addresses",
            },
        ]
        state["body"] = _sni_auto_batch(results, failures=failures, recommended=[])
        opener.click()
        expect(panel).to_have_attribute("data-state", "exhausted")
        log = modal.locator("#vlessSniBatchLog")
        expect(log.locator("li.sni-auto-failure")).to_have_count(6)
        expect(log.locator('li[data-domain="cert-failed.example.net"] .badge')).to_have_text(
            "Incompatible protocol"
        )
        expect(log.locator('li[data-domain="timeout.example.net"] .badge')).to_have_text(
            "Unreachable"
        )
        expect(log.locator('li[data-domain="unknown.example.net"] .badge')).to_have_text(
            "Inconclusive evidence"
        )
        expect(log.locator('li[data-domain="dns-failed.example.net"] .badge')).to_have_text(
            "DNS lookup failed"
        )
        expect(log.locator('li[data-domain="many.example.net"] .badge')).to_have_text(
            "Too many DNS addresses"
        )
        summary = modal.locator("#vlessSniFailureSummary")
        expect(summary).to_contain_text("Checked 6 candidates")
        expect(summary).to_contain_text("Incompatible protocol: 2")
        expect(summary).to_contain_text("Too many DNS addresses: 1")
        expect(modal.locator("#vlessSniPanelStatus")).to_contain_text(
            "No suitable target was found"
        )
        expect(modal.locator("#vlessScanResults li.sni-scan-item")).to_have_count(0)
        expect(modal.locator("#vlessScanResults button[data-sni-select]")).to_have_count(0)
        expect(modal.locator("#vlessSniRetryBtn")).to_be_visible()
        expect(sni_input).to_have_value("typed.example.com")

        # Retry runs a fresh batch; a recommended row becomes selectable.
        state["body"] = _sni_auto_batch(
            [_sni_ok_result("recovered.example.net", recommended=True)],
            failures=[],
            recommended=["recovered.example.net"],
            exhausted=True,
        )
        modal.locator("#vlessSniRetryBtn").click()
        expect(panel).to_have_attribute("data-state", "ready")
        expect(region).to_have_attribute("data-state", "complete")
        expect(modal.locator("#vlessScanResults li.sni-scan-item")).to_have_count(1)
        expect(modal.locator("#vlessScanResults button[data-sni-select]")).to_have_count(1)
        expect(sni_input).to_have_value("typed.example.com")

        # A disabled refresh source names the exact switch and offers no retry.
        state["body"] = {"blocked": True}
        page.unroute("**/api/servers/*/reality/auto-scan")

        def handle_disabled_gate(route: Route) -> None:
            route.fulfill(
                status=403,
                content_type="application/json",
                body=json.dumps(
                    {
                        "error": "sni_catalog_disabled",
                        "detail": "the owner must set SNI_CATALOG_REFRESH_ENABLED before this source is used",
                    }
                ),
            )

        page.route("**/api/servers/*/reality/auto-scan", handle_disabled_gate)
        modal.locator("#vlessScanRetryBtn").click()
        expect(panel).to_have_attribute("data-state", "blocked")
        error = modal.locator("#vlessSniError")
        expect(error).to_be_visible()
        expect(error).to_contain_text("Snapshot refresh is disabled")
        expect(error.locator("code")).to_have_text("SNI_CATALOG_REFRESH_ENABLED")
        expect(modal.locator("#vlessSniRetryBtn")).to_be_hidden()
        expect(modal.locator("#vlessScanResults li.sni-scan-item")).to_have_count(0)
        expect(sni_input).to_have_value("typed.example.com")
    finally:
        page.unroute("**/api/servers/*/reality/auto-scan")
        page.unroute(f"**/api/servers/{server_id}/reality/sni-workflow")
        modal.locator(".modal-close").click()
        expect(modal).not_to_be_visible()


@pytest.mark.e2e
@pytest.mark.e2e
def test_reality_sni_scan_can_be_cancelled(
    authenticated_page: Page,
    base_url: str,
) -> None:
    """The opener collapses the automatic panel and a second open reruns it."""
    page = authenticated_page
    result = api_get(page, "/api/servers")
    servers = result if isinstance(result, list) else result.get("servers", [])
    require(servers, "No servers available to test REALITY SNI cancellation")

    server_id = servers[0]["id"]
    page.goto(f"{base_url}/server/{server_id}")
    page.wait_for_load_state("networkidle")

    page.evaluate("openInstallModal('vless')")
    modal = page.locator("#installModal")
    expect(modal).to_be_visible()

    batch = _sni_auto_batch(
        [_sni_ok_result("ok.example.net", recommended=True)],
        failures=[],
        recommended=["ok.example.net"],
    )

    def handle_auto_scan_request(route: Route) -> None:
        route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps(batch),
        )

    page.route("**/api/servers/*/reality/auto-scan", handle_auto_scan_request)

    sni_workflow_body = _sni_workflow_state("e2e-sni-cancel-server")

    def handle_sni_workflow_request(route: Route) -> None:
        route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps(sni_workflow_body),
        )

    page.route(f"**/api/servers/{server_id}/reality/sni-workflow", handle_sni_workflow_request)

    try:
        opener = modal.locator("#vlessScanBtn")
        panel = modal.locator("#vlessSniPanel")
        region = modal.locator("#vlessScanRegion")
        sni_input = modal.locator("#installVlessSni")
        expect(sni_input).to_have_value("gateway.icloud.com")

        opener.click()
        expect(panel).to_be_visible()
        expect(panel).to_have_attribute("data-state", "ready")
        expect(region).to_have_attribute("data-state", "complete")

        # A second click collapses the panel; the SNI input is untouched.
        opener.click()
        expect(panel).to_be_hidden()
        expect(opener).to_have_attribute("aria-expanded", "false")
        expect(sni_input).to_have_value("gateway.icloud.com")

        # Reopening starts a fresh automatic run with the same clean result.
        opener.click()
        expect(panel).to_be_visible()
        expect(panel).to_have_attribute("data-state", "ready")
        expect(region).to_have_attribute("data-state", "complete")
        expect(sni_input).to_have_value("gateway.icloud.com")
    finally:
        page.unroute("**/api/servers/*/reality/auto-scan")
        page.unroute(f"**/api/servers/{server_id}/reality/sni-workflow")
        modal.locator(".modal-close").click()
        expect(modal).not_to_be_visible()


@pytest.mark.e2e
def test_naiveproxy_install_modal_ui_flow(
    authenticated_page: Page,
    base_url: str,
) -> None:
    """Verify NaiveProxy installation modal UI options, custom port, and submission.

    Validates that:
    - Opening NaiveProxy install modal displays #naiveOptions and hides other options.
    - Domain input, custom port (e.g. 8443), and decoy website selections are editable.
    - Submitting installation dispatches expected payload to /api/servers/{id}/install.
    - Progress indicator and log display during installation.
    - Modal completes via done button.
    """
    page = authenticated_page
    result = api_get(page, "/api/servers")
    servers = result if isinstance(result, list) else result.get("servers", [])
    require(servers, "No servers available to test NaiveProxy installation modal")

    server_id = servers[0]["id"]
    page.goto(f"{base_url}/server/{server_id}")
    page.wait_for_load_state("networkidle")

    # Locate NaiveProxy protocol card
    card = page.locator("#proto-naive")
    expect(card).to_be_visible()

    # Open Naive install modal
    install_btn = page.locator("#naive-install-btn")
    if install_btn.is_visible():
        install_btn.click()
    else:
        page.evaluate("openInstallModal('naive')")

    modal = page.locator("#installModal")
    expect(modal).to_be_visible()

    # Verify protocol-specific options visibility
    expect(modal.locator("#naiveOptions")).to_be_visible()
    expect(modal.locator("#vlessOptions")).not_to_be_visible()

    # Fill domain input
    domain_input = modal.locator("#installNaiveDomain")
    expect(domain_input).to_be_visible()
    domain_input.fill("proxy.example.com")
    expect(domain_input).to_have_value("proxy.example.com")

    # Set custom port to 8443
    port_input = modal.locator("#installPort")
    expect(port_input).to_be_visible()
    port_input.fill("8443")
    expect(port_input).to_have_value("8443")

    # Verify decoy selection defaults to the shipped template's selected option
    decoy_select = modal.locator("#installNaiveDecoy")
    expect(decoy_select).to_be_visible()
    expect(decoy_select).to_have_value("minecraft")

    captured_install: Dict[str, Any] = {}

    def handle_install(route: Route, request: Request) -> None:
        nonlocal captured_install
        captured_install = request.post_data_json or {}
        route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps(
                {
                    "status": "ok",
                    "log": [
                        "Configuring Caddyfile",
                        "Setting up decoy template",
                        "NaiveProxy container ready",
                    ],
                }
            ),
        )

    page.route("**/api/servers/*/install", handle_install)

    try:
        # Submit installation
        submit_btn = modal.locator("#installBtn")
        expect(submit_btn).to_be_visible()
        submit_btn.click()

        # Progress view should replace form
        progress_div = modal.locator("#installProgress")
        expect(progress_div).to_be_visible()
        expect(modal.locator("#installForm")).not_to_be_visible()

        # Log output should show completion lines
        log_div = modal.locator("#installLog")
        expect(log_div).to_contain_text("NaiveProxy container ready")

        # Verify dispatched payload structure
        assert captured_install.get("protocol") == "naive"
        assert str(captured_install.get("port")) == "8443"
        naive_opts = captured_install.get("naive_options", {})
        assert naive_opts.get("domain") == "proxy.example.com"
        assert naive_opts.get("decoy_template") == "minecraft"

        # Complete installation via Done button
        done_div = modal.locator("#installDone")
        expect(done_div).to_be_visible()
        done_div.locator("button").click()
        expect(modal).not_to_be_visible()
    finally:
        page.unroute("**/api/servers/*/install")


@pytest.mark.e2e
def test_protocol_uninstall_modal_ui_flow(
    authenticated_page: Page,
    base_url: str,
) -> None:
    """Verify protocol uninstallation modal flow, confirmation dialog, and request dispatch.

    Validates that:
    - Initiating uninstall displays #nexusConfirmModal with dangerous action styling.
    - Cancelling confirmation dismisses dialog without dispatching uninstall request.
    - Confirming uninstall sends request to /api/servers/{id}/uninstall with target protocol.
    - Success feedback is shown via toast notification.
    """
    page = authenticated_page
    result = api_get(page, "/api/servers")
    servers = result if isinstance(result, list) else result.get("servers", [])
    require(servers, "No servers available to test protocol uninstallation")

    server_id = servers[0]["id"]
    page.goto(f"{base_url}/server/{server_id}")
    page.wait_for_load_state("networkidle")

    # Set up route interception for /uninstall before any user actions
    captured_requests: list[Dict[str, Any]] = []

    def handle_uninstall(route: Route, request: Request) -> None:
        captured_requests.append(request.post_data_json or {})
        route.fulfill(
            status=200,
            content_type="application/json",
            body=json.dumps({"status": "ok"}),
        )

    page.route("**/api/servers/*/uninstall", handle_uninstall)

    try:
        # Trigger uninstall confirmation without manual DOM mutation
        uninstall_btn = page.locator("#vless-actions button.btn-danger")
        if uninstall_btn.is_visible():
            uninstall_btn.click()
        else:
            page.evaluate("() => { void uninstallProtocol('vless'); }")

        confirm_modal = page.locator("#nexusConfirmModal")
        expect(confirm_modal).to_be_visible()

        # Step 1: Cancel confirmation and verify dismissal without dispatching request
        cancel_btn = confirm_modal.locator("#nexusConfirmCancelBtn")
        expect(cancel_btn).to_be_visible()
        cancel_btn.click()

        expect(confirm_modal).not_to_be_visible()
        assert (
            len(captured_requests) == 0
        ), "Uninstall request was dispatched despite cancelling confirmation dialog"

        # Step 2: Trigger uninstall confirmation and confirm
        if uninstall_btn.is_visible():
            uninstall_btn.click()
        else:
            page.evaluate("() => { void uninstallProtocol('vless'); }")

        expect(confirm_modal).to_be_visible()

        ok_btn = confirm_modal.locator("#nexusConfirmOkBtn")
        expect(ok_btn).to_be_visible()
        ok_btn.click()

        # Confirmation modal should close
        expect(confirm_modal).not_to_be_visible()

        # Assert correct protocol parameter was dispatched
        assert (
            len(captured_requests) == 1
        ), f"Expected exactly 1 uninstall request, got {len(captured_requests)}"
        assert (
            captured_requests[0].get("protocol") == "vless"
        ), f"Expected protocol 'vless', got {captured_requests[0].get('protocol')}"

        # Success toast should appear
        success_toast = page.locator(".toast-success, .toast")
        expect(success_toast.first).to_be_visible()
    finally:
        page.unroute("**/api/servers/*/uninstall")
