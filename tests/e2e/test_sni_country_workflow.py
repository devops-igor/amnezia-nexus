"""Controlled country-aware Find Best SNIs workflow E2E (issue #1141).

Runs on the ephemeral hosted Lifecycle E2E runner after ``tests.e2e.sni_fixture``
prepared the controlled target and before the issue #1135 component suite (the
lifecycle script orders this module first; its teardown restores the resolver and
removes only the resources it added so the shared fixture stays available). Every
assertion is against the real panel, backend, GeoDB path and scanner with a
fixture-owned country catalog snapshot; nothing is route-mocked and no public
third-party target is contacted.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import pytest
from playwright.sync_api import Page, expect

from tests.e2e import sni_catalog_refresh_fixture as catalog_refresh
from tests.e2e import sni_country_db as dbseed
from tests.e2e import sni_country_fixture as country_fixture
from tests.e2e import sni_fixture as fixture
from tests.e2e import sni_status
from tests.e2e.conftest import api_get, api_post
from tests.e2e.sni_country_evidence import code as _code
from tests.e2e.sni_country_evidence import detail as _detail
from tests.e2e.sni_country_evidence import evidence_add as _evidence_add
from tests.e2e.sni_country_evidence import report_subset as _report_subset
from tests.e2e.sni_country_evidence import row as _row
from tests.e2e.sni_country_evidence import ts as _ts

COUNTRY = country_fixture.COUNTRY
PRIMARY_HOST = country_fixture.PRIMARY_HOST
REPLACEMENT_HOST = country_fixture.REPLACEMENT_HOST
REFERENCE_HOST = country_fixture.REFERENCE_HOST
OK_HOST = country_fixture.CATALOG_OK_HOST
SERVER_NAME = f"{dbseed.SERVER_NAME_PREFIX}control"
# The suite makes one expected-refusal install attempt and never provisions per test.
INSTALL_SUFFIX = "/install"


@dataclass
class CountryEnvironment:
    """Module state shared by the controlled country workflow checks."""

    db_path: str
    seed: Dict[str, Any]
    refresh: Any


@dataclass
class ControlledServer:
    """One panel server row bound to a controlled GeoDB host literal."""

    sid: int
    name: str
    host: str
    fingerprint: str


@pytest.fixture(scope="module")
def country_env() -> Any:
    """Own the country fixture rows, catalog upstream and host literals; restore on exit."""
    resolver_stubbed = False
    db_path = ""
    refresh: Any = None
    try:
        fixture.require_prepared()
        host_routes = country_fixture.prepare_host_addresses()
        resolver = fixture.stub_resolv_conf()
        resolver_stubbed = True
        routes = fixture.phase_guard()
        fixture.assert_host_resolution()
        fixture.write_records({**fixture.default_records(), **country_fixture.PLANNED_DNS_EXTRA})
        db_path = country_fixture.panel_db_path()
        seed = country_fixture.seed_environment()
        seeded = country_fixture.seed_catalog(db_path, seed)
        status = country_fixture.fixture_status(db_path)
        refresh = catalog_refresh.CatalogFixtureServer().start()
    except Exception as exc:
        with _suppress_evidence():
            _evidence_add("setup_error", error=f"{type(exc).__name__}: {exc}"[:300])
        if refresh is not None:
            refresh.stop()
        if resolver_stubbed:
            fixture.restore_resolv_conf()
        if db_path:
            try:
                country_fixture.remove_fixture(db_path)
            except Exception:
                pass
        try:
            country_fixture.remove_host_addresses()
        except Exception:
            pass
        raise
    _evidence_add(
        "fixture",
        country=COUNTRY,
        server_hosts=list(country_fixture.CONTROLLED_HOSTS),
        extra_dns=country_fixture.PLANNED_DNS_EXTRA,
        seed=seeded,
        database_status=status,
        routes=routes,
        host_routes=host_routes,
        resolver=resolver,
        local_addresses=list(fixture.LOCAL_ADDRESSES),
        catalog_upstream=catalog_refresh.base_url(),
        catalog_country=catalog_refresh.COUNTRY,
        catalog_snapshot=refresh.snapshot,
        tested_source_sha=os.environ.get("E2E_TESTED_SOURCE_SHA", ""),
        tested_image=os.environ.get("E2E_TESTED_IMAGE_LABEL", ""),
        github_run_id=os.environ.get("GITHUB_RUN_ID", ""),
    )
    env = CountryEnvironment(db_path=db_path, seed=seed, refresh=refresh)
    try:
        yield env
    finally:
        steps: Dict[str, str] = {}
        try:
            refresh.stop()
            steps["catalog_fixture"] = "stopped"
        except Exception as exc:
            steps["catalog_fixture"] = f"error:{exc}"
        try:
            steps["resolver"] = fixture.restore_resolv_conf()
        except Exception as exc:
            steps["resolver"] = f"error:{exc}"
        try:
            fixture.write_records(fixture.default_records())
            steps["dns_records"] = "restored"
        except Exception as exc:
            steps["dns_records"] = f"error:{exc}"
        try:
            removed = country_fixture.remove_fixture(db_path)
            remaining = country_fixture.fixture_status(db_path)
            steps["database"] = (
                "incomplete" if country_fixture.cleanup_failures(remaining) else "removed"
            )
            if steps["database"] == "incomplete":
                _evidence_add(
                    "cleanup_error",
                    database_removed=removed,
                    database_status=remaining,
                )
        except Exception as exc:
            steps["database"] = f"error:{exc}"
        try:
            steps["host_addresses"] = country_fixture.remove_host_addresses()
        except Exception as exc:
            steps["host_addresses"] = f"error:{exc}"
        _evidence_add("teardown", steps=steps)
        failed = [
            name
            for name, value in steps.items()
            if value.startswith("error:")
            or value == "incomplete"
            or (name == "resolver" and not value.startswith(("content", "symlink:", "already")))
            or (
                name == "host_addresses"
                and not country_fixture.host_cleanup_complete(value)
            )
            or (name == "catalog_fixture" and value != "stopped")
        ]
        assert not failed, f"country fixture teardown incomplete for {failed}: {steps}"


class _suppress_evidence:
    """Context manager that hides evidence-write errors during setup failure."""

    def __enter__(self) -> None:
        return None

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        return True


@pytest.fixture
def controlled_server(
    authenticated_page: Page, csrf_token: str, country_env: CountryEnvironment
) -> Any:
    """Create one panel server whose literal host resolves through GeoDB."""
    page = authenticated_page
    creds = country_fixture.resolve_control_credentials()
    base = {
        "host": PRIMARY_HOST,
        "ssh_port": 22,
        "username": creds["username"],
        "private_key": creds["private_key"],
        "name": SERVER_NAME,
    }
    added = api_post(page, "/api/servers/add", base, csrf_token, timeout=60_000)
    assert added["status"] == 200, f"SSH probe to controlled host failed: {added}"
    body = added["body"]
    assert body.get("status") == "pending_fingerprint_confirmation", body
    fingerprint = str(body.get("fingerprint") or "")
    assert fingerprint.startswith("SHA256:"), f"no verified SSH fingerprint: {body}"
    confirmed = api_post(
        page,
        "/api/servers/confirm-fingerprint",
        {
            **base,
            "fingerprint": fingerprint,
            "server_info": str(body.get("server_info") or ""),
        },
        csrf_token,
        timeout=60_000,
    )
    assert confirmed["status"] == 200, f"confirm controlled server failed: {confirmed}"
    sid = int(confirmed["body"]["server_id"])
    server = ControlledServer(sid=sid, name=SERVER_NAME, host=PRIMARY_HOST, fingerprint=fingerprint)
    yield server


def _workflow(page: Page, sid: int) -> Dict[str, Any]:
    """Read one server's workflow state and require a well-formed object."""
    state = api_get(page, f"/api/servers/{sid}/reality/sni-workflow")
    assert isinstance(state, dict) and state.get("server_name"), f"workflow read failed: {state}"
    return state


def _authorize(
    page: Page,
    csrf: str,
    sid: int,
    domain: str,
    server_host: str,
    host_fingerprint: str,
    payload: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """POST one authorization request bound to the presented host identity.

    ``payload`` overrides the confirmed default so refusal cases can send an
    exact malformed or stale body.
    """
    body = (
        {
            "domain": domain,
            "permission_confirmed": True,
            "server_host": server_host,
            "host_fingerprint": host_fingerprint,
        }
        if payload is None
        else payload
    )
    return api_post(
        page,
        f"/api/servers/{sid}/reality/sni-authorizations",
        body,
        csrf,
    )


def _revoke(page: Page, csrf: str, sid: int, domain: str) -> Dict[str, Any]:
    """POST one revocation request."""
    return api_post(
        page, f"/api/servers/{sid}/reality/sni-authorizations/revoke", {"domain": domain}, csrf
    )


def _scan(
    page: Page, csrf: str, sid: int, domains: Optional[List[str]] = None
) -> Dict[str, Any]:
    """POST one scan request; ``domains is None`` scans the effective admission set."""
    payload: Dict[str, Any] = {} if domains is None else {"domains": domains}
    return api_post(
        page, f"/api/servers/{sid}/reality/scan-sni", payload, csrf, timeout=180_000
    )


def _server_row(env: CountryEnvironment, sid: int) -> Dict[str, Any]:
    """Return the fixture database status row of one controlled server."""
    rows = country_fixture.fixture_status(env.db_path).get("server_rows") or []
    return next(row for row in rows if int(row["id"]) == int(sid))


def _protocols(page: Page, csrf: str, sid: int) -> Dict[str, Any]:
    """Return the deployment host's fresh per-protocol container state."""
    result = api_post(page, f"/api/servers/{sid}/check", {}, csrf, timeout=60_000)
    assert result["status"] == 200 and isinstance(result["body"], dict), result
    return result["body"].get("protocols") or {}


def _xray_observation(page: Page, csrf: str, sid: int) -> Dict[str, Any]:
    """Observe ``/check`` once and return the closed Xray state record."""
    return sni_status.xray_observation(_protocols(page, csrf, sid))


def _awg_healthy(page: Page, csrf: str, sid: int) -> None:
    """Assert the unrelated AWG protocol still runs on the deployment host."""
    awg = _protocols(page, csrf, sid).get("awg") or {}
    assert awg.get("container_running") is True, f"unrelated AWG protocol is down: {awg!r}"


_BASELINE_RECORDED = False


def _record_baseline(record: Dict[str, Any]) -> None:
    """Persist the baseline record, keeping the initial normalization visible."""
    global _BASELINE_RECORDED
    if record.get("action") != "none" or not _BASELINE_RECORDED:
        _evidence_add("protocol_baseline", **record)
        _BASELINE_RECORDED = True


def _establish_xray_free_baseline(page: Page, csrf: str, sid: int) -> Dict[str, Any]:
    """Observe ``/check``, uninstall a present VLESS container, prove Xray absent."""

    def uninstall() -> Tuple[int, str]:
        result = api_post(
            page,
            f"/api/servers/{sid}/uninstall",
            {"protocol": "vless"},
            csrf,
            timeout=180_000,
        )
        return result["status"], _code(result["body"])

    record = sni_status.establish_baseline(lambda: _xray_observation(page, csrf, sid), uninstall)
    _record_baseline(record)
    return record


@pytest.fixture
def xray_free_baseline(
    authenticated_page: Page, csrf_token: str, controlled_server: ControlledServer
) -> Dict[str, Any]:
    """Normalize the deployment host to no Xray container before the suite scans.

    An earlier Stage 3 suite may leave a wildcard REALITY container on ``:443``;
    without this baseline the country scan would reach it instead of a closed
    port and the post-refusal ``/check`` would report it as running.
    """
    record = _establish_xray_free_baseline(authenticated_page, csrf_token, controlled_server.sid)
    sni_status.require_baseline_absent(record, where="before the country workflow scan")
    _awg_healthy(authenticated_page, csrf_token, controlled_server.sid)
    return record


@pytest.mark.e2e
def test_country_catalog_context_scan_admission_and_default_refresh(
    authenticated_page: Page,
    csrf_token: str,
    controlled_server: ControlledServer,
    country_env: CountryEnvironment,
    xray_free_baseline: Dict[str, Any],
) -> None:
    """GeoDB country, retained snapshot provenance, reference rows, scan, default-on refresh."""
    page, sid = authenticated_page, controlled_server.sid
    state = _workflow(page, sid)
    assert state["server_name"] == SERVER_NAME
    assert state["server_host"] == PRIMARY_HOST
    assert state["host_fingerprint"] == controlled_server.fingerprint
    assert state["country"] == COUNTRY, "server country did not resolve through GeoDB"
    snapshot = state["snapshot"]
    assert snapshot is not None, "retained country snapshot missing from workflow read"
    assert snapshot["month"] == country_env.seed["snapshot"]
    assert snapshot["stale"] is False and snapshot["freshness_known"] is True
    assert snapshot["source_url"] == country_env.seed["source_url"]
    assert "CrUX" in snapshot["attribution"]
    assert abs((datetime.now(timezone.utc) - _ts(snapshot["imported_at"])).total_seconds()) < 900
    assert state["refresh_enabled"] is True, (
        "the shipped default keeps the CrUX refresh source enabled; "
        "the hosted workflow sets no SNI_CATALOG_REFRESH_ENABLED override"
    )
    assert (state["count"], state["total"], state["limit"]) == (2, 2, 50)
    by_host = {candidate["hostname"]: candidate for candidate in state["candidates"]}
    assert set(by_host) == {OK_HOST, REFERENCE_HOST}
    ok_candidate, ref_candidate = by_host[OK_HOST], by_host[REFERENCE_HOST]
    assert ok_candidate["origin"] == f"https://{OK_HOST}"
    assert ok_candidate["popularity_bucket"] == 1000
    assert ok_candidate["authorized"] is False and ok_candidate["global_authorized"] is True
    assert ref_candidate["authorized"] is False and ref_candidate["global_authorized"] is False
    assert ref_candidate["popularity_bucket"] == 2000
    assert state["authorized"] == []
    assert state["global_authorized_count"] == len(fixture.FIXTURE_HOSTS)
    assert state["scan_eligible"] is True

    # Reading never authorizes, imports or mutates anything.
    assert _workflow(page, sid)["authorized"] == []
    db_status = country_fixture.fixture_status(country_env.db_path)
    assert db_status["fixture_snapshots"] == 1 and db_status["entries"] == 2
    assert _server_row(country_env, sid)["sni_server_authorizations"] == 0

    # The refresh source is enabled by default, and reading the workflow or
    # scanning never downloads a catalog snapshot on its own.
    assert state["refresh_enabled"] is True
    assert country_env.refresh.requests() == [], (
        f"reading the workflow downloaded the catalog: {country_env.refresh.requests()}"
    )
    assert country_fixture.fixture_status(country_env.db_path) == db_status

    # Default scan admits only the global inventory; the reference-only row is absent.
    scanned = _scan(page, csrf_token, sid)
    assert scanned["status"] == 200, f"real scan failed: {scanned}"
    report = scanned["body"]
    assert (report["outcome"], report["scope"], report["engine_profile"]) == (
        "partial",
        "deployment_host_native",
        "legacy",
    ), report
    domains = {row["domain"] for row in report["results"]}
    assert domains == set(fixture.FIXTURE_HOSTS), f"unexpected default inventory: {sorted(domains)}"
    assert REFERENCE_HOST not in domains
    ok_row = _row(report, OK_HOST)
    assert (ok_row["status"], ok_row["compatibility"]) == ("ok", "compatible"), ok_row
    assert ok_row["negotiation_measured"] and ok_row["tls13"] is True, ok_row
    assert (ok_row["alpn"], ok_row["alpn_h2"], ok_row["x25519"]) == ("h2", True, True), ok_row
    assert ok_row["resolved_ips"] == [fixture.OK_ADDRESS], ok_row
    recommended = [row for row in report["results"] if row.get("recommended") is True]
    assert len(recommended) == 1 and recommended[0]["compatibility"] == "compatible", recommended
    bad = _row(report, fixture.BADCERT_HOST)
    assert (bad["status"], bad["compatibility"]) == ("tls_failed", "certificate_failure"), bad
    dead = _row(report, fixture.DEAD_HOST)
    assert (dead["status"], dead["compatibility"]) == ("tls_failed", "transport_failure"), dead
    refused = _row(report, fixture.REFUSED_HOST)
    assert refused["status"] == "rejected_destination", refused
    persisted = api_get(page, f"/api/servers/{sid}/reality/scan-evidence")
    assert persisted.get("cached") is True, persisted
    assert _row(persisted, OK_HOST)["compatibility"] == "compatible"
    # The compatible, non-partial result is EvidenceEligible and was persisted.
    assert _server_row(country_env, sid)["sni_evidence_cache"] >= 1
    _evidence_add(
        "country_context_and_scan",
        country=state["country"],
        snapshot=snapshot,
        candidates=list(by_host),
        scan=_report_subset(report),
        refresh_enabled=state["refresh_enabled"],
        catalog_requests=country_env.refresh.requests(),
    )


@pytest.mark.e2e
def test_permission_attestation_and_revocation_scan_admission(
    authenticated_page: Page,
    csrf_token: str,
    controlled_server: ControlledServer,
    country_env: CountryEnvironment,
    xray_free_baseline: Dict[str, Any],
) -> None:
    """Authorize needs explicit permission_confirmed; revoke removes admission."""
    page, sid = authenticated_page, controlled_server.sid
    for payload, expected in (
        ({"domain": REFERENCE_HOST}, "permission_attestation_required"),
        (
            {"domain": REFERENCE_HOST, "permission_confirmed": False},
            "permission_attestation_required",
        ),
        ({"domain": REFERENCE_HOST, "permission_attestation": True}, "invalid_parameter"),
        ({"domain": REFERENCE_HOST, "permission_confirmed": True}, "invalid_parameter"),
    ):
        refused = _authorize(
            page,
            csrf_token,
            sid,
            REFERENCE_HOST,
            PRIMARY_HOST,
            controlled_server.fingerprint,
            payload,
        )
        assert (refused["status"], _code(refused["body"])) == (400, expected), refused

    # A stale host identity is refused before any grant is written.
    stale_payload = {
        "domain": REFERENCE_HOST,
        "permission_confirmed": True,
        "server_host": PRIMARY_HOST,
        "host_fingerprint": "SHA256:stale-host-key",
    }
    stale = _authorize(
        page,
        csrf_token,
        sid,
        REFERENCE_HOST,
        PRIMARY_HOST,
        controlled_server.fingerprint,
        stale_payload,
    )
    assert (stale["status"], _code(stale["body"])) == (409, "sni_candidate_changed"), stale
    assert _workflow(page, sid)["authorized"] == []
    assert _server_row(country_env, sid)["sni_server_authorizations"] == 0
    refused_scan = _scan(page, csrf_token, sid, [REFERENCE_HOST])
    assert refused_scan["status"] == 403, refused_scan
    assert _code(refused_scan["body"]) == "unauthorized_scan_target", refused_scan

    # Explicit confirmation persists the grant with provenance and host binding.
    confirmed = _authorize(
        page,
        csrf_token,
        sid,
        REFERENCE_HOST,
        PRIMARY_HOST,
        controlled_server.fingerprint,
    )
    assert confirmed["status"] == 200, confirmed
    state = confirmed["body"]
    assert len(state["authorized"]) == 1, state["authorized"]
    record = state["authorized"][0]
    assert record["domain"] == REFERENCE_HOST
    assert record["country"] == COUNTRY and record["snapshot"] == country_env.seed["snapshot"]
    assert record["permission_confirmed"] is True
    assert record["server_host"] == PRIMARY_HOST
    assert record["host_fingerprint"] == controlled_server.fingerprint
    assert abs((datetime.now(timezone.utc) - _ts(record["authorized_at"])).total_seconds()) < 900
    candidate = next(c for c in state["candidates"] if c["hostname"] == REFERENCE_HOST)
    assert candidate["authorized"] is True
    # Authorizing alone never probes: no scan evidence row exists yet.
    assert _server_row(country_env, sid)["sni_evidence_cache"] == 0

    # The explicitly authorized non-global candidate is now admitted and probed.
    scanned = _scan(page, csrf_token, sid, [REFERENCE_HOST])
    assert scanned["status"] == 200, scanned
    report = scanned["body"]
    assert {row["domain"] for row in report["results"]} == {REFERENCE_HOST}, report
    row = _row(report, REFERENCE_HOST)
    assert (row["status"], row["compatibility"]) == ("tls_failed", "transport_failure"), row
    # EvidenceEligible persists only non-partial ok/compatible results, so a
    # failure-only scan writes no evidence-cache row and exposes no cached row.
    assert _server_row(country_env, sid)["sni_evidence_cache"] == 0
    persisted = api_get(page, f"/api/servers/{sid}/reality/scan-evidence")
    assert persisted.get("reason") == "no_cached_evidence", persisted
    assert persisted.get("results") == [], persisted

    # Revoking removes both the visible grant and scan admission.
    revoked = _revoke(page, csrf_token, sid, REFERENCE_HOST)
    assert revoked["status"] == 200, revoked
    after = revoked["body"]
    assert after["authorized"] == []
    candidate = next(c for c in after["candidates"] if c["hostname"] == REFERENCE_HOST)
    assert candidate["authorized"] is False
    assert _server_row(country_env, sid)["sni_server_authorizations"] == 0
    refused_again = _scan(page, csrf_token, sid, [REFERENCE_HOST])
    assert refused_again["status"] == 403, refused_again
    assert _code(refused_again["body"]) == "unauthorized_scan_target", refused_again
    _evidence_add(
        "permission_and_revocation",
        authorized=record,
        scan=_report_subset(report),
        revoke_status=revoked["status"],
        post_revoke_scan_status=refused_again["status"],
    )


@pytest.mark.e2e
@pytest.mark.e2e
def test_ui_automatic_run_recommends_selects_and_keeps_manual_target(
    authenticated_page: Page,
    csrf_token: str,
    base_url: str,
    controlled_server: ControlledServer,
    country_env: CountryEnvironment,
    xray_free_baseline: Dict[str, Any],
) -> None:
    """One click runs the automatic batch; selection is explicit and manual typing wins."""
    page, sid = authenticated_page, controlled_server.sid
    workflow_gets: List[str] = []
    auto_posts: List[Any] = []
    auth_posts: List[Any] = []
    install_posts: List[str] = []

    def on_request(request: Any) -> None:
        url = request.url
        if request.method == "GET" and url.endswith("/reality/sni-workflow"):
            workflow_gets.append(url)
        elif request.method == "POST" and url.endswith("/reality/auto-scan"):
            auto_posts.append(request.post_data_json)
        elif request.method == "POST" and url.endswith("/sni-authorizations"):
            auth_posts.append(request.post_data_json)
        elif request.method == "POST" and url.endswith(INSTALL_SUFFIX):
            install_posts.append(url)

    page.on("request", on_request)
    try:
        page.goto(f"{base_url}/server/{sid}")
        page.wait_for_load_state("networkidle")
        page.evaluate("openInstallModal('vless')")
        modal = page.locator("#installModal")
        expect(modal).to_be_visible()
        assert workflow_gets == [], "the panel read the workflow before an explicit open"
        panel = modal.locator("#vlessSniPanel")
        sni_input = modal.locator("#installVlessSni")
        modal.locator("#vlessScanBtn").click()
        expect(panel).to_have_attribute("data-state", "ready", timeout=180_000)

        # One click: one read and one bounded batch covering the seeded country
        # catalog; no per-domain authorization and no confirmation dialog.
        assert len(workflow_gets) == 1, workflow_gets
        assert len(auto_posts) == 1, auto_posts
        assert auto_posts[0] == {"new_run": True}, auto_posts[0]
        assert auth_posts == [], f"the automatic run wrote an authorization: {auth_posts}"
        expect(modal.locator("#vlessSniCountryValue")).to_have_text(COUNTRY)
        expect(modal.locator("#vlessSniSnapshotMonth")).to_have_text(country_env.seed["snapshot"])
        expect(modal.locator("#vlessSniSnapshotFreshness")).to_have_attribute("data-freshness", "current")
        expect(modal.locator("#vlessSniSnapshotSource")).to_have_text(country_env.seed["source_url"])
        expect(modal.locator("#vlessSniStaleNotice")).to_be_hidden()

        # The compatible catalog candidate is recommended and offered for
        # explicit selection; the unreachable catalog candidate is a failure.
        ok_row = modal.locator(f'#vlessScanResults li[data-domain="{OK_HOST}"]')
        expect(ok_row).to_have_count(1)
        expect(ok_row).to_have_attribute("data-recommended", "true")
        expect(modal.locator(f'#vlessScanResults li[data-domain="{REFERENCE_HOST}"]')).to_have_count(0)
        failure = modal.locator(f'#vlessSniBatchLog li[data-domain="{REFERENCE_HOST}"]')
        expect(failure).to_have_count(1)
        expect(failure).to_have_attribute("data-reason", "unreachable")
        expect(failure.locator(".badge")).to_have_text("Unreachable")
        expect(modal.locator("#vlessSniFailureSummary")).to_contain_text("Unreachable: 1")
        expect(sni_input).to_have_value("gateway.icloud.com")
        assert install_posts == [], "the automatic run dispatched an install"

        # Selection is explicit; manual typing clears it and is preserved.
        modal.locator(f'button[data-sni-select="{OK_HOST}"]').click()
        expect(sni_input).to_have_value(OK_HOST)
        expect(ok_row).to_have_attribute("data-selected", "true")
        sni_input.fill("manual.sni-fixture.test")
        expect(ok_row).to_have_attribute("data-selected", "false")
        expect(sni_input).to_have_value("manual.sni-fixture.test")
        assert install_posts == [], "selection dispatched an install"
        _evidence_add(
            "ui_automatic_run",
            workflow_gets=len(workflow_gets),
            auto_batches=len(auto_posts),
            batch_payload=auto_posts[0],
            manual_target_kept=True,
            auto_install_requests=len(install_posts),
        )
    finally:
        if page.locator("#installModal").is_visible():
            page.locator("#installModal .modal-close").click()


@pytest.mark.e2e
@pytest.mark.e2e
def test_ui_selected_recommendation_preflight_refusal_is_safe(
    authenticated_page: Page,
    csrf_token: str,
    base_url: str,
    controlled_server: ControlledServer,
    country_env: CountryEnvironment,
    xray_free_baseline: Dict[str, Any],
) -> None:
    """A selected recommendation refuses changed DNS safely and never auto-applies."""
    page, sid = authenticated_page, controlled_server.sid
    page.goto(f"{base_url}/server/{sid}")
    page.wait_for_load_state("networkidle")
    page.evaluate("openInstallModal('vless')")
    modal = page.locator("#installModal")
    expect(modal).to_be_visible()
    with page.expect_response(
        lambda r: r.request.method == "POST" and r.url.endswith("/reality/auto-scan"),
        timeout=180_000,
    ) as scan_resp:
        modal.locator("#vlessScanBtn").click()
    assert scan_resp.value.status == 200, scan_resp.value.text()[:300]
    expect(modal.locator("#vlessSniPanel")).to_have_attribute("data-state", "ready", timeout=15_000)
    batch = scan_resp.value.json()
    report = batch["report"]
    assert _row(report, OK_HOST)["compatibility"] == "compatible"
    sni_input = modal.locator("#installVlessSni")
    modal.locator(f'button[data-sni-select="{OK_HOST}"]').click()
    expect(sni_input).to_have_value(OK_HOST)

    fixture.flip_record(OK_HOST, fixture.DEAD_ADDRESS)
    try:
        with page.expect_response(
            lambda r: r.request.method == "POST" and r.url.endswith(INSTALL_SUFFIX),
            timeout=180_000,
        ) as install_resp:
            modal.locator("#installBtn").click()
    finally:
        fixture.flip_record(OK_HOST, fixture.OK_ADDRESS)
    assert install_resp.value.status == 409, install_resp.value.text()[:300]
    body = install_resp.value.json()
    assert _code(body) == "target_revalidation_failed", body
    detail = _detail(body)
    assert OK_HOST in detail, f"refusal detail does not name the selected target: {detail!r}"
    assert any(
        marker in detail
        for marker in ("changed since the scan", "resolved address set changed", "incompatible")
    ), detail
    expect(sni_input).to_have_value(OK_HOST)
    expect(modal.locator("#installLog .log-line.error")).to_have_count(1)
    post_refusal = _xray_observation(page, csrf_token, sid)
    _evidence_add(
        "integrated_preflight_refusal",
        http_status=install_resp.value.status,
        error=_code(body),
        detail=detail[:240],
        scan=_report_subset(report),
        post_refusal=post_refusal,
    )
    sni_status.require_xray_absent(post_refusal, where="after the integrated preflight refusal")
    _awg_healthy(page, csrf_token, sid)
    if modal.is_visible():
        modal.locator(".modal-close").click()


@pytest.mark.e2e
@pytest.mark.e2e
def test_host_and_fingerprint_binding_require_explicit_reauthorization(
    authenticated_page: Page,
    csrf_token: str,
    base_url: str,
    controlled_server: ControlledServer,
    country_env: CountryEnvironment,
    xray_free_baseline: Dict[str, Any],
) -> None:
    """A changed fingerprint or replacement host hides and excludes the old grant.

    Explicit re-authorization on the replacement host records the new identity
    tuple; the old tuple is always refused.
    """
    page, sid = authenticated_page, controlled_server.sid
    first = _authorize(
        page,
        csrf_token,
        sid,
        REFERENCE_HOST,
        PRIMARY_HOST,
        controlled_server.fingerprint,
    )
    assert first["status"] == 200, first
    record = first["body"]["authorized"][0]
    assert (record["server_host"], record["host_fingerprint"]) == (
        PRIMARY_HOST,
        controlled_server.fingerprint,
    )
    assert _server_row(country_env, sid)["generation"] == 1

    # A changed verified fingerprint deactivates the grant until explicitly restored.
    replaced_fingerprint = "SHA256:fixture-replacement-fingerprint"
    country_fixture.set_fingerprint(country_env.db_path, sid, replaced_fingerprint)
    try:
        state = _workflow(page, sid)
        assert state["country"] == COUNTRY and state["authorized"] == []
        assert state["server_host"] == PRIMARY_HOST
        assert state["host_fingerprint"] == replaced_fingerprint
        ref_candidate = next(c for c in state["candidates"] if c["hostname"] == REFERENCE_HOST)
        assert ref_candidate["authorized"] is False
        stale_attempt = _authorize(
            page,
            csrf_token,
            sid,
            REFERENCE_HOST,
            PRIMARY_HOST,
            controlled_server.fingerprint,
        )
        assert (stale_attempt["status"], _code(stale_attempt["body"])) == (
            409,
            "sni_candidate_changed",
        ), stale_attempt
        refused = _scan(page, csrf_token, sid, [REFERENCE_HOST])
        assert (refused["status"], _code(refused["body"])) == (403, "unauthorized_scan_target")
    finally:
        country_fixture.set_fingerprint(country_env.db_path, sid, controlled_server.fingerprint)
    restored = _workflow(page, sid)
    assert [r["domain"] for r in restored["authorized"]] == [REFERENCE_HOST]

    # Replacing the managed host makes the old grant stale and requires re-authorization.
    moved = api_post(page, f"/api/servers/{sid}/host", {"host": REPLACEMENT_HOST}, csrf_token)
    assert moved["status"] == 200 and moved["body"].get("host") == REPLACEMENT_HOST, moved
    stale_state = _workflow(page, sid)
    assert stale_state["country"] == COUNTRY, "replacement host lost the GeoDB country"
    assert stale_state["server_host"] == REPLACEMENT_HOST
    assert stale_state["host_fingerprint"] == controlled_server.fingerprint
    assert stale_state["authorized"] == []
    stale_candidate = next(c for c in stale_state["candidates"] if c["hostname"] == REFERENCE_HOST)
    assert stale_candidate["authorized"] is False
    stale_scan = _scan(page, csrf_token, sid, [REFERENCE_HOST])
    assert (stale_scan["status"], _code(stale_scan["body"])) == (403, "unauthorized_scan_target")

    # A confirmation tuple captured before the host replacement is refused.
    stale_host_attempt = _authorize(
        page,
        csrf_token,
        sid,
        REFERENCE_HOST,
        PRIMARY_HOST,
        controlled_server.fingerprint,
    )
    assert (stale_host_attempt["status"], _code(stale_host_attempt["body"])) == (
        409,
        "sni_candidate_changed",
    ), stale_host_attempt

    # Explicit re-authorization names the replacement host and fingerprint.
    reauthorized = _authorize(
        page,
        csrf_token,
        sid,
        REFERENCE_HOST,
        REPLACEMENT_HOST,
        controlled_server.fingerprint,
    )
    assert reauthorized["status"] == 200, reauthorized
    state = reauthorized["body"]
    assert state["server_host"] == REPLACEMENT_HOST
    assert state["host_fingerprint"] == controlled_server.fingerprint
    record = state["authorized"][0]
    assert (record["server_host"], record["host_fingerprint"]) == (
        REPLACEMENT_HOST,
        controlled_server.fingerprint,
    )
    assert record["permission_confirmed"] is True
    assert _server_row(country_env, sid)["generation"] == 2
    scanned = _scan(page, csrf_token, sid, [REFERENCE_HOST])
    assert scanned["status"] == 200, scanned
    assert {row["domain"] for row in scanned["body"]["results"]} == {REFERENCE_HOST}
    _evidence_add(
        "host_and_fingerprint_binding",
        fingerprinted_server="deactivated_and_restored",
        stale_scan_status=stale_scan["status"],
        stale_confirmation_refused=stale_host_attempt["status"],
        fresh_prompt_host=REPLACEMENT_HOST,
        reauthorized=record,
        scan=_report_subset(scanned["body"]),
    )


@pytest.mark.e2e
def test_catalog_page_is_reference_only_and_refresh_is_available(
    authenticated_page: Page,
    base_url: str,
    controlled_server: ControlledServer,
    country_env: CountryEnvironment,
) -> None:
    """Viewing/searching the catalog authorizes nothing, probes nothing, downloads nothing."""
    page, sid = authenticated_page, controlled_server.sid
    requests: List[Any] = []
    page.on("request", lambda request: requests.append((request.method, request.url)))
    page.goto(f"{base_url}/sni-catalog")
    page.wait_for_load_state("networkidle")
    card = page.locator("#sniCatalogCard")
    expect(card).to_have_attribute("data-reference-only", "true")
    # The refresh source is enabled by default, so the operator's refresh
    # control is offered; viewing the page still downloads nothing.
    expect(card).to_have_attribute("data-refresh-enabled", "true")
    expect(page.locator("#sniCatalogRefreshBtn")).to_be_enabled()
    expect(page.locator("#sniCatalogRefreshDisabledHint")).to_be_hidden()
    expect(card).not_to_contain_text("Use this target")
    page.fill("#sniCatalogQuery", REFERENCE_HOST)
    page.click("#sniCatalogSearchBtn")
    page.wait_for_function(
        "() => { const s = document.getElementById('sniCatalogResults').getAttribute('data-state');"
        " return s !== 'idle' && s !== 'loading'; }"
    )
    expect(page.locator("#sniCatalogResults")).to_contain_text(REFERENCE_HOST)
    api_urls = [url for _method, url in requests if "/api/" in url]
    assert api_urls, "the catalog search form issued no request"
    assert all("/api/admin/sni-catalog/search" in url for url in api_urls), api_urls
    assert all("sni-catalog/refresh" not in url for _method, url in requests), requests
    for _method, url in requests:
        assert all(m not in url for m in ("scan-sni", INSTALL_SUFFIX, "sni-authorizations"))
    assert country_env.refresh.requests() == [], (
        f"viewing or searching the catalog downloaded a snapshot: {country_env.refresh.requests()}"
    )
    state = _workflow(page, sid)
    assert state["authorized"] == []
    search = api_get(page, f"/api/admin/sni-catalog/search?q={REFERENCE_HOST}")
    assert search.get("reference_only") is True, search
    assert any(entry.get("hostname") == REFERENCE_HOST for entry in search.get("entries") or [])
    _evidence_add("catalog_reference_only", search_count=len(search.get("entries") or []))


@pytest.mark.e2e
def test_catalog_refresh_downloads_from_the_fixture_upstream(
    authenticated_page: Page,
    csrf_token: str,
    controlled_server: ControlledServer,
    country_env: CountryEnvironment,
) -> None:
    """The default-on refresh downloads, stores and exposes the fixture snapshot."""
    page, sid = authenticated_page, controlled_server.sid
    before = country_fixture.fixture_status(country_env.db_path)
    assert (before["refresh_snapshots"], before["refresh_entries"]) == (0, 0), before
    refresh = api_post(
        page,
        "/api/admin/sni-catalog/refresh",
        {"country": catalog_refresh.COUNTRY},
        csrf_token,
        timeout=120_000,
    )
    assert refresh["status"] == 200, refresh
    body = refresh["body"]
    snapshot = country_env.refresh.snapshot
    assert body["country"] == catalog_refresh.COUNTRY, body
    assert body["snapshot"] == snapshot, body
    assert body["source_url"] == catalog_refresh.snapshot_url(snapshot), body
    assert (body["imported"], body["skipped"]) == (1, 1), body
    assert body["reference_only"] is True and "CrUX" in body["attribution"], body
    # The panel listed the country directory and downloaded the snapshot from
    # the authorized fixture only.
    directory = f"/data/country/{catalog_refresh.COUNTRY}"
    assert country_env.refresh.requests() == [directory, f"{directory}/{snapshot}.csv.gz"], (
        country_env.refresh.requests()
    )
    after = country_fixture.fixture_status(country_env.db_path)
    assert (after["refresh_snapshots"], after["refresh_entries"]) == (1, 1), after
    # The seeded country snapshot the other checks assert is untouched.
    assert (after["fixture_snapshots"], after["entries"]) == (
        before["fixture_snapshots"],
        before["entries"],
    ), after
    # The downloaded row is searchable reference data only and authorizes nothing.
    search = api_get(
        page,
        f"/api/admin/sni-catalog/search?q={catalog_refresh.HOSTNAME}"
        f"&country={catalog_refresh.COUNTRY}",
    )
    assert search.get("reference_only") is True, search
    entries = search.get("entries") or []
    assert [entry.get("hostname") for entry in entries] == [catalog_refresh.HOSTNAME], entries
    assert entries[0].get("popularity_bucket") == catalog_refresh.BUCKET, entries[0]
    state = _workflow(page, sid)
    assert state["authorized"] == []
    assert catalog_refresh.HOSTNAME not in {
        candidate["hostname"] for candidate in state["candidates"]
    }
    # An honest failure: a country the fixture does not serve fails the refresh
    # and stores nothing, leaving the downloaded snapshot in place.
    missing = api_post(
        page,
        "/api/admin/sni-catalog/refresh",
        {"country": "at"},
        csrf_token,
        timeout=120_000,
    )
    assert (missing["status"], _code(missing["body"])) == (
        502,
        "sni_catalog_refresh_failed",
    ), missing
    assert country_env.refresh.requests()[-1] == "/data/country/at", country_env.refresh.requests()
    final = country_fixture.fixture_status(country_env.db_path)
    assert (final["refresh_snapshots"], final["refresh_entries"]) == (1, 1), final
    _evidence_add(
        "catalog_refresh_download",
        country=body["country"],
        snapshot=snapshot,
        source_url=body["source_url"],
        imported=body["imported"],
        skipped=body["skipped"],
        fixture_requests=country_env.refresh.requests(),
        search_entries=[entry.get("hostname") for entry in entries],
        honest_failure={"status": missing["status"], "error": _code(missing["body"])},
    )
