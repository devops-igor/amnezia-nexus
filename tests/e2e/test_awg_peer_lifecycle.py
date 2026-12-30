"""AWG peer lifecycle process suite on the real lifecycle deployment (#1072).

Drives the real panel container, SSH pool, AWG container and live ``awg0``
interface through the server page and the existing API. No SSH or Docker mock
and no Playwright route interception participate: faults are planted on the
disposable host and the panel's own request path answers.
"""

from __future__ import annotations

import json
import re
import subprocess
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest
from playwright.sync_api import Locator, Page, Response, expect
from playwright.sync_api import TimeoutError as PlaywrightTimeoutError

from tests.e2e import protocol_fixtures
from tests.e2e.api import api_get, api_post
from tests.e2e.awg_report import AWGFailure, AWGParseError, Finding, Operation, Reason
from tests.e2e.connections_payload import awg_clients_from_payload
from tests.e2e.prerequisites import require
from tests.e2e.protocol_state import (
    RUNNING,
    canonical_live_config,
    count_effective_declarations,
    effective_peer_keys,
    protocol_state,
)
from tests.e2e.status_labels import normalize_status_label

LOCALES = ("en", "ru", "fr", "zh", "fa")
TRANSLATIONS_DIR = Path(__file__).resolve().parents[2] / "web" / "translations"
CONFIG_PATHS = ("/opt/amnezia/awg/awg0.conf", "/etc/amnezia/amneziawg/awg0.conf")
READ_TIMEOUT_MS = 60_000
TOGGLE_TIMEOUT_MS = 120_000
_SECTION_LINE = re.compile(r"^\s*\[[^\]\r\n]*\]\s*(?:#.*)?$")


def _labels(locale: str) -> Dict[str, str]:
    """Return one shipped locale bundle."""
    return json.loads((TRANSLATIONS_DIR / f"{locale}.json").read_text(encoding="utf-8"))


def _failure(exc: BaseException, operation: Operation) -> Finding:
    if type(exc) is AWGFailure and len(exc.findings) == 1:
        return exc.findings[0]
    if isinstance(exc, (PlaywrightTimeoutError, TimeoutError, subprocess.TimeoutExpired)):
        return Finding(operation, Reason.TIMEOUT)
    if type(exc) is AWGParseError:
        return Finding(operation, exc.reason, exc.values)
    return Finding(operation)


@contextmanager
def _at(operation: Operation) -> Iterator[None]:
    try:
        yield
    except AWGFailure:
        raise
    except Exception as exc:
        raise AWGFailure(_failure(exc, operation)) from exc


def _require_check(
    condition: bool, operation: Operation, reason: Reason, *values: int | bool
) -> None:
    if not condition:
        raise AWGFailure(Finding(operation, reason, values))


def _sudo(argv: List[str]) -> subprocess.CompletedProcess[bytes]:
    """Run the real host command without changing its captured bytes."""
    return subprocess.run(["sudo", "-n", *argv], capture_output=True, timeout=60)


def _readback(raw: bytes, operation: Operation) -> str:
    try:
        return raw.decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        raise AWGFailure(Finding(operation, Reason.DECODE, (exc.start,))) from exc


def _config_text(container: str) -> str:
    """Read the same AWG configuration file the panel edits, without trimming."""
    with _at(Operation.SAVED_READ):
        exits = []
        for path in CONFIG_PATHS:
            result = _sudo(["docker", "exec", container, "cat", path])
            if result.returncode == 0:
                return _readback(result.stdout, Operation.SAVED_READ)
            exits.append(result.returncode)
        raise AWGFailure(Finding(Operation.SAVED_READ, Reason.SAVED_EXITS, tuple(exits)))


def _live_text(container: str) -> str:
    """Return the running interface's own configuration readback."""
    with _at(Operation.LIVE_READ):
        result = _sudo(["docker", "exec", container, "awg", "showconf", "awg0"])
        _require_check(
            result.returncode == 0, Operation.LIVE_READ, Reason.COMMAND_EXIT, result.returncode
        )
        return _readback(result.stdout, Operation.LIVE_READ)


def _command_v(container: str, binary: str, operation: Operation) -> str:
    """Assert one AWG binary resolves inside the container and return its path."""
    result = _sudo(["docker", "exec", container, "sh", "-c", 'command -v "$1"', "sh", binary])
    out = result.stdout.decode("utf-8", "replace").strip()
    _require_check(result.returncode == 0, operation, Reason.COMMAND_EXIT, result.returncode)
    _require_check(out.startswith("/"), operation, Reason.COMMAND_PATH)
    return out


@_at(Operation.PANEL)
def _clients(page: Page, server_id: int) -> List[Dict[str, Any]]:
    """Return the panel's AWG client list, treating null clients as empty."""
    body = api_get(page, f"/api/servers/{server_id}/connections?protocol=awg")
    try:
        return awg_clients_from_payload(body)
    except ValueError as exc:
        raise AWGFailure(Finding(Operation.PANEL, Reason.PAYLOAD)) from exc


def _find_client(clients: List[Dict[str, Any]], key: str) -> Dict[str, Any]:
    """Require exactly one panel client carrying the test peer key."""
    found = [c for c in clients if (c.get("clientId") or c.get("client_id")) == key]
    _require_check(len(found) == 1, Operation.PANEL, Reason.MATCHES, len(found), 1)
    return found[0]


def _enabled(client: Dict[str, Any]) -> bool:
    """Read the persisted enabled flag the row renders from."""
    if "enabled" in client:
        return bool(client["enabled"])
    user_data = client.get("userData") or {}
    return bool(user_data.get("enabled", True))


def _expected_blocks(clients: List[Dict[str, Any]]) -> int:
    """Count the [Peer] declarations the panel's listed enabled clients imply."""
    return sum(1 for client in clients if _enabled(client))


def _membership(clients: List[Dict[str, Any]]) -> List[Tuple[str, bool]]:
    """Return the stable identity/enabled projection of the panel client list."""
    return sorted(
        ((str(c.get("clientId") or c.get("client_id") or ""), _enabled(c)) for c in clients)
    )


def _sections(config: str) -> List[str]:
    """Split a configuration into raw section chunks for block comparison."""
    chunks: List[str] = []
    current: List[str] = []
    for line in config.split("\n"):
        if _SECTION_LINE.match(line):
            if current:
                chunks.append("\n".join(current))
            current = [line]
        elif current:
            current.append(line)
    if current:
        chunks.append("\n".join(current))
    return chunks


def _peer_block(config: str, key: str) -> str:
    """Return the one raw [Peer] block the oracle assigns to ``key``."""
    matched = []
    for section in _sections(config):
        try:
            keys = effective_peer_keys(section)
        except ValueError:
            continue
        if keys == [key]:
            matched.append(section)
    _require_check(len(matched) == 1, Operation.PEER_BLOCK, Reason.MATCHES, len(matched), 1)
    return matched[0]


def _oracle(container: str, key: str) -> Dict[str, Any]:
    """Read saved file, live interface and effective peer counts together.

    ``awg showconf`` lists peers in kernel order, so the saved file is compared
    as exact bytes while the running interface is also exposed as
    ``live_canonical``: the same peer set with its ``[Peer]`` blocks sorted.
    """
    config = _config_text(container)
    live = _live_text(container)
    with _at(Operation.LIVE_READ):
        live_canonical = canonical_live_config(live)
    with _at(Operation.SAVED_READ):
        file_key = count_effective_declarations(config, key)
    with _at(Operation.LIVE_READ):
        live_key = count_effective_declarations(live, key)
    with _at(Operation.SAVED_READ):
        file_total = len(effective_peer_keys(config))
    with _at(Operation.LIVE_READ):
        live_total = len(effective_peer_keys(live))
    return {
        "config": config,
        "live": live,
        "live_canonical": live_canonical,
        "file_key": file_key,
        "live_key": live_key,
        "file_total": file_total,
        "live_total": live_total,
    }


def _assert_converged(
    page: Page, server_id: int, container: str, key: str, enabled: bool
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Assert file, live interface and panel flag agree for the peer."""
    clients = _clients(page, server_id)
    oracle = _oracle(container, key)
    want = 1 if enabled else 0
    file_key, live_key = oracle["file_key"], oracle["live_key"]
    _require_check(file_key == want, Operation.SAVED_READ, Reason.COUNT, file_key, want)
    _require_check(live_key == want, Operation.LIVE_READ, Reason.COUNT, live_key, want)
    actual_enabled = _enabled(_find_client(clients, key))
    _require_check(
        actual_enabled == enabled, Operation.PANEL, Reason.DIRECTION, actual_enabled, enabled
    )
    expected = _expected_blocks(clients)
    file_total, live_total = oracle["file_total"], oracle["live_total"]
    _require_check(file_total == expected, Operation.SAVED_READ, Reason.COUNT, file_total, expected)
    _require_check(
        live_total == file_total, Operation.LIVE_READ, Reason.COUNT, live_total, file_total
    )
    return oracle, clients


def _open_server(page: Page, base_url: str, server_id: int, locale: str = "en") -> None:
    """Load the server page in one locale and wait for its automatic check."""
    with _at(Operation.SERVER_OPEN):
        page.goto(
            f"{base_url.rstrip('/')}/server/{server_id}?lang={locale}",
            wait_until="domcontentloaded",
        )
        page.wait_for_selector("#checkBtn", state="visible")
        page.wait_for_function(
            "() => { const b = document.getElementById('checkBtn'); return b && !b.disabled; }",
            timeout=READ_TIMEOUT_MS,
        )


@_at(Operation.SERVER_CHECK)
def _check_server(page: Page, server_id: int) -> None:
    """Click Check and wait for the check response and DOM update."""
    _clear_toasts(page)
    with page.expect_response(
        lambda r: r.request.method == "POST" and r.url.endswith(f"/api/servers/{server_id}/check"),
        timeout=TOGGLE_TIMEOUT_MS,
    ) as info:
        page.click("#checkBtn")
    _status(info.value.status, 200, Operation.SERVER_CHECK)
    page.wait_for_function(
        "() => { const b = document.getElementById('checkBtn'); return b && !b.disabled; }",
        timeout=READ_TIMEOUT_MS,
    )


@_at(Operation.ROW)
def _row(page: Page, conn_name: str, state: str) -> Locator:
    """Select AWG and wait for the one test row in the expected state."""
    page.wait_for_selector(
        "#connProtoSelect option[value='awg']", state="attached", timeout=READ_TIMEOUT_MS
    )
    page.select_option("#connProtoSelect", "awg")
    row = page.locator("#connectionsTableBody tr").filter(has_text=conn_name)
    expect(row).to_have_count(1, timeout=READ_TIMEOUT_MS)
    expect(row).to_be_visible(timeout=READ_TIMEOUT_MS)
    expect(row).to_have_attribute("data-status", state, timeout=READ_TIMEOUT_MS)
    return row


def _load_row(
    page: Page, base_url: str, server_id: int, conn_name: str, state: str, locale: str = "en"
) -> Locator:
    """Open the page in a locale (automatic check) and wait for the test row."""
    _open_server(page, base_url, server_id, locale)
    return _row(page, conn_name, state)


def _badge_text(row: Locator) -> str:
    """Return the rendered status badge text of one connection row."""
    return row.locator("td").nth(2).locator(".badge").first.inner_text().strip()


def _assert_badge_label(row: Locator, expected: str) -> None:
    """Assert the rendered row badge equals one locale label across CSS casing."""
    rendered = _badge_text(row)
    assert normalize_status_label(rendered) == normalize_status_label(expected)


def _toggle_button(row: Locator) -> Locator:
    """Return the one row toggle control."""
    button = row.locator("button[onclick*='toggleConnection']")
    expect(button).to_have_count(1)
    return button


@_at(Operation.ROW)
def _assert_row_labels(row: Locator, locale: str, enabled: bool) -> None:
    """Assert the row status badge and toggle title match the shipped locale."""
    labels = _labels(locale)
    expect(row).to_have_attribute("data-status", "active" if enabled else "stopped")
    _assert_badge_label(row, labels["active"] if enabled else labels["stop"])
    title = labels["stop"] if enabled else labels["starting"]
    assert _toggle_button(row).get_attribute("title") == title


def _clear_toasts(page: Page) -> None:
    """Remove visible toasts so the next assertion observes only its own."""
    page.evaluate("() => document.querySelectorAll('.toast').forEach(el => el.remove())")


def _click_toggle(page: Page, row: Locator, server_id: int, key: str, enable: bool) -> Response:
    """Click the row toggle and return the response with its request payload."""
    _clear_toasts(page)
    with _at(Operation.TOGGLE_WAIT):
        with page.expect_response(
            lambda r: r.request.method == "POST"
            and r.url.endswith(f"/api/servers/{server_id}/connections/toggle"),
            timeout=TOGGLE_TIMEOUT_MS,
        ) as info:
            with _at(Operation.TOGGLE_CLICK):
                _toggle_button(row).click()
        response = info.value
    with _at(Operation.TOGGLE_REQUEST):
        payload = response.request.post_data_json or {}
        protocol = payload.get("protocol")
        requested = payload.get("enable")
        _require_check(protocol == "awg", Operation.TOGGLE_REQUEST, Reason.PROTOCOL)
        _require_check(payload.get("client_id") == key, Operation.TOGGLE_REQUEST, Reason.CLIENT_ID)
        _direction(requested, enable, Operation.TOGGLE_REQUEST)
    return response


def _direction(actual: object, expected: bool, operation: Operation) -> None:
    if type(actual) is not bool:
        raise AWGFailure(Finding(operation, Reason.NON_BOOLEAN_DIRECTION, (expected,)))
    _require_check(actual is expected, operation, Reason.DIRECTION, actual, expected)


def _status(actual: int, expected: int, operation: Operation) -> None:
    _require_check(actual == expected, operation, Reason.HTTP_STATUS, actual, expected)


@_at(Operation.TOAST)
def _expect_success(page: Page, labels: Dict[str, str], enabled: bool) -> None:
    """Assert the success toast names the transition that happened."""
    status = labels["enabled"] if enabled else labels["disabled"]
    message = labels["connection_enabled_disabled"].replace("{status}", status)
    toast = page.locator(".toast-success").first
    expect(toast).to_be_visible(timeout=5000)
    assert message in toast.inner_text()
    assert page.locator(".toast-error").count() == 0


@_at(Operation.TOAST)
def _expect_refusal_toast(page: Page) -> None:
    """Assert an error toast reports the failed toggle and no success appears."""
    expect(page.locator(".toast-error").first).to_be_visible(timeout=5000)
    assert page.locator(".toast-success").count() == 0
    texts = page.locator(".toast-error").all_inner_texts()
    assert any("Failed to toggle client" in text for text in texts)


def _ui_toggle(
    page: Page,
    row: Locator,
    server_id: int,
    container: str,
    key: str,
    enable: bool,
    labels: Dict[str, str],
) -> Dict[str, Any]:
    """Drive one successful UI toggle and assert toast, row and oracle."""
    response = _click_toggle(page, row, server_id, key, enable)
    _status(response.status, 200, Operation.TOGGLE_RESPONSE)
    with _at(Operation.TOGGLE_RESPONSE):
        body = response.json()
        status = body.get("status")
        enabled = body.get("enabled")
        _require_check(status == "ok", Operation.TOGGLE_RESPONSE, Reason.RESPONSE_STATUS)
        _direction(enabled, enable, Operation.TOGGLE_RESPONSE)
    _expect_success(page, labels, enable)
    expect(row).to_have_attribute(
        "data-status", "active" if enable else "stopped", timeout=TOGGLE_TIMEOUT_MS
    )
    _assert_badge_label(row, labels["active"] if enable else labels["stop"])
    oracle, _ = _assert_converged(page, server_id, container, key, enable)
    return oracle


@_at(Operation.ADD_USER)
def _user_id(page: Page, username: str) -> str:
    """Return the created test user's id from the users list."""
    listing = api_get(page, "/api/users/?size=100")
    users = listing if isinstance(listing, list) else listing.get("users", [])
    found = [u for u in users if u.get("username") == username]
    assert len(found) == 1
    return str(found[0]["id"])


@_at(Operation.ADD_AWG)
def _connection_key(page: Page, user_id: str, conn_name: str) -> str:
    """Return the client public key of the unique connection for the user."""
    body = api_get(page, f"/api/users/{user_id}/connections")
    connections = body.get("connections", []) if isinstance(body, dict) else []
    found = [c for c in connections if c.get("name") == conn_name]
    assert len(found) == 1
    raw_key = found[0].get("client_id") or ""
    if not isinstance(raw_key, str) or not raw_key:
        raise AssertionError("connection has no client public key")
    return raw_key


def _api_toggle(
    page: Page, server_id: int, key: str, csrf_token: str, enable: bool
) -> Dict[str, Any]:
    """Call the existing toggle endpoint directly (repeat-enable control)."""
    body = {"protocol": "awg", "client_id": key, "enable": enable, "enabled": enable}
    return api_post(
        page,
        f"/api/servers/{server_id}/connections/toggle",
        body,
        csrf_token,
        timeout=TOGGLE_TIMEOUT_MS,
    )


def _teardown(
    page: Page,
    server_id: int,
    container: str,
    csrf_token: str,
    user_id: Optional[str],
    key: Optional[str],
) -> List[Finding]:
    """Restore binaries and peer state, delete the user and re-assert the oracle."""

    errors: List[Finding] = []

    def step(operation: Operation, action: Callable[[], Any]) -> None:
        try:
            action()
        except Exception as exc:  # collected, then raised by the caller
            errors.append(replace(_failure(exc, operation), cleanup_step=operation))

    step(Operation.RESTORE, lambda: protocol_fixtures.restore_awg_binaries(container))
    step(Operation.CHECK_QUICK, lambda: _command_v(container, "awg-quick", Operation.CHECK_QUICK))
    step(Operation.CHECK_AWG, lambda: _command_v(container, "awg", Operation.CHECK_AWG))

    if user_id is not None and key is not None:

        def ensure_enabled() -> None:
            clients = _clients(page, server_id)
            client = _find_client(clients, key)
            if not _enabled(client):
                result = _api_toggle(page, server_id, key, csrf_token, True)
                _status(result["status"], 200, Operation.ENABLE)
            _assert_converged(page, server_id, container, key, True)

        step(Operation.ENABLE, ensure_enabled)

    if user_id is not None:

        def delete_user() -> None:
            result = api_post(
                page,
                f"/api/users/{user_id}/delete",
                {},
                csrf_token,
                timeout=TOGGLE_TIMEOUT_MS,
            )
            _status(result["status"], 200, Operation.DELETE)

        step(Operation.DELETE, delete_user)

        def verify_after() -> None:
            clients = _clients(page, server_id)
            ids = [c.get("clientId") or c.get("client_id") for c in clients]
            if key is not None:
                _require_check(key not in ids, Operation.AFTER_DELETE, Reason.PEER_STILL_LISTED)
                oracle = _oracle(container, key)
                _require_check(
                    oracle["file_key"] == 0,
                    Operation.SAVED_READ,
                    Reason.COUNT,
                    oracle["file_key"],
                    0,
                )
                _require_check(
                    oracle["live_key"] == 0,
                    Operation.LIVE_READ,
                    Reason.COUNT,
                    oracle["live_key"],
                    0,
                )
            else:
                oracle = {"config": _config_text(container), "live": _live_text(container)}
            expected = _expected_blocks(clients)
            with _at(Operation.SAVED_READ):
                file_total = len(effective_peer_keys(oracle["config"]))
            with _at(Operation.LIVE_READ):
                live_total = len(effective_peer_keys(oracle["live"]))
            _require_check(
                file_total == expected, Operation.SAVED_READ, Reason.COUNT, file_total, expected
            )
            _require_check(
                live_total == file_total, Operation.LIVE_READ, Reason.COUNT, live_total, file_total
            )

        step(Operation.AFTER_DELETE, verify_after)

    return errors


@pytest.mark.e2e
@pytest.mark.awg_report_private
def test_awg_peer_lifecycle(authenticated_page: Page, base_url: str, csrf_token: str) -> None:
    """Exercise AWG peer enable/disable/retry/refusal on the real deployment."""
    page = authenticated_page
    listing = api_get(page, "/api/servers/")
    servers = listing if isinstance(listing, list) else listing.get("servers", [])
    require(bool(servers), "No registered server available for the AWG lifecycle suite")
    server = next((s for s in servers if s.get("id") == 1), servers[0])
    server_id = int(server["id"])
    check = api_post(
        page, f"/api/servers/{server_id}/check", {}, csrf_token, timeout=TOGGLE_TIMEOUT_MS
    )
    require(
        check.get("status") == 200 and isinstance(check.get("body"), dict),
        "server check failed before the AWG suite",
    )
    require(
        protocol_state(check["body"].get("protocols"), "awg") == RUNNING,
        "AWG is not running on the selected server",
    )
    container = protocol_fixtures.awg_container(page, base_url, csrf_token, server_id)

    suffix = uuid.uuid4().hex[:10]
    username = f"awg-e2e-{suffix}"
    conn_name = f"awg-e2e-{suffix}"
    vless_name = f"awg-e2e-vless-{suffix}"
    user_id: Optional[str] = None
    key: Optional[str] = None

    try:
        added_user = api_post(
            page,
            "/api/users/add",
            {
                "username": username,
                "password": "TestPass123!",
                "role": "user",
                "enabled": True,
            },
            csrf_token,
        )
        _status(added_user["status"], 200, Operation.ADD_USER)
        user_id = _user_id(page, username)

        added_conn = api_post(
            page,
            f"/api/users/{user_id}/connections/add",
            {"server_id": server_id, "protocol": "awg", "name": conn_name},
            csrf_token,
            timeout=TOGGLE_TIMEOUT_MS,
        )
        _status(added_conn["status"], 200, Operation.ADD_AWG)
        key = _connection_key(page, user_id, conn_name)

        # P1-A: initial row, badge, locale label and oracle equality.
        labels_en = _labels("en")
        _open_server(page, base_url, server_id, "en")
        _check_server(page, server_id)
        row = _row(page, conn_name, "active")
        _assert_badge_label(row, labels_en["active"])
        assert _toggle_button(row).get_attribute("title") == labels_en["stop"]
        oracle, clients = _assert_converged(page, server_id, container, key, True)
        client = _find_client(clients, key)
        peer_ip = (client.get("userData") or {}).get("clientIp") or ""
        _require_check(bool(peer_ip), Operation.PEER_BLOCK, Reason.NO_PEER_IP)
        _require_check(
            f"AllowedIPs = {peer_ip}/32" in _peer_block(oracle["config"], key),
            Operation.PEER_BLOCK,
            Reason.ALLOWED_IPS,
        )

        # P1-B: disable through the row toggle; file, interface and flag agree.
        stopped_oracle = _ui_toggle(page, row, server_id, container, key, False, labels_en)
        assert stopped_oracle["file_key"] == 0 and stopped_oracle["live_key"] == 0

        # Locale assertions for the stopped row in all five shipped locales.
        for locale in LOCALES:
            locale_row = _load_row(page, base_url, server_id, conn_name, "stopped", locale)
            _assert_row_labels(locale_row, locale, False)

        # P1-C: enable again; exactly one declaration, no duplicate section.
        _open_server(page, base_url, server_id, "en")
        row = _row(page, conn_name, "stopped")
        enabled_oracle = _ui_toggle(page, row, server_id, container, key, True, labels_en)
        baseline_block = _peer_block(enabled_oracle["config"], key)
        before_repeat = _oracle(container, key)
        repeated = _api_toggle(page, server_id, key, csrf_token, True)
        repeated_body = repeated.get("body")
        repeated_enabled = repeated_body.get("enabled") if isinstance(repeated_body, dict) else None
        _status(repeated["status"], 200, Operation.REPEAT)
        _direction(repeated_enabled, True, Operation.REPEAT)
        after_repeat, _ = _assert_converged(page, server_id, container, key, True)
        _require_check(
            after_repeat["config"] == before_repeat["config"],
            Operation.REPEAT,
            Reason.SAVED_CHANGED,
        )
        _require_check(
            after_repeat["live_canonical"] == before_repeat["live_canonical"],
            Operation.REPEAT,
            Reason.LIVE_CHANGED,
        )
        _require_check(
            _peer_block(after_repeat["config"], key) == baseline_block,
            Operation.REPEAT,
            Reason.PEER_CHANGED,
        )

        # Locale assertions for the active row in all five shipped locales.
        for locale in LOCALES:
            locale_row = _load_row(page, base_url, server_id, conn_name, "active", locale)
            _assert_row_labels(locale_row, locale, True)

        # P1-D: repeat disable/enable cycles, byte-stable peer block, repeat enable.
        _open_server(page, base_url, server_id, "en")
        row = _row(page, conn_name, "active")
        for _ in (1, 2):
            _ui_toggle(page, row, server_id, container, key, False, labels_en)
            cycle_oracle = _ui_toggle(page, row, server_id, container, key, True, labels_en)
            _require_check(
                _peer_block(cycle_oracle["config"], key) == baseline_block,
                Operation.CYCLE,
                Reason.PEER_CHANGED,
            )
            assert cycle_oracle["file_key"] == 1 and cycle_oracle["live_key"] == 1
            before_repeat = _oracle(container, key)
            repeated = _api_toggle(page, server_id, key, csrf_token, True)
            _status(repeated["status"], 200, Operation.REPEAT)
            after_repeat, _ = _assert_converged(page, server_id, container, key, True)
            _require_check(
                after_repeat["config"] == before_repeat["config"],
                Operation.CYCLE,
                Reason.SAVED_CHANGED,
            )
            _require_check(
                _peer_block(after_repeat["config"], key) == baseline_block,
                Operation.CYCLE,
                Reason.PEER_CHANGED,
            )

        # P1-F: the unsupported-protocol refusal leaves AWG and live untouched.
        _clear_toasts(page)
        pre_refusal = _oracle(container, key)
        pre_clients = _clients(page, server_id)
        refused = api_post(
            page,
            f"/api/servers/{server_id}/connections/toggle",
            {"protocol": "vless", "client_id": "probe"},
            csrf_token,
        )
        _status(refused["status"], 400, Operation.REFUSAL)
        refused_body = refused.get("body") or {}
        refused_error = refused_body.get("error")
        assert refused_error == "unsupported_action"
        refused_detail = str(refused_body.get("detail", "")).lower()
        has_honest_detail = "not supported" in refused_detail
        assert has_honest_detail
        assert page.locator(".toast-success").count() == 0
        assert page.locator(".toast-error").count() == 0
        expect(row).to_have_attribute("data-status", "active")
        _assert_badge_label(row, labels_en["active"])
        post_refusal = _oracle(container, key)
        _require_check(
            post_refusal["config"] == pre_refusal["config"], Operation.REFUSAL, Reason.SAVED_CHANGED
        )
        for field in ("file_key", "live_key", "file_total", "live_total"):
            assert post_refusal[field] == pre_refusal[field]
        _require_check(
            post_refusal["live_canonical"] == pre_refusal["live_canonical"],
            Operation.REFUSAL,
            Reason.LIVE_CHANGED,
        )
        _require_check(
            _membership(_clients(page, server_id)) == _membership(pre_clients),
            Operation.REFUSAL,
            Reason.MEMBERSHIP_CHANGED,
        )

        if page.locator("#connProtoSelect option[value='vless']").count():
            # A vless row must render no toggle; create one only when vless runs.
            added_vless = api_post(
                page,
                f"/api/users/{user_id}/connections/add",
                {"server_id": server_id, "protocol": "vless", "name": vless_name},
                csrf_token,
                timeout=TOGGLE_TIMEOUT_MS,
            )
            _status(added_vless["status"], 200, Operation.ADD_VLESS)
            _open_server(page, base_url, server_id, "en")
            page.select_option("#connProtoSelect", "vless")
            vless_row = page.locator("#connectionsTableBody tr").filter(has_text=vless_name)
            expect(vless_row).to_have_count(1, timeout=READ_TIMEOUT_MS)
            expect(vless_row).to_be_visible(timeout=READ_TIMEOUT_MS)
            assert vless_row.locator("button").count() >= 1
            assert vless_row.locator("button[onclick*='toggleConnection']").count() == 0
            _require_check(
                _oracle(container, key)["config"] == pre_refusal["config"],
                Operation.ADD_VLESS,
                Reason.SAVED_CHANGED,
            )
            page.select_option("#connProtoSelect", "awg")
            row = _row(page, conn_name, "active")
            _require_check(
                _oracle(container, key)["live_canonical"] == pre_refusal["live_canonical"],
                Operation.ADD_VLESS,
                Reason.LIVE_CHANGED,
            )

        # P1-E: apply failure, observation failure, then retry convergence.
        _open_server(page, base_url, server_id, "en")
        row = _row(page, conn_name, "active")
        protocol_fixtures.hide_awg_binary(container, "awg-quick")
        apply_failed = _click_toggle(page, row, server_id, key, False)
        _require_check(
            400 <= apply_failed.status < 600,
            Operation.APPLY,
            Reason.HTTP_REFUSAL,
            apply_failed.status,
        )
        _expect_refusal_toast(page)
        expect(row).to_have_attribute("data-status", "active", timeout=5000)
        assert _enabled(_find_client(_clients(page, server_id), key)) is True
        after_apply_failure = _oracle(container, key)
        assert after_apply_failure["file_key"] == 0, "disk did not converge before apply failed"
        assert after_apply_failure["live_key"] == 1, "failed apply changed the running interface"
        clients_after_failure = _clients(page, server_id)
        assert after_apply_failure["file_total"] == _expected_blocks(clients_after_failure) - 1
        assert after_apply_failure["live_total"] == _expected_blocks(clients_after_failure)

        protocol_fixtures.restore_awg_binary(container, "awg-quick")
        protocol_fixtures.hide_awg_binary(container, "awg")
        observe_failed = _click_toggle(page, row, server_id, key, False)
        _require_check(
            400 <= observe_failed.status < 600,
            Operation.OBSERVE,
            Reason.HTTP_REFUSAL,
            observe_failed.status,
        )
        _expect_refusal_toast(page)
        expect(row).to_have_attribute("data-status", "active", timeout=5000)
        assert _enabled(_find_client(_clients(page, server_id), key)) is True
        _require_check(
            _config_text(container) == after_apply_failure["config"],
            Operation.OBSERVE,
            Reason.SAVED_CHANGED,
        )
        protocol_fixtures.restore_awg_binary(container, "awg")
        after_observe_failure = _oracle(container, key)
        assert after_observe_failure["file_key"] == 0 and after_observe_failure["live_key"] == 1
        _require_check(
            after_observe_failure["live_canonical"] == after_apply_failure["live_canonical"],
            Operation.OBSERVE,
            Reason.LIVE_CHANGED,
        )

        retried = _ui_toggle(page, row, server_id, container, key, False, labels_en)
        assert retried["file_key"] == 0 and retried["live_key"] == 0
        assert retried["live_total"] == retried["file_total"]

    except BaseException as exc:
        errors = _teardown(page, server_id, container, csrf_token, user_id, key)
        if errors:
            raise AWGFailure(_failure(exc, Operation.PRIMARY), *errors) from exc
        raise
    else:
        errors = _teardown(page, server_id, container, csrf_token, user_id, key)
        if errors:
            raise AWGFailure(*errors)
