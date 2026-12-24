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
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import pytest
from playwright.sync_api import Page, expect

from tests.e2e import protocol_fixtures
from tests.e2e.api import api_get, api_post
from tests.e2e.awg_redaction import (
    Redacted,
    SafeCommandResult,
    SensitiveDict,
    SensitiveList,
    SensitiveResponse,
    SensitiveStr,
    assert_sensitive_contains,
    assert_sensitive_equal,
    describe_payload,
    mask_text,
    wrap_payload,
)
from tests.e2e.connections_payload import awg_clients_from_payload
from tests.e2e.prerequisites import require
from tests.e2e.protocol_state import (
    RUNNING,
    canonical_live_config,
    count_effective_declarations,
    effective_peer_keys,
    protocol_state,
    protocol_summary,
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


def _sudo(
    argv: List[str], *, timeout: int = 60, check: bool = True
) -> SafeCommandResult:
    """Run one host command through passwordless sudo, redacting its output."""
    timed_out = False
    try:
        completed = subprocess.run(["sudo", "-n", *argv], capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        # TimeoutExpired renders any partial output; drop it and fail cleanly.
        timed_out = True
    if timed_out:
        raise AssertionError(f"{' '.join(argv)} timed out after {timeout}s")
    result = SafeCommandResult.from_result(completed)
    del completed
    if check and result.returncode != 0:
        raise AssertionError(
            f"{' '.join(argv)} exited {result.returncode}: {result.stderr!r}"
        )
    return result


def _config_text(container: str) -> str:
    """Read the same AWG configuration file the panel edits, without trimming."""
    errors = []
    for path in CONFIG_PATHS:
        result = SafeCommandResult.from_result(
            _sudo(["docker", "exec", container, "cat", path], check=False)
        )
        if result.returncode == 0:
            return result.text(f"AWG saved configuration readback for {container} ({path})")
        errors.append(f"{path}: exit {result.returncode} stderr={result.stderr!r}")
    raise AssertionError(f"cannot read AWG configuration in {container}: {'; '.join(errors)}")


def _live_text(container: str) -> str:
    """Return the running interface's own configuration readback."""
    result = SafeCommandResult.from_result(
        _sudo(["docker", "exec", container, "awg", "showconf", "awg0"])
    )
    return result.text(f"AWG live interface readback for {container} (awg showconf awg0)")


def _command_v(container: str, binary: str) -> str:
    """Assert one AWG binary resolves inside the container and return its path."""
    result = SafeCommandResult.from_result(
        _sudo(
            ["docker", "exec", container, "sh", "-c", 'command -v "$1"', "sh", binary],
            check=False,
        )
    )
    out = SensitiveStr(result.stdout.decode("utf-8", "replace").strip())
    assert result.returncode == 0 and out.startswith("/"), (
        f"{binary} is unavailable in {container}: exit {result.returncode}, output {out!r}"
    )
    return out


def _clients(page: Page, server_id: int) -> List[Dict[str, Any]]:
    """Return the panel's AWG client list, treating null clients as empty."""
    body = wrap_payload(
        api_get(page, f"/api/servers/{server_id}/connections?protocol=awg")
    )
    try:
        clients = awg_clients_from_payload(body)
    except ValueError as exc:
        # ``from None``: the helper's frame carries the raw payload argument,
        # which pytest would render in the chained traceback.
        raise AssertionError(
            f"unexpected AWG connections payload: {describe_payload(body)} ({exc})"
        ) from None
    return SensitiveList(SensitiveDict(client) for client in clients)


def _find_client(clients: List[Dict[str, Any]], key: str) -> Dict[str, Any]:
    """Require exactly one panel client carrying the test peer key."""
    key = mask_text(key)
    found = [c for c in clients if (c.get("clientId") or c.get("client_id")) == key]
    assert len(found) == 1, f"expected one panel client for the peer key, found {len(found)}"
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
        (
            (SensitiveStr(c.get("clientId") or c.get("client_id") or ""), _enabled(c))
            for c in clients
        )
    )


def _sections(config: str) -> List[str]:
    """Split a configuration into raw section chunks for block comparison."""
    config = mask_text(config)
    chunks: List[str] = []
    current: List[str] = []
    for line in config.split("\n"):
        line = SensitiveStr(line)
        if _SECTION_LINE.match(line):
            if current:
                chunks.append(SensitiveStr("\n".join(current)))
            current = [line]
        elif current:
            current.append(line)
    if current:
        chunks.append(SensitiveStr("\n".join(current)))
    return chunks


def _peer_block(config: str, key: str) -> str:
    """Return the one raw [Peer] block the oracle assigns to ``key``."""
    config = mask_text(config)
    key = mask_text(key)
    matched = []
    for section in _sections(config):
        try:
            keys = effective_peer_keys(section)
        except ValueError:
            continue
        if keys == [key]:
            matched.append(section)
    assert len(matched) == 1, f"expected one [Peer] block for the test peer, found {len(matched)}"
    return matched[0]


def _oracle(container: str, key: str) -> Dict[str, Any]:
    """Read saved file, live interface and effective peer counts together.

    ``awg showconf`` lists peers in kernel order, so the saved file is compared
    as exact bytes while the running interface is also exposed as
    ``live_canonical``: the same peer set with its ``[Peer]`` blocks sorted.
    """
    key = mask_text(key)
    config = _config_text(container)
    live = _live_text(container)
    return {
        "config": config,
        "live": live,
        "live_canonical": canonical_live_config(live),
        "file_key": count_effective_declarations(config, key),
        "live_key": count_effective_declarations(live, key),
        "file_total": len(effective_peer_keys(config)),
        "live_total": len(effective_peer_keys(live)),
    }


def _assert_converged(
    page: Page, server_id: int, container: str, key: str, enabled: bool
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Assert file, live interface and panel flag agree for the peer."""
    key = mask_text(key)
    clients = _clients(page, server_id)
    oracle = _oracle(container, key)
    want = 1 if enabled else 0
    assert oracle["file_key"] == want, (
        f"awg0.conf holds {oracle['file_key']} effective declarations, expected {want}"
    )
    assert oracle["live_key"] == want, (
        f"awg showconf awg0 holds {oracle['live_key']} effective declarations, expected {want}"
    )
    assert _enabled(_find_client(clients, key)) == enabled, "panel enabled flag disagrees"
    expected = _expected_blocks(clients)
    assert oracle["file_total"] == expected, (
        f"awg0.conf holds {oracle['file_total']} peer blocks, panel implies {expected}"
    )
    assert oracle["live_total"] == oracle["file_total"], (
        f"live interface holds {oracle['live_total']} peers, file holds {oracle['file_total']}"
    )
    return oracle, clients


def _open_server(page: Page, base_url: str, server_id: int, locale: str = "en") -> None:
    """Load the server page in one locale and wait for its automatic check."""
    page.goto(
        f"{base_url.rstrip('/')}/server/{server_id}?lang={locale}",
        wait_until="domcontentloaded",
    )
    page.wait_for_selector("#checkBtn", state="visible")
    page.wait_for_function(
        "() => { const b = document.getElementById('checkBtn'); return b && !b.disabled; }",
        timeout=READ_TIMEOUT_MS,
    )


def _check_server(page: Page, server_id: int) -> None:
    """Click Check and wait for the check response and DOM update."""
    _clear_toasts(page)
    with page.expect_response(
        lambda r: r.request.method == "POST"
        and r.url.endswith(f"/api/servers/{server_id}/check"),
        timeout=TOGGLE_TIMEOUT_MS,
    ) as info:
        page.click("#checkBtn")
    assert info.value.status == 200, f"check answered {info.value.status}"
    page.wait_for_function(
        "() => { const b = document.getElementById('checkBtn'); return b && !b.disabled; }",
        timeout=READ_TIMEOUT_MS,
    )


def _row(page: Page, conn_name: str, state: str):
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
):
    """Open the page in a locale (automatic check) and wait for the test row."""
    _open_server(page, base_url, server_id, locale)
    return _row(page, conn_name, state)


def _badge_text(row) -> str:
    """Return the rendered status badge text of one connection row."""
    return row.locator("td").nth(2).locator(".badge").first.inner_text().strip()


def _assert_badge_label(row, expected: str) -> None:
    """Assert the rendered row badge equals one locale label across CSS casing."""
    rendered = _badge_text(row)
    assert normalize_status_label(rendered) == normalize_status_label(expected), (
        f"row status badge rendered {rendered!r}, expected locale label {expected!r}"
    )


def _toggle_button(row):
    """Return the one row toggle control."""
    button = row.locator("button[onclick*='toggleConnection']")
    expect(button).to_have_count(1)
    return button


def _assert_row_labels(row, locale: str, enabled: bool) -> None:
    """Assert the row status badge and toggle title match the shipped locale."""
    labels = _labels(locale)
    expect(row).to_have_attribute("data-status", "active" if enabled else "stopped")
    _assert_badge_label(row, labels["active"] if enabled else labels["stop"])
    title = labels["stop"] if enabled else labels["starting"]
    assert _toggle_button(row).get_attribute("title") == title


def _clear_toasts(page: Page) -> None:
    """Remove visible toasts so the next assertion observes only its own."""
    page.evaluate("() => document.querySelectorAll('.toast').forEach(el => el.remove())")


def _click_toggle(page: Page, row, server_id: int, key: str, enable: bool):
    """Click the row toggle and return the response with its request payload."""
    key = mask_text(key)
    _clear_toasts(page)
    with page.expect_response(
        lambda r: r.request.method == "POST"
        and r.url.endswith(f"/api/servers/{server_id}/connections/toggle"),
        timeout=TOGGLE_TIMEOUT_MS,
    ) as info:
        _toggle_button(row).click()
    response = SensitiveResponse(info.value)
    del info
    payload = response.request_json()
    protocol = payload.get("protocol")
    requested = payload.get("enable")
    assert protocol == "awg", describe_payload(payload)
    assert_sensitive_equal(
        payload.get("client_id"), key, f"toggle request client_id: {describe_payload(payload)}"
    )
    assert requested is enable, describe_payload(payload)
    return response


def _expect_success(page: Page, labels: Dict[str, str], enabled: bool) -> None:
    """Assert the success toast names the transition that happened."""
    status = labels["enabled"] if enabled else labels["disabled"]
    message = labels["connection_enabled_disabled"].replace("{status}", status)
    toast = page.locator(".toast-success").first
    expect(toast).to_be_visible(timeout=5000)
    assert message in toast.inner_text(), f"success toast {toast.inner_text()!r} lacks {message!r}"
    assert page.locator(".toast-error").count() == 0


def _expect_refusal_toast(page: Page) -> None:
    """Assert an error toast reports the failed toggle and no success appears."""
    expect(page.locator(".toast-error").first).to_be_visible(timeout=5000)
    assert page.locator(".toast-success").count() == 0
    texts = page.locator(".toast-error").all_inner_texts()
    assert any("Failed to toggle client" in text for text in texts), texts


def _ui_toggle(
    page: Page,
    row,
    server_id: int,
    container: str,
    key: str,
    enable: bool,
    labels: Dict[str, str],
) -> Dict[str, Any]:
    """Drive one successful UI toggle and assert toast, row and oracle."""
    key = mask_text(key)
    response = _click_toggle(page, row, server_id, key, enable)
    assert response.status == 200, f"toggle answered {response.status}"
    body = response.json()
    status = body.get("status")
    enabled = body.get("enabled")
    assert status == "ok" and enabled is enable, describe_payload(body)
    _expect_success(page, labels, enable)
    expect(row).to_have_attribute(
        "data-status", "active" if enable else "stopped", timeout=TOGGLE_TIMEOUT_MS
    )
    _assert_badge_label(row, labels["active"] if enable else labels["stop"])
    oracle, _ = _assert_converged(page, server_id, container, key, enable)
    return oracle


def _user_id(page: Page, username: str) -> str:
    """Return the created test user's id from the users list."""
    listing = wrap_payload(api_get(page, "/api/users/?size=100"))
    users = listing if isinstance(listing, list) else listing.get("users", [])
    found = [u for u in users if u.get("username") == username]
    assert len(found) == 1, f"expected one user named {username!r}, found {len(found)}"
    return str(found[0]["id"])


def _connection_key(page: Page, user_id: str, conn_name: str) -> str:
    """Return the client public key of the unique connection for the user."""
    body = wrap_payload(api_get(page, f"/api/users/{user_id}/connections"))
    connections = body.get("connections", []) if isinstance(body, dict) else []
    found = [c for c in connections if c.get("name") == conn_name]
    assert len(found) == 1, f"expected one connection named {conn_name!r}, found {len(found)}"
    raw_key = found[0].get("client_id") or ""
    if not isinstance(raw_key, str) or not raw_key:
        raise AssertionError(f"connection has no client public key: {describe_payload(found[0])}")
    key = SensitiveStr(raw_key)
    del raw_key
    return key


def _api_toggle(page: Page, server_id: int, key: str, csrf_token: str, enable: bool):
    """Call the existing toggle endpoint directly (repeat-enable control)."""
    key = mask_text(key)
    body = {"protocol": "awg", "client_id": key, "enable": enable, "enabled": enable}
    return wrap_payload(
        api_post(
            page,
            f"/api/servers/{server_id}/connections/toggle",
            body,
            csrf_token,
            timeout=TOGGLE_TIMEOUT_MS,
        )
    )


def _teardown(
    page: Page,
    server_id: int,
    container: str,
    csrf_token: str,
    user_id: Optional[str],
    key: Optional[str],
) -> List[str]:
    """Restore binaries and peer state, delete the user and re-assert the oracle."""

    key = mask_text(key)
    errors: List[str] = []

    def step(label: str, action: Callable[[], Any]) -> None:
        try:
            action()
        except Exception as exc:  # collected, then raised by the caller
            errors.append(f"{label}: {type(exc).__name__}: {exc}")

    step("restore AWG binaries", lambda: protocol_fixtures.restore_awg_binaries(container))
    step("awg-quick command available", lambda: _command_v(container, "awg-quick"))
    step("awg command available", lambda: _command_v(container, "awg"))

    if user_id is not None and key is not None:

        def ensure_enabled() -> None:
            clients = _clients(page, server_id)
            client = _find_client(clients, key)
            if not _enabled(client):
                result = _api_toggle(page, server_id, key, csrf_token, True)
                assert result["status"] == 200, (
                    f"teardown enable answered {describe_payload(result)}"
                )
            _assert_converged(page, server_id, container, key, True)

        step("peer enabled before cleanup", ensure_enabled)

    if user_id is not None:

        def delete_user() -> None:
            result = wrap_payload(
                api_post(
                    page,
                    f"/api/users/{user_id}/delete",
                    {},
                    csrf_token,
                    timeout=TOGGLE_TIMEOUT_MS,
                )
            )
            assert result["status"] == 200, f"delete test user answered {describe_payload(result)}"

        step("delete test user", delete_user)

        def verify_after() -> None:
            clients = _clients(page, server_id)
            ids = SensitiveList(
                c.get("clientId") or c.get("client_id") for c in clients
            )
            if key is not None:
                if key in ids:
                    raise AssertionError(
                        "deleted user's peer is still listed by the panel: "
                        f"{Redacted(key)} among {len(ids)} listed clients"
                    )
                oracle = _oracle(container, key)
                assert oracle["file_key"] == 0 and oracle["live_key"] == 0, (
                    f"deleted peer still declared: file={oracle['file_key']} "
                    f"live={oracle['live_key']}"
                )
            else:
                oracle = {"config": _config_text(container), "live": _live_text(container)}
            expected = _expected_blocks(clients)
            file_total = len(effective_peer_keys(oracle["config"]))
            live_total = len(effective_peer_keys(oracle["live"]))
            assert file_total == expected, (
                f"file holds {file_total} peer blocks, panel implies {expected} after delete"
            )
            assert live_total == file_total, (
                f"live interface holds {live_total} peers, file holds {file_total} after delete"
            )

        step("oracle after delete", verify_after)

    return errors


@pytest.mark.e2e
def test_awg_peer_lifecycle(
    authenticated_page: Page, base_url: str, csrf_token: str
) -> None:
    """Exercise AWG peer enable/disable/retry/refusal on the real deployment."""
    page = authenticated_page
    listing = wrap_payload(api_get(page, "/api/servers/"))
    servers = listing if isinstance(listing, list) else listing.get("servers", [])
    require(bool(servers), "No registered server available for the AWG lifecycle suite")
    server = next((s for s in servers if s.get("id") == 1), servers[0])
    server_id = int(server["id"])
    check = wrap_payload(
        api_post(
            page, f"/api/servers/{server_id}/check", {}, csrf_token, timeout=TOGGLE_TIMEOUT_MS
        )
    )
    require(
        check.get("status") == 200 and isinstance(check.get("body"), dict),
        f"server {server_id} check failed before the AWG suite: {describe_payload(check)}",
    )
    require(
        protocol_state(check["body"].get("protocols"), "awg") == RUNNING,
        f"AWG is not running on server {server_id}: "
        f"{protocol_summary(check['body'].get('protocols'), 'awg')!r}",
    )
    container = protocol_fixtures.awg_container(page, base_url, csrf_token, server_id)

    suffix = uuid.uuid4().hex[:10]
    username = f"awg-e2e-{suffix}"
    conn_name = f"awg-e2e-{suffix}"
    vless_name = f"awg-e2e-vless-{suffix}"
    user_id: Optional[str] = None
    key: Optional[str] = None

    try:
        added_user = wrap_payload(
            api_post(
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
        )
        assert added_user["status"] == 200, (
            f"could not create test user: {describe_payload(added_user)}"
        )
        user_id = _user_id(page, username)

        added_conn = wrap_payload(
            api_post(
                page,
                f"/api/users/{user_id}/connections/add",
                {"server_id": server_id, "protocol": "awg", "name": conn_name},
                csrf_token,
                timeout=TOGGLE_TIMEOUT_MS,
            )
        )
        assert added_conn["status"] == 200, (
            f"could not add AWG connection: {describe_payload(added_conn)}"
        )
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
        assert peer_ip, f"panel client has no peer IP: {describe_payload(client)}"
        assert_sensitive_contains(
            _peer_block(oracle["config"], key),
            f"AllowedIPs = {peer_ip}/32",
            "peer block lacks the panel client's AllowedIPs line",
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
        repeated_body = repeated.get("body") if isinstance(repeated.get("body"), dict) else {}
        repeated_enabled = repeated_body.get("enabled")
        assert repeated["status"] == 200 and repeated_enabled is True, (
            f"repeat enable answered {describe_payload(repeated)}"
        )
        after_repeat, _ = _assert_converged(page, server_id, container, key, True)
        assert_sensitive_equal(
            after_repeat["config"],
            before_repeat["config"],
            "repeat enable rewrote the AWG configuration",
        )
        assert_sensitive_equal(
            after_repeat["live_canonical"],
            before_repeat["live_canonical"],
            "repeat enable changed the running interface",
        )
        assert_sensitive_equal(
            _peer_block(after_repeat["config"], key),
            baseline_block,
            "repeat enable rewrote the test peer block",
        )

        # Locale assertions for the active row in all five shipped locales.
        for locale in LOCALES:
            locale_row = _load_row(page, base_url, server_id, conn_name, "active", locale)
            _assert_row_labels(locale_row, locale, True)

        # P1-D: repeat disable/enable cycles, byte-stable peer block, repeat enable.
        _open_server(page, base_url, server_id, "en")
        row = _row(page, conn_name, "active")
        for cycle in (1, 2):
            _ui_toggle(page, row, server_id, container, key, False, labels_en)
            cycle_oracle = _ui_toggle(page, row, server_id, container, key, True, labels_en)
            assert_sensitive_equal(
                _peer_block(cycle_oracle["config"], key),
                baseline_block,
                f"cycle {cycle}: peer block bytes drifted",
            )
            assert cycle_oracle["file_key"] == 1 and cycle_oracle["live_key"] == 1
            before_repeat = _oracle(container, key)
            repeated = _api_toggle(page, server_id, key, csrf_token, True)
            assert repeated["status"] == 200, (
                f"cycle {cycle} repeat enable: {describe_payload(repeated)}"
            )
            after_repeat, _ = _assert_converged(page, server_id, container, key, True)
            assert_sensitive_equal(
                after_repeat["config"],
                before_repeat["config"],
                f"cycle {cycle}: repeat enable rewrote the AWG configuration",
            )
            assert_sensitive_equal(
                _peer_block(after_repeat["config"], key),
                baseline_block,
                f"cycle {cycle}: repeat enable rewrote the test peer block",
            )

        # P1-F: the unsupported-protocol refusal leaves AWG and live untouched.
        _clear_toasts(page)
        pre_refusal = _oracle(container, key)
        pre_clients = _clients(page, server_id)
        refused = wrap_payload(
            api_post(
                page,
                f"/api/servers/{server_id}/connections/toggle",
                {"protocol": "vless", "client_id": "probe"},
                csrf_token,
            )
        )
        assert refused["status"] == 400, f"vless toggle answered {describe_payload(refused)}"
        refused_body = refused.get("body") or {}
        refused_error = refused_body.get("error")
        assert refused_error == "unsupported_action", describe_payload(refused_body)
        refused_detail = str(refused_body.get("detail", "")).lower()
        has_honest_detail = "not supported" in refused_detail
        assert has_honest_detail, describe_payload(refused_body)
        assert page.locator(".toast-success").count() == 0
        assert page.locator(".toast-error").count() == 0
        expect(row).to_have_attribute("data-status", "active")
        _assert_badge_label(row, labels_en["active"])
        post_refusal = _oracle(container, key)
        assert_sensitive_equal(
            post_refusal["config"], pre_refusal["config"], "refusal changed config"
        )
        for field in ("file_key", "live_key", "file_total", "live_total"):
            assert post_refusal[field] == pre_refusal[field], (
                f"refusal changed {field}: {pre_refusal[field]} -> {post_refusal[field]}"
            )
        assert_sensitive_equal(
            post_refusal["live_canonical"],
            pre_refusal["live_canonical"],
            "refusal changed the running interface",
        )
        assert_sensitive_equal(
            _membership(_clients(page, server_id)),
            _membership(pre_clients),
            "refusal changed the panel client membership",
        )

        if page.locator("#connProtoSelect option[value='vless']").count():
            # A vless row must render no toggle; create one only when vless runs.
            added_vless = wrap_payload(
                api_post(
                    page,
                    f"/api/users/{user_id}/connections/add",
                    {"server_id": server_id, "protocol": "vless", "name": vless_name},
                    csrf_token,
                    timeout=TOGGLE_TIMEOUT_MS,
                )
            )
            assert added_vless["status"] == 200, (
                f"could not add vless probe connection: {describe_payload(added_vless)}"
            )
            _open_server(page, base_url, server_id, "en")
            page.select_option("#connProtoSelect", "vless")
            vless_row = page.locator("#connectionsTableBody tr").filter(has_text=vless_name)
            expect(vless_row).to_have_count(1, timeout=READ_TIMEOUT_MS)
            expect(vless_row).to_be_visible(timeout=READ_TIMEOUT_MS)
            assert vless_row.locator("button").count() >= 1
            assert vless_row.locator("button[onclick*='toggleConnection']").count() == 0
            assert_sensitive_equal(
                _oracle(container, key)["config"],
                pre_refusal["config"],
                "vless probe changed the saved AWG configuration",
            )
            page.select_option("#connProtoSelect", "awg")
            row = _row(page, conn_name, "active")
            assert_sensitive_equal(
                _oracle(container, key)["live_canonical"],
                pre_refusal["live_canonical"],
                "vless probe changed the running interface",
            )

        # P1-E: apply failure, observation failure, then retry convergence.
        _open_server(page, base_url, server_id, "en")
        row = _row(page, conn_name, "active")
        protocol_fixtures.hide_awg_binary(container, "awg-quick")
        apply_failed = _click_toggle(page, row, server_id, key, False)
        assert 400 <= apply_failed.status < 600, f"apply failure answered {apply_failed.status}"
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
        assert 400 <= observe_failed.status < 600, (
            f"observation failure answered {observe_failed.status}"
        )
        _expect_refusal_toast(page)
        expect(row).to_have_attribute("data-status", "active", timeout=5000)
        assert _enabled(_find_client(_clients(page, server_id), key)) is True
        assert_sensitive_equal(
            _config_text(container),
            after_apply_failure["config"],
            "failed observation rewrote the saved configuration",
        )
        protocol_fixtures.restore_awg_binary(container, "awg")
        after_observe_failure = _oracle(container, key)
        assert after_observe_failure["file_key"] == 0 and after_observe_failure["live_key"] == 1
        assert_sensitive_equal(
            after_observe_failure["live_canonical"],
            after_apply_failure["live_canonical"],
            "failed observation changed the running interface",
        )

        retried = _ui_toggle(page, row, server_id, container, key, False, labels_en)
        assert retried["file_key"] == 0 and retried["live_key"] == 0
        assert retried["live_total"] == retried["file_total"]

    except BaseException as exc:
        errors = _teardown(page, server_id, container, csrf_token, user_id, key)
        if errors:
            raise AssertionError(
                f"test failure: {type(exc).__name__}: {exc}; "
                f"teardown failure(s): {'; '.join(errors)}"
            ) from exc
        raise
    else:
        errors = _teardown(page, server_id, container, csrf_token, user_id, key)
        if errors:
            raise AssertionError(f"teardown failure(s): {'; '.join(errors)}")
