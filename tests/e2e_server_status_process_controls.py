"""Offline controls for the server-status process suite (#1072).

Drives the exact browser-free helpers the lifecycle suite calls: closed
report fields and AWG payload validation, the host absence probe, the owned
container restore read-back and the final measured-host check. The
report-boundary control runs a real pytest subprocess so the terminal and
JUnit sinks are asserted, not simulated.
"""

from __future__ import annotations

import ast
import importlib
import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional

import pytest

from tests.e2e import protocol_fixtures, server_status_support as support

ROOT = Path(__file__).resolve().parents[1]

MARKER_PSK = "SYNTHETIC_CARD_C_PSK_MARKER_R3_7F1A"
MARKER_KEY = "SYNTHETIC_CARD_C_KEY_MARKER_R3_9B2C"
MARKER_CONN = "SYNTHETIC_CARD_C_CONN_MARKER_R3_4D8E"
SESSION_SENTINEL_ENV = "CARD_C_REPORT_SENTINEL"


class _Response:
    def __init__(
        self, status: int = 200, body: Any = None, error: Optional[Exception] = None
    ) -> None:
        self.status = status
        self._body = body
        self._error = error

    def json(self) -> Any:
        if self._error is not None:
            raise self._error
        return self._body


def _completed(rc: int, stdout: bytes = b"", stderr: bytes = b"") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(["sudo"], rc, stdout, stderr)


def _probe_output(present: bool) -> bytes:
    return b"e2e-host-probe:present\n" if present else b"e2e-host-probe:absent\n"


def _must_not_call(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError("unexpected call")


def _raise_timeout(*args: Any, **kwargs: Any) -> Any:
    raise TimeoutError(MARKER_CONN)


# ── PR1195-R1-F02: AWG connections consumer oracle, HTTP and error privacy ──


def test_card_c_awg_connections_consumer_accepts_healthy_empty_and_filled() -> None:
    empty_null = {"status": "ok", "clients": None, "connections": None}
    assert support.awg_connections_from_response(_Response(body=empty_null)) == []
    empty_list = {"status": "ok", "clients": [], "connections": []}
    assert support.awg_connections_from_response(_Response(body=empty_list)) == []
    clients = [{"clientId": "synthetic-owned-peer", "name": "synthetic-owned-peer"}]
    filled = {"status": "ok", "clients": clients, "connections": clients}
    assert support.awg_connections_from_response(_Response(body=filled)) == clients


def test_card_c_awg_connections_consumer_rejects_malformed_without_echo() -> None:
    malformed = {
        "status": "ok",
        "clients": [{"clientId": MARKER_KEY, "userData": {"psk": MARKER_PSK}}],
        "connections": MARKER_CONN,
    }
    with pytest.raises(AssertionError) as excinfo:
        support.awg_connections_from_response(_Response(body=malformed))
    message = str(excinfo.value)
    assert "AWG connections payload rejected" in message
    conflict = {
        "status": "ok",
        "clients": None,
        "connections": [{"clientId": MARKER_KEY, "userData": {"psk": MARKER_PSK}}],
    }
    with pytest.raises(AssertionError) as conflict_info:
        support.awg_connections_from_response(_Response(body=conflict))
    for text in (message, str(conflict_info.value)):
        for marker in (MARKER_KEY, MARKER_PSK, MARKER_CONN):
            assert marker not in text


def test_card_c_awg_connections_consumer_hides_json_exception_marker() -> None:
    response = _Response(error=ValueError(MARKER_CONN))
    with pytest.raises(AssertionError) as excinfo:
        support.awg_connections_from_response(response)
    message = str(excinfo.value)
    assert "response body is not JSON" in message
    assert MARKER_CONN not in message


def test_card_c_awg_connections_consumer_rejects_http_error_without_echo() -> None:
    response = _Response(
        status=500, body={"clients": [{"clientId": MARKER_KEY, "userData": {"psk": MARKER_PSK}}]}
    )
    with pytest.raises(AssertionError) as excinfo:
        support.awg_connections_from_response(response)
    message = str(excinfo.value)
    assert "status=500" in message
    for marker in (MARKER_KEY, MARKER_PSK):
        assert marker not in message


def test_card_c_suite_uses_the_shared_awg_connection_consumer() -> None:
    source = (ROOT / "tests/e2e/test_server_status_process.py").read_text(encoding="utf-8")
    assert "awg_connections_from_response" in source
    assert "isinstance(clients, list)" not in source
    assert 'response.json().get("clients")' not in source
    assert "require_absent_protocol" in source
    assert "require_measured_check" in source
    assert "leave_container_running" in source
    assert "assert_host_quiet" in source


# ── PR1195-R1-F03: host probes, restoration and final measured check ───


def test_card_c_host_probe_requires_an_attributable_verdict(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: List[List[str]] = []

    def present_sudo(argv: List[str]) -> subprocess.CompletedProcess:
        calls.append(list(argv))
        return _completed(0, _probe_output(True))

    monkeypatch.setattr(support, "_sudo", present_sudo)
    assert support.host_path_state("/synthetic/path", "-e") is True
    assert calls and calls[0][:2] == ["sh", "-c"]
    monkeypatch.setattr(support, "_sudo", lambda argv: _completed(0, _probe_output(False)))
    assert support.host_path_state("/synthetic/path", "-x") is False
    indeterminate = (
        (1, b"", b"sudo: a password is required"),
        (1, b"", b""),
        (2, _probe_output(True), b""),
        (0, b"", b"warning"),
        (0, b"something else\n", b""),
    )
    for rc, out, err in indeterminate:
        monkeypatch.setattr(
            support, "_sudo", lambda argv, rc=rc, out=out, err=err: _completed(rc, out, err)
        )
        with pytest.raises(AssertionError, match="indeterminate"):
            support.host_path_state("/synthetic/path", "-e")


def test_card_c_host_absence_present_and_absent_controls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(support, "docker_names", lambda: set())
    monkeypatch.setattr(support, "host_path_state", lambda path, flag="-e": False)
    assert support.require_absent_on_host("telemt") == "no telemt container and no CLI binary"
    assert support.require_absent_on_host("naive") == "no amnezia-caddy container"
    monkeypatch.setattr(support, "host_path_state", lambda path, flag="-e": True)
    with pytest.raises(AssertionError, match="exists although"):
        support.require_absent_on_host("telemt")
    monkeypatch.setattr(support, "docker_names", lambda: {"telemt", "amnezia-caddy"})
    with pytest.raises(AssertionError, match="telemt container exists"):
        support.require_absent_on_host("telemt")
    with pytest.raises(AssertionError, match="amnezia-caddy exists"):
        support.require_absent_on_host("naive")


def test_card_c_host_absence_refuses_indeterminate_sudo(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(support, "docker_names", lambda: set())
    monkeypatch.setattr(
        support, "_sudo", lambda argv: _completed(1, b"", b"sudo: a password is required")
    )
    with pytest.raises(AssertionError, match="indeterminate"):
        support.require_absent_on_host("telemt")


def test_card_c_restore_accepts_only_measured_already_running(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    facts_calls: List[str] = []

    def fake_facts(name: str) -> Dict[str, Any]:
        facts_calls.append(name)
        return {"running": True, "started_at": "2027-01-02T00:00:00Z", "restart_count": 0}

    monkeypatch.setattr(support, "docker_names", lambda: {"amnezia-caddy"})
    monkeypatch.setattr(support, "container_facts", fake_facts)
    monkeypatch.setattr(support, "api_post", _must_not_call)
    monkeypatch.setattr(support, "_sudo", _must_not_call)
    support.leave_container_running(None, "synthetic-token", 1, "naive")
    assert facts_calls == ["amnezia-caddy"]


def test_card_c_restore_rejects_missing_and_unmeasured_container(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(support, "docker_names", lambda: set())
    monkeypatch.setattr(support, "container_facts", _must_not_call)
    monkeypatch.setattr(support, "api_post", _must_not_call)
    with pytest.raises(AssertionError, match="missing during teardown"):
        support.leave_container_running(None, "synthetic-token", 1, "naive")
    monkeypatch.setattr(support, "docker_names", lambda: {"amnezia-caddy"})

    def failed_inspect(name: str) -> Dict[str, Any]:
        raise AssertionError(f"docker inspect {name} exited 1")

    monkeypatch.setattr(support, "container_facts", failed_inspect)
    with pytest.raises(AssertionError, match="docker inspect amnezia-caddy exited 1"):
        support.leave_container_running(None, "synthetic-token", 1, "naive")


def test_card_c_restore_starts_through_the_panel_and_reads_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    facts_values: Iterator[Dict[str, Any]] = iter(
        [
            {"running": False, "started_at": "a", "restart_count": 0},
            {"running": True, "started_at": "b", "restart_count": 0},
        ]
    )
    calls: List[Any] = []

    def fake_facts(name: str) -> Dict[str, Any]:
        return next(facts_values)

    def fake_api(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        calls.append(args)
        return {"status": 200}

    monkeypatch.setattr(support, "docker_names", lambda: {"amnezia-caddy"})
    monkeypatch.setattr(support, "container_facts", fake_facts)
    monkeypatch.setattr(support, "api_post", fake_api)
    monkeypatch.setattr(support, "_sudo", _must_not_call)
    support.leave_container_running(None, "synthetic-token", 1, "naive")
    assert len(calls) == 1
    assert calls[0][2] == {"protocol": "naive", "action": "start"}


@pytest.mark.parametrize("panel_status", (500, 503))
def test_card_c_restore_falls_back_and_reports_docker_start_failure(
    monkeypatch: pytest.MonkeyPatch, panel_status: int
) -> None:
    facts_values: Iterator[Dict[str, Any]] = iter(
        [
            {"running": False, "started_at": "a", "restart_count": 0},
            {"running": False, "started_at": "a", "restart_count": 0},
            {"running": True, "started_at": "b", "restart_count": 0},
        ]
    )
    sudo_calls: List[List[str]] = []

    def fake_sudo(argv: List[str]) -> subprocess.CompletedProcess:
        sudo_calls.append(list(argv))
        return _completed(0)

    monkeypatch.setattr(support, "docker_names", lambda: {"amnezia-caddy"})
    monkeypatch.setattr(support, "container_facts", lambda name: next(facts_values))
    monkeypatch.setattr(support, "api_post", lambda *a, **k: {"status": panel_status})
    monkeypatch.setattr(support, "_sudo", fake_sudo)
    support.leave_container_running(None, "synthetic-token", 1, "naive")
    assert sudo_calls == [["docker", "start", "amnezia-caddy"]]

    monkeypatch.setattr(
        support,
        "container_facts",
        lambda name: {"running": False, "started_at": "a", "restart_count": 0},
    )
    monkeypatch.setattr(support, "_sudo", lambda argv: _completed(1))
    with pytest.raises(AssertionError, match=f"panel_status={panel_status} docker_start_exit=1"):
        support.leave_container_running(None, "synthetic-token", 1, "naive")


def test_card_c_restore_falls_back_after_panel_transport_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    facts_values: Iterator[Dict[str, Any]] = iter(
        [
            {"running": False, "started_at": "a", "restart_count": 0},
            {"running": False, "started_at": "a", "restart_count": 0},
            {"running": True, "started_at": "b", "restart_count": 0},
        ]
    )
    sudo_calls: List[List[str]] = []

    def failing_api(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        raise TimeoutError(MARKER_CONN)

    def fake_sudo(argv: List[str]) -> subprocess.CompletedProcess:
        sudo_calls.append(list(argv))
        return _completed(0)

    monkeypatch.setattr(support, "docker_names", lambda: {"amnezia-caddy"})
    monkeypatch.setattr(support, "container_facts", lambda name: next(facts_values))
    monkeypatch.setattr(support, "api_post", failing_api)
    monkeypatch.setattr(support, "_sudo", fake_sudo)
    support.leave_container_running(None, "synthetic-token", 1, "naive")
    assert sudo_calls == [["docker", "start", "amnezia-caddy"]]


def test_card_c_restore_accepts_lost_acknowledgment_after_panel_start(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    facts_values: Iterator[Dict[str, Any]] = iter(
        [
            {"running": False, "started_at": "a", "restart_count": 0},
            {"running": True, "started_at": "b", "restart_count": 0},
        ]
    )
    readback_calls: List[str] = []

    def failing_api(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        raise TimeoutError(MARKER_CONN)

    def fake_facts(name: str) -> Dict[str, Any]:
        readback_calls.append(name)
        return next(facts_values)

    monkeypatch.setattr(support, "docker_names", lambda: {"amnezia-caddy"})
    monkeypatch.setattr(support, "container_facts", fake_facts)
    monkeypatch.setattr(support, "api_post", failing_api)
    monkeypatch.setattr(support, "_sudo", _must_not_call)
    support.leave_container_running(None, "synthetic-token", 1, "naive")
    assert readback_calls == ["amnezia-caddy", "amnezia-caddy"]


def test_card_c_restore_reports_closed_diagnostics_after_transport_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def failing_api(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        raise TimeoutError(MARKER_CONN)

    stopped = {"running": False, "started_at": "a", "restart_count": 0}
    monkeypatch.setattr(support, "docker_names", lambda: {"amnezia-caddy"})
    monkeypatch.setattr(support, "container_facts", lambda name: dict(stopped))
    monkeypatch.setattr(support, "api_post", failing_api)
    monkeypatch.setattr(support, "_sudo", lambda argv: _completed(1))
    with pytest.raises(AssertionError) as excinfo:
        support.leave_container_running(None, "synthetic-token", 1, "naive")
    message = str(excinfo.value)
    assert "panel_status=transport-error" in message
    assert "docker_start_exit=1" in message
    assert MARKER_CONN not in message

    monkeypatch.setattr(support, "_sudo", lambda argv: _completed(0))
    with pytest.raises(AssertionError) as still_stopped:
        support.leave_container_running(None, "synthetic-token", 1, "naive")
    text = str(still_stopped.value)
    assert "is still stopped after teardown" in text
    assert "panel_status=transport-error" in text
    assert MARKER_CONN not in text


def test_card_c_final_check_requires_a_measured_host(monkeypatch: pytest.MonkeyPatch) -> None:
    running = {
        "container_exists": True,
        "container_running": True,
        "container_state": "running",
    }
    healthy = {"connection": "ok", "docker_installed": True, "protocols": {}}
    healthy["protocols"] = {proto: dict(running) for proto in ("awg", "telemt", "vless", "naive")}
    monkeypatch.setattr(support, "api_check", lambda *a: healthy)
    monkeypatch.setattr(
        support,
        "container_facts",
        lambda name: {"running": True, "started_at": "a", "restart_count": 0},
    )
    support.assert_host_quiet(None, "http://fixture", "synthetic-token", 1, True, "naive")

    ssh_failure = {"connection": "failed", "docker_installed": False, "protocols": {}}
    monkeypatch.setattr(support, "api_check", lambda *a: ssh_failure)
    with pytest.raises(AssertionError, match="not a measured host"):
        support.assert_host_quiet(None, "http://fixture", "synthetic-token", 1, False, None)

    no_docker = {"connection": "ok", "docker_installed": False, "protocols": healthy["protocols"]}
    monkeypatch.setattr(support, "api_check", lambda *a: no_docker)
    with pytest.raises(AssertionError, match="connection_ok=true docker_installed=false"):
        support.assert_host_quiet(None, "http://fixture", "synthetic-token", 1, False, None)


def test_card_c_final_check_rejects_unknown_and_unrestored_protocols(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    running = {"container_exists": True, "container_running": True, "container_state": "running"}
    healthy_protocols = {proto: dict(running) for proto in ("awg", "telemt", "vless", "naive")}
    unknown_protocols = dict(healthy_protocols, telemt={"status_unknown": True})
    monkeypatch.setattr(
        support,
        "api_check",
        lambda *a: {"connection": "ok", "docker_installed": True, "protocols": unknown_protocols},
    )
    with pytest.raises(AssertionError, match="still reports unknown after teardown: telemt"):
        support.assert_host_quiet(None, "http://fixture", "synthetic-token", 1, False, None)

    absent_protocols = dict(
        healthy_protocols,
        telemt={"container_exists": False, "container_running": False, "container_state": "absent"},
    )
    monkeypatch.setattr(
        support,
        "api_check",
        lambda *a: {"connection": "ok", "docker_installed": True, "protocols": absent_protocols},
    )
    with pytest.raises(AssertionError, match="telemt is absent after teardown"):
        support.assert_host_quiet(None, "http://fixture", "synthetic-token", 1, True, None)


def test_card_c_final_check_requires_owned_container_readback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    running = {"container_exists": True, "container_running": True, "container_state": "running"}
    body = {
        "connection": "ok",
        "docker_installed": True,
        "protocols": {proto: dict(running) for proto in ("awg", "telemt", "vless", "naive")},
    }
    monkeypatch.setattr(support, "api_check", lambda *a: body)
    monkeypatch.setattr(
        support,
        "container_facts",
        lambda name: {"running": False, "started_at": "a", "restart_count": 0},
    )
    with pytest.raises(AssertionError, match="amnezia-caddy is not running after teardown"):
        support.assert_host_quiet(None, "http://fixture", "synthetic-token", 1, False, "naive")

    def vanished(name: str) -> Dict[str, Any]:
        raise AssertionError(f"docker inspect {name} exited 1")

    monkeypatch.setattr(support, "container_facts", vanished)
    with pytest.raises(AssertionError, match="docker inspect amnezia-caddy exited 1"):
        support.assert_host_quiet(None, "http://fixture", "synthetic-token", 1, False, "naive")


# ── PR1195-R2-F04: disposable AWG owner and peer identity ─────────────


def _raise_unless(condition: object, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _load_suite_teardown() -> Callable[..., List[str]]:
    """Compile the exact suite _teardown function without importing Playwright."""
    path = ROOT / "tests/e2e/test_server_status_process.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    function = next(
        node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "_teardown"
    )
    module = ast.parse("from __future__ import annotations\n\n" + ast.unparse(function))
    namespace: Dict[str, Any] = {
        "support": support,
        "protocol_fixtures": protocol_fixtures,
        "_expect_true": _raise_unless,
    }
    exec(compile(module, str(path), "exec"), namespace)
    return namespace["_teardown"]


def test_card_c_create_disposable_user_returns_server_assigned_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(support, "api_get", _must_not_call)
    monkeypatch.setattr(
        support,
        "api_post",
        lambda *a, **k: {"status": 200, "body": {"status": "ok", "user_id": "synthetic-owner-id"}},
    )
    attempt = support.DisposableUserAttempt("synthetic-disposable")
    assert attempt.user_id is None
    assert support.create_disposable_user(None, "synthetic-csrf", attempt) == "synthetic-owner-id"
    assert attempt.user_id == "synthetic-owner-id"

    refused = support.DisposableUserAttempt("synthetic-disposable")
    monkeypatch.setattr(support, "api_post", lambda *a, **k: {"status": 500})
    with pytest.raises(AssertionError, match="status=500; attempt=synthetic-disposable"):
        support.create_disposable_user(None, "synthetic-csrf", refused)
    assert refused.user_id is None

    unacknowledged = support.DisposableUserAttempt("synthetic-disposable")
    monkeypatch.setattr(
        support, "api_post", lambda *a, **k: {"status": 200, "body": {"status": "ok"}}
    )
    with pytest.raises(AssertionError, match="returned no user_id") as no_id_info:
        support.create_disposable_user(None, "synthetic-csrf", unacknowledged)
    assert "outcome=reconcile" in str(no_id_info.value)
    assert unacknowledged.user_id is None

    dropped = support.DisposableUserAttempt("synthetic-disposable")
    monkeypatch.setattr(support, "api_post", _raise_timeout)
    with pytest.raises(AssertionError, match="got no acknowledgement") as dropped_info:
        support.create_disposable_user(None, "synthetic-csrf", dropped)
    assert "outcome=reconcile" in str(dropped_info.value)
    assert MARKER_CONN not in str(dropped_info.value)
    assert dropped.user_id is None


def test_card_c_confirm_disposable_user_listed_checks_owned_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        support,
        "api_get",
        lambda *a, **k: {"users": [{"id": "synthetic-id", "username": "synthetic-disposable"}]},
    )
    support.confirm_disposable_user_listed(None, "synthetic-disposable", "synthetic-id")
    monkeypatch.setattr(
        support,
        "api_get",
        lambda *a, **k: {"users": [{"id": "different-id", "username": "synthetic-disposable"}]},
    )
    with pytest.raises(AssertionError, match="different id"):
        support.confirm_disposable_user_listed(None, "synthetic-disposable", "synthetic-id")
    monkeypatch.setattr(support, "api_get", lambda *a, **k: {"status": "error"})
    with pytest.raises(AssertionError, match="not listed exactly once"):
        support.confirm_disposable_user_listed(None, "synthetic-disposable", "synthetic-id")
    monkeypatch.setattr(support, "api_get", _raise_timeout)
    with pytest.raises(AssertionError, match="listing query failed") as failed_info:
        support.confirm_disposable_user_listed(None, "synthetic-disposable", "synthetic-id")
    assert MARKER_CONN not in str(failed_info.value)


def test_card_c_followup_listing_failure_keeps_cleanup_ownership(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    user_id = "synthetic-server-assigned-id"
    username = "synthetic-disposable-account"
    users: Dict[str, Dict[str, Any]] = {}
    posts: List[str] = []
    listing_calls: List[str] = []

    def fake_post(
        page: Any, url: str, data: Dict[str, Any], *args: Any, **kwargs: Any
    ) -> Dict[str, Any]:
        posts.append(url)
        if url == "/api/users/add":
            users[user_id] = {"id": user_id, "username": username, "enabled": True}
            return {"status": 200, "body": {"status": "ok", "user_id": user_id}}
        if url == f"/api/users/{user_id}/delete":
            users.pop(user_id, None)
            return {"status": 200, "body": {"status": "ok"}}
        raise AssertionError("unexpected disposable AWG POST")

    def failing_listing(page: Any, url: str, *args: Any, **kwargs: Any) -> Dict[str, Any]:
        listing_calls.append(url)
        return {"status": "error", "code": "internal_error"}

    monkeypatch.setattr(support, "api_post", fake_post)
    monkeypatch.setattr(support, "api_get", failing_listing)
    attempt = support.DisposableUserAttempt(username)
    owned_user_id = support.create_disposable_user(None, "synthetic-csrf", attempt)
    assert owned_user_id == user_id
    assert attempt.user_id == user_id
    assert listing_calls == []
    with pytest.raises(AssertionError, match="not listed exactly once"):
        support.confirm_disposable_user_listed(None, username, owned_user_id)
    teardown = _load_suite_teardown()
    errors = teardown(
        None,
        "http://fixture",
        "synthetic-csrf",
        1,
        None,
        False,
        False,
        attempt,
        None,
    )
    assert errors == []
    assert posts == ["/api/users/add", f"/api/users/{user_id}/delete"]
    assert users == {}
    assert listing_calls == ["/api/users/?size=100"]


def test_card_c_add_disposable_awg_connection_returns_peer_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        support,
        "api_post",
        lambda *a, **k: {
            "status": 200,
            "body": {"status": "ok", "connection": {"client_id": "synthetic-client-public-key"}},
        },
    )
    assert (
        support.add_disposable_awg_connection(
            None, 1, "synthetic-csrf", "synthetic-owner-id", "synthetic-name"
        )
        == "synthetic-client-public-key"
    )
    monkeypatch.setattr(
        support,
        "api_post",
        lambda *a, **k: {"status": 200, "body": {"status": "ok", "connection": {}}},
    )
    with pytest.raises(AssertionError, match="returned no client_id"):
        support.add_disposable_awg_connection(
            None, 1, "synthetic-csrf", "synthetic-owner-id", "synthetic-name"
        )
    monkeypatch.setattr(support, "api_post", lambda *a, **k: {"status": 500})
    with pytest.raises(AssertionError, match="status=500"):
        support.add_disposable_awg_connection(
            None, 1, "synthetic-csrf", "synthetic-owner-id", "synthetic-name"
        )


def test_card_c_delete_oracle_uses_owned_identity_without_display_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    owned_id = "synthetic-owned-client-id"
    display_name = "synthetic-owned-display-name"
    monkeypatch.setattr(support, "api_post", lambda *a, **k: {"status": 200})

    unrelated_clients = [
        {
            "clientId": "unrelated-external-peer",
            "userData": {"externalClient": True, "clientName": "External (192.0.2.9/32)"},
        },
        {"name": display_name, "clientId": "different-identity"},
    ]
    for clients in (
        None,
        unrelated_clients,
    ):
        monkeypatch.setattr(
            support,
            "api_get",
            lambda *a, c=clients, **k: {"status": "ok", "clients": c, "connections": c},
        )
        support.delete_disposable_awg_user(None, 1, "synthetic-csrf", "fixture-user-id", owned_id)

    external = [
        {
            "clientId": owned_id,
            "userData": {"externalClient": True, "clientName": "External (192.0.2.42/32)"},
        }
    ]
    monkeypatch.setattr(
        support,
        "api_get",
        lambda *a, **k: {"status": "ok", "clients": external, "connections": external},
    )
    with pytest.raises(AssertionError, match="owned disposable AWG peer is still listed"):
        support.delete_disposable_awg_user(None, 1, "synthetic-csrf", "fixture-user-id", owned_id)

    nested = [{"userData": {"clientId": owned_id}}]
    monkeypatch.setattr(
        support,
        "api_get",
        lambda *a, **k: {"status": "ok", "clients": nested, "connections": nested},
    )
    with pytest.raises(AssertionError, match="owned disposable AWG peer is still listed"):
        support.delete_disposable_awg_user(None, 1, "synthetic-csrf", "fixture-user-id", owned_id)

    monkeypatch.setattr(support, "api_post", lambda *a, **k: {"status": 503})
    with pytest.raises(AssertionError, match="status=503"):
        support.delete_disposable_awg_user(None, 1, "synthetic-csrf", "fixture-user-id", owned_id)


def test_card_c_suite_teardown_verifies_owned_peer_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    owned_id = "synthetic-owned-client-id"
    clients = [
        {
            "clientId": owned_id,
            "userData": {"externalClient": True, "clientName": "External (192.0.2.42/32)"},
        }
    ]
    monkeypatch.setattr(support, "api_post", lambda *a, **k: {"status": 200})
    monkeypatch.setattr(
        support,
        "api_get",
        lambda *a, **k: {"status": "ok", "clients": clients, "connections": clients},
    )
    teardown = _load_suite_teardown()
    attempt = support.DisposableUserAttempt("synthetic-disposable", user_id="synthetic-owner-id")
    errors = teardown(
        None,
        "http://fixture",
        "synthetic-csrf",
        1,
        None,
        False,
        False,
        attempt,
        owned_id,
    )
    assert len(errors) == 1
    assert "delete disposable AWG user" in errors[0]
    assert "owned disposable AWG peer is still listed" in errors[0]


# ── PR1195-R1-F01: synthetic pytest terminal and JUnit report boundary ──

_SCRATCH_SOURCE = '''"""Synthetic Card C report-boundary controls."""

import os
from pathlib import Path

import pytest

from tests.e2e import server_status_support as support

pytestmark = pytest.mark.card_c_report_private

PSK_MARKER = "__PSK__"
KEY_MARKER = "__KEY__"
CONN_MARKER = "__CONN__"


@pytest.fixture(autouse=True)
def _record_fixture_entry():
    Path(os.environ["__SENTINEL_ENV__"]).write_text("entered", encoding="utf-8")


class _Response:
    status = 200

    def json(self):
        return {
            "status": "ok",
            "clients": [{"clientId": KEY_MARKER, "userData": {"psk": PSK_MARKER}}],
            "connections": CONN_MARKER,
        }


def test_all_unusable_absence():
    protocols = {
        "awg": {"container_exists": True, "container_running": True, "psk": PSK_MARKER},
        "telemt": {"container_exists": True, "container_running": True},
        "vless": {"container_exists": True, "container_running": True},
        "naive": {"container_exists": True, "container_running": True},
    }
    support.require_absent_protocol(protocols)


def test_malformed_sibling_wrapper():
    support.awg_connections_from_response(_Response())
'''


def _run_synthetic_reports(
    tmp_path: Path, *args: str
) -> tuple[subprocess.CompletedProcess[str], Path, Path]:
    source = (
        _SCRATCH_SOURCE.replace("__PSK__", MARKER_PSK)
        .replace("__KEY__", MARKER_KEY)
        .replace("__CONN__", MARKER_CONN)
        .replace("__SENTINEL_ENV__", SESSION_SENTINEL_ENV)
    )
    (tmp_path / "conftest.py").write_bytes((ROOT / "conftest.py").read_bytes())
    (tmp_path / "test_synthetic_reports.py").write_text(source, encoding="utf-8")
    report = tmp_path / "junit.xml"
    sentinel = tmp_path / "fixture-entered"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    env["E2E_TESTING"] = "1"
    env[SESSION_SENTINEL_ENV] = str(sentinel)
    for key in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS"):
        env.pop(key, None)
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-c",
            str(ROOT / "pyproject.toml"),
            f"--rootdir={tmp_path}",
            "-p",
            "no:cacheprovider",
            "--tb=short",
            f"--junitxml={report}",
            *args,
            str(tmp_path / "test_synthetic_reports.py"),
        ],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return result, report, sentinel


def test_card_c_failure_reports_keep_markers_out_of_terminal_and_junit(
    tmp_path: Path,
) -> None:
    result, report, sentinel = _run_synthetic_reports(tmp_path)
    combined = result.stdout + result.stderr
    assert result.returncode == 1, combined
    assert sentinel.exists()
    assert "2 failed" in combined
    assert "no protocol is genuinely absent on the lifecycle host" in combined
    assert "awg=running" in combined and "telemt=running" in combined
    assert "AWG connections payload rejected" in combined
    for marker in (MARKER_PSK, MARKER_KEY, MARKER_CONN):
        assert marker not in combined, f"marker reached pytest terminal output: {marker}"
    xml_text = report.read_text(encoding="utf-8")
    tree = ET.parse(report)
    cases = tree.findall(".//testcase")
    assert [case.get("name") for case in cases] == [
        "test_all_unusable_absence",
        "test_malformed_sibling_wrapper",
    ]
    for case in cases:
        failure = case.find("failure")
        assert failure is not None
        failure_text = ET.tostring(failure, encoding="unicode")
        assert (
            "no protocol is genuinely absent" in failure_text
            or "AWG connections payload rejected" in failure_text
        )
        for marker in (MARKER_PSK, MARKER_KEY, MARKER_CONN):
            assert marker not in failure_text
    for marker in (MARKER_PSK, MARKER_KEY, MARKER_CONN):
        assert marker not in xml_text, f"marker reached JUnit output: {marker}"


@pytest.mark.parametrize(
    "mode",
    (
        pytest.param("--showlocals", id="showlocals"),
        pytest.param("-s", id="no-capture"),
        pytest.param("--log-cli-level=INFO", id="log-cli"),
    ),
)
def test_card_c_failure_reports_refuse_unsafe_reporting_before_fixture_reads(
    tmp_path: Path, mode: str
) -> None:
    result, report, sentinel = _run_synthetic_reports(tmp_path, mode)
    combined = result.stdout + result.stderr
    assert result.returncode == 4, combined
    assert "Card C report privacy policy: unsupported test configuration" in combined
    assert not sentinel.exists()
    for marker in (MARKER_PSK, MARKER_KEY, MARKER_CONN):
        assert marker not in combined
    if report.exists():
        xml_text = report.read_text(encoding="utf-8")
        for marker in (MARKER_PSK, MARKER_KEY, MARKER_CONN):
            assert marker not in xml_text
        assert not ET.parse(report).findall(".//testcase")


def test_card_c_report_privacy_policy_is_wired_to_the_suite() -> None:
    plugin = importlib.import_module("tests.e2e.server_status_report_privacy")
    suite_path = (ROOT / "tests/e2e/test_server_status_process.py").resolve()
    assert plugin.SUITE_PATH == suite_path
    suite_source = suite_path.read_text(encoding="utf-8")
    assert "pytestmark = pytest.mark.card_c_report_private" in suite_source
    create_at = suite_source.index("owned_user_id = support.create_disposable_user")
    confirm_at = suite_source.index("support.confirm_disposable_user_listed")
    add_at = suite_source.index("owned_client_id = support.add_disposable_awg_connection")
    assert create_at < confirm_at < add_at
    root_conftest = (ROOT / "conftest.py").read_text(encoding="utf-8")
    assert "tests.e2e.server_status_report_privacy" in root_conftest


# ── Check toast debounce boundary ─────────────────────────────────────


class _DebouncePage:
    """Minimal page double for the toast-debounce wait helper."""

    def __init__(self, state: Any) -> None:
        self.state = state
        self.waits: List[Dict[str, Any]] = []

    def evaluate(self, expression: str) -> Any:
        return self.state

    def wait_for_function(self, expression: str, arg: Any = None, timeout: Any = None) -> None:
        self.waits.append({"expression": expression, "arg": arg, "timeout": timeout})


def test_card_c_toast_debounce_window_comes_from_the_shipped_ui_asset() -> None:
    window_ms = support.toast_debounce_window_ms()
    assert window_ms > 0
    synthetic = "(now - recentToasts.get(debounceKey) < 275)"
    assert support.toast_debounce_window_ms(synthetic) == 275
    with pytest.raises(AssertionError, match="no longer declares"):
        support.toast_debounce_window_ms("function toast() {}")
    with pytest.raises(AssertionError, match="non-positive"):
        support.toast_debounce_window_ms("(now - recentToasts.get(debounceKey) < 0)")


def test_card_c_toast_debounce_remaining_matches_the_suppression_boundary() -> None:
    assert support.toast_debounce_remaining_ms(None, 5_000, 600) == 0
    assert support.toast_debounce_remaining_ms(1_000, 1_000, 600) == 600
    assert support.toast_debounce_remaining_ms(1_000, 1_599, 600) == 1
    assert support.toast_debounce_remaining_ms(1_000, 1_600, 600) == 0
    assert support.toast_debounce_remaining_ms(1_000, 2_000, 600) == 0


def test_card_c_await_toast_debounce_waits_for_the_recorded_boundary() -> None:
    window_ms = support.toast_debounce_window_ms()
    page = _DebouncePage({"at": 1_000, "now": 1_100})
    support.await_toast_debounce(page)
    assert len(page.waits) == 1
    assert page.waits[0]["arg"] == 1_000 + window_ms
    timeout = page.waits[0]["timeout"]
    assert isinstance(timeout, (int, float))
    assert timeout >= window_ms - 100

    settled = _DebouncePage({"at": 1_000, "now": 1_000 + window_ms})
    support.await_toast_debounce(settled)
    assert settled.waits == []

    fresh_document = _DebouncePage({"at": None, "now": 1_000})
    support.await_toast_debounce(fresh_document)
    assert fresh_document.waits == []


@pytest.mark.parametrize(
    "state, message",
    (
        pytest.param([], "no toast debounce state", id="missing-state"),
        pytest.param({"at": "recent", "now": 1_000}, "non-numeric", id="bad-boundary"),
        pytest.param({"at": 1_000, "now": None}, "no clock", id="bad-clock"),
    ),
)
def test_card_c_await_toast_debounce_refuses_unusable_page_state(state: Any, message: str) -> None:
    with pytest.raises(AssertionError, match=message):
        support.await_toast_debounce(_DebouncePage(state))


def test_card_c_check_click_path_waits_out_the_toast_debounce() -> None:
    source = (ROOT / "tests/e2e/test_server_status_process.py").read_text(encoding="utf-8")
    click = source[source.index("def _click_check(") : source.index("def _assert_check_toast(")]
    clear_at = click.index("_clear_toasts(page)")
    wait_at = click.index("support.await_toast_debounce(page)")
    click_at = click.index('page.click("#checkBtn")')
    assert clear_at < wait_at < click_at
    idle = source[source.index("def _wait_check_idle(") : source.index("def _clear_toasts(")]
    assert "support.mark_check_toast_boundary(page)" in idle
