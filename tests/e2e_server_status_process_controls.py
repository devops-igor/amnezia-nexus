"""Offline controls for the server-status process suite (#1072).

Drives the exact browser-free helpers the lifecycle suite calls: closed
report fields and AWG payload validation, the host absence probe, the owned
container restore read-back and the final measured-host check. The
report-boundary control runs a real pytest subprocess so the terminal and
JUnit sinks are asserted, not simulated.
"""

from __future__ import annotations

import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

import pytest

from tests.e2e import server_status_support as support

ROOT = Path(__file__).resolve().parents[1]

MARKER_PSK = "SYNTHETIC_CARD_C_PSK_MARKER_R3_7F1A"
MARKER_KEY = "SYNTHETIC_CARD_C_KEY_MARKER_R3_9B2C"
MARKER_CONN = "SYNTHETIC_CARD_C_CONN_MARKER_R3_4D8E"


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


def test_card_c_restore_falls_back_and_reports_docker_start_failure(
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

    def fake_sudo(argv: List[str]) -> subprocess.CompletedProcess:
        sudo_calls.append(list(argv))
        return _completed(0)

    monkeypatch.setattr(support, "docker_names", lambda: {"amnezia-caddy"})
    monkeypatch.setattr(support, "container_facts", lambda name: next(facts_values))
    monkeypatch.setattr(support, "api_post", lambda *a, **k: {"status": 500})
    monkeypatch.setattr(support, "_sudo", fake_sudo)
    support.leave_container_running(None, "synthetic-token", 1, "naive")
    assert sudo_calls == [["docker", "start", "amnezia-caddy"]]

    monkeypatch.setattr(
        support,
        "container_facts",
        lambda name: {"running": False, "started_at": "a", "restart_count": 0},
    )
    monkeypatch.setattr(support, "_sudo", lambda argv: _completed(1))
    with pytest.raises(AssertionError, match="docker_start_exit=1"):
        support.leave_container_running(None, "synthetic-token", 1, "naive")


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


# ── PR1195-R1-F01: synthetic pytest terminal and JUnit report boundary ──

_SCRATCH_SOURCE = '''"""Synthetic Card C report-boundary controls."""

from tests.e2e import server_status_support as support

PSK_MARKER = "__PSK__"
KEY_MARKER = "__KEY__"
CONN_MARKER = "__CONN__"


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


def test_card_c_failure_reports_keep_markers_out_of_terminal_and_junit(
    tmp_path: Path,
) -> None:
    source = (
        _SCRATCH_SOURCE.replace("__PSK__", MARKER_PSK)
        .replace("__KEY__", MARKER_KEY)
        .replace("__CONN__", MARKER_CONN)
    )
    (tmp_path / "conftest.py").write_bytes((ROOT / "conftest.py").read_bytes())
    (tmp_path / "test_synthetic_reports.py").write_text(source, encoding="utf-8")
    report = tmp_path / "junit.xml"
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"
    env["E2E_TESTING"] = "1"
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
            str(tmp_path / "test_synthetic_reports.py"),
        ],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    combined = result.stdout + result.stderr
    assert result.returncode == 1, combined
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
