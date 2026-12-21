"""Offline responder startup tests for the controlled SNI fixture (issue #1135).

These drive the real ``serve()`` startup path with real TCP/UDP sockets on
loopback addresses, so a TLS bind or listen failure is an actual kernel refusal
rather than a mocked return. The hosted-only host boundary (runner tools,
routes, PKI contexts and state directory) is rooted in a temporary directory.
"""

from __future__ import annotations

import errno
import json
import os
import socket
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

import pytest

from tests.e2e import sni_fixture as fixture

LOOPBACK_DNS, LOOPBACK_OK, LOOPBACK_BAD = "127.0.0.1", "127.0.0.2", "127.0.0.3"


def _free_port(kind: int, address: str) -> int:
    """Return one free ephemeral port bound on the given loopback address."""
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.bind((address, 0))
        return int(sock.getsockname()[1])


def _free_tls_port() -> int:
    """Return one port free on both TLS loopback addresses."""
    for _attempt in range(50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as first:
            first.bind((LOOPBACK_OK, 0))
            port = int(first.getsockname()[1])
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as second:
                    second.bind((LOOPBACK_BAD, port))
            except OSError:
                continue
            return port
    raise AssertionError("could not find a loopback TCP port free on both TLS addresses")


def _occupy(address: str, port: int) -> socket.socket:
    """Bind and listen a conflicting TCP socket on one planned TLS address."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((address, port))
    sock.listen(1)
    return sock


def _assert_released(address: str, port: int, kind: int) -> None:
    """Prove a failed or stopped server left its socket unbound."""
    with socket.socket(socket.AF_INET, kind) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((address, port))


class StartupHost:
    """Host boundary for serve() rooted in a temporary state directory."""

    def __init__(self, tmp_path: Path) -> None:
        self.state_dir = tmp_path / "state"
        self.ownership_path = self.state_dir / "ownership.json"
        self.pid_path = self.state_dir / "serve.pid"
        self.ready_path = self.state_dir / "ready"
        self.query_calls: List[Tuple[str, str, Any]] = []

    def apply(
        self, monkeypatch: Any, *, listen_port: int, dns_port: int
    ) -> "StartupHost":
        monkeypatch.setattr(fixture, "STATE_DIR", self.state_dir)
        monkeypatch.setattr(fixture, "OWNERSHIP_PATH", self.ownership_path)
        monkeypatch.setattr(fixture, "PID_PATH", self.pid_path)
        monkeypatch.setattr(fixture, "READY_PATH", self.ready_path)
        monkeypatch.setattr(fixture, "PKI_DIR", self.state_dir / "pki")
        monkeypatch.setattr(fixture, "DNS_ADDRESS", LOOPBACK_DNS)
        monkeypatch.setattr(fixture, "OK_ADDRESS", LOOPBACK_OK)
        monkeypatch.setattr(fixture, "BADCERT_ADDRESS", LOOPBACK_BAD)
        monkeypatch.setattr(fixture, "DNS_PORT", dns_port)
        monkeypatch.setattr(fixture, "LISTEN_PORT", listen_port)
        monkeypatch.setattr(fixture, "require_runner", lambda: None)
        monkeypatch.setattr(fixture, "assert_local_routes", lambda: {"local": "stub"})
        monkeypatch.setattr(fixture, "_load_context", lambda cert, key: object())
        monkeypatch.setattr(fixture, "_host_query", self.host_query)
        monkeypatch.setattr(fixture.signal, "signal", lambda signum, handler: None)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        data = fixture._new_ownership()
        self.ownership_path.write_text(
            json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        return self

    def host_query(self, name: str, family: str, server: str = "") -> str:
        self.query_calls.append((name, family, server))
        return f"status: NOERROR\nANSWER: 1\n{fixture.OK_ADDRESS}\n"


def test_serve_publishes_ready_only_after_all_listeners_start_and_stops_cleanly(
    monkeypatch: Any, tmp_path: Path
) -> None:
    host = StartupHost(tmp_path)
    listen_port, dns_port = _free_tls_port(), _free_port(socket.SOCK_DGRAM, LOOPBACK_DNS)
    host.apply(monkeypatch, listen_port=listen_port, dns_port=dns_port)
    stop = threading.Event()
    observed: Dict[str, object] = {}

    def wait_for_ready() -> None:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not host.ready_path.exists():
            time.sleep(0.01)
        observed["ready"] = host.ready_path.exists()
        if host.ready_path.exists():
            observed["body"] = json.loads(host.ready_path.read_text(encoding="utf-8"))
        stop.set()

    watcher = threading.Thread(target=wait_for_ready, daemon=True)
    watcher.start()
    rc = fixture.serve(stop=stop)
    watcher.join(timeout=6)
    assert rc == 0
    assert observed["ready"] is True
    assert observed["body"] == {"local": "stub"}
    assert not host.ready_path.exists()
    assert host.pid_path.read_text(encoding="utf-8").strip() == str(os.getpid())
    assert host.query_calls, "the DNS responder readiness probe must have run"
    _assert_released(fixture.DNS_ADDRESS, dns_port, socket.SOCK_DGRAM)
    _assert_released(fixture.OK_ADDRESS, listen_port, socket.SOCK_STREAM)
    _assert_released(fixture.BADCERT_ADDRESS, listen_port, socket.SOCK_STREAM)


@pytest.mark.parametrize("blocked", ["OK_ADDRESS", "BADCERT_ADDRESS"])
def test_serve_tls_bind_failure_with_healthy_dns_publishes_no_ready(
    monkeypatch: Any, tmp_path: Path, capsys: Any, blocked: str
) -> None:
    host = StartupHost(tmp_path)
    listen_port, dns_port = _free_tls_port(), _free_port(socket.SOCK_DGRAM, LOOPBACK_DNS)
    host.apply(monkeypatch, listen_port=listen_port, dns_port=dns_port)
    blocker = _occupy(getattr(fixture, blocked), listen_port)
    try:
        rc = fixture.serve(stop=threading.Event())
    finally:
        blocker.close()
    assert rc == 1
    assert not host.ready_path.exists()
    assert not host.pid_path.exists()
    assert "failed to start" in capsys.readouterr().err
    _assert_released(fixture.DNS_ADDRESS, dns_port, socket.SOCK_DGRAM)
    _assert_released(fixture.OK_ADDRESS, listen_port, socket.SOCK_STREAM)
    _assert_released(fixture.BADCERT_ADDRESS, listen_port, socket.SOCK_STREAM)


def test_serve_tls_listen_failure_with_healthy_dns_publishes_no_ready(
    monkeypatch: Any, tmp_path: Path, capsys: Any
) -> None:
    host = StartupHost(tmp_path)
    listen_port, dns_port = _free_tls_port(), _free_port(socket.SOCK_DGRAM, LOOPBACK_DNS)
    host.apply(monkeypatch, listen_port=listen_port, dns_port=dns_port)

    def fail_listen(_sock: socket.socket, _backlog: int = 16) -> None:
        raise OSError(errno.EADDRINUSE, "Address already in use")

    monkeypatch.setattr(socket.socket, "listen", fail_listen)
    rc = fixture.serve(stop=threading.Event())
    assert rc == 1
    assert not host.ready_path.exists()
    assert not host.pid_path.exists()
    assert "failed to start" in capsys.readouterr().err
    _assert_released(fixture.DNS_ADDRESS, dns_port, socket.SOCK_DGRAM)
    _assert_released(fixture.OK_ADDRESS, listen_port, socket.SOCK_STREAM)
    _assert_released(fixture.BADCERT_ADDRESS, listen_port, socket.SOCK_STREAM)
