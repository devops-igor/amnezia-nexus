"""Offline tests for delayed AWG rename settlement, fixture ownership and probe evidence.

A Docker client timeout does not settle the container-side exec that was
dispatched. These tests model that outstanding rename against the real fixture
helpers: ownership must stay recorded until the rename is proven settled and
the executable is back on its PATH name. They also pin the container probe
contract: only an explicit PRESENT/ABSENT sentinel with exit 0 answers, and a
failed Docker observation raises instead of reporting a path as absent.
"""

from __future__ import annotations

import subprocess
from typing import Iterator, List, Optional

import pytest

from tests.e2e import protocol_fixtures
from tests.test_e2e_protocol_fixtures import FakeHost

CONTAINER = "amnezia-awg2"
BINARY = "awg-quick"
VISIBLE = "/usr/bin/awg-quick"
HIDDEN = VISIBLE + protocol_fixtures.HIDDEN_SUFFIX
KEY = (CONTAINER, BINARY)
TIMEOUT_MESSAGE = "docker exec timed out before the rename acknowledgement"
PROBE_PREFIX = f"{protocol_fixtures._PROBE_TAG}:"
SENTINEL_PRESENT = (PROBE_PREFIX + "present\n").encode()
SENTINEL_ABSENT = (PROBE_PREFIX + "absent\n").encode()


class DelayedHost(FakeHost):
    """Fake host whose hide rename may land after the client already timed out."""

    def __init__(self, timing: str) -> None:
        super().__init__()
        self.timing = timing
        self.pending: Optional[tuple] = None
        self.hide_dispatches = 0
        self.probes = 0
        self.settle_after: Optional[int] = None

    def _docker_exec(self, argv: List[str]) -> subprocess.CompletedProcess:
        script = argv[5]
        if script == 'mv "$1" "$2"' and argv[8].endswith(protocol_fixtures.HIDDEN_SUFFIX):
            self.hide_dispatches += 1
            if self.timing == "completed":
                super()._docker_exec(argv)
            elif self.timing == "delayed":
                self.pending = (argv[2], argv[7], argv[8])
            raise protocol_fixtures.HostCommandError(TIMEOUT_MESSAGE)
        if script.startswith("test "):
            if self.settle_after is not None and self.probes >= self.settle_after:
                self.settle()
            self.probes += 1
        return super()._docker_exec(argv)

    def settle(self) -> None:
        """Apply the still-outstanding rename after earlier probes returned."""
        if self.pending is None:
            return
        container, src, dst = self.pending
        binaries = self.containers[container]
        for binary, current in list(binaries.items()):
            if current == src:
                binaries[binary] = dst
        self.pending = None


@pytest.fixture
def awg_host(monkeypatch: pytest.MonkeyPatch):
    def build(timing: str) -> DelayedHost:
        fake = DelayedHost(timing)
        fake.docker_names = [CONTAINER, "amnezia-xray"]
        fake.containers[CONTAINER] = {BINARY: VISIBLE, "awg": "/usr/bin/awg"}
        monkeypatch.setattr(protocol_fixtures, "_sudo", fake.run)
        protocol_fixtures._HIDDEN_AWG_BINARIES.clear()
        return fake

    yield build
    protocol_fixtures._HIDDEN_AWG_BINARIES.clear()


@pytest.fixture
def fake_awg_host(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeHost]:
    """A host whose docker commands complete without DelayedHost's ack loss."""
    fake = FakeHost()
    fake.docker_names = [CONTAINER, "amnezia-xray"]
    fake.containers[CONTAINER] = {BINARY: VISIBLE, "awg": "/usr/bin/awg"}
    monkeypatch.setattr(protocol_fixtures, "_sudo", fake.run)
    protocol_fixtures._HIDDEN_AWG_BINARIES.clear()
    yield fake
    protocol_fixtures._HIDDEN_AWG_BINARIES.clear()


def _assert_restored(host: DelayedHost) -> None:
    assert host.containers[CONTAINER][BINARY] == VISIBLE
    assert protocol_fixtures._container_test(CONTAINER, "-x", VISIBLE)
    assert not protocol_fixtures._container_test(CONTAINER, "-f", HIDDEN)
    assert protocol_fixtures._container_binary_path(CONTAINER, BINARY) == VISIBLE
    assert protocol_fixtures._HIDDEN_AWG_BINARIES == {}


def test_delayed_rename_after_timeout_keeps_ownership_for_bulk_restore(
    awg_host,
) -> None:
    host = awg_host("delayed")
    with pytest.raises(protocol_fixtures.FixtureError) as excinfo:
        with protocol_fixtures.awg_binary_hidden(CONTAINER, BINARY):
            pytest.fail("body must not run after an unacknowledged hide")
    assert KEY in protocol_fixtures._HIDDEN_AWG_BINARIES
    assert "ownership retained" in str(excinfo.value)
    assert host.pending is not None
    assert host.containers[CONTAINER][BINARY] == VISIBLE
    with pytest.raises(protocol_fixtures.FixtureError, match="ownership retained"):
        protocol_fixtures.restore_awg_binaries(CONTAINER)
    assert KEY in protocol_fixtures._HIDDEN_AWG_BINARIES
    host.settle()
    assert host.containers[CONTAINER][BINARY] == HIDDEN
    protocol_fixtures.restore_awg_binaries(CONTAINER)
    assert host.hide_dispatches == 1
    _assert_restored(host)


def test_never_executed_rename_keeps_ownership_and_reports_pending(
    awg_host,
) -> None:
    host = awg_host("never")
    with pytest.raises(protocol_fixtures.FixtureError) as excinfo:
        with protocol_fixtures.awg_binary_hidden(CONTAINER, BINARY):
            pytest.fail("body must not run after an unacknowledged hide")
    assert KEY in protocol_fixtures._HIDDEN_AWG_BINARIES
    assert "ownership retained" in str(excinfo.value)
    assert host.pending is None
    assert host.containers[CONTAINER][BINARY] == VISIBLE
    for _ in range(2):
        with pytest.raises(protocol_fixtures.FixtureError, match="ownership retained"):
            protocol_fixtures.restore_awg_binaries(CONTAINER)
        assert KEY in protocol_fixtures._HIDDEN_AWG_BINARIES
    with pytest.raises(protocol_fixtures.FixtureError, match="already hidden"):
        protocol_fixtures.hide_awg_binary(CONTAINER, BINARY)
    assert KEY in protocol_fixtures._HIDDEN_AWG_BINARIES
    assert host.containers[CONTAINER][BINARY] == VISIBLE
    assert protocol_fixtures._container_test(CONTAINER, "-x", VISIBLE)
    assert not protocol_fixtures._container_test(CONTAINER, "-f", HIDDEN)
    assert protocol_fixtures._container_binary_path(CONTAINER, BINARY) == VISIBLE


def test_completed_before_timeout_control_restores_and_clears(awg_host) -> None:
    host = awg_host("completed")
    with pytest.raises(protocol_fixtures.HostCommandError, match="timed out"):
        with protocol_fixtures.awg_binary_hidden(CONTAINER, BINARY):
            pytest.fail("body must not run after an unacknowledged hide")
    assert host.pending is None
    assert host.containers[CONTAINER][BINARY] == VISIBLE
    assert protocol_fixtures._HIDDEN_AWG_BINARIES == {}
    protocol_fixtures.restore_awg_binaries(CONTAINER)
    assert host.hide_dispatches == 1
    _assert_restored(host)


def test_context_cleanup_restores_rename_landing_after_first_snapshot(
    awg_host,
) -> None:
    host = awg_host("delayed")
    host.settle_after = 3
    with pytest.raises(protocol_fixtures.FixtureError) as excinfo:
        with protocol_fixtures.awg_binary_hidden(CONTAINER, BINARY):
            pytest.fail("body must not run after an unacknowledged hide")
    assert "ownership retained" in str(excinfo.value)
    assert host.pending is None
    assert host.hide_dispatches == 1
    _assert_restored(host)


# ── container probe evidence ─────────────────────────────────────────


def _probe_reply(monkeypatch: pytest.MonkeyPatch, rc: int, out: bytes, err: bytes) -> None:
    """Answer every docker probe with one canned exit status and streams."""

    def sudo(argv: List[str], **kwargs) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(argv, rc, out, err)

    monkeypatch.setattr(protocol_fixtures, "_sudo", sudo)


def test_probe_script_answers_through_real_sh(tmp_path) -> None:
    """The probe the fixture sends reports a verdict, or a usage error, in a real shell."""
    target = tmp_path / "awg-quick"
    target.write_text("#!/bin/sh\nexit 0\n")
    target.chmod(0o755)
    missing = tmp_path / "missing"

    def probe(flag: str, path: str) -> subprocess.CompletedProcess:
        script = protocol_fixtures._PROBE_SCRIPT.format(flag=flag, tag=protocol_fixtures._PROBE_TAG)
        return subprocess.run(
            ["/bin/sh", "-c", script, "sh", str(path)], capture_output=True, check=False, timeout=10
        )

    present = probe("-x", target)
    assert present.returncode == 0
    assert present.stdout == SENTINEL_PRESENT
    assert present.stderr == b""
    absent = probe("-f", missing)
    assert absent.returncode == 0
    assert absent.stdout == SENTINEL_ABSENT
    assert absent.stderr == b""
    illegal = probe("-q", target)
    assert illegal.returncode == 2
    assert illegal.stdout == b""


@pytest.mark.parametrize(
    ("rc", "out", "expected"),
    [
        (0, SENTINEL_PRESENT, True),
        (0, SENTINEL_ABSENT, False),
    ],
)
def test_container_test_returns_only_explicit_probe_verdicts(
    monkeypatch: pytest.MonkeyPatch, rc: int, out: bytes, expected: bool
) -> None:
    _probe_reply(monkeypatch, rc, out, b"")
    assert protocol_fixtures._container_test(CONTAINER, "-f", HIDDEN) is expected


@pytest.mark.parametrize(
    ("rc", "out", "err"),
    [
        (125, b"", b"Cannot connect to the Docker daemon"),
        (127, b"", b"sh: docker: not found"),
        (1, b"", b""),
        (2, b"", b"test: illegal option"),
        (0, b"", b""),
        (0, b"present\n", b""),
        (0, SENTINEL_PRESENT + SENTINEL_ABSENT, b""),
        (0, SENTINEL_PRESENT, b"warning: container not found"),
        (0, b" " + SENTINEL_PRESENT, b""),
    ],
)
def test_container_test_unanswerable_probe_raises_instead_of_absent(
    monkeypatch: pytest.MonkeyPatch, rc: int, out: bytes, err: bytes
) -> None:
    _probe_reply(monkeypatch, rc, out, err)
    with pytest.raises(protocol_fixtures.FixtureError, match=f"exit {rc}"):
        protocol_fixtures._container_test(CONTAINER, "-f", HIDDEN)


def test_container_test_host_command_error_is_never_absence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def sudo(argv: List[str], **kwargs) -> subprocess.CompletedProcess:
        raise protocol_fixtures.HostCommandError("docker exec timed out")

    monkeypatch.setattr(protocol_fixtures, "_sudo", sudo)
    with pytest.raises(protocol_fixtures.HostCommandError, match="timed out"):
        protocol_fixtures._container_test(CONTAINER, "-x", VISIBLE)


def test_container_test_subprocess_timeout_is_never_absence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def timeout(argv, **kwargs):
        raise subprocess.TimeoutExpired(
            cmd=argv, timeout=protocol_fixtures.HOST_COMMAND_TIMEOUT_SECONDS
        )

    monkeypatch.setattr(protocol_fixtures.subprocess, "run", timeout)
    with pytest.raises(protocol_fixtures.FixtureError, match="could not be run"):
        protocol_fixtures._container_test(CONTAINER, "-x", VISIBLE)


def test_awg_restored_is_false_when_probe_is_unanswerable(monkeypatch: pytest.MonkeyPatch) -> None:
    _probe_reply(monkeypatch, 125, b"", b"Cannot connect to the Docker daemon")
    assert protocol_fixtures._awg_restored(CONTAINER, BINARY, VISIBLE, HIDDEN) is False


def test_unanswerable_probe_blocks_hide_before_any_rename(
    awg_host, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = awg_host("completed")
    original = protocol_fixtures._sudo

    def hook(argv: List[str], **kwargs) -> subprocess.CompletedProcess:
        if argv[:2] == ["docker", "exec"] and argv[5].startswith("test "):
            return subprocess.CompletedProcess(
                argv, 125, b"", b"Cannot connect to the Docker daemon"
            )
        return original(argv, **kwargs)

    monkeypatch.setattr(protocol_fixtures, "_sudo", hook)
    with pytest.raises(protocol_fixtures.FixtureError, match="exit 125"):
        protocol_fixtures.hide_awg_binary(CONTAINER, BINARY)
    renames = [
        cmd for cmd in host.commands if cmd[:2] == ["docker", "exec"] and cmd[5] == 'mv "$1" "$2"'
    ]
    assert renames == []
    assert host.containers[CONTAINER][BINARY] == VISIBLE
    assert protocol_fixtures._HIDDEN_AWG_BINARIES == {}


def test_unanswerable_absence_probe_keeps_restore_ownership(
    fake_awg_host: FakeHost, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = fake_awg_host
    hidden = protocol_fixtures.hide_awg_binary(CONTAINER, BINARY)
    original = protocol_fixtures._sudo

    def hook(argv: List[str], **kwargs) -> subprocess.CompletedProcess:
        if (
            argv[:2] == ["docker", "exec"]
            and argv[5].startswith('test -f "$1"')
            and argv[7] == hidden
        ):
            return subprocess.CompletedProcess(
                argv, 125, b"", b"Cannot connect to the Docker daemon"
            )
        return original(argv, **kwargs)

    monkeypatch.setattr(protocol_fixtures, "_sudo", hook)
    with pytest.raises(protocol_fixtures.FixtureError, match="exit 125"):
        protocol_fixtures.restore_awg_binary(CONTAINER, BINARY)
    assert host.containers[CONTAINER][BINARY] == VISIBLE
    assert KEY in protocol_fixtures._HIDDEN_AWG_BINARIES


def test_failed_reconcile_probe_keeps_ownership_and_names_it(
    awg_host, monkeypatch: pytest.MonkeyPatch
) -> None:
    host = awg_host("delayed")
    original = protocol_fixtures._sudo
    probes = {"n": 0}

    def hook(argv: List[str], **kwargs) -> subprocess.CompletedProcess:
        if argv[:2] == ["docker", "exec"] and argv[5].startswith("test "):
            probes["n"] += 1
            if probes["n"] > 1:
                return subprocess.CompletedProcess(
                    argv, 125, b"", b"Cannot connect to the Docker daemon"
                )
        return original(argv, **kwargs)

    monkeypatch.setattr(protocol_fixtures, "_sudo", hook)
    with pytest.raises(protocol_fixtures.FixtureError) as excinfo:
        with protocol_fixtures.awg_binary_hidden(CONTAINER, BINARY):
            pytest.fail("body must not run after an unacknowledged hide")
    assert "exit 125" in str(excinfo.value)
    assert KEY in protocol_fixtures._HIDDEN_AWG_BINARIES
    assert host.pending is not None
