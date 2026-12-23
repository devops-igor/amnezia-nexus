"""Offline tests for delayed AWG rename settlement and fixture ownership.

A Docker client timeout does not settle the container-side exec that was
dispatched. These tests model that outstanding rename against the real fixture
helpers: ownership must stay recorded until the rename is proven settled and
the executable is back on its PATH name.
"""

from __future__ import annotations

import subprocess
from typing import List, Optional

import pytest

from tests.e2e import protocol_fixtures
from tests.test_e2e_protocol_fixtures import FakeHost

CONTAINER = "amnezia-awg2"
BINARY = "awg-quick"
VISIBLE = "/usr/bin/awg-quick"
HIDDEN = VISIBLE + protocol_fixtures.HIDDEN_SUFFIX
KEY = (CONTAINER, BINARY)
TIMEOUT_MESSAGE = "docker exec timed out before the rename acknowledgement"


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
