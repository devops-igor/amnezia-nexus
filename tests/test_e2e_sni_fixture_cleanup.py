"""Offline full-teardown tests for the controlled SNI fixture cleanup.

``tests/e2e/sni_fixture.py`` restores five host mutations in order and is
called twice on a failed hosted run: first by the owning pytest module
teardown, then by the workflow's always-run cleanup step. These tests drive the
real ``cleanup()``, ``cleanup_failures()``, ``assert_cleanup_complete()`` and
CLI against an in-memory host boundary (sudo, signals, ip, resolv.conf, CA
store) rooted in a temporary state directory, so a failed first attempt must
keep the identity and preimage a retry needs and must fail truthfully.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any, List, Optional, Set

import pytest

from tests.e2e import sni_fixture as fixture

RESPONDER_PID = 4321
RESPONDER_ARGV = ["python3", "-m", "tests.e2e.sni_fixture", "serve"]
RESOLVER_SYMLINK = "../run/systemd/resolve/stub-resolv.conf"
RESOLVER_CONTENT = "nameserver 168.63.129.16\nsearch openstacklocal\n"


class FakeHost:
    """The privileged/OS boundary cleanup touches, rooted in one temp state."""

    def __init__(self, tmp_path: Path, resolver_symlink: Optional[str] = RESOLVER_SYMLINK) -> None:
        self.resolver_symlink = resolver_symlink
        self.state_dir = tmp_path / "sni-fixture"
        self.pki_dir = self.state_dir / "pki"
        self.pki_dir.mkdir(parents=True)
        (self.pki_dir / "ca.pem").write_text("fixture-ca\n", encoding="utf-8")
        (self.state_dir / "records.json").write_text("{}\n", encoding="utf-8")
        (self.state_dir / "ca-bundle.pem").write_text("bundle\n", encoding="utf-8")
        (self.state_dir / "ready").write_text("{}\n", encoding="utf-8")
        self.pid_path = self.state_dir / "serve.pid"
        self.pid_path.write_text(f"{RESPONDER_PID}\n", encoding="utf-8")
        self.backup_path = self.state_dir / "resolv.conf.bak"
        self.preimage = {
            "symlink": resolver_symlink,
            "content": "" if resolver_symlink else RESOLVER_CONTENT,
            "upstreams": ["168.63.129.16", "127.0.0.53"],
        }
        self.backup_bytes = json.dumps(self.preimage, indent=2) + "\n"
        self.backup_path.write_text(self.backup_bytes, encoding="utf-8")
        host_dir = tmp_path / "host"
        host_dir.mkdir()
        self.nameserver = host_dir / "resolv.conf"
        self.nameserver.write_text(fixture.RESOLV_CONTENT, encoding="utf-8")
        self.host_ca = host_dir / "nexus-sni-fixture-ca.crt"
        self.host_ca.write_text("fixture-ca\n", encoding="utf-8")
        self.ownership_path = self.state_dir / "ownership.json"
        self.set_ownership()
        self.interface_present = True
        self.responder_alive = True
        self.fail: Set[str] = set()
        self.sudo_calls: List[List[str]] = []

    def set_ownership(self, claimed: Optional[Set[str]] = None) -> None:
        """Write fixture ownership metadata for the requested claimed resources."""
        names = set(fixture.OWNED_RESOURCES if claimed is None else claimed)
        data = {
            "schema": 1,
            "fixture": fixture.OWNERSHIP_TAG,
            "state_dir": str(self.state_dir),
            "interface": fixture.INTERFACE,
            "addresses": list(fixture.LOCAL_ADDRESSES),
            "host_ca": str(self.host_ca),
            "claimed": {name: name in names for name in fixture.OWNED_RESOURCES},
        }
        self.ownership_path.write_text(
            json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

    def apply(self, monkeypatch: Any) -> "FakeHost":
        """Point the fixture module's privileged boundary at this host."""
        monkeypatch.setattr(fixture, "STATE_DIR", self.state_dir)
        monkeypatch.setattr(fixture, "PID_PATH", self.pid_path)
        monkeypatch.setattr(fixture, "BACKUP_PATH", self.backup_path)
        monkeypatch.setattr(fixture, "OWNERSHIP_PATH", self.ownership_path)
        monkeypatch.setattr(fixture, "NAMESERVER_FILE", str(self.nameserver))
        monkeypatch.setattr(fixture, "HOST_CA_CERT", str(self.host_ca))
        monkeypatch.setattr(fixture, "RESPONDER_TERM_TIMEOUT", 0.01)
        monkeypatch.setattr(fixture, "RESPONDER_KILL_TIMEOUT", 0.01)
        monkeypatch.setattr(fixture, "_run", self.run)
        monkeypatch.setattr(fixture, "_sudo", self.sudo)
        monkeypatch.setattr(fixture, "_send_signal", self.send_signal)
        monkeypatch.setattr(fixture, "_pid_cmdline", self.pid_cmdline)
        return self

    def _result(self, cmd: List[str], code: int = 0, out: str = "", err: str = ""):
        return subprocess.CompletedProcess(cmd, code, out, err)

    def pid_cmdline(self, pid: int) -> Optional[List[str]]:
        """Report the responder argv for its own pid only."""
        return list(RESPONDER_ARGV) if pid == RESPONDER_PID and self.responder_alive else None

    def send_signal(self, pid: int, signum: int) -> None:
        """A root-owned responder refuses unprivileged signals while it lives."""
        if pid != RESPONDER_PID or not self.responder_alive:
            raise ProcessLookupError(pid)
        raise PermissionError(1, "Operation not permitted")

    def run(self, cmd: List[str], check: bool = True):
        """Answer the unprivileged interface inspection command."""
        if cmd[:3] != ["ip", "link", "show"]:
            raise AssertionError(f"unexpected host command: {cmd}")
        if "ip-show" in self.fail:
            return self._result(cmd, 2, "", "ip: invalid argument\n")
        if self.interface_present:
            return self._result(cmd, 0, "10: nexus-sni0: <BROADCAST,NOARP> mtu 1500\n")
        return self._result(cmd, 1, "", f'Device "{fixture.INTERFACE}" does not exist.\n')

    def sudo(self, cmd: List[str], check: bool = True):
        """Run one privileged restore action with configured failures."""
        self.sudo_calls.append(list(cmd))
        result = self._perform(cmd)
        if check and result.returncode != 0:
            raise fixture.FixtureUnavailable(
                f"{cmd[0]} exited {result.returncode}: {(result.stderr or '').strip()[:200]}"
            )
        return result

    def _perform(self, cmd: List[str]):
        if cmd == ["rm", "-f", str(self.nameserver)]:
            self.nameserver.unlink(missing_ok=True)
            return self._result(cmd)
        if cmd[0] == "kill":
            if "sudo-kill" in self.fail:
                return self._result(cmd, 1, "", "sudo: a password is required\n")
            self.responder_alive = False
            return self._result(cmd)
        if cmd[:2] == ["ln", "-s"]:
            if "sudo-link" in self.fail:
                return self._result(cmd, 1, "", "ln: failed to create symbolic link\n")
            target = Path(cmd[3])
            target.unlink(missing_ok=True)
            target.symlink_to(cmd[2])
            return self._result(cmd)
        if cmd[0] == "install":
            if "sudo-install" in self.fail:
                return self._result(cmd, 1, "", "install: cannot create regular file\n")
            source, dest = Path(cmd[-2]), Path(cmd[-1])
            dest.write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
            return self._result(cmd)
        if cmd[:3] == ["ip", "link", "del"]:
            if "sudo-ip" in self.fail:
                return self._result(cmd, 1, "", "RTNETLINK answers: Operation not permitted\n")
            self.interface_present = False
            return self._result(cmd)
        if cmd == ["rm", "-f", str(self.host_ca)]:
            if "sudo-ca" in self.fail:
                return self._result(cmd, 1, "", "rm: cannot remove\n")
            self.host_ca.unlink(missing_ok=True)
            return self._result(cmd)
        if cmd[0] == "update-ca-certificates":
            if "sudo-ca" in self.fail:
                return self._result(cmd, 1, "", "update-ca-certificates failed\n")
            return self._result(cmd)
        raise AssertionError(f"unexpected sudo command: {cmd}")


def test_full_cleanup_restores_everything_and_stays_idempotent(
    monkeypatch: Any, tmp_path: Path, capsys: Any
) -> None:
    """A healthy teardown restores every mutation and a second call still succeeds."""
    host = FakeHost(tmp_path).apply(monkeypatch)
    steps = fixture.cleanup()
    assert list(steps) == ["resolv_conf", "responders", "interface", "host_ca", "state_dir"]
    assert steps == {
        "resolv_conf": f"symlink:{RESOLVER_SYMLINK}",
        "responders": f"terminated:{RESPONDER_PID}:sudo",
        "interface": "removed",
        "host_ca": "removed",
        "state_dir": "removed",
    }
    assert fixture.cleanup_failures(steps) == []
    fixture.assert_cleanup_complete(steps)
    assert host.nameserver.is_symlink() and os.readlink(host.nameserver) == RESOLVER_SYMLINK
    assert not host.responder_alive and not host.interface_present and not host.host_ca.exists()
    assert not host.state_dir.exists()

    again = fixture.cleanup()
    assert again == {
        "resolv_conf": "already-restored",
        "responders": "not-running",
        "interface": "not-owned",
        "host_ca": "not-owned",
        "state_dir": "already-absent",
    }
    assert fixture.cleanup_failures(again) == []
    assert fixture.main(["sni_fixture", "cleanup"]) == 0
    assert '"cleanup"' in capsys.readouterr().out


def test_full_cleanup_restores_a_regular_resolver_preimage(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """A regular-file resolver is restored byte-for-byte from the saved preimage."""
    host = FakeHost(tmp_path, resolver_symlink=None).apply(monkeypatch)
    steps = fixture.cleanup()
    assert steps["resolv_conf"] == "content"
    assert fixture.cleanup_failures(steps) == []
    assert not host.nameserver.is_symlink()
    assert host.nameserver.read_text(encoding="utf-8") == RESOLVER_CONTENT
    assert not host.state_dir.exists()


def test_responder_stop_failure_keeps_identity_and_retry_completes(
    monkeypatch: Any, tmp_path: Path, capsys: Any
) -> None:
    """A transient stop failure keeps the pid file for the retry that stops it."""
    host = FakeHost(tmp_path).apply(monkeypatch)
    host.fail.add("sudo-kill")
    steps = fixture.cleanup()
    assert steps["resolv_conf"] == f"symlink:{RESOLVER_SYMLINK}"
    assert steps["responders"] == "error:sudo-kill-TERM:sudo: a password is required"
    assert steps["state_dir"] == "preserved:pending:responders"
    assert fixture.cleanup_failures(steps) == ["responders", "state_dir"]
    with pytest.raises(fixture.FixtureUnavailable):
        fixture.assert_cleanup_complete(steps)
    # The confirmed resolver restore consumed its own preimage; the unconfirmed
    # responder keeps its identity and the state directory that holds it.
    assert host.nameserver.is_symlink() and not host.backup_path.exists()
    assert host.pid_path.read_text(encoding="utf-8").strip() == str(RESPONDER_PID)
    assert host.state_dir.is_dir() and host.responder_alive

    assert fixture.main(["sni_fixture", "cleanup"]) == 1
    captured = capsys.readouterr()
    assert '"state_dir": "preserved:pending:responders"' in captured.out
    assert "incomplete: responders, state_dir" in captured.err
    assert host.pid_path.is_file() and host.responder_alive

    host.fail.discard("sudo-kill")
    assert fixture.main(["sni_fixture", "cleanup"]) == 0
    captured = capsys.readouterr()
    assert f'"responders": "terminated:{RESPONDER_PID}:sudo"' in captured.out
    assert not host.responder_alive and not host.pid_path.exists()
    assert not host.state_dir.exists()


@pytest.mark.parametrize(
    "resolver_symlink,failure",
    [(RESOLVER_SYMLINK, "sudo-link"), (None, "sudo-install")],
)
def test_resolver_restore_failure_keeps_preimage_and_retry_completes(
    monkeypatch: Any,
    tmp_path: Path,
    capsys: Any,
    resolver_symlink: Optional[str],
    failure: str,
) -> None:
    """A transient resolver restore failure retains the exact preimage and retries."""
    host = FakeHost(tmp_path, resolver_symlink=resolver_symlink).apply(monkeypatch)
    host.fail.add(failure)
    steps = fixture.cleanup()
    assert steps["resolv_conf"].startswith("error:")
    assert steps["responders"] == f"terminated:{RESPONDER_PID}:sudo"
    assert steps["state_dir"] == "preserved:pending:resolv_conf"
    assert fixture.cleanup_failures(steps) == ["resolv_conf", "state_dir"]
    # The confirmed responder stop dropped the pid file; the unconfirmed
    # resolver keeps its preimage bytes and the state directory.
    assert not host.pid_path.exists() and not host.responder_alive
    assert host.backup_path.read_text(encoding="utf-8") == host.backup_bytes
    assert host.state_dir.is_dir()
    assert not host.nameserver.exists(), "the failed restore must not look restored"

    assert fixture.main(["sni_fixture", "cleanup"]) == 1
    assert "incomplete: resolv_conf, state_dir" in capsys.readouterr().err

    host.fail.discard(failure)
    assert fixture.main(["sni_fixture", "cleanup"]) == 0
    if resolver_symlink:
        assert host.nameserver.is_symlink() and os.readlink(host.nameserver) == resolver_symlink
    else:
        assert host.nameserver.read_text(encoding="utf-8") == RESOLVER_CONTENT
    assert not host.backup_path.exists() and not host.state_dir.exists()


def test_persistent_responder_stop_failure_fails_and_preserves_state(
    monkeypatch: Any, tmp_path: Path, capsys: Any
) -> None:
    """A responder that cannot be stopped keeps failing every retry, never green."""
    host = FakeHost(tmp_path).apply(monkeypatch)
    host.fail.add("sudo-kill")
    for _attempt in range(2):
        steps = fixture.cleanup()
        assert steps["responders"].startswith("error:sudo-kill-TERM")
        assert steps["state_dir"] == "preserved:pending:responders"
        assert fixture.cleanup_failures(steps) == ["responders", "state_dir"]
        assert host.pid_path.is_file() and host.responder_alive and host.state_dir.is_dir()
    assert fixture.main(["sni_fixture", "cleanup"]) == 1
    captured = capsys.readouterr()
    assert '"cleanup"' in captured.out and "preserved:pending:responders" in captured.out
    assert "incomplete: responders, state_dir" in captured.err
    assert host.pid_path.is_file() and host.responder_alive
    with pytest.raises(fixture.FixtureUnavailable, match="responders"):
        fixture.assert_cleanup_complete(steps)


def test_persistent_resolver_restore_failure_fails_and_preserves_preimage(
    monkeypatch: Any, tmp_path: Path, capsys: Any
) -> None:
    """A resolver restore that keeps failing retains the preimage and exits nonzero."""
    host = FakeHost(tmp_path).apply(monkeypatch)
    host.fail.add("sudo-link")
    for _attempt in range(2):
        steps = fixture.cleanup()
        assert steps["resolv_conf"].startswith("error:ln exited 1")
        assert steps["state_dir"] == "preserved:pending:resolv_conf"
        assert fixture.cleanup_failures(steps) == ["resolv_conf", "state_dir"]
        assert host.backup_path.read_text(encoding="utf-8") == host.backup_bytes
        assert host.state_dir.is_dir() and not host.nameserver.exists()
    assert fixture.main(["sni_fixture", "cleanup"]) == 1
    captured = capsys.readouterr()
    assert '"state_dir": "preserved:pending:resolv_conf"' in captured.out
    assert "incomplete: resolv_conf, state_dir" in captured.err
    assert host.backup_path.is_file()
    with pytest.raises(fixture.FixtureUnavailable, match="resolv_conf"):
        fixture.assert_cleanup_complete(steps)


def test_interface_inspection_failure_is_not_reported_as_already_removed(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """An unreadable interface result fails the step instead of claiming removal."""
    host = FakeHost(tmp_path).apply(monkeypatch)
    host.fail.add("ip-show")
    steps = fixture.cleanup()
    assert steps["interface"].startswith("error:cannot inspect interface")
    assert fixture.cleanup_failures(steps) == ["interface", "state_dir"]
    assert host.interface_present and host.state_dir.is_dir()

    host.fail.discard("ip-show")
    assert fixture.main(["sni_fixture", "cleanup"]) == 0
    assert not host.interface_present and not host.state_dir.exists()


def test_cleanup_leaves_every_preexisting_unowned_resource_untouched(
    monkeypatch: Any, tmp_path: Path, capsys: Any
) -> None:
    """Without fixture ownership nothing preexisting is restored, signalled or removed."""
    host = FakeHost(tmp_path).apply(monkeypatch)
    host.ownership_path.unlink()
    steps = fixture.cleanup()
    assert steps == {
        "resolv_conf": "not-owned",
        "responders": "not-owned",
        "interface": "not-owned",
        "host_ca": "not-owned",
        "state_dir": "not-owned",
    }
    assert fixture.cleanup_failures(steps) == []
    assert host.nameserver.read_text(encoding="utf-8") == fixture.RESOLV_CONTENT
    assert host.backup_path.read_text(encoding="utf-8") == host.backup_bytes
    assert host.pid_path.read_text(encoding="utf-8").strip() == str(RESPONDER_PID)
    assert host.responder_alive and host.interface_present and host.host_ca.is_file()
    assert host.state_dir.is_dir()
    assert fixture.main(["sni_fixture", "cleanup"]) == 0
    assert '"cleanup"' in capsys.readouterr().out


def test_cleanup_absent_state_is_idempotent_success(monkeypatch: Any, tmp_path: Path) -> None:
    """A never-prepared host has nothing for cleanup to own and stays green."""
    host = FakeHost(tmp_path).apply(monkeypatch)
    shutil.rmtree(host.state_dir)
    host.interface_present = False
    host.responder_alive = False
    host.host_ca.unlink(missing_ok=True)
    host.nameserver.write_text("nameserver 168.63.129.16\n", encoding="utf-8")
    steps = fixture.cleanup()
    assert steps == {
        "resolv_conf": "already-restored",
        "responders": "not-running",
        "interface": "not-owned",
        "host_ca": "not-owned",
        "state_dir": "already-absent",
    }
    assert fixture.cleanup_failures(steps) == []
    assert fixture.main(["sni_fixture", "cleanup"]) == 0


def test_cleanup_never_restores_an_unowned_resolver_backup(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """A backup in a partially owned state dir is preserved, not applied."""
    host = FakeHost(tmp_path).apply(monkeypatch)
    host.set_ownership({"interface"})
    host.pid_path.unlink()
    steps = fixture.cleanup()
    assert steps["resolv_conf"] == "not-owned"
    assert steps["state_dir"] == "preserved:unowned:resolver"
    assert fixture.cleanup_failures(steps) == ["state_dir"]
    assert host.nameserver.read_text(encoding="utf-8") == fixture.RESOLV_CONTENT
    assert host.backup_path.exists() and host.state_dir.is_dir()
    assert host.host_ca.is_file()
    assert fixture.main(["sni_fixture", "cleanup"]) == 1


def test_cleanup_never_signals_an_unowned_responder_and_preserves_state(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """A pid in a partially owned state dir is neither verified nor signalled."""
    host = FakeHost(tmp_path).apply(monkeypatch)
    host.set_ownership({"interface"})
    host.backup_path.unlink()
    steps = fixture.cleanup()
    assert steps["responders"] == "not-owned"
    assert steps["state_dir"] == "preserved:unowned:responder"
    assert fixture.cleanup_failures(steps) == ["state_dir"]
    assert host.pid_path.exists() and host.responder_alive
    assert host.host_ca.is_file()
    assert fixture.main(["sni_fixture", "cleanup"]) == 1


def test_partial_ownership_removes_only_claimed_resources(monkeypatch: Any, tmp_path: Path) -> None:
    """Partial ownership cleans its own interface, leaves preexisting CA/state files."""
    host = FakeHost(tmp_path).apply(monkeypatch)
    host.set_ownership({"interface"})
    host.backup_path.unlink()
    host.pid_path.unlink()
    steps = fixture.cleanup()
    assert steps == {
        "resolv_conf": "already-restored",
        "responders": "not-running",
        "interface": "removed",
        "host_ca": "not-owned",
        "state_dir": "removed",
    }
    assert fixture.cleanup_failures(steps) == []
    assert not host.interface_present and host.host_ca.is_file()
    assert not host.state_dir.exists()
