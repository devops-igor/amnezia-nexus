"""Offline tests for the lifecycle host fixtures and their cleanup contracts.

The live process suites assert with ``tests/e2e/protocol_fixtures.py``; these
tests drive the same fixture decisions against a fake host (regular file and
installed symlink layouts, sudo/Docker command outcomes), with no Playwright,
SSH, Docker, network or host mutation.
"""

from __future__ import annotations

import hashlib
import subprocess
from typing import Any, Callable, Dict, Iterator, List, Optional, cast

import pytest

from tests.e2e import protocol_fixtures

TELEMT_RUNNING = {"protocol": "telemt", "container_exists": True, "container_running": True}
TELEMT_STOPPED = {"protocol": "telemt", "container_exists": True, "container_running": False}
TELEMT_ABSENT = {"protocol": "telemt", "container_exists": False, "container_running": False}
UNKNOWN_MARKER = {"status_unknown": True}

SYMLINK_TARGET = "/opt/mtproxyl/mtproxyl.sh"


class FakeHost:
    """In-memory stand-in for the disposable runner's sudo commands.

    GNU semantics are modeled where the fixture depends on them: ``stat`` on a
    command-line symlink sees the link, while ``chmod`` and ``cat`` follow it,
    and ``readlink -f`` resolves it without replacing the link.
    """

    def __init__(self) -> None:
        self.files: Dict[str, tuple] = {}
        self.symlinks: Dict[str, str] = {}
        self.containers: Dict[str, Dict[str, str]] = {}
        self.extra_paths: Dict[str, set] = {}
        self.docker_names: List[str] = []
        self.version_output: Dict[str, tuple] = {}
        self.chmod_frozen: set = set()
        self.commands: List[List[str]] = []

    def put_file(self, path: str, data: bytes, mode: int = 0o644) -> None:
        self.files[path] = (bytes(data), mode)
        self.symlinks.pop(path, None)

    def put_symlink(self, link: str, target: str) -> None:
        self.symlinks[link] = target

    def _target(self, path: str) -> Optional[str]:
        seen = set()
        while path in self.symlinks and path not in seen:
            seen.add(path)
            path = self.symlinks[path]
        return path if path in self.files else None

    def _result(
        self, argv: List[str], stdout: bytes = b"", rc: int = 0
    ) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(argv, rc, stdout, b"")

    def run(
        self,
        argv: List[str],
        *,
        input_bytes: Optional[bytes] = None,
        timeout: float = 60,
        check: bool = True,
    ) -> subprocess.CompletedProcess:
        self.commands.append(list(argv))
        proc = self._dispatch(argv, input_bytes)
        if check and proc.returncode != 0:
            raise protocol_fixtures.HostCommandError(f"{' '.join(argv)} exited {proc.returncode}")
        return proc

    def _dispatch(
        self, argv: List[str], input_bytes: Optional[bytes]
    ) -> subprocess.CompletedProcess:
        verb, path = argv[0], argv[-1]
        if verb == "readlink":
            resolved, seen = path, set()
            while resolved in self.symlinks and resolved not in seen:
                seen.add(resolved)
                resolved = self.symlinks[resolved]
            return self._result(argv, stdout=(resolved + "\n").encode())
        if verb == "cat":
            target = self._target(path)
            return self._result(argv, self.files[target][0]) if target else self._result(argv, rc=1)
        if verb == "tee":
            target = self._target(path) or path
            mode = self.files[target][1] if target in self.files else 0o644
            self.files[target] = (input_bytes or b"", mode)
            return self._result(argv, input_bytes or b"")
        if verb == "chmod":
            target = self._target(path)
            if target is not None and target not in self.chmod_frozen:
                self.files[target] = (self.files[target][0], int(argv[1], 8))
            return self._result(argv)
        if verb == "stat":
            if path in self.symlinks:
                if argv[2] == "%a":
                    return self._result(argv, b"777\n")
                if argv[2] == "%s":
                    return self._result(argv, (str(len(self.symlinks[path])) + "\n").encode())
                return self._result(argv, rc=1)
            if path not in self.files:
                return self._result(argv, rc=1)
            data, mode = self.files[path]
            return self._result(
                argv, stdout=(f"{mode:o}" if argv[2] == "%a" else str(len(data))).encode()
            )
        if verb == "sha256sum":
            target = self._target(path)
            if target is None:
                return self._result(argv, rc=1)
            digest = hashlib.sha256(self.files[target][0]).hexdigest()
            return self._result(argv, stdout=f"{digest}  {path}\n".encode())
        if verb == "docker" and argv[1] == "ps":
            return self._result(argv, stdout=("\n".join(self.docker_names) + "\n").encode())
        if verb == "docker" and argv[1] == "exec":
            return self._docker_exec(argv)
        if verb in self.version_output:
            rc, text = self.version_output[verb]
            return self._result(argv, stdout=text.encode(), rc=rc)
        return self._result(argv, rc=127)

    def _docker_exec(self, argv: List[str]) -> subprocess.CompletedProcess:
        binaries = self.containers.get(argv[2])
        if binaries is None:
            return self._result(argv, rc=1)
        script = argv[5]
        if script == 'command -v "$1"':
            found = cast(str, binaries.get(argv[7]))
            return self._result(argv, stdout=(found + "\n").encode(), rc=0 if found else 1)
        if script == 'mv "$1" "$2"':
            src, dst = argv[7], argv[8]
            for binary, current in list(binaries.items()):
                if current in (src, dst):
                    binaries[binary] = dst if current == src else src
                    return self._result(argv)
            return self._result(argv, rc=1)
        if script.startswith("test "):
            if f"{protocol_fixtures._PROBE_TAG}:" not in script:
                return self._result(argv, rc=127)
            flag, target = script.split()[1], argv[7]
            extra = self.extra_paths.get(argv[2], set())
            if flag == "-x":
                passed = target in binaries.values() and not target.endswith(".e2e-hidden")
            elif flag in ("-e", "-f"):
                passed = target in binaries.values() or target in extra
            else:
                return self._result(argv, rc=2)
            verdict = "present" if passed else "absent"
            return self._result(argv, stdout=f"{protocol_fixtures._PROBE_TAG}:{verdict}\n".encode())
        return self._result(argv, rc=1)


@pytest.fixture
def host(monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeHost]:
    fake = FakeHost()
    monkeypatch.setattr(protocol_fixtures, "_sudo", fake.run)
    protocol_fixtures._DISABLED_CLI_MODES.clear()
    protocol_fixtures._HIDDEN_AWG_BINARIES.clear()
    yield fake
    protocol_fixtures._DISABLED_CLI_MODES.clear()
    protocol_fixtures._HIDDEN_AWG_BINARIES.clear()


def _patch_sudo(monkeypatch: pytest.MonkeyPatch, host: FakeHost, hook: Callable) -> None:
    original = host.run

    def run(argv: List[str], **kwargs: Any) -> subprocess.CompletedProcess:
        return hook(argv, original, kwargs)

    monkeypatch.setattr(protocol_fixtures, "_sudo", run)


def _symlink_host(host: FakeHost) -> str:
    host.put_file(SYMLINK_TARGET, b"mtproxyl", 0o755)
    host.put_symlink(protocol_fixtures.TELEMT_CLI_PATH, SYMLINK_TARGET)
    return protocol_fixtures.TELEMT_CLI_PATH


def test_host_bytes_and_write_are_byte_exact(host: FakeHost) -> None:
    path = "/opt/mtproxyl/settings.conf"
    raw = b"\n# one\r\nPROXY_PORT='443'\r\n# two\n\n"
    host.put_file(path, raw)
    assert protocol_fixtures.host_bytes(path) == raw
    written = b"# one\r\n# two\n"
    protocol_fixtures.host_write(path, written, mode=0o600)
    assert host.files[path] == (written, 0o600)
    with pytest.raises(TypeError):
        protocol_fixtures.host_write(path, "# text")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        protocol_fixtures.host_bytes("relative/path")


def test_telemt_cli_disable_and_restore_prove_the_mode(host: FakeHost) -> None:
    cli = protocol_fixtures.TELEMT_CLI_PATH
    host.put_file(cli, b"binary", 0o755)
    assert protocol_fixtures.disable_telemt_cli() == 0o755
    assert host.files[cli][1] == 0o644
    with pytest.raises(protocol_fixtures.FixtureError, match="already disabled"):
        protocol_fixtures.disable_telemt_cli()
    assert protocol_fixtures.restore_telemt_cli() == 0o755
    assert host.files[cli][1] == 0o755
    with pytest.raises(protocol_fixtures.FixtureError, match="was not disabled"):
        protocol_fixtures.restore_telemt_cli()
    with pytest.raises(RuntimeError):
        with protocol_fixtures.telemt_cli_disabled():
            assert host.files[cli][1] == 0o644
            raise RuntimeError("body failed")
    assert host.files[cli][1] == 0o755


def test_telemt_cli_restore_fails_loudly_when_mode_is_not_back(host: FakeHost) -> None:
    cli = protocol_fixtures.TELEMT_CLI_PATH
    host.put_file(cli, b"binary", 0o755)
    protocol_fixtures.disable_telemt_cli()
    host.chmod_frozen.add(cli)
    with pytest.raises(protocol_fixtures.FixtureError, match="after restore"):
        protocol_fixtures.restore_telemt_cli()


def test_telemt_version_evidence_records_digest_and_optional_text(host: FakeHost) -> None:
    cli = protocol_fixtures.TELEMT_CLI_PATH
    host.put_file(cli, b"binary", 0o755)
    host.version_output[cli] = (0, "mtproxyl 1.2.3\n")
    evidence = protocol_fixtures.telemt_version_evidence()
    assert evidence["cli_referent"] == cli
    assert evidence["cli_version"] == "mtproxyl 1.2.3"
    assert evidence["cli_sha256"] == hashlib.sha256(b"binary").hexdigest()
    assert evidence["cli_size"] == len(b"binary")
    host.version_output[cli] = (1, "usage: mtproxyl\n")
    assert protocol_fixtures.telemt_version_evidence()["cli_version"] == ""


def test_telemt_symlink_layout_uses_referent_for_evidence_and_modes(host: FakeHost) -> None:
    cli = _symlink_host(host)
    host.version_output[cli] = (0, "mtproxyl 2.0.0\n")
    evidence = protocol_fixtures.telemt_version_evidence()
    assert evidence["cli_path"] == cli
    assert evidence["cli_referent"] == SYMLINK_TARGET
    assert evidence["cli_sha256"] == hashlib.sha256(b"mtproxyl").hexdigest()
    assert evidence["cli_size"] == len(b"mtproxyl")
    assert evidence["cli_version"] == "mtproxyl 2.0.0"
    assert protocol_fixtures.disable_telemt_cli() == 0o755
    assert host.files[SYMLINK_TARGET][1] == 0o644
    assert host.symlinks[cli] == SYMLINK_TARGET
    assert protocol_fixtures.restore_telemt_cli() == 0o755
    assert host.files[SYMLINK_TARGET][1] == 0o755
    assert host.symlinks[cli] == SYMLINK_TARGET
    target_commands = [cmd for cmd in host.commands if cmd[0] in ("stat", "chmod", "sha256sum")]
    assert target_commands and all(cmd[-1] == SYMLINK_TARGET for cmd in target_commands)
    assert any(cmd[0] == "readlink" and cmd[-1] == cli for cmd in host.commands)


def test_telemt_symlink_setup_failure_restores_target_mode(
    host: FakeHost, monkeypatch: pytest.MonkeyPatch
) -> None:
    cli = _symlink_host(host)
    reads = {"n": 0}

    def hook(
        argv: List[str], original: Callable, kwargs: Dict[str, Any]
    ) -> subprocess.CompletedProcess:
        if argv[0] == "stat" and argv[2] == "%a":
            reads["n"] += 1
            if reads["n"] == 2:
                raise protocol_fixtures.HostCommandError("post-chmod read-back unavailable")
        return original(argv, **kwargs)

    _patch_sudo(monkeypatch, host, hook)
    entered: List[bool] = []
    with pytest.raises(protocol_fixtures.HostCommandError, match="post-chmod"):
        with protocol_fixtures.telemt_cli_disabled():
            entered.append(True)
    assert entered == []
    assert host.files[SYMLINK_TARGET][1] == 0o755
    assert host.symlinks[cli] == SYMLINK_TARGET
    assert protocol_fixtures._DISABLED_CLI_MODES == {}


def test_telemt_symlink_restore_failure_is_loud_and_keeps_link(host: FakeHost) -> None:
    cli = _symlink_host(host)
    protocol_fixtures.disable_telemt_cli()
    host.chmod_frozen.add(SYMLINK_TARGET)
    with pytest.raises(protocol_fixtures.FixtureError, match="after restore"):
        protocol_fixtures.restore_telemt_cli()
    assert host.files[SYMLINK_TARGET][1] == 0o644
    assert host.symlinks[cli] == SYMLINK_TARGET
    assert cli in protocol_fixtures._DISABLED_CLI_MODES


def test_telemt_verification_failure_restores_regular_file(
    host: FakeHost, monkeypatch: pytest.MonkeyPatch
) -> None:
    cli = protocol_fixtures.TELEMT_CLI_PATH
    host.put_file(cli, b"binary", 0o755)
    reads = {"n": 0}

    def hook(
        argv: List[str], original: Callable, kwargs: Dict[str, Any]
    ) -> subprocess.CompletedProcess:
        if argv[0] == "stat" and argv[2] == "%a":
            reads["n"] += 1
            if reads["n"] == 2:
                raise protocol_fixtures.HostCommandError("post-chmod read-back unavailable")
        return original(argv, **kwargs)

    _patch_sudo(monkeypatch, host, hook)
    entered: List[bool] = []
    with pytest.raises(protocol_fixtures.HostCommandError, match="post-chmod"):
        with protocol_fixtures.telemt_cli_disabled():
            entered.append(True)
    assert entered == []
    assert host.files[cli][1] == 0o755
    assert protocol_fixtures._DISABLED_CLI_MODES == {}


def test_telemt_cleanup_failure_is_loud_and_keeps_ownership(
    host: FakeHost, monkeypatch: pytest.MonkeyPatch
) -> None:
    cli = protocol_fixtures.TELEMT_CLI_PATH
    host.put_file(cli, b"binary", 0o755)
    reads = {"n": 0}

    def hook(
        argv: List[str], original: Callable, kwargs: Dict[str, Any]
    ) -> subprocess.CompletedProcess:
        if argv[0] == "chmod":
            result = original(argv, **kwargs)
            if argv[-1] == cli and argv[1] == "0644":
                host.chmod_frozen.add(cli)
            return result
        if argv[0] == "stat" and argv[2] == "%a":
            reads["n"] += 1
            if reads["n"] == 2:
                raise protocol_fixtures.HostCommandError("post-chmod read-back unavailable")
        return original(argv, **kwargs)

    _patch_sudo(monkeypatch, host, hook)
    with pytest.raises(protocol_fixtures.FixtureError, match="restoring"):
        protocol_fixtures.disable_telemt_cli()
    assert host.files[cli][1] == 0o644
    assert cli in protocol_fixtures._DISABLED_CLI_MODES


def test_select_awg_container_requires_exactly_one() -> None:
    assert (
        protocol_fixtures.select_awg_container(["amnezia-awg2", "amnezia-xray"]) == "amnezia-awg2"
    )
    with pytest.raises(protocol_fixtures.FixtureError, match="found \\[\\]"):
        protocol_fixtures.select_awg_container(["amnezia-xray"])
    with pytest.raises(protocol_fixtures.FixtureError, match="exactly one"):
        protocol_fixtures.select_awg_container(["amnezia-awg2", "amnezia-awg"])


def _awg_host(host: FakeHost) -> str:
    container = "amnezia-awg2"
    host.docker_names = [container, "amnezia-xray"]
    host.containers[container] = {"awg-quick": "/usr/bin/awg-quick", "awg": "/usr/bin/awg"}
    return container


def test_awg_binary_hide_and_restore(host: FakeHost) -> None:
    container = _awg_host(host)
    hidden = protocol_fixtures.hide_awg_binary(container, "awg-quick")
    assert hidden == "/usr/bin/awg-quick.e2e-hidden"
    assert host.containers[container]["awg-quick"] == hidden
    with pytest.raises(protocol_fixtures.FixtureError, match="already hidden"):
        protocol_fixtures.hide_awg_binary(container, "awg-quick")
    protocol_fixtures.restore_awg_binary(container, "awg-quick")
    assert host.containers[container]["awg-quick"] == "/usr/bin/awg-quick"
    with pytest.raises(protocol_fixtures.FixtureError, match="not hidden"):
        protocol_fixtures.restore_awg_binary(container, "awg-quick")
    with pytest.raises(RuntimeError):
        with protocol_fixtures.awg_binary_hidden(container, "awg-quick"):
            with protocol_fixtures.awg_binary_hidden(container, "awg"):
                raise RuntimeError("body failed")
    assert host.containers[container] == {"awg-quick": "/usr/bin/awg-quick", "awg": "/usr/bin/awg"}
    assert protocol_fixtures._HIDDEN_AWG_BINARIES == {}


def test_awg_hide_refuses_to_overwrite_existing_hidden_path(host: FakeHost) -> None:
    container = _awg_host(host)
    hidden = "/usr/bin/awg-quick.e2e-hidden"
    host.extra_paths[container] = {hidden}
    with pytest.raises(protocol_fixtures.FixtureError, match="refusing to overwrite"):
        protocol_fixtures.hide_awg_binary(container, "awg-quick")
    assert host.containers[container]["awg-quick"] == "/usr/bin/awg-quick"
    assert hidden in host.extra_paths[container]
    assert protocol_fixtures._HIDDEN_AWG_BINARIES == {}


def test_awg_hide_verification_failure_restores_binary(
    host: FakeHost, monkeypatch: pytest.MonkeyPatch
) -> None:
    container = _awg_host(host)
    failed = {"done": False}

    def hook(
        argv: List[str], original: Callable, kwargs: Dict[str, Any]
    ) -> subprocess.CompletedProcess:
        if (
            argv[:2] == ["docker", "exec"]
            and argv[5].startswith('test -f "$1"')
            and not failed["done"]
        ):
            failed["done"] = True
            raise protocol_fixtures.HostCommandError("post-rename read-back unavailable")
        return original(argv, **kwargs)

    _patch_sudo(monkeypatch, host, hook)
    entered: List[bool] = []
    with pytest.raises(protocol_fixtures.HostCommandError, match="post-rename"):
        with protocol_fixtures.awg_binary_hidden(container, "awg-quick"):
            entered.append(True)
    assert entered == []
    assert host.containers[container]["awg-quick"] == "/usr/bin/awg-quick"
    assert protocol_fixtures._HIDDEN_AWG_BINARIES == {}


def test_awg_hide_lost_ack_timeout_reconciles_both_paths(
    host: FakeHost, monkeypatch: pytest.MonkeyPatch
) -> None:
    container = _awg_host(host)

    def hook(
        argv: List[str], original: Callable, kwargs: Dict[str, Any]
    ) -> subprocess.CompletedProcess:
        result = original(argv, **kwargs)
        if (
            argv[:2] == ["docker", "exec"]
            and argv[5] == 'mv "$1" "$2"'
            and argv[8].endswith(protocol_fixtures.HIDDEN_SUFFIX)
        ):
            raise protocol_fixtures.HostCommandError("rename applied before timeout was observed")
        return result

    _patch_sudo(monkeypatch, host, hook)
    entered: List[bool] = []
    with pytest.raises(protocol_fixtures.HostCommandError, match="rename applied"):
        with protocol_fixtures.awg_binary_hidden(container, "awg-quick"):
            entered.append(True)
    assert entered == []
    assert host.containers[container]["awg-quick"] == "/usr/bin/awg-quick"
    assert protocol_fixtures._HIDDEN_AWG_BINARIES == {}


def test_awg_restore_lost_ack_timeout_is_verified(
    host: FakeHost, monkeypatch: pytest.MonkeyPatch
) -> None:
    container = _awg_host(host)
    hidden = protocol_fixtures.hide_awg_binary(container, "awg-quick")

    def hook(
        argv: List[str], original: Callable, kwargs: Dict[str, Any]
    ) -> subprocess.CompletedProcess:
        result = original(argv, **kwargs)
        if argv[:2] == ["docker", "exec"] and argv[5] == 'mv "$1" "$2"' and argv[7] == hidden:
            raise protocol_fixtures.HostCommandError("restore applied before timeout")
        return result

    _patch_sudo(monkeypatch, host, hook)
    protocol_fixtures.restore_awg_binary(container, "awg-quick")
    assert host.containers[container]["awg-quick"] == "/usr/bin/awg-quick"
    assert protocol_fixtures._HIDDEN_AWG_BINARIES == {}


def test_restore_awg_binaries_reports_every_failure(host: FakeHost) -> None:
    container = _awg_host(host)
    protocol_fixtures.hide_awg_binary(container, "awg-quick")
    protocol_fixtures.hide_awg_binary(container, "awg")
    protocol_fixtures.restore_awg_binaries(container)
    assert host.containers[container] == {"awg-quick": "/usr/bin/awg-quick", "awg": "/usr/bin/awg"}
    assert protocol_fixtures._HIDDEN_AWG_BINARIES == {}
    protocol_fixtures.hide_awg_binary(container, "awg-quick")
    protocol_fixtures.hide_awg_binary(container, "awg")
    host.containers[container] = {}
    with pytest.raises(protocol_fixtures.FixtureError) as excinfo:
        protocol_fixtures.restore_awg_binaries(container)
    assert str(excinfo.value).count("exited 1") == 2
