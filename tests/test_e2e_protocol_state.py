"""Offline tests for the protocol-state oracle and the lifecycle host fixtures.

The live process suites assert with ``tests/e2e/protocol_state.py``; these tests
drive the same browser-free code against the real ``/check`` contract shapes and
exercise the host fixture decisions against a fake host, with no Playwright,
SSH, Docker or network.
"""

from __future__ import annotations

import hashlib
import subprocess
from collections.abc import Mapping
from typing import Any, Callable, Dict, List, Optional

import pytest

from tests.e2e import protocol_fixtures, protocol_state

AWG_RUNNING = {"protocol": "awg", "container_exists": True, "container_running": True}
AWG_STOPPED = {"protocol": "awg", "container_exists": True, "container_running": False}
AWG_ABSENT = {"protocol": "awg", "container_exists": False, "container_running": False}
TELEMT_RUNNING = {"protocol": "telemt", "container_exists": True, "container_running": True}
TELEMT_STOPPED = {"protocol": "telemt", "container_exists": True, "container_running": False}
TELEMT_ABSENT = {"protocol": "telemt", "container_exists": False, "container_running": False}
VLESS_RUNNING = {"container_running": True, "container_state": "running"}
VLESS_STOPPED = {"container_running": False, "container_state": "stopped"}
VLESS_ABSENT = {"container_running": False, "container_state": "absent"}
NAIVE_RUNNING = {"container_running": True, "container_state": "running"}
NAIVE_STOPPED = {"container_running": False, "container_state": "stopped"}
NAIVE_ABSENT = {"container_running": False, "container_state": "absent"}
UNKNOWN_MARKER = {"status_unknown": True}

# One row per real contract shape the four managers produce; None is an omitted entry.
_EXISTS_SHAPES = {"awg": (AWG_RUNNING, AWG_STOPPED, AWG_ABSENT), "telemt": (TELEMT_RUNNING, TELEMT_STOPPED, TELEMT_ABSENT)}
_STATE_SHAPES = {"vless": (VLESS_RUNNING, VLESS_STOPPED, VLESS_ABSENT), "naive": (NAIVE_RUNNING, NAIVE_STOPPED, NAIVE_ABSENT)}
STATE_MATRIX = [
    (proto, entry, state)
    for group in (_EXISTS_SHAPES, _STATE_SHAPES)
    for proto, entries in group.items()
    for entry, state in zip(entries, ("running", "stopped", "absent"))
] + [(proto, entry, "unknown") for proto in protocol_state.PROTOCOLS for entry in (UNKNOWN_MARKER, None)]


def _check_state_matrix(classify: Callable[[Any, str], str]) -> None:
    for proto, entry, expected in STATE_MATRIX:
        protocols = {} if entry is None else {proto: dict(entry)}
        got = classify(protocols, proto)
        assert got == expected, f"{proto} {entry!r}: got {got!r}, want {expected!r}"


def test_state_matrix_covers_every_protocol_and_state() -> None:
    _check_state_matrix(protocol_state.protocol_state)
    covered = {(proto, expected) for proto, _, expected in STATE_MATRIX}
    for proto in protocol_state.PROTOCOLS:
        for state in ("running", "stopped", "absent", "unknown"):
            assert (proto, state) in covered, f"matrix misses {proto}/{state}"


@pytest.mark.parametrize(
    "entry, expected",
    [
        pytest.param({}, "unknown", id="empty-entry"),
        pytest.param({"status_unknown": True}, "unknown", id="unknown-marker"),
        pytest.param({"status_unknown": True, "container_exists": False}, "unknown", id="marker-wins"),
        pytest.param({"container_exists": False, "container_running": True}, "unknown", id="exists-contradiction"),
        pytest.param({"container_exists": True}, "unknown", id="exists-without-running"),
        pytest.param({"container_exists": "yes", "container_running": False}, "unknown", id="non-bool-exists"),
        pytest.param({"container_running": False}, "unknown", id="running-only"),
        pytest.param({"container_state": "running", "container_running": False}, "unknown", id="state-contradiction"),
        pytest.param({"container_state": "stopped", "container_running": True}, "unknown", id="running-contradiction"),
        pytest.param({"container_state": "gone", "container_running": False}, "unknown", id="unknown-state-word"),
        pytest.param({"container_state": "absent", "container_running": False, "container_exists": True}, "unknown", id="exists-state-contradiction"),
        pytest.param({"container_state": "stopped", "container_running": False, "container_exists": True}, "stopped", id="consistent-exists"),
    ],
)
def test_unmeasured_and_contradictory_payloads_are_unknown(entry: Dict[str, Any], expected: str) -> None:
    assert protocol_state.protocol_state({"telemt": dict(entry)}, "telemt") == expected


def test_omitted_protocol_and_healthy_sibling_are_not_absence() -> None:
    protocols = {"awg": dict(AWG_RUNNING)}
    assert protocol_state.protocol_state(protocols, "telemt") == "unknown"
    assert protocol_state.protocol_state(protocols, "vless") == "unknown"
    assert protocol_state.protocol_state(None, "awg") == "unknown"
    assert protocol_state.protocol_state({"awg": "running"}, "awg") == "unknown"
    with pytest.raises(ValueError, match="unknown protocol"):
        protocol_state.protocol_state({"awg": dict(AWG_RUNNING)}, "dns")


def test_summary_keeps_only_the_closed_state_fields() -> None:
    entry = dict(TELEMT_RUNNING, port="443", clients_count=2, psk="secret")
    assert protocol_state.protocol_summary({"telemt": entry}, "telemt") == {"container_exists": True, "container_running": True}
    assert protocol_state.protocol_summary({}, "telemt") == {}


def _defective_omitted_as_absent(protocols: Any, proto: str) -> str:
    entry = protocols.get(proto) if isinstance(protocols, Mapping) else None
    return "absent" if entry is None else protocol_state.protocol_state(protocols, proto)


def _defective_telemt_needs_container_state(protocols: Any, proto: str) -> str:
    entry = protocols.get(proto) if isinstance(protocols, Mapping) else None
    if isinstance(entry, Mapping) and proto == "telemt" and "container_state" not in entry:
        return "unknown"
    return protocol_state.protocol_state(protocols, proto)


def test_state_matrix_catches_a_classifier_that_invents_absence() -> None:
    with pytest.raises(AssertionError):
        _check_state_matrix(_defective_omitted_as_absent)
    assert _defective_omitted_as_absent({"awg": dict(AWG_RUNNING)}, "telemt") == "absent"
    assert protocol_state.protocol_state({"awg": dict(AWG_RUNNING)}, "telemt") == "unknown"


def test_state_matrix_catches_a_classifier_that_demands_container_state_from_telemt() -> None:
    with pytest.raises(AssertionError):
        _check_state_matrix(_defective_telemt_needs_container_state)


PEER_A = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
PEER_B = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="
PEER_C = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC="
INTERFACE = "[Interface]\nPrivateKey = serverKey=\nListenPort = 55424\nTable = off\n"


def _peer(key: str, extra: str = "") -> str:
    return f"\n[Peer]\nPublicKey = {key}\nAllowedIPs = 10.100.0.2/32\n{extra}"


def _check_key_rule(reader: Callable[[str], List[str]]) -> None:
    cases = [
        ("single", INTERFACE + _peer(PEER_A), [PEER_A]),
        ("duplicate-sections", INTERFACE + _peer(PEER_A) + _peer(PEER_A), [PEER_A, PEER_A]),
        ("neighbour-kept", INTERFACE + _peer(PEER_A) + _peer(PEER_B), [PEER_A, PEER_B]),
        ("last-assignment-wins", INTERFACE + "\n[Peer]\nPublicKey = " + PEER_A + "\nPublicKey = " + PEER_B + "\n", [PEER_B]),
        ("empty-later-assignment", INTERFACE + "\n[Peer]\nPublicKey = " + PEER_A + "\nPublicKey =\n", [PEER_A]),
        ("commented-directive", INTERFACE + "\n[Peer]\n# PublicKey = " + PEER_B + "\nPublicKey = " + PEER_A + "\n", [PEER_A]),
        ("inline-comment", INTERFACE + _peer(PEER_A + " # office link"), [PEER_A]),
        ("annotated-header", INTERFACE + "\n[Peer] # office link\nPublicKey = " + PEER_A + "\n", [PEER_A]),
        ("lowercase-directive", INTERFACE + "\n[peer]\npublickey = " + PEER_A + "\n", [PEER_A]),
        ("padded-key", INTERFACE + "\n[Peer]\nPublicKey = AAAA AAAA\tAAAA\n", ["AAAAAAAAAAAA"]),
    ]
    for name, text, expected in cases:
        got = reader(text)
        assert got == expected, f"{name}: got {got!r}, want {expected!r}"


def test_effective_peer_keys_matrix() -> None:
    _check_key_rule(protocol_state.effective_peer_keys)


def test_count_effective_declarations_counts_duplicate_sections() -> None:
    text = INTERFACE + _peer(PEER_A) + _peer(PEER_B) + _peer(PEER_A)
    assert protocol_state.count_effective_declarations(text, PEER_A) == 2
    assert protocol_state.count_effective_declarations(text, PEER_B) == 1
    assert protocol_state.count_effective_declarations(text, PEER_C) == 0


def test_semicolon_is_not_a_comment_in_the_pinned_grammar() -> None:
    text = INTERFACE + "\n[Peer]\nPublicKey = " + PEER_A + ";\n"
    assert protocol_state.effective_peer_keys(text) == [PEER_A + ";"]
    assert protocol_state.count_effective_declarations(text, PEER_A) == 0


def test_key_grammar_refusals() -> None:
    with pytest.raises(ValueError, match="refusing to interpret configuration section"):
        protocol_state.effective_peer_keys(INTERFACE + _peer(PEER_A) + "\n[Group]\nPublicKey = " + PEER_B + "\n")
    with pytest.raises(ValueError, match="has no PublicKey"):
        protocol_state.effective_peer_keys(INTERFACE + "\n[Peer]\nAllowedIPs = 10.100.0.9/32\n")
    text = INTERFACE + _peer(PEER_A)
    with pytest.raises(ValueError, match="empty"):
        protocol_state.count_effective_declarations(text, "")
    with pytest.raises(ValueError, match="not representable"):
        protocol_state.count_effective_declarations(text, PEER_A[:20] + " " + PEER_A[20:])
    with pytest.raises(ValueError, match="not representable"):
        protocol_state.count_effective_declarations(text, PEER_A + "#x")


def _naive_assignment_reader(config_text: str) -> List[str]:
    """A reader that keeps every PublicKey assignment and never drops whitespace."""
    keys = []
    for line in config_text.split("\n"):
        stripped = line.strip()
        if stripped.lower().startswith("publickey =") and not stripped.startswith("#"):
            keys.append(stripped.split("=", 1)[1].strip())
    return keys


def test_key_matrix_catches_a_naive_assignment_reader() -> None:
    with pytest.raises(AssertionError):
        _check_key_rule(_naive_assignment_reader)
    text = INTERFACE + "\n[Peer]\nPublicKey = " + PEER_A + "\nPublicKey = " + PEER_B + "\n"
    assert _naive_assignment_reader(text) == [PEER_A, PEER_B]
    assert protocol_state.effective_peer_keys(text) == [PEER_B]


def test_parse_mtproxyl_doc_bytes_preserves_exact_bytes() -> None:
    raw = b"# one\r\nPROXY_PORT='443'\n# two"  # mixed endings, no trailing newline
    assert protocol_state.parse_mtproxyl_doc_bytes(raw) == raw
    assert protocol_state.parse_mtproxyl_doc_bytes(bytearray(raw)) == raw
    assert protocol_state.parse_mtproxyl_doc_bytes("# one\r\nPROXY_PORT='443'\n# two") == raw
    with pytest.raises(UnicodeEncodeError):
        protocol_state.parse_mtproxyl_doc_bytes("\udcff")
    with pytest.raises(TypeError):
        protocol_state.parse_mtproxyl_doc_bytes(443)


class FakeHost:
    """In-memory stand-in for the disposable runner's sudo commands."""

    def __init__(self) -> None:
        self.files: Dict[str, tuple] = {}
        self.containers: Dict[str, Dict[str, str]] = {}
        self.docker_names: List[str] = []
        self.version_output: Dict[str, tuple] = {}
        self.chmod_frozen: set = set()

    def put_file(self, path: str, data: bytes, mode: int = 0o644) -> None:
        self.files[path] = (bytes(data), mode)

    def _result(self, argv: List[str], stdout: bytes = b"", rc: int = 0) -> subprocess.CompletedProcess:
        return subprocess.CompletedProcess(argv, rc, stdout, b"")

    def run(self, argv: List[str], *, input_bytes: Optional[bytes] = None, timeout: float = 60, check: bool = True) -> subprocess.CompletedProcess:
        proc = self._dispatch(argv, input_bytes)
        if check and proc.returncode != 0:
            raise protocol_fixtures.HostCommandError(f"{' '.join(argv)} exited {proc.returncode}")
        return proc

    def _dispatch(self, argv: List[str], input_bytes: Optional[bytes]) -> subprocess.CompletedProcess:
        verb, path = argv[0], argv[-1]
        if verb == "cat":
            return self._result(argv, self.files[path][0]) if path in self.files else self._result(argv, rc=1)
        if verb == "tee":
            mode = self.files[path][1] if path in self.files else 0o644
            self.files[path] = (input_bytes or b"", mode)
            return self._result(argv, input_bytes or b"")
        if verb == "chmod":
            if path in self.files and path not in self.chmod_frozen:
                self.files[path] = (self.files[path][0], int(argv[1], 8))
            return self._result(argv)
        if verb == "stat":
            if path not in self.files:
                return self._result(argv, rc=1)
            data, mode = self.files[path]
            return self._result(argv, stdout=(f"{mode:o}" if argv[2] == "%a" else str(len(data))).encode())
        if verb == "sha256sum":
            if path not in self.files:
                return self._result(argv, rc=1)
            digest = hashlib.sha256(self.files[path][0]).hexdigest()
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
            found = binaries.get(argv[7])
            return self._result(argv, stdout=(found + "\n").encode(), rc=0 if found else 1)
        if script == 'mv "$1" "$2"':
            src, dst = argv[7], argv[8]
            for binary, current in list(binaries.items()):
                if current in (src, dst):
                    binaries[binary] = dst if current == src else src
                    return self._result(argv)
            return self._result(argv, rc=1)
        if script.startswith("test "):
            flag, target = script.split()[1], argv[7]
            present = target in binaries.values()
            if flag == "-f":
                return self._result(argv, rc=0 if present else 1)
            if flag == "-x":
                return self._result(argv, rc=0 if present and not target.endswith(".e2e-hidden") else 1)
        return self._result(argv, rc=1)


@pytest.fixture
def host(monkeypatch: pytest.MonkeyPatch) -> FakeHost:
    fake = FakeHost()
    monkeypatch.setattr(protocol_fixtures, "_sudo", fake.run)
    protocol_fixtures._DISABLED_CLI_MODES.clear()
    protocol_fixtures._HIDDEN_AWG_BINARIES.clear()
    yield fake
    protocol_fixtures._DISABLED_CLI_MODES.clear()
    protocol_fixtures._HIDDEN_AWG_BINARIES.clear()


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
    assert evidence["cli_version"] == "mtproxyl 1.2.3"
    assert evidence["cli_sha256"] == hashlib.sha256(b"binary").hexdigest()
    assert evidence["cli_size"] == len(b"binary")
    host.version_output[cli] = (1, "usage: mtproxyl\n")
    assert protocol_fixtures.telemt_version_evidence()["cli_version"] == ""


def test_select_awg_container_requires_exactly_one() -> None:
    assert protocol_fixtures.select_awg_container(["amnezia-awg2", "amnezia-xray"]) == "amnezia-awg2"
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


def _set_qualification(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("E2E_TESTING", "true")


def _fake_version() -> Dict[str, Any]:
    return {"cli_path": "x", "cli_sha256": "y", "cli_size": 1, "cli_version": "v"}


def _patch_check(monkeypatch: pytest.MonkeyPatch, check: Any) -> None:
    monkeypatch.setattr(protocol_fixtures, "_post_check", check)


def _patch_post(monkeypatch: pytest.MonkeyPatch, post: Any) -> None:
    monkeypatch.setattr(protocol_fixtures, "api_post", post)


def test_ensure_telemt_present_reuses_running_and_skips_install(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_qualification(monkeypatch)
    calls: List[Any] = []
    _patch_check(monkeypatch, lambda *a: {"connection": "ok", "protocols": {"telemt": dict(TELEMT_RUNNING)}})
    _patch_post(monkeypatch, lambda *a, **k: calls.append(a) or {"status": 200, "body": {}})
    monkeypatch.setattr(protocol_fixtures, "telemt_version_evidence", _fake_version)
    record = protocol_fixtures.ensure_telemt_present(object(), "http://panel", "csrf", 1)
    assert (record["reused"], record["state_before"], record["state_after"]) == (True, "running", "running")
    assert (record["install_status"], calls) == (None, [])


@pytest.mark.parametrize(
    "entry, message",
    [
        pytest.param(UNKNOWN_MARKER, "refusing to reuse a stopped installation", id="unknown"),
        pytest.param(TELEMT_STOPPED, "refusing to reuse a stopped installation", id="stopped"),
    ],
)
def test_ensure_telemt_present_refuses_unusable_states(
    monkeypatch: pytest.MonkeyPatch, entry: Dict[str, Any], message: str
) -> None:
    _set_qualification(monkeypatch)
    calls: List[Any] = []
    _patch_check(monkeypatch, lambda *a: {"connection": "ok", "protocols": {"telemt": dict(entry)}})
    _patch_post(monkeypatch, lambda *a, **k: calls.append(a) or {"status": 200, "body": {}})
    monkeypatch.setattr(protocol_fixtures, "CHECK_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(protocol_fixtures, "CHECK_POLL_TIMEOUT_SECONDS", 0.01)
    with pytest.raises(pytest.fail.Exception, match=message):
        protocol_fixtures.ensure_telemt_present(object(), "http://panel", "csrf", 1)
    assert calls == []


def test_ensure_telemt_present_installs_absent_telemt_and_polls(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_qualification(monkeypatch)
    states = iter([TELEMT_ABSENT, TELEMT_ABSENT, TELEMT_RUNNING])
    posts: List[Dict[str, Any]] = []
    _patch_check(monkeypatch, lambda *a: {"connection": "ok", "protocols": {"telemt": dict(next(states))}})

    def fake_post(page: Any, url: str, data: Dict[str, Any], token: str, timeout: Optional[float] = None) -> Dict[str, Any]:
        posts.append({"url": url, "data": data, "token": token, "timeout": timeout})
        return {"status": 200, "body": {"status": "ok", "protocol": "telemt"}}

    _patch_post(monkeypatch, fake_post)
    monkeypatch.setattr(protocol_fixtures, "CHECK_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(protocol_fixtures, "CHECK_POLL_TIMEOUT_SECONDS", 5.0)
    monkeypatch.setattr(protocol_fixtures, "telemt_version_evidence", _fake_version)
    record = protocol_fixtures.ensure_telemt_present(object(), "http://panel/", "csrf", 1)
    assert (record["reused"], record["install_status"], record["state_after"]) == (False, 200, "running")
    assert posts == [{
        "url": "http://panel/api/servers/1/install",
        "data": {"protocol": "telemt", "port": "443"},
        "token": "csrf",
        "timeout": protocol_fixtures.INSTALL_TIMEOUT_MS,
    }]


def test_ensure_telemt_present_fails_closed_when_telemt_never_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_qualification(monkeypatch)
    checks = {"n": 0}

    def fake_check(*args: Any) -> Dict[str, Any]:
        checks["n"] += 1
        entry = TELEMT_ABSENT if checks["n"] == 1 else TELEMT_STOPPED
        return {"connection": "ok", "protocols": {"telemt": dict(entry)}}

    _patch_check(monkeypatch, fake_check)
    _patch_post(monkeypatch, lambda *a, **k: {"status": 200, "body": {}})
    monkeypatch.setattr(protocol_fixtures, "CHECK_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(protocol_fixtures, "CHECK_POLL_TIMEOUT_SECONDS", 0.01)
    with pytest.raises(pytest.fail.Exception, match="did not reach running"):
        protocol_fixtures.ensure_telemt_present(object(), "http://panel", "csrf", 1)


def test_ensure_telemt_present_fails_closed_on_install_error(monkeypatch: pytest.MonkeyPatch) -> None:
    _set_qualification(monkeypatch)
    _patch_check(monkeypatch, lambda *a: {"connection": "ok", "protocols": {"telemt": dict(TELEMT_ABSENT)}})
    _patch_post(monkeypatch, lambda *a, **k: {"status": 500, "body": {"error": "install_failed"}})
    with pytest.raises(pytest.fail.Exception, match="panel telemt install answered 500"):
        protocol_fixtures.ensure_telemt_present(object(), "http://panel", "csrf", 1)
