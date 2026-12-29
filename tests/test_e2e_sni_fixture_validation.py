"""Offline ownership, validation and prepare-order tests for the SNI fixture.

The fixture runs only on the disposable hosted runner, so these tests drive the
real ``validate()``, ``prepare()``, ``stub_resolv_conf()`` and ownership helpers
against an in-memory host boundary rooted in a temporary state directory. They
prove the early validation is read-only, fails closed with an exact reason for
every unowned prerequisite, and that ownership metadata is recorded before any
host mutation.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import pytest

from tests.e2e import sni_fixture as fixture
from tests.e2e import sni_listeners

RESPONDER_ARGV = ["python3", "-m", "tests.e2e.sni_fixture", "serve"]
REAL_VERIFIED_RESPONDER_PID = fixture._verified_responder_pid
PROC_HEADER = (
    "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt"
    "   uid  timeout inode\n"
)


def _proc_line(address: str, port: int, *, datagram: bool = False, state: str = "0A") -> str:
    """Format one /proc/net socket row for the requested endpoint."""
    raw = (
        "0" * 32
        if address == "::"
        else "".join(f"{int(part):02X}" for part in reversed(address.split(".")))
    )
    return (
        f"   0: {raw}:{port:04X} 00000000:0000 {state} 00000000:00000000 "
        f"00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0\n"
    )


def _empty_tables() -> Dict[str, str]:
    """Return one header-only kernel socket table per protocol family."""
    return {name: PROC_HEADER for name in sni_listeners.PROC_NET_TABLES}


def _fixture_listener_tables() -> Dict[str, str]:
    """Return kernel socket tables showing every listener serve() starts."""
    return {
        "tcp": PROC_HEADER
        + _proc_line(fixture.OK_ADDRESS, fixture.LISTEN_PORT)
        + _proc_line(fixture.BADCERT_ADDRESS, fixture.LISTEN_PORT),
        "tcp6": PROC_HEADER,
        "udp": PROC_HEADER + _proc_line(fixture.DNS_ADDRESS, 53, datagram=True, state="07"),
        "udp6": PROC_HEADER,
    }


def _ownership_data(
    state_dir: Path, host_ca: Path, claimed: Optional[Set[str]] = None
) -> Dict[str, object]:
    names = set(fixture.OWNED_RESOURCES if claimed is None else claimed)
    return {
        "schema": 1,
        "fixture": fixture.OWNERSHIP_TAG,
        "state_dir": str(state_dir),
        "interface": fixture.INTERFACE,
        "addresses": list(fixture.LOCAL_ADDRESSES),
        "host_ca": str(host_ca),
        "claimed": {name: name in names for name in fixture.OWNED_RESOURCES},
    }


class ValidateHost:
    """Read-only host boundary for validate and prepare with recorded calls."""

    def __init__(self, tmp_path: Path) -> None:
        self.state_dir = tmp_path / "state"
        self.ownership_path = self.state_dir / "ownership.json"
        self.nameserver = tmp_path / "resolv.conf"
        self.nameserver.write_text("nameserver 168.63.129.16\n", encoding="utf-8")
        self.host_ca = tmp_path / "nexus-sni-fixture-ca.crt"
        self.interface = False
        self.address_lines: List[str] = []
        self.sudo_ok = True
        self.tools: Dict[str, str] = {
            "openssl": "/usr/bin/openssl",
            "ip": "/usr/sbin/ip",
            "host": "/usr/bin/host",
        }
        self.proc_tables: Dict[str, str] = _empty_tables()
        self.proc_errors: Set[str] = set()
        self.proc_reads: List[str] = []
        self.commands: List[List[str]] = []
        self.sudo_calls: List[List[str]] = []
        self.responder_pid: Optional[int] = None

    def apply(self, monkeypatch: Any) -> "ValidateHost":
        monkeypatch.setattr(fixture, "STATE_DIR", self.state_dir)
        monkeypatch.setattr(fixture, "OWNERSHIP_PATH", self.ownership_path)
        monkeypatch.setattr(fixture, "PID_PATH", self.state_dir / "serve.pid")
        monkeypatch.setattr(fixture, "BACKUP_PATH", self.state_dir / "resolv.conf.bak")
        monkeypatch.setattr(fixture, "RECORDS_PATH", self.state_dir / "records.json")
        monkeypatch.setattr(fixture, "BUNDLE_PATH", self.state_dir / "ca-bundle.pem")
        monkeypatch.setattr(fixture, "PKI_DIR", self.state_dir / "pki")
        monkeypatch.setattr(fixture, "NAMESERVER_FILE", str(self.nameserver))
        monkeypatch.setattr(fixture, "HOST_CA_CERT", str(self.host_ca))
        monkeypatch.setattr(fixture, "_run", self.run)
        monkeypatch.setattr(fixture, "_sudo", self.sudo)
        monkeypatch.setattr(fixture.shutil, "which", lambda name: self.tools.get(name))
        monkeypatch.setattr(sni_listeners, "_read_table", self.read_table)
        monkeypatch.setattr(fixture, "_verified_responder_pid", self.verified_responder_pid)
        return self

    def run(self, cmd: List[str], check: bool = True) -> subprocess.CompletedProcess:
        self.commands.append(list(cmd))
        if cmd == ["sudo", "-n", "true"]:
            return subprocess.CompletedProcess(cmd, 0 if self.sudo_ok else 1, "", "")
        if cmd == ["ip", "link", "show", fixture.INTERFACE]:
            if self.interface:
                return subprocess.CompletedProcess(cmd, 0, f"9: {fixture.INTERFACE}: <UP>\n", "")
            return subprocess.CompletedProcess(
                cmd, 1, "", f'Device "{fixture.INTERFACE}" does not exist.\n'
            )
        if cmd == ["ip", "-o", "addr", "show"]:
            return subprocess.CompletedProcess(cmd, 0, "".join(self.address_lines), "")
        raise AssertionError(f"validate issued an unexpected host command: {cmd}")

    def sudo(self, cmd: List[str], check: bool = True) -> subprocess.CompletedProcess:
        self.sudo_calls.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    def read_table(self, name: str) -> str:
        """Return one synthetic kernel socket table, or refuse it like a broker."""
        self.proc_reads.append(name)
        if name in self.proc_errors:
            raise OSError(13, "Permission denied")
        return self.proc_tables.get(name, PROC_HEADER)

    def verified_responder_pid(self) -> Optional[int]:
        return self.responder_pid

    def write_ownership(self, claimed: Optional[Set[str]] = None) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.ownership_path.write_text(
            json.dumps(_ownership_data(self.state_dir, self.host_ca, claimed), indent=2) + "\n",
            encoding="utf-8",
        )


def _assert_no_mutation(host: ValidateHost, nameserver_before: str) -> None:
    assert not host.state_dir.exists()
    assert not host.host_ca.exists()
    assert host.sudo_calls == []
    assert host.nameserver.read_text(encoding="utf-8") == nameserver_before


def test_validate_clean_runner_is_read_only_and_reports_upstreams(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """A fresh runner passes with only read-only probes and no state mutation."""
    host = ValidateHost(tmp_path).apply(monkeypatch)
    result = fixture.validate()
    assert result == {
        "ownership": "absent",
        "upstreams": ["168.63.129.16"],
        "ports": "bindable",
    }
    _assert_no_mutation(host, "nameserver 168.63.129.16\n")
    assert all(command[0] in ("sudo", "ip") for command in host.commands)


@pytest.mark.parametrize(
    "failure", ["sudo", "tool", "resolver", "state", "interface", "address", "ca", "ports"]
)
def test_validate_fails_closed_with_exact_reason_and_no_mutation(
    monkeypatch: Any, tmp_path: Path, failure: str
) -> None:
    """Every prerequisite failure names its cause and leaves the host untouched."""
    host = ValidateHost(tmp_path).apply(monkeypatch)
    nameserver_before = host.nameserver.read_text(encoding="utf-8")
    expected = {
        "sudo": "passwordless sudo is unavailable",
        "tool": "missing tools on the runner: host",
        "resolver": "no forwardable upstream resolver.*127\\.0\\.0\\.1",
        "state": "without fixture ownership metadata",
        "interface": f"interface {fixture.INTERFACE} already exists",
        "address": f"fixture address {fixture.OK_ADDRESS} is already bound",
        "ca": "already exists and is not fixture-owned",
        "ports": "port occupancy check failed",
    }[failure]
    if failure == "sudo":
        host.sudo_ok = False
    elif failure == "tool":
        del host.tools["host"]
    elif failure == "resolver":
        host.nameserver.write_text("nameserver 127.0.0.1\n", encoding="utf-8")
        nameserver_before = "nameserver 127.0.0.1\n"
    elif failure == "state":
        host.state_dir.mkdir()
    elif failure == "interface":
        host.interface = True
    elif failure == "address":
        host.address_lines = [f"2: eth0    inet {fixture.OK_ADDRESS}/32 scope global eth0\n"]
    elif failure == "ca":
        host.host_ca.write_text("foreign-ca\n", encoding="utf-8")
    elif failure == "ports":
        host.proc_tables["tcp"] = PROC_HEADER + _proc_line("0.0.0.0", fixture.LISTEN_PORT)

    with pytest.raises(fixture.FixtureUnavailable, match=expected.replace("{", "{{")):
        fixture.validate()
    if failure not in ("state", "ca"):
        _assert_no_mutation(host, nameserver_before)
    else:
        assert host.sudo_calls == []
    assert not host.ownership_path.exists()


def test_validate_cli_reports_failure_reason_and_nonzero(
    monkeypatch: Any, tmp_path: Path, capsys: Any
) -> None:
    host = ValidateHost(tmp_path).apply(monkeypatch)
    host.interface = True
    assert fixture.main(["sni_fixture", "validate"]) == 1
    captured = capsys.readouterr()
    assert "controlled SNI fixture validation failed:" in captured.err
    assert f"interface {fixture.INTERFACE} already exists" in captured.err
    assert captured.out == ""


def test_validate_accepts_owned_prepared_state_and_verified_responder(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """The opted-in lifecycle validates verified responders with real listeners."""
    host = ValidateHost(tmp_path).apply(monkeypatch)
    host.write_ownership()
    host.interface = True
    host.address_lines = [
        f"9: {fixture.INTERFACE}    inet {address}/32 scope global {fixture.INTERFACE}\n"
        for address in fixture.LOCAL_ADDRESSES
    ]
    host.host_ca.write_text("fixture-ca\n", encoding="utf-8")
    host.responder_pid = 4321
    host.proc_tables = _fixture_listener_tables()
    result = fixture.validate()
    assert result["ownership"] == "prepared"
    assert result["ports"] == "fixture-responder"
    assert set(host.proc_reads) == set(sni_listeners.PROC_NET_TABLES)


def test_validate_rejects_unclaimed_ca_in_owned_state(monkeypatch: Any, tmp_path: Path) -> None:
    host = ValidateHost(tmp_path).apply(monkeypatch)
    host.write_ownership({"interface"})
    host.interface = True
    host.address_lines = [
        f"9: {fixture.INTERFACE}    inet {address}/32 scope global {fixture.INTERFACE}\n"
        for address in fixture.LOCAL_ADDRESSES
    ]
    host.host_ca.write_text("foreign-ca\n", encoding="utf-8")
    with pytest.raises(fixture.FixtureUnavailable, match="already exists and is not fixture-owned"):
        fixture.validate()


def _prepared_host(monkeypatch: Any, tmp_path: Path) -> ValidateHost:
    host = ValidateHost(tmp_path).apply(monkeypatch)
    host.write_ownership()
    host.interface = True
    host.address_lines = [
        f"9: {fixture.INTERFACE}    inet {address}/32 scope global {fixture.INTERFACE}\n"
        for address in fixture.LOCAL_ADDRESSES
    ]
    host.host_ca.write_text("fixture-ca\n", encoding="utf-8")
    return host


@pytest.mark.parametrize(
    "table,address,port,datagram",
    [
        ("tcp", "0.0.0.0", fixture.LISTEN_PORT, False),
        ("udp", "0.0.0.0", 53, True),
        ("tcp", fixture.OK_ADDRESS, fixture.LISTEN_PORT, False),
        ("tcp6", "::", fixture.LISTEN_PORT, False),
    ],
)
def test_validate_detects_preexisting_listener_without_fixture_addresses(
    monkeypatch: Any, tmp_path: Path, table: str, address: str, port: int, datagram: bool
) -> None:
    """Occupancy comes from kernel tables before prepare assigns any address."""
    host = ValidateHost(tmp_path).apply(monkeypatch)
    host.proc_tables[table] = PROC_HEADER + _proc_line(
        address, port, datagram=datagram, state="07" if datagram else "0A"
    )
    with pytest.raises(fixture.FixtureUnavailable, match="port occupancy check failed"):
        fixture.prepare()
    assert host.sudo_calls == []
    assert not host.ownership_path.exists()
    assert host.nameserver.read_text(encoding="utf-8") == "nameserver 168.63.129.16\n"


@pytest.mark.parametrize(
    "case,expected",
    [
        ("unreadable", "cannot inspect listening sockets via /proc/net/tcp"),
        ("missing-header", "cannot parse listening socket table /proc/net/tcp: missing header"),
        ("malformed-entry", "cannot parse listening socket table /proc/net/tcp: malformed entry"),
    ],
)
def test_validate_fails_closed_when_listener_table_is_unavailable_or_unparsed(
    monkeypatch: Any, tmp_path: Path, case: str, expected: str
) -> None:
    """An uncheckable port state is refused, never reported as bindable."""
    host = ValidateHost(tmp_path).apply(monkeypatch)
    if case == "unreadable":
        host.proc_errors.add("tcp")
    elif case == "missing-header":
        host.proc_tables["tcp"] = "not a kernel socket table\n"
    else:
        host.proc_tables["tcp"] = PROC_HEADER + "   0: truncated\n"
    with pytest.raises(fixture.FixtureUnavailable, match=re.escape(expected)):
        fixture.validate()
    assert host.sudo_calls == []
    assert not host.ownership_path.exists()


@pytest.mark.parametrize(
    "missing,expected",
    [
        ("udp", f"UDP {fixture.DNS_ADDRESS}:53"),
        ("ok", f"TCP {fixture.OK_ADDRESS}:{fixture.LISTEN_PORT}"),
        ("badcert", f"TCP {fixture.BADCERT_ADDRESS}:{fixture.LISTEN_PORT}"),
    ],
)
def test_validate_prepared_responder_requires_actual_listeners(
    monkeypatch: Any, tmp_path: Path, missing: str, expected: str
) -> None:
    """Owned argv and PID alone never admit the opted-in lifecycle."""
    host = _prepared_host(monkeypatch, tmp_path)
    host.responder_pid = 4321
    tables = _fixture_listener_tables()
    if missing == "udp":
        tables["udp"] = PROC_HEADER
    elif missing == "ok":
        tables["tcp"] = PROC_HEADER + _proc_line(fixture.BADCERT_ADDRESS, fixture.LISTEN_PORT)
    else:
        tables["tcp"] = PROC_HEADER + _proc_line(fixture.OK_ADDRESS, fixture.LISTEN_PORT)
    host.proc_tables = tables
    with pytest.raises(fixture.FixtureUnavailable, match=re.escape(expected)):
        fixture.validate()


@pytest.mark.parametrize("verified", [True, False])
def test_validate_requires_verified_responder_listeners_and_checks_occupancy_otherwise(
    monkeypatch: Any, tmp_path: Path, verified: bool
) -> None:
    host = _prepared_host(monkeypatch, tmp_path)
    monkeypatch.setattr(fixture, "_verified_responder_pid", REAL_VERIFIED_RESPONDER_PID)
    monkeypatch.setattr(fixture, "PID_PATH", host.state_dir / "serve.pid")
    fixture.PID_PATH.write_text("4321\n", encoding="utf-8")
    monkeypatch.setattr(
        fixture,
        "_pid_cmdline",
        (lambda pid: RESPONDER_ARGV) if verified else (lambda pid: None),
    )
    if verified:
        host.proc_tables = _fixture_listener_tables()
    result = fixture.validate()
    assert result["ports"] == ("fixture-responder" if verified else "bindable")
    assert set(host.proc_reads) == set(sni_listeners.PROC_NET_TABLES)


def _snapshot_state(host: ValidateHost) -> Dict[str, str]:
    """Return every file under the fixture state directory with its content."""
    return {
        str(path.relative_to(host.state_dir)): path.read_text(encoding="utf-8")
        for path in sorted(host.state_dir.rglob("*"))
        if path.is_file()
    }


def _assert_validation_read_only(host: ValidateHost, snapshot: Dict[str, str]) -> None:
    assert host.sudo_calls == []
    assert host.nameserver.read_text(encoding="utf-8") == "nameserver 168.63.129.16\n"
    assert _snapshot_state(host) == snapshot


def test_require_ready_refuses_unprepared_runner_without_mutation(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """Strict lifecycle admission never treats a fresh runner as ready."""
    host = ValidateHost(tmp_path).apply(monkeypatch)
    with pytest.raises(fixture.FixtureUnavailable, match="without fixture ownership metadata"):
        fixture.validate(require_ready=True)
    _assert_no_mutation(host, "nameserver 168.63.129.16\n")


@pytest.mark.parametrize("case", ["missing-pid", "unverifiable-pid", "foreign-pid"])
def test_require_ready_refuses_prepared_owned_state_without_verified_responder(
    monkeypatch: Any, tmp_path: Path, case: str
) -> None:
    """Prepared state and a retained PID alone must not admit the lifecycle."""
    host = _prepared_host(monkeypatch, tmp_path)
    monkeypatch.setattr(fixture, "_verified_responder_pid", REAL_VERIFIED_RESPONDER_PID)
    monkeypatch.setattr(fixture, "PID_PATH", host.state_dir / "serve.pid")
    if case != "missing-pid":
        fixture.PID_PATH.write_text("4321\n", encoding="utf-8")
        argv = None if case == "unverifiable-pid" else ["sleep", "4321"]
        monkeypatch.setattr(fixture, "_pid_cmdline", lambda _pid: argv)
    snapshot = _snapshot_state(host)
    with pytest.raises(
        fixture.FixtureUnavailable,
        match=re.escape("controlled SNI fixture requires a verified owned responder"),
    ):
        fixture.validate(require_ready=True)
    _assert_validation_read_only(host, snapshot)


@pytest.mark.parametrize(
    "missing,expected",
    [
        ("udp", f"UDP {fixture.DNS_ADDRESS}:{fixture.DNS_PORT}"),
        ("ok", f"TCP {fixture.OK_ADDRESS}:{fixture.LISTEN_PORT}"),
        ("badcert", f"TCP {fixture.BADCERT_ADDRESS}:{fixture.LISTEN_PORT}"),
    ],
)
def test_require_ready_requires_each_listener_for_a_verified_responder(
    monkeypatch: Any, tmp_path: Path, missing: str, expected: str
) -> None:
    host = _prepared_host(monkeypatch, tmp_path)
    host.responder_pid = 4321
    tables = _fixture_listener_tables()
    if missing == "udp":
        tables["udp"] = PROC_HEADER
    elif missing == "ok":
        tables["tcp"] = PROC_HEADER + _proc_line(fixture.BADCERT_ADDRESS, fixture.LISTEN_PORT)
    else:
        tables["tcp"] = PROC_HEADER + _proc_line(fixture.OK_ADDRESS, fixture.LISTEN_PORT)
    host.proc_tables = tables
    snapshot = _snapshot_state(host)
    with pytest.raises(fixture.FixtureUnavailable, match=re.escape(expected)):
        fixture.validate(require_ready=True)
    _assert_validation_read_only(host, snapshot)


def test_require_ready_accepts_prepared_verified_responder_with_all_listeners(
    monkeypatch: Any, tmp_path: Path
) -> None:
    host = _prepared_host(monkeypatch, tmp_path)
    host.responder_pid = 4321
    host.proc_tables = _fixture_listener_tables()
    snapshot = _snapshot_state(host)
    result = fixture.validate(require_ready=True)
    assert result == {
        "ownership": "prepared",
        "upstreams": ["168.63.129.16"],
        "ports": "fixture-responder",
    }
    assert set(host.proc_reads) == set(sni_listeners.PROC_NET_TABLES)
    _assert_validation_read_only(host, snapshot)


def test_validate_cli_require_ready_refuses_unverified_responder_nonzero(
    monkeypatch: Any, tmp_path: Path, capsys: Any
) -> None:
    host = _prepared_host(monkeypatch, tmp_path)
    monkeypatch.setattr(fixture, "_verified_responder_pid", REAL_VERIFIED_RESPONDER_PID)
    monkeypatch.setattr(fixture, "PID_PATH", host.state_dir / "serve.pid")
    fixture.PID_PATH.write_text("4321\n", encoding="utf-8")
    monkeypatch.setattr(fixture, "_pid_cmdline", lambda _pid: None)
    snapshot = _snapshot_state(host)
    assert fixture.main(["sni_fixture", "validate", "--require-ready"]) == 1
    captured = capsys.readouterr()
    assert "controlled SNI fixture validation failed:" in captured.err
    assert "controlled SNI fixture requires a verified owned responder" in captured.err
    assert captured.out == ""
    _assert_validation_read_only(host, snapshot)


def test_validate_cli_require_ready_accepts_healthy_responder(
    monkeypatch: Any, tmp_path: Path, capsys: Any
) -> None:
    host = _prepared_host(monkeypatch, tmp_path)
    host.responder_pid = 4321
    host.proc_tables = _fixture_listener_tables()
    assert fixture.main(["sni_fixture", "validate", "--require-ready"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed == {
        "validate": {
            "ownership": "prepared",
            "upstreams": ["168.63.129.16"],
            "ports": "fixture-responder",
        }
    }


@pytest.mark.parametrize("preexisting", ["state", "interface", "ca"])
def test_prepare_refuses_preexisting_unowned_resources_before_mutating(
    monkeypatch: Any, tmp_path: Path, preexisting: str
) -> None:
    """prepare() calls the same validation and mutates nothing on refusal."""
    host = ValidateHost(tmp_path).apply(monkeypatch)
    if preexisting == "state":
        host.state_dir.mkdir()
        expected = "without fixture ownership metadata"
    elif preexisting == "interface":
        host.interface = True
        expected = "already exists and is not fixture-owned"
    else:
        host.host_ca.write_text("foreign-ca\n", encoding="utf-8")
        expected = "already exists and is not fixture-owned"
    with pytest.raises(fixture.FixtureUnavailable, match=expected):
        fixture.prepare()
    assert host.sudo_calls == []
    assert not host.ownership_path.exists()


def test_prepare_records_ownership_before_each_host_mutation(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """Ownership is on disk and claimed before interface creation and CA install."""
    host = ValidateHost(tmp_path).apply(monkeypatch)
    events: List[str] = []
    initial_ownership: List[bool] = []

    def record_interface() -> None:
        ownership = fixture.read_ownership()
        assert ownership is not None
        assert host.ownership_path.is_file()
        initial_ownership.append(True)
        events.append(f"interface:{ownership['claimed']['interface']}")

    def record_pki() -> List[str]:
        ownership = fixture.read_ownership()
        assert ownership is not None
        assert ownership["claimed"]["host_ca"] is True
        pki = fixture.PKI_DIR
        pki.mkdir(parents=True, exist_ok=True)
        (pki / "ca.pem").write_text("fixture-ca\n", encoding="utf-8")
        events.append("pki")
        return ["ca"]

    real_sudo = host.sudo

    def record_sudo(cmd: List[str], check: bool = True) -> subprocess.CompletedProcess:
        ownership = fixture.read_ownership()
        assert ownership is not None
        assert ownership["claimed"]["host_ca"] is True
        events.append(f"sudo:{cmd[0]}")
        return real_sudo(cmd, check)

    monkeypatch.setattr(fixture, "ensure_local_addresses", record_interface)
    monkeypatch.setattr(fixture, "generate_pki", record_pki)
    monkeypatch.setattr(fixture, "_sudo", record_sudo)
    monkeypatch.setattr(fixture, "assert_local_routes", lambda: {})
    result = fixture.prepare()
    assert initial_ownership == [True]
    assert events[0].startswith("interface:True")
    assert events.index("interface:True") < events.index("pki") < events.index("sudo:install")
    assert result == {"routes": {}, "bundle": str(fixture.BUNDLE_PATH), "pki": ["ca"]}
    ownership = fixture.read_ownership()
    assert ownership is not None
    assert ownership["claimed"] == {
        "interface": True,
        "host_ca": True,
        "resolver": False,
        "responder": False,
    }
    assert host.nameserver.read_text(encoding="utf-8") == "nameserver 168.63.129.16\n"


def test_stub_resolv_conf_refuses_without_fixture_ownership(
    monkeypatch: Any, tmp_path: Path
) -> None:
    """A valid resolver alone is not enough to mutate /etc/resolv.conf."""
    host = ValidateHost(tmp_path).apply(monkeypatch)
    monkeypatch.setattr(fixture, "STATE_DIR", tmp_path)
    monkeypatch.setattr(fixture, "BACKUP_PATH", tmp_path / "resolv.conf.bak")
    with pytest.raises(fixture.FixtureUnavailable, match="ownership metadata is missing"):
        fixture.stub_resolv_conf()
    assert not (tmp_path / "resolv.conf.bak").exists()
    assert host.nameserver.read_text(encoding="utf-8") == "nameserver 168.63.129.16\n"
    assert host.sudo_calls == []


def test_stub_resolv_conf_claims_resolver_before_mutation(monkeypatch: Any, tmp_path: Path) -> None:
    host = ValidateHost(tmp_path).apply(monkeypatch)
    host.write_ownership()
    claimed_at_sudo: List[bool] = []
    real_sudo = host.sudo

    def record_sudo(cmd: List[str], check: bool = True) -> subprocess.CompletedProcess:
        ownership = fixture.read_ownership()
        assert ownership is not None
        claimed_at_sudo.append(bool(ownership["claimed"]["resolver"]))
        assert fixture.BACKUP_PATH.is_file()
        return real_sudo(cmd, check)

    monkeypatch.setattr(fixture, "_sudo", record_sudo)
    result = fixture.stub_resolv_conf()
    assert result["upstreams"] == ["168.63.129.16"]
    assert claimed_at_sudo and all(claimed_at_sudo)
    ownership = fixture.read_ownership()
    assert ownership is not None
    assert ownership["claimed"]["resolver"] is True
    assert fixture.BACKUP_PATH.is_file()
