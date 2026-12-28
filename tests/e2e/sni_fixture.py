"""Controlled SNI target for the hosted Lifecycle E2E runner (issue #1135).

Serves one RFC 2606 ``sni-fixture.test`` zone from a stub resolver and TLS 1.3 /
ALPN ``h2`` listeners on policy-passing literals bound as /32 addresses on a
dummy interface, so the kernel's local route table delivers every connection and
no packet leaves the host. ``203.0.113.10`` is the policy-refused negative
control: answered by the zone, never bound, refused by ``DestinationAllowed``.
Standard library only (plus the ``openssl`` CLI for the per-run test CA). Every
host mutation is confined to the disposable runner, restores what it saved and
fails closed before serving or stubbing anything it cannot prove.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from tests.e2e import sni_listeners

ZONE = "sni-fixture.test"
OK_HOST, BADCERT_HOST = "sni-ok.sni-fixture.test", "sni-badcert.sni-fixture.test"
DEAD_HOST, MOVED_HOST = "sni-dead.sni-fixture.test", "sni-moved.sni-fixture.test"
REFUSED_HOST = "sni-refused.sni-fixture.test"
FIXTURE_HOSTS = (OK_HOST, BADCERT_HOST, DEAD_HOST, MOVED_HOST, REFUSED_HOST)
OK_ADDRESS, BADCERT_ADDRESS = "203.0.114.10", "203.0.114.11"
DEAD_ADDRESS, REFUSED_ADDRESS = "203.0.114.12", "203.0.113.10"
LOCAL_ADDRESSES = (OK_ADDRESS, BADCERT_ADDRESS, DEAD_ADDRESS)
DNS_ADDRESS, DNS_PORT, LISTEN_PORT, INTERFACE = "127.0.0.90", 53, 443, "nexus-sni0"
NAMESERVER_FILE = "/etc/resolv.conf"
# A GitHub-hosted Ubuntu runner points /etc/resolv.conf at the systemd-resolved
# loopback stub, which itself names no routable server. systemd-resolved records
# the real upstreams in its own file and keeps serving the stub address.
SYSTEMD_UPSTREAM_FILE = "/run/systemd/resolve/resolv.conf"
SYSTEMD_STUB_ADDRESSES = ("127.0.0.53", "127.0.0.54")
HOST_CA_CERT = "/usr/local/share/ca-certificates/nexus-sni-fixture-ca.crt"
RESOLV_CONTENT = f"nameserver {DNS_ADDRESS}\noptions timeout:2 attempts:2\n"
STATE_DIR = Path(os.environ.get("SNI_FIXTURE_DIR", str(Path.home() / "sni-fixture")))
PKI_DIR = STATE_DIR / "pki"
RECORDS_PATH, BUNDLE_PATH = STATE_DIR / "records.json", STATE_DIR / "ca-bundle.pem"
BACKUP_PATH, PID_PATH, READY_PATH = (
    STATE_DIR / "resolv.conf.bak",
    STATE_DIR / "serve.pid",
    STATE_DIR / "ready",
)
OWNERSHIP_PATH = STATE_DIR / "ownership.json"
OWNERSHIP_TAG = "nexus-sni-fixture"
OWNED_RESOURCES = ("interface", "host_ca", "resolver", "responder")
FIXTURE_ENDPOINTS = (
    (DNS_ADDRESS, DNS_PORT, True),
    (OK_ADDRESS, LISTEN_PORT, False),
    (BADCERT_ADDRESS, LISTEN_PORT, False),
)


class FixtureUnavailable(RuntimeError):
    """The disposable-runner preconditions for this fixture are not met."""


def _new_ownership() -> Dict[str, object]:
    return {
        "schema": 1,
        "fixture": OWNERSHIP_TAG,
        "state_dir": str(STATE_DIR),
        "interface": INTERFACE,
        "addresses": list(LOCAL_ADDRESSES),
        "host_ca": HOST_CA_CERT,
        "claimed": {name: False for name in OWNED_RESOURCES},
    }


def _write_ownership(data: Dict[str, object]) -> None:
    temp = OWNERSHIP_PATH.with_suffix(".tmp")
    temp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temp, OWNERSHIP_PATH)


def read_ownership() -> Optional[Dict[str, Any]]:
    """Return validated fixture ownership metadata, or None when absent/unowned."""
    try:
        data = json.loads(OWNERSHIP_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    claimed = data.get("claimed") if isinstance(data, dict) else None
    if (
        not isinstance(data, dict)
        or data.get("schema") != 1
        or data.get("fixture") != OWNERSHIP_TAG
        or data.get("state_dir") != str(STATE_DIR)
        or data.get("interface") != INTERFACE
        or list(data.get("addresses") or []) != list(LOCAL_ADDRESSES)
        or data.get("host_ca") != HOST_CA_CERT
        or not isinstance(claimed, dict)
        or any(claimed.get(name) not in (True, False) for name in OWNED_RESOURCES)
    ):
        return None
    return data


def claim_owned(resource: str) -> Dict[str, object]:
    """Record that the fixture owns one resource before mutating it."""
    data = read_ownership()
    if data is None:
        raise FixtureUnavailable(
            "fixture ownership metadata is missing; refusing to mutate the host"
        )
    claimed = data["claimed"]
    if claimed[resource] is not True:
        claimed[resource] = True
        _write_ownership(data)
    return data


def default_records() -> Dict[str, List[str]]:
    """Return the fixture zone answers: four local names and one control."""
    return {
        OK_HOST: [OK_ADDRESS],
        BADCERT_HOST: [BADCERT_ADDRESS],
        DEAD_HOST: [DEAD_ADDRESS],
        MOVED_HOST: [OK_ADDRESS],
        REFUSED_HOST: [REFUSED_ADDRESS],
    }


def validate_records(records: object) -> Dict[str, List[str]]:
    """Refuse any answer outside the fixture set; only the control is special.

    The responder and the record writer share this validation, so a record file
    can never make the zone answer a name the fixture does not own or an
    address outside the locally bound set.
    """
    if not isinstance(records, dict):
        raise ValueError("records must be an object of name -> address list")
    validated: Dict[str, List[str]] = {}
    for name, answers in records.items():
        key = str(name).strip().rstrip(".").lower()
        if not (key == ZONE or key.endswith("." + ZONE)):
            raise ValueError(f"record {name!r} is outside the fixture zone {ZONE}")
        if not isinstance(answers, list) or not answers:
            raise ValueError(f"record {key} must carry at least one address")
        for value in answers:
            if not isinstance(value, str) or not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", value):
                raise ValueError(f"record {key} answer {value!r} is not an IPv4 literal")
            if value in LOCAL_ADDRESSES or (key == REFUSED_HOST and value == REFUSED_ADDRESS):
                continue
            raise ValueError(f"record {key} answer {value} is outside the local fixture set")
        validated[key] = list(answers)
    return validated


def read_records() -> Dict[str, List[str]]:
    """Read and validate the current record file."""
    return validate_records(json.loads(RECORDS_PATH.read_text(encoding="utf-8")))


def write_records(records: Dict[str, List[str]]) -> Dict[str, List[str]]:
    """Validate and atomically replace the record file the responder reads."""
    validated = validate_records(records)
    temp = RECORDS_PATH.with_suffix(".tmp")
    temp.write_text(json.dumps(validated, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(temp, RECORDS_PATH)
    return validated


def flip_record(host: str, address: str) -> Dict[str, List[str]]:
    """Point one fixture name at another address (the changed-DNS case)."""
    records = read_records()
    records[host.strip().rstrip(".").lower()] = [address]
    return write_records(records)


def _parse_question(packet: bytes) -> Optional[Tuple[int, int, str, int, int]]:
    """Return (id, flags, name, qtype, question_end) for one IN question."""
    if len(packet) < 12 or struct.unpack("!H", packet[4:6])[0] != 1:
        return None
    qid, flags = struct.unpack("!HH", packet[:4])
    offset, labels = 12, []
    while True:
        if offset >= len(packet):
            return None
        length = packet[offset]
        offset += 1
        if length == 0:
            break
        if length > 63 or offset + length > len(packet):
            return None
        labels.append(packet[offset : offset + length].decode("ascii", "replace"))
        offset += length
    if offset + 4 > len(packet):
        return None
    qtype, qclass = struct.unpack("!HH", packet[offset : offset + 4])
    return (qid, flags, ".".join(labels).lower(), qtype, offset + 4) if qclass == 1 else None


def _encode_name(name: str) -> bytes:
    labels = [part.encode("ascii") for part in name.rstrip(".").lower().split(".")]
    return b"".join(bytes([len(part)]) + part for part in labels) + b"\x00"


def _soa_record() -> bytes:
    """Return the zone SOA record that proves a terminal negative answer."""
    rdata = (
        _encode_name("ns." + ZONE)
        + _encode_name("hostmaster." + ZONE)
        + struct.pack("!IIIII", 1, 3600, 600, 86400, 300)
    )
    return _encode_name(ZONE) + struct.pack("!HHIH", 6, 1, 300, len(rdata)) + rdata


def build_dns_reply(packet: bytes, records: Dict[str, List[str]]) -> Optional[bytes]:
    """Answer one in-zone query from ``records``; raise LookupError off-zone.

    ``AAAA`` (any type other than A) is NOERROR with the zone SOA in the
    authority section and no answers: the terminal negative answer the
    deployment-host resolver requires. An unknown in-zone name is NXDOMAIN with
    the same SOA. Neither reply carries a delegation (NS) record.
    """
    parsed = _parse_question(packet)
    if parsed is None:
        return None
    qid, flags, name, qtype, question_end = parsed
    if not (name == ZONE or name.endswith("." + ZONE)):
        raise LookupError(name)
    rcode, answers, authority = 0, [], []
    if name not in records:
        rcode, authority = 3, [_soa_record()]
    elif qtype == 1:
        owner = _encode_name(name)
        answers = [
            owner + struct.pack("!HHIH", 1, 1, 300, 4) + socket.inet_aton(address)
            for address in records[name]
        ]
    else:
        authority = [_soa_record()]
    header = struct.pack(
        "!HHHHHH", qid, 0x8400 | (flags & 0x0100) | rcode, 1, len(answers), len(authority), 0
    )
    return header + packet[12:question_end] + b"".join(answers) + b"".join(authority)


def _run(cmd: List[str], check: bool = True):
    """Run one host command with a bounded timeout."""
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if check and result.returncode != 0:
        raise FixtureUnavailable(
            f"{cmd[0]} exited {result.returncode}: {(result.stderr or '').strip()[:200]}"
        )
    return result


def _sudo(cmd: List[str], check: bool = True):
    """Run one host command through passwordless sudo."""
    return _run(["sudo", "-n", *cmd], check=check)


def require_runner() -> None:
    """Fail closed unless sudo, openssl, ip and the DNS utility are available."""
    if _run(["sudo", "-n", "true"], check=False).returncode != 0:
        raise FixtureUnavailable("passwordless sudo is unavailable; the fixture refuses to run")
    missing = [name for name in ("openssl", "ip", "host") if not shutil.which(name)]
    if missing:
        raise FixtureUnavailable("missing tools on the runner: " + ", ".join(missing))


def _interface_exists() -> bool:
    shown = _run(["ip", "link", "show", INTERFACE], check=False)
    if shown.returncode == 0:
        return True
    message = f"{shown.stdout or ''}{shown.stderr or ''}".strip()
    lowered = message.lower()
    if "does not exist" in lowered or "cannot find device" in lowered:
        return False
    raise FixtureUnavailable(f"cannot inspect interface {INTERFACE}: {message[:200]!r}")


def _bound_fixture_addresses() -> Dict[str, str]:
    shown = _run(["ip", "-o", "addr", "show"], check=False)
    if shown.returncode != 0:
        raise FixtureUnavailable(
            f"cannot inspect host addresses: {(shown.stderr or '').strip()[:200]!r}"
        )
    bound: Dict[str, str] = {}
    for line in shown.stdout.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        for token in parts[2:]:
            address = token.split("/", 1)[0]
            if "/" in token and address in LOCAL_ADDRESSES:
                bound[address] = parts[1]
    return bound


def _verified_responder_pid() -> Optional[int]:
    ownership = read_ownership()
    if ownership is None or not ownership["claimed"].get("responder") or not PID_PATH.is_file():
        return None
    raw = PID_PATH.read_text(encoding="utf-8").strip()
    if not raw.isdigit():
        return None
    argv = _pid_cmdline(int(raw))
    return int(raw) if argv is not None and _is_responder_argv(argv) else None


def _listening_sockets() -> List[sni_listeners.Listener]:
    """Return listening sockets from the kernel tables, failing closed."""
    return sni_listeners.read_listeners(error=FixtureUnavailable)


def _port_conflict(address: str, port: int, datagram: bool, share: bool) -> Optional[str]:
    """Return why a planned endpoint is occupied, read-only from kernel tables."""
    return sni_listeners.port_conflict(_listening_sockets(), address, port, datagram)


def validate(require_ready: bool = False) -> Dict[str, object]:
    """Validate fixture prerequisites; ``require_ready`` admits only a live responder."""
    require_runner()
    ownership = read_ownership()
    if ownership is None and (STATE_DIR.exists() or require_ready):
        raise FixtureUnavailable(f"{STATE_DIR} without fixture ownership metadata; refusing")
    backup, _servers, _upstreams = _resolver_state()
    claimed = ownership["claimed"] if ownership else {}
    if _interface_exists() and not claimed.get("interface"):
        raise FixtureUnavailable(
            f"interface {INTERFACE} already exists and is not fixture-owned; refusing to take it over"
        )
    for address, device in sorted(_bound_fixture_addresses().items()):
        if device != INTERFACE or not claimed.get("interface"):
            raise FixtureUnavailable(
                f"fixture address {address} is already bound to {device} and is not fixture-owned"
            )
    if Path(HOST_CA_CERT).exists() and not claimed.get("host_ca"):
        raise FixtureUnavailable(
            f"{HOST_CA_CERT} already exists and is not fixture-owned; refusing to take it over"
        )
    targets = [(DNS_ADDRESS, DNS_PORT, True, False)] + [
        (address, LISTEN_PORT, False, True) for address in LOCAL_ADDRESSES
    ]
    if _verified_responder_pid() is not None:
        missing = sni_listeners.missing_listeners(_listening_sockets(), FIXTURE_ENDPOINTS)
        if missing:
            raise FixtureUnavailable(
                "fixture responder is running without its intended listeners: " + ", ".join(missing)
            )
        ports = "fixture-responder"
    elif require_ready:
        raise FixtureUnavailable("controlled SNI fixture requires a verified owned responder")
    else:
        conflicts = [
            conflict for conflict in (_port_conflict(*target) for target in targets) if conflict
        ]
        if conflicts:
            raise FixtureUnavailable("port occupancy check failed: " + "; ".join(conflicts))
        ports = "bindable"
    return {
        "ownership": "prepared" if ownership else "absent",
        "upstreams": backup.get("upstreams", []),
        "ports": ports,
    }


def assert_local_routes() -> Dict[str, str]:
    """Assert every fixture literal is a local address; return the route lines."""
    observed: Dict[str, str] = {}
    for address in LOCAL_ADDRESSES:
        lines = _run(["ip", "route", "get", address]).stdout.strip().splitlines()
        line = lines[0].strip() if lines else ""
        if not line.startswith(f"local {address} "):
            raise FixtureUnavailable(
                f"{address} is not bound locally (ip route get: {line!r}); "
                "refusing to serve a non-local address"
            )
        observed[address] = line
    return observed


def ensure_local_addresses() -> None:
    """Create the dummy interface and bind the three /32 literals locally."""
    if _run(["ip", "link", "show", INTERFACE], check=False).returncode != 0:
        _sudo(["ip", "link", "add", INTERFACE, "type", "dummy"])
        _sudo(["ip", "link", "set", INTERFACE, "up"])
    for address in LOCAL_ADDRESSES:
        _sudo(["ip", "addr", "replace", f"{address}/32", "dev", INTERFACE])
    assert_local_routes()


def _openssl(args: List[str]) -> None:
    """Run one openssl subcommand and fail closed on any error."""
    _run(["openssl", *args])


def generate_pki() -> List[str]:
    """Generate the per-run EC P-256 test CA and the two server certificates."""
    PKI_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(PKI_DIR, 0o700)
    ca_key, ca_cert = PKI_DIR / "ca.key", PKI_DIR / "ca.pem"
    args = ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes"]
    args += ["-keyout", str(ca_key), "-out", str(ca_cert), "-days", "1"]
    args += ["-subj", "/CN=nexus-sni-fixture-ca", "-addext", "basicConstraints=critical,CA:TRUE"]
    args += ["-addext", "keyUsage=critical,keyCertSign,cRLSign"]
    _openssl(args)
    leaves = ["ca"]
    for label, names in (("leaf_ok", (OK_HOST, MOVED_HOST)), ("leaf_wrong", ("wrong." + ZONE,))):
        key, csr, cert, ext = (PKI_DIR / f"{label}.{s}" for s in ("key", "csr", "pem", "ext"))
        _openssl(
            ["genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", str(key)]
        )
        _openssl(["req", "-new", "-key", str(key), "-subj", f"/CN={names[0]}", "-out", str(csr)])
        ext.write_text(
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n"
            "extendedKeyUsage=serverAuth\nsubjectAltName="
            + ",".join(f"DNS:{name}" for name in names)
            + "\n",
            encoding="utf-8",
        )
        _openssl(
            [
                "x509",
                "-req",
                "-in",
                str(csr),
                "-CA",
                str(ca_cert),
                "-CAkey",
                str(ca_key),
                "-CAcreateserial",
                "-out",
                str(cert),
                "-days",
                "1",
                "-extfile",
                str(ext),
            ]
        )
        os.chmod(key, 0o600)
        leaves += [label, f"{label}_key"]
    return leaves


def _servers_in(content: str) -> List[str]:
    """Return the nameservers one resolver file names."""
    return [
        line.split()[1]
        for line in content.splitlines()
        if line.split()[:1] == ["nameserver"] and len(line.split()) >= 2
    ]


def _read_text(path: str) -> Optional[str]:
    """Return one resolver file's text, or None when it cannot be read."""
    try:
        return Path(path).read_text(encoding="utf-8")
    except OSError:
        return None


def _loopback(server: str) -> bool:
    """Return whether one nameserver address is a loopback literal."""
    return server.startswith("127.") or server == "::1"


def resolver_upstreams(
    primary: str, read: Optional[Callable[[str], Optional[str]]] = None
) -> List[str]:
    """Return the forwardable upstreams behind one runner resolver file.

    A GitHub-hosted Ubuntu runner points /etc/resolv.conf at the
    systemd-resolved loopback stub, so the primary file names no routable
    server. systemd-resolved records the real upstreams in its own resolver
    file, and the stub address itself stays a live local forwarder. Candidates
    are therefore the non-loopback servers the primary file names, then the
    servers systemd-resolved recorded, then that stub address. The fixture's
    own stub address is never a candidate, and an empty result means the
    caller must fail closed.
    """
    reader = _read_text if read is None else read
    servers = [server for server in _servers_in(primary) if server != DNS_ADDRESS]
    upstreams = [server for server in servers if not _loopback(server)]
    if any(server in SYSTEMD_STUB_ADDRESSES for server in servers):
        recorded = reader(SYSTEMD_UPSTREAM_FILE) or ""
        for server in _servers_in(recorded):
            if server != DNS_ADDRESS and not _loopback(server) and server not in upstreams:
                upstreams.append(server)
        for server in servers:
            if server in SYSTEMD_STUB_ADDRESSES and server not in upstreams:
                upstreams.append(server)
    return upstreams


def _resolver_state() -> Tuple[Dict[str, object], List[str], List[str]]:
    path = Path(NAMESERVER_FILE)
    if path.is_symlink():
        content = Path(os.path.realpath(path)).read_text(encoding="utf-8")
        backup: Dict[str, object] = {"symlink": os.readlink(path), "content": ""}
    elif path.is_file():
        content = path.read_text(encoding="utf-8")
        backup = {"symlink": None, "content": content}
    else:
        raise FixtureUnavailable(f"{NAMESERVER_FILE} is missing; refusing to stub the resolver")
    servers = _servers_in(content)
    upstreams = resolver_upstreams(content)
    if not upstreams:
        raise FixtureUnavailable(
            f"{NAMESERVER_FILE} names no forwardable upstream resolver "
            f"(servers={servers!r}, link={backup['symlink']!r}); refusing to stub"
        )
    backup["upstreams"] = upstreams
    return backup, servers, upstreams


def stub_resolv_conf() -> Dict[str, object]:
    """Point the runner's resolver at the fixture and save the previous state."""
    backup, servers, upstreams = _resolver_state()
    if read_ownership() is None:
        raise FixtureUnavailable(
            "fixture ownership metadata is missing; refusing to stub the resolver"
        )
    claim_owned("resolver")
    BACKUP_PATH.write_text(json.dumps(backup, indent=2) + "\n", encoding="utf-8")
    staged = STATE_DIR / "resolv.conf.fixture"
    staged.write_text(RESOLV_CONTENT, encoding="utf-8")
    _sudo(["rm", "-f", NAMESERVER_FILE])
    _sudo(["install", "-m", "644", str(staged), NAMESERVER_FILE])
    return {"servers": servers, "upstreams": upstreams, "link": backup["symlink"]}


def restore_resolv_conf() -> str:
    """Restore the saved resolver state once; return what was done."""
    if not BACKUP_PATH.is_file():
        return "already-restored"
    ownership = read_ownership()
    if ownership is None or not ownership["claimed"].get("resolver"):
        return "not-owned"
    backup = json.loads(BACKUP_PATH.read_text(encoding="utf-8"))
    _sudo(["rm", "-f", NAMESERVER_FILE], check=False)
    if backup.get("symlink"):
        _sudo(["ln", "-s", str(backup["symlink"]), NAMESERVER_FILE])
        BACKUP_PATH.unlink(missing_ok=True)
        return f"symlink:{backup['symlink']}"
    staged = STATE_DIR / "resolv.conf.restore"
    staged.write_text(str(backup.get("content", "")), encoding="utf-8")
    _sudo(["install", "-m", "644", str(staged), NAMESERVER_FILE])
    BACKUP_PATH.unlink(missing_ok=True)
    return "content"


def assert_resolver_points_at_fixture() -> None:
    """Fail closed unless the runner's resolver is the fixture's stub."""
    path = Path(NAMESERVER_FILE)
    servers = _servers_in(path.read_text(encoding="utf-8")) if path.is_file() else []
    if servers != [DNS_ADDRESS]:
        raise FixtureUnavailable(
            f"{NAMESERVER_FILE} names {servers!r}, not the fixture resolver {DNS_ADDRESS}"
        )


def _host_query(name: str, family: str, server: Optional[str] = None) -> str:
    """Run the deployment host's own resolver utility for one family."""
    cmd = ["host", "-v", "-t", family, name + "."] + ([server] if server else [])
    return _run(cmd, check=False).stdout


def assert_host_resolution() -> None:
    """Prove the deployment host's resolver sees both families as required."""
    a_out = _host_query(OK_HOST, "A")
    if "status: NOERROR" not in a_out or "ANSWER: 1" not in a_out or OK_ADDRESS not in a_out:
        raise FixtureUnavailable(f"resolver did not return the fixture A record: {a_out[-300:]!r}")
    aaaa_out = _host_query(OK_HOST, "AAAA").replace("\t", " ")
    if (
        "status: NOERROR" not in aaaa_out
        or "ANSWER: 0" not in aaaa_out
        or "AUTHORITY: 1" not in aaaa_out
        or " SOA " not in aaaa_out
    ):
        raise FixtureUnavailable(
            f"resolver did not prove the AAAA terminal negative: {aaaa_out[-300:]!r}"
        )


def _load_context(cert: Path, key: Path) -> ssl.SSLContext:
    """Build one TLS 1.3 / ALPN h2 server context for a fixture leaf."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(["h2", "http/1.1"])
    context.load_cert_chain(str(cert), str(key))
    return context


def _answer_tls(conn: socket.socket, context: ssl.SSLContext) -> None:
    """Complete one handshake, answer a plain HTTP/1.1 GET, then close."""
    try:
        conn.settimeout(5)
        with context.wrap_socket(conn, server_side=True) as tls:
            tls.settimeout(5)
            if tls.recv(512).startswith(b"GET "):
                tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
    except (OSError, ssl.SSLError):
        pass
    finally:
        conn.close()


def _serve_tls(sock: socket.socket, context: ssl.SSLContext, stop: threading.Event) -> None:
    """Accept TLS connections on one already-listening socket until stopped."""
    try:
        while not stop.is_set():
            try:
                conn, _peer = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=_answer_tls, args=(conn, context), daemon=True).start()
    finally:
        sock.close()


def _forward(packet: bytes) -> Optional[bytes]:
    """Relay one non-fixture query to the resolver the host had before."""
    backup = json.loads(BACKUP_PATH.read_text(encoding="utf-8")) if BACKUP_PATH.is_file() else {}
    for address in backup.get("upstreams", []):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream:
                upstream.settimeout(2.0)
                upstream.sendto(packet, (address, 53))
                return upstream.recvfrom(4096)[0]
        except OSError:
            continue
    return None


def _serve_dns(sock: socket.socket, stop: threading.Event) -> None:
    """Answer the fixture zone authoritatively and relay unrelated queries."""
    try:
        while not stop.is_set():
            try:
                packet, peer = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                reply = build_dns_reply(packet, read_records())
            except LookupError:
                reply = _forward(packet)
            except Exception:
                parsed = _parse_question(packet)
                reply = None
                if parsed is not None:
                    header = struct.pack("!HHHHHH", parsed[0], 0x8200, 1, 0, 0, 0)
                    reply = header + packet[12 : parsed[4]]
            if reply:
                try:
                    sock.sendto(reply, peer)
                except OSError:
                    continue
    finally:
        sock.close()


def prepare() -> Dict[str, object]:
    """Prepare the disposable runner: routes, PKI, CA stores and records."""
    validate()
    if not STATE_DIR.exists():
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        _write_ownership(_new_ownership())
    claim_owned("interface")
    ensure_local_addresses()
    claim_owned("host_ca")
    leaves = generate_pki()
    system = Path("/etc/ssl/certs/ca-certificates.crt").read_text(encoding="utf-8")
    bundled = system.rstrip("\n") + "\n" + (PKI_DIR / "ca.pem").read_text(encoding="utf-8")
    BUNDLE_PATH.write_text(bundled, encoding="utf-8")
    os.chmod(BUNDLE_PATH, 0o644)
    _sudo(["install", "-m", "644", str(PKI_DIR / "ca.pem"), HOST_CA_CERT])
    _sudo(["update-ca-certificates"])
    write_records(default_records())
    return {"routes": assert_local_routes(), "bundle": str(BUNDLE_PATH), "pki": leaves}


def serve(stop: Optional[threading.Event] = None) -> int:
    """Run the authoritative DNS responder and TLS listeners until signalled."""
    require_runner()
    routes = assert_local_routes()
    claim_owned("responder")
    stop = stop or threading.Event()
    signal.signal(signal.SIGTERM, lambda _signum, _frame: stop.set())
    signal.signal(signal.SIGINT, lambda _signum, _frame: stop.set())
    ok_ctx = _load_context(PKI_DIR / "leaf_ok.pem", PKI_DIR / "leaf_ok.key")
    wrong_ctx = _load_context(PKI_DIR / "leaf_wrong.pem", PKI_DIR / "leaf_wrong.key")
    try:
        dns_sock, ok_sock, wrong_sock = sni_listeners.bind_all(
            (
                (sni_listeners.bind_dns, (DNS_ADDRESS, DNS_PORT)),
                (sni_listeners.bind_tls, (OK_ADDRESS, LISTEN_PORT)),
                (sni_listeners.bind_tls, (BADCERT_ADDRESS, LISTEN_PORT)),
            )
        )
    except sni_listeners.ListenerStartError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    threads = [
        threading.Thread(target=_serve_dns, args=(dns_sock, stop), daemon=True),
        threading.Thread(target=_serve_tls, args=(ok_sock, ok_ctx, stop), daemon=True),
        threading.Thread(target=_serve_tls, args=(wrong_sock, wrong_ctx, stop), daemon=True),
    ]
    for thread in threads:
        thread.start()
    # The explicit-server query proves the responder before the stub resolver
    # exists; the stub itself is installed by the test module's fixture.
    probe = _host_query(OK_HOST, "A", server=DNS_ADDRESS)
    if OK_ADDRESS not in probe:
        stop.set()
        for thread in threads:
            thread.join(timeout=2)
        raise FixtureUnavailable(f"fixture DNS responder did not answer: {probe[-200:]!r}")
    PID_PATH.write_text(str(os.getpid()) + "\n", encoding="utf-8")
    READY_PATH.write_text(json.dumps(routes) + "\n", encoding="utf-8")
    while not stop.wait(0.5):
        pass
    READY_PATH.unlink(missing_ok=True)
    for thread in threads:
        thread.join(timeout=2)
    return 0


RESPONDER_TERM_TIMEOUT, RESPONDER_KILL_TIMEOUT = 5.0, 2.0


def _send_signal(pid: int, signum: int) -> None:
    """Send one signal to one pid; signal 0 is the existence probe."""
    os.kill(pid, signum)


def _pid_cmdline(pid: int) -> Optional[List[str]]:
    """Return the argv of one live process, or None when it cannot be read."""
    try:
        raw = Path(f"/proc/{pid}/cmdline").read_bytes()
    except OSError:
        return None
    return [part.decode("utf-8", "replace") for part in raw.split(b"\x00") if part]


def _is_responder_argv(argv: List[str]) -> bool:
    """Return whether one argv is this fixture's serve command."""
    return argv[-2:] == ["tests.e2e.sni_fixture", "serve"]


def _signal_responder(pid: int, raw: str, sig: str) -> str:
    """Signal the responder, through sudo when another user owns it.

    Returns "direct" or "sudo" for a delivered signal, "gone" when the pid no
    longer exists, and "error:..." when neither path could deliver it.
    """
    try:
        _send_signal(pid, signal.SIGKILL if sig == "KILL" else signal.SIGTERM)
        return "direct"
    except ProcessLookupError:
        return "gone"
    except PermissionError:
        result = _sudo(["kill", f"-{sig}", raw], check=False)
        if result.returncode == 0:
            return "sudo"
        message = (result.stderr or "").strip()[:120] or f"exit {result.returncode}"
        return f"error:sudo-kill-{sig}:{message}"


def _wait_for_exit(pid: int, timeout: float) -> bool:
    """Wait for one pid to disappear; EPERM means it still exists."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            _send_signal(pid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.1)


def _terminate_responders() -> str:
    """Stop the owned responder named by the pid file after verifying its argv.

    A root-owned responder is signalled through sudo; an unverifiable pid is
    never signalled and keeps its pid file for a later verified retry.
    """
    if not PID_PATH.is_file():
        return "not-running"
    ownership = read_ownership()
    if ownership is None or not ownership["claimed"].get("responder"):
        return "not-owned"
    raw = PID_PATH.read_text(encoding="utf-8").strip()
    if not raw.isdigit():
        PID_PATH.unlink(missing_ok=True)
        return "invalid-pid-file"
    pid = int(raw)
    observed = _pid_cmdline(pid)
    if observed is not None and not _is_responder_argv(observed):
        PID_PATH.unlink(missing_ok=True)
        return f"stale-pid:{pid}"
    if observed is None:
        try:
            _send_signal(pid, 0)
        except ProcessLookupError:
            PID_PATH.unlink(missing_ok=True)
            return "already-exited"
        except PermissionError:
            pass
        return f"unverified-pid:{pid}"
    delivered = _signal_responder(pid, raw, "TERM")
    if delivered == "gone":
        PID_PATH.unlink(missing_ok=True)
        return "already-exited"
    if delivered.startswith("error:"):
        return delivered
    if _wait_for_exit(pid, RESPONDER_TERM_TIMEOUT):
        PID_PATH.unlink(missing_ok=True)
        return f"terminated:{pid}:{delivered}"
    delivered = _signal_responder(pid, raw, "KILL")
    if delivered == "gone" or _wait_for_exit(pid, RESPONDER_KILL_TIMEOUT):
        PID_PATH.unlink(missing_ok=True)
        return f"killed:{pid}:{delivered}"
    return f"still-running:{pid}:{delivered}"


# Every value one restoration step may return once its action is confirmed
# complete. Anything else — ``error:...``, ``still-running:...``,
# ``preserved:pending:...`` — is an incomplete restoration and must fail the
# CLI and the owning test teardown instead of passing as success.
CLEANUP_SUCCESS_PREFIXES: Dict[str, Tuple[str, ...]] = {
    "resolv_conf": ("already-restored", "content", "symlink:", "not-owned"),
    "responders": (
        "not-running",
        "already-exited",
        "terminated:",
        "killed:",
        "stale-pid:",
        "invalid-pid-file",
        "not-owned",
    ),
    "interface": ("already-removed", "removed", "not-owned"),
    "host_ca": ("removed", "not-owned"),
    "state_dir": ("removed", "already-absent", "not-owned"),
}


def cleanup_failures(steps: Dict[str, str]) -> List[str]:
    """Return the restoration steps whose action is not confirmed complete."""
    return [
        name
        for name, value in steps.items()
        if not value.startswith(CLEANUP_SUCCESS_PREFIXES.get(name, ()))
    ]


def assert_cleanup_complete(steps: Dict[str, str]) -> None:
    """Raise unless every restoration step reached its confirmed-complete value."""
    incomplete = cleanup_failures(steps)
    if incomplete:
        raise FixtureUnavailable(
            f"fixture restoration is incomplete for {', '.join(incomplete)}: {steps}"
        )


def cleanup() -> Dict[str, str]:
    """Restore every host mutation in the documented order; idempotent.

    Recovery information stays until the action that needs it is confirmed
    complete: the resolver preimage until the resolver is restored, the pid
    file until the responder is observed gone, and the whole state directory
    while any step is still incomplete, so a later retry still has the identity
    and preimage it needs. ``cleanup_failures`` names the steps that did not
    complete, and a truly absent fixture still succeeds idempotently.
    """
    steps: Dict[str, str] = {}

    def step(name: str, action) -> None:
        try:
            steps[name] = str(action())
        except Exception as exc:  # cleanup reports, never raises
            steps[name] = f"error:{exc}"

    def drop_interface() -> str:
        ownership = read_ownership()
        if ownership is None or not ownership["claimed"].get("interface"):
            return "not-owned"
        if not _interface_exists():
            return "already-removed"
        _sudo(["ip", "link", "del", INTERFACE])
        return "removed"

    def drop_ca() -> str:
        ownership = read_ownership()
        if ownership is None or not ownership["claimed"].get("host_ca"):
            return "not-owned"
        _sudo(["rm", "-f", HOST_CA_CERT])
        _sudo(["update-ca-certificates", "--fresh"])
        return "removed"

    def drop_state() -> str:
        pending = cleanup_failures(steps)
        if pending and STATE_DIR.exists():
            return "preserved:pending:" + ",".join(pending)
        if not STATE_DIR.exists():
            return "already-absent"
        ownership = read_ownership()
        if ownership is None:
            return "not-owned"
        claimed = ownership["claimed"]
        unclaimed = [
            name
            for name, path in (("resolver", BACKUP_PATH), ("responder", PID_PATH))
            if path.exists() and not claimed.get(name)
        ]
        if unclaimed:
            return "preserved:unowned:" + ",".join(unclaimed)
        shutil.rmtree(STATE_DIR, ignore_errors=True)
        if STATE_DIR.exists():
            raise FixtureUnavailable(f"{STATE_DIR} could not be removed")
        return "removed"

    step("resolv_conf", restore_resolv_conf)
    step("responders", _terminate_responders)
    step("interface", drop_interface)
    step("host_ca", drop_ca)
    step("state_dir", drop_state)
    return steps


def require_prepared() -> None:
    """Fail closed unless prepare+serve produced everything the tests need."""
    require_runner()
    for path in (
        RECORDS_PATH,
        BUNDLE_PATH,
        PKI_DIR / "ca.pem",
        PKI_DIR / "leaf_ok.pem",
        Path(HOST_CA_CERT),
        READY_PATH,
        PID_PATH,
    ):
        if not path.exists():
            raise FixtureUnavailable(f"prepared fixture artifact {path} is missing")
    assert_local_routes()


def phase_guard() -> Dict[str, str]:
    """Re-assert the fixture invariants before one test phase."""
    routes = assert_local_routes()
    assert_resolver_points_at_fixture()
    if not Path(HOST_CA_CERT).is_file():
        raise FixtureUnavailable("the fixture CA is no longer in the host trust store")
    return routes


def main(argv: List[str]) -> int:
    """CLI entry point: validate | prepare | serve | cleanup."""
    command = argv[1] if len(argv) > 1 else ""
    if command == "validate" and argv[2:] in ([], ["--require-ready"]):
        try:
            result = validate(require_ready=argv[2:] == ["--require-ready"])
        except FixtureUnavailable as exc:
            print(f"controlled SNI fixture validation failed: {exc}", file=sys.stderr)
            return 1
        print(json.dumps({"validate": result}, sort_keys=True))
        return 0
    if command == "prepare":
        print(json.dumps({"prepare": prepare()}, sort_keys=True))
        return 0
    if command == "serve":
        return serve()
    if command == "cleanup":
        steps = cleanup()
        print(json.dumps({"cleanup": steps}, sort_keys=True))
        failed = cleanup_failures(steps)
        if failed:
            print("fixture restoration is incomplete: " + ", ".join(failed), file=sys.stderr)
            return 1
        return 0
    print("usage: sni_fixture validate [--require-ready]|prepare|serve|cleanup", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
