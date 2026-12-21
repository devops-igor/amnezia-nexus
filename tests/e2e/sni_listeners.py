"""Read-only listener inspection and socket binding for the SNI fixture."""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any, Callable, Iterable, List, NamedTuple, Optional, Tuple

PROC_NET_DIR = Path("/proc/net")
PROC_NET_TABLES = ("tcp", "tcp6", "udp", "udp6")
WILDCARD_ADDRESSES = ("0.0.0.0", "::")


class ListenerProbeError(RuntimeError):
    """The kernel listening-socket tables could not be read or parsed."""


class ListenerStartError(RuntimeError):
    """One fixture listener could not bind or listen."""


class Listener(NamedTuple):
    """One listening TCP or bound UDP endpoint reported by the kernel."""

    address: str
    port: int
    datagram: bool
    inode: str


def _read_table(name: str) -> str:
    """Return one kernel socket table; raise OSError when it cannot be read."""
    return (PROC_NET_DIR / name).read_text(encoding="ascii")


def _decode_address(raw: str, ipv6: bool) -> str:
    """Decode one /proc/net hex address into a normalized textual address."""
    if ipv6:
        if len(raw) != 32:
            raise ValueError(f"expected 32 hex digits, got {raw!r}")
        packed = b"".join(bytes.fromhex(raw[index : index + 8])[::-1] for index in range(0, 32, 8))
        decoded = socket.inet_ntop(socket.AF_INET6, packed)
        if decoded.startswith("::ffff:") and "." in decoded:
            return decoded[len("::ffff:") :]
        return decoded
    if len(raw) != 8:
        raise ValueError(f"expected 8 hex digits, got {raw!r}")
    return socket.inet_ntoa(bytes.fromhex(raw)[::-1])


def _parse_table(
    name: str, text: str, error: Callable[[str], Exception] = ListenerProbeError
) -> List[Listener]:
    """Parse one kernel socket table into listening or bound endpoints."""
    datagram = name.startswith("udp")
    ipv6 = name.endswith("6")
    path = PROC_NET_DIR / name
    lines = text.splitlines()
    if not lines or not lines[0].strip().startswith("sl"):
        raise error(f"cannot parse listening socket table {path}: missing header")
    listeners: List[Listener] = []
    for line in lines[1:]:
        fields = line.split()
        if not fields:
            continue
        if len(fields) < 10 or ":" not in fields[1]:
            raise error(
                f"cannot parse listening socket table {path}: malformed entry {line.strip()!r}"
            )
        raw_address, raw_port = fields[1].rsplit(":", 1)
        try:
            address = _decode_address(raw_address, ipv6)
            port = int(raw_port, 16)
        except ValueError as exc:
            raise error(f"cannot parse listening socket table {path}: {exc}") from exc
        if not datagram and fields[3] != "0A":
            continue
        if datagram and port == 0:
            continue
        listeners.append(Listener(address=address, port=port, datagram=datagram, inode=fields[9]))
    return listeners


def read_listeners(
    read_table: Optional[Callable[[str], str]] = None,
    error: Callable[[str], Exception] = ListenerProbeError,
) -> List[Listener]:
    """Return every listening TCP socket and bound UDP socket from the kernel."""
    reader = _read_table if read_table is None else read_table
    listeners: List[Listener] = []
    for name in PROC_NET_TABLES:
        try:
            text = reader(name)
        except OSError as exc:
            raise error(
                f"cannot inspect listening sockets via {PROC_NET_DIR / name}: {exc.strerror or exc}"
            ) from exc
        listeners.extend(_parse_table(name, text, error))
    return listeners


def port_conflict(
    listeners: Iterable[Listener], address: str, port: int, datagram: bool
) -> Optional[str]:
    """Return the conflict reason for one planned endpoint, if it is occupied."""
    protocol = "UDP" if datagram else "TCP"
    for item in listeners:
        if item.datagram != datagram or item.port != port:
            continue
        if item.address in WILDCARD_ADDRESSES or item.address == address:
            return (
                f"{address}:{port} conflicts with existing {protocol} listener "
                f"on {item.address}:{item.port}"
            )
    return None


def missing_listeners(
    listeners: Iterable[Listener], expected: Iterable[Tuple[str, int, bool]]
) -> List[str]:
    """Return the expected fixture endpoints that the kernel tables do not show."""
    observed = {(item.address, item.port, item.datagram) for item in listeners}
    return [
        f"{'UDP' if datagram else 'TCP'} {address}:{port}"
        for address, port, datagram in expected
        if (address, port, datagram) not in observed
    ]


def bind_dns(address: str, port: int) -> socket.socket:
    """Create and bind the fixture's UDP DNS socket."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((address, port))
    except OSError:
        sock.close()
        raise
    sock.settimeout(0.5)
    return sock


def bind_tls(address: str, port: int) -> socket.socket:
    """Create, bind and listen one fixture TCP TLS socket."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # SO_REUSEPORT lets the installed REALITY inbound bind its wildcard :443
    # beside this specific-address listener; Linux still delivers connections
    # addressed to this literal to this socket.
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    try:
        sock.bind((address, port))
        sock.listen(16)
    except OSError:
        sock.close()
        raise
    sock.settimeout(0.5)
    return sock


def bind_all(
    binders: Iterable[Tuple[Callable[..., socket.socket], Tuple[Any, ...]]],
) -> List[socket.socket]:
    """Bind every fixture listener in order; close partial results on failure."""
    bound: List[socket.socket] = []
    for binder, args in binders:
        try:
            bound.append(binder(*args))
        except OSError as exc:
            for sock in bound:
                sock.close()
            raise ListenerStartError(
                f"controlled SNI fixture listener {args[0]}:{args[1]} failed to start: {exc}"
            ) from exc
    return bound
