"""Browser-free protocol-state oracle for the panel-management process suites.

``POST /api/servers/{id}/check`` reports each protocol's fresh state from
``internal/handlers/server_containers.go``:

* AWG and telemt report ``container_exists`` together with
  ``container_running`` (telemt is a host CLI, so it has no ``container_state``;
  its absence is ``container_exists: false``, not a missing field);
* VLESS and naive report ``container_running`` together with
  ``container_state`` (``running``, ``stopped`` or ``absent``);
* a protocol whose remote probe failed is reported as
  ``{"status_unknown": true}`` and a protocol with no manager is omitted.

An omitted entry, the unknown marker and any payload whose fields do not
describe one measured state are ``unknown``: absence is only ever what an
explicit field says. The healthy state of an unrelated protocol says nothing
about the protocol asked about.

Keeping the predicate free of Playwright and product imports lets the offline
suite exercise exactly the code the live suites assert with.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

from tests.e2e.awg_redaction import SensitiveStr, describe_sensitive, mask_text

PROTOCOLS = ("awg", "telemt", "vless", "naive")
RUNNING = "running"
STOPPED = "stopped"
ABSENT = "absent"
UNKNOWN = "unknown"
STATES = (RUNNING, STOPPED, ABSENT, UNKNOWN)

# Container states the container-protocol managers can report in
# ``container_state``; anything else is not a measured state.
_MEASURED_CONTAINER_STATES = (RUNNING, STOPPED, ABSENT)

# The characters the pinned configuration parser drops from a directive before
# comparing it (Go's ``unicode.IsSpace`` is not used; the Linux parser strips
# these ASCII bytes). '#' starts a comment; ';' is part of the line.
_STRIPPED_WHITESPACE = " \t\r\n\v\f"
_PUBLIC_KEY_PREFIX = "PublicKey="
# Pinned ``key_from_base64`` grammar: 32-byte WireGuard key in canonical
# base64, i.e. 44 characters ending in ``=``, only base64 alphabet
# characters, and the last data character carries two zero padding bits.
_VALID_PEER_KEY = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$")


def _entry(protocols: Any, proto: str) -> Optional[Mapping[str, Any]]:
    if not isinstance(protocols, Mapping):
        return None
    entry = protocols.get(proto)
    return entry if isinstance(entry, Mapping) else None


def _state_from_container_state(entry: Mapping[str, Any]) -> str:
    """Classify a payload that carries ``container_state`` (VLESS, naive)."""
    state = entry.get("container_state")
    if state not in _MEASURED_CONTAINER_STATES:
        return UNKNOWN
    if "container_running" in entry:
        running = entry.get("container_running")
        if not isinstance(running, bool) or running != (state == RUNNING):
            return UNKNOWN
    if "container_exists" in entry:
        exists = entry.get("container_exists")
        if not isinstance(exists, bool) or exists != (state != ABSENT):
            return UNKNOWN
    return state


def _state_from_container_exists(entry: Mapping[str, Any]) -> str:
    """Classify a payload that carries ``container_exists`` (AWG, telemt)."""
    exists = entry.get("container_exists")
    running = entry.get("container_running")
    if not isinstance(exists, bool) or not isinstance(running, bool):
        return UNKNOWN
    if not exists:
        return ABSENT if not running else UNKNOWN
    return RUNNING if running else STOPPED


def protocol_state(protocols: Any, proto: str) -> str:
    """Classify one protocol's entry in a ``/check`` response.

    Args:
        protocols: The ``protocols`` map of the check response (or anything
            else a caller passes by mistake; a non-mapping is unmeasured).
        proto: One of :data:`PROTOCOLS`.

    Returns:
        ``running``, ``stopped``, ``absent`` or ``unknown``.

    Raises:
        ValueError: ``proto`` is not one of :data:`PROTOCOLS`, which is a
            caller bug rather than an unmeasured state.
    """
    if proto not in PROTOCOLS:
        raise ValueError(f"unknown protocol {proto!r}; expected one of {PROTOCOLS}")
    entry = _entry(protocols, proto)
    if entry is None:
        return UNKNOWN
    if entry.get("status_unknown"):
        return UNKNOWN
    if "container_state" in entry:
        return _state_from_container_state(entry)
    if "container_exists" in entry:
        return _state_from_container_exists(entry)
    return UNKNOWN


def protocol_summary(protocols: Any, proto: str) -> Dict[str, Any]:
    """Return the closed state fields ``/check`` reported for one protocol."""
    entry = _entry(protocols, proto)
    if entry is None:
        return {}
    fields = ("container_exists", "container_running", "container_state", "status_unknown")
    return {key: entry[key] for key in fields if key in entry}


def _lines(config_text: str) -> List[str]:
    """Split configuration text into lines whose repr is redacted.

    Pytest renders the function arguments of every frame in a failing
    traceback, so internal helpers must never receive raw line strings.
    """
    return [SensitiveStr(line) for line in config_text.split("\n")]


def _mask_text(value: str) -> str:
    """Return ``value`` as a redacting str subclass so frame args never echo it."""
    return mask_text(value)


def _line_identity(line: str) -> str:
    """Return a line as the pinned parser compares it: comment and whitespace gone."""
    line = _mask_text(line) if isinstance(line, str) else line
    hash_at = line.find("#")
    if hash_at >= 0:
        line = SensitiveStr(line[:hash_at])
    return SensitiveStr("".join(ch for ch in line if ch not in _STRIPPED_WHITESPACE))


def _section_name(line: str) -> tuple[Optional[str], bool]:
    """Return (name, bracketed) for a line under the pinned parser's identity."""
    line = _mask_text(line) if isinstance(line, str) else line
    identity = _line_identity(line)
    if not identity.startswith("["):
        return None, False
    lowered = SensitiveStr(identity.lower())
    if lowered == "[interface]":
        return "interface", True
    if lowered == "[peer]":
        return "peer", True
    return None, True


def _peer_block_lines(config_text: str) -> List[List[str]]:
    """Split a configuration into the body lines of each ``[Peer]`` section.

    A bracketed line that is neither ``[Interface]`` nor ``[Peer]`` is refused,
    exactly as the pinned parser refuses it: guessing where a section ended
    would make a declaration count describe the guess instead of the file.
    """
    if not isinstance(config_text, str):
        raise TypeError("configuration text must be str")
    config_text = _mask_text(config_text)
    blocks: List[List[str]] = []
    current: Optional[List[str]] = None
    for line in _lines(config_text):
        name, bracketed = _section_name(line)
        if bracketed and name is None:
            raise ValueError(
                f"refusing to interpret configuration section {describe_sensitive(line.strip())}"
            )
        if name == "peer":
            if current is not None:
                blocks.append(current)
            current = []
        elif name == "interface":
            if current is not None:
                blocks.append(current)
                current = None
        elif current is not None:
            current.append(line)
    if current is not None:
        blocks.append(current)
    return blocks


def _effective_key(block_lines: List[str]) -> Optional[str]:
    """Return the last valid PublicKey assignment in one peer block.

    The pinned parser rejects a PublicKey line whose cleaned value is empty
    (including a comment-only or whitespace-only assignment) or is not a valid
    key, and aborts the whole file before any earlier key can take effect.
    """
    key: Optional[str] = None
    block_lines = [_mask_text(line) if isinstance(line, str) else line for line in block_lines]
    prefix_length = len(_PUBLIC_KEY_PREFIX)
    lowered_prefix = _PUBLIC_KEY_PREFIX.lower()
    for line in block_lines:
        identity = _line_identity(line)
        if len(identity) < prefix_length:
            continue
        if SensitiveStr(identity[:prefix_length]).lower() != lowered_prefix:
            continue
        value = SensitiveStr(identity[prefix_length:])
        if value == "":
            detail = describe_sensitive(SensitiveStr(line.strip()))
            del value
            raise ValueError(
                "refusing to read configuration with an empty PublicKey assignment: "
                f"{detail}"
            )
        if not _VALID_PEER_KEY.match(value):
            detail = describe_sensitive(value)
            del value
            raise ValueError(
                "refusing to read configuration with an invalid PublicKey value " f"{detail}"
            )
        key = value
    return key


def effective_peer_keys(config_text: str) -> List[str]:
    """Return the effective public key of every ``[Peer]`` section, in order.

    This restates the pinned ``amneziawg-tools`` rule independently of the
    product code: a ``#`` starts a comment, all whitespace is dropped, the
    directive name is matched case-insensitively, and each valid assignment
    overwrites the previous one, so the LAST valid assignment in a block is the
    peer the tools act on. An empty or malformed ``PublicKey`` assignment is a
    rejection the tools refuse, so reading it raises instead of counting.

    Raises:
        ValueError: a ``[Peer]`` section has no ``PublicKey`` assignment, a
            ``PublicKey`` assignment is empty or not a valid key, or a
            bracketed line names a section the parser does not support.
    """
    keys: List[str] = []
    config_text = _mask_text(config_text) if isinstance(config_text, str) else config_text
    for index, block in enumerate(_peer_block_lines(config_text), start=1):
        key = _effective_key(block)
        if key is None:
            raise ValueError(f"configuration [Peer] section {index} has no PublicKey")
        keys.append(key)
    return keys


def _require_representable_key(key: str) -> str:
    if not isinstance(key, str) or key == "":
        raise ValueError("peer public key is empty")
    key = _mask_text(key)
    if _line_identity(key) != key:
        raise ValueError(
            f"peer public key {describe_sensitive(key)} is not representable in the "
            "configuration grammar"
        )
    if not _VALID_PEER_KEY.match(key):
        raise ValueError(
            f"peer public key {describe_sensitive(key)} is not a valid peer public key"
        )
    return SensitiveStr(key)


CanonicalLiveConfig = Tuple[Tuple[str, ...], Tuple[Tuple[str, ...], ...]]


def _canonical_section_lines(lines: List[str]) -> Tuple[str, ...]:
    """Return one section's lines as the pinned parser compares them, blanks dropped."""
    masked = [_mask_text(line) if isinstance(line, str) else line for line in lines]
    identities = (_line_identity(line) for line in masked)
    return tuple(identity for identity in identities if identity)


def canonical_live_config(config_text: str) -> CanonicalLiveConfig:
    """Return an order-independent canonical form of one live AWG configuration.

    ``awg showconf`` lists peers in kernel order, so two reads of one unchanged
    interface can differ only in ``[Peer]`` block order. The canonical form is
    the ``[Interface]`` section plus every ``[Peer]`` section as collapsed,
    normalized line tuples with the peer blocks sorted: a pure peer reordering
    compares equal, while an added, removed or edited peer or interface line
    compares unequal. Line order inside a section is kept, because the last
    valid ``PublicKey`` assignment is the peer the tools act on.

    Raises:
        TypeError: ``config_text`` is not a str.
        ValueError: a bracketed section is unsupported, content precedes the
            first section, the text does not hold exactly one ``[Interface]``
            section, or a ``[Peer]`` section has no valid ``PublicKey``. Such a
            text is refused instead of comparing as an empty configuration.
    """
    if not isinstance(config_text, str):
        raise TypeError("configuration text must be str")
    config_text = _mask_text(config_text)
    sections: List[Tuple[str, List[str]]] = []
    for line in _lines(config_text):
        name, bracketed = _section_name(line)
        if bracketed and name is None:
            raise ValueError(
                f"refusing to interpret configuration section {describe_sensitive(line.strip())}"
            )
        if bracketed and name is not None:
            sections.append((name, []))
        elif _line_identity(line) and not sections:
            raise ValueError(
                "refusing to read configuration line outside any section: "
                f"{describe_sensitive(line.strip())}"
            )
        elif sections:
            sections[-1][1].append(line)
    interfaces = [body for name, body in sections if name == "interface"]
    if len(interfaces) != 1:
        raise ValueError(f"expected exactly one [Interface] section, found {len(interfaces)}")
    peers: List[Tuple[str, ...]] = []
    for name, body in sections:
        if name != "peer":
            continue
        block = _canonical_section_lines(body)
        if _effective_key(list(block)) is None:
            raise ValueError(f"configuration [Peer] section {len(peers) + 1} has no PublicKey")
        peers.append(block)
    return _canonical_section_lines(interfaces[0]), tuple(sorted(peers))


def count_effective_declarations(config_text: str, key: str) -> int:
    """Count the ``[Peer]`` sections whose effective public key is ``key``.

    Duplicate sections for the same key are counted separately, so a
    configuration that appended a second section reports 2 rather than 1.
    """
    key = _mask_text(key) if isinstance(key, str) else key
    config_text = _mask_text(config_text) if isinstance(config_text, str) else config_text
    wanted = _require_representable_key(key)
    return sum(1 for declared in effective_peer_keys(config_text) if declared == wanted)


def parse_mtproxyl_doc_bytes(value: Any) -> bytes:
    """Return the exact bytes a telemt settings document carries.

    The panel returns the document as a JSON string; callers pass that string
    (or the raw bytes read from the host) and get bytes with no trimming, no
    newline conversion and no trailing-newline adjustment, for equality
    assertions against the host file. A string that cannot be encoded as UTF-8
    (a lone surrogate from a lossy JSON decode) is refused rather than replaced.
    """
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8", "strict")
    raise TypeError(f"telemt document must be str or bytes, got {type(value).__name__}")
