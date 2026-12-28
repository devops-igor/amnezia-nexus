"""Offline tests for the protocol-state oracle.

The live process suites assert with ``tests/e2e/protocol_state.py``; these tests
drive the same browser-free code against the real ``/check`` contract shapes and
the pinned AWG peer-key grammar, with no Playwright, SSH, Docker or network.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Callable, Dict, List

import pytest

from tests.e2e import protocol_state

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
_EXISTS_SHAPES = {
    "awg": (AWG_RUNNING, AWG_STOPPED, AWG_ABSENT),
    "telemt": (TELEMT_RUNNING, TELEMT_STOPPED, TELEMT_ABSENT),
}
_STATE_SHAPES = {
    "vless": (VLESS_RUNNING, VLESS_STOPPED, VLESS_ABSENT),
    "naive": (NAIVE_RUNNING, NAIVE_STOPPED, NAIVE_ABSENT),
}
STATE_MATRIX = [
    (proto, entry, state)
    for group in (_EXISTS_SHAPES, _STATE_SHAPES)
    for proto, entries in group.items()
    for entry, state in zip(entries, ("running", "stopped", "absent"))
] + [
    (proto, entry, "unknown")
    for proto in protocol_state.PROTOCOLS
    for entry in (UNKNOWN_MARKER, None)
]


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
        pytest.param(
            {"status_unknown": True, "container_exists": False}, "unknown", id="marker-wins"
        ),
        pytest.param(
            {"container_exists": False, "container_running": True},
            "unknown",
            id="exists-contradiction",
        ),
        pytest.param({"container_exists": True}, "unknown", id="exists-without-running"),
        pytest.param(
            {"container_exists": "yes", "container_running": False}, "unknown", id="non-bool-exists"
        ),
        pytest.param({"container_running": False}, "unknown", id="running-only"),
        pytest.param(
            {"container_state": "running", "container_running": False},
            "unknown",
            id="state-contradiction",
        ),
        pytest.param(
            {"container_state": "stopped", "container_running": True},
            "unknown",
            id="running-contradiction",
        ),
        pytest.param(
            {"container_state": "gone", "container_running": False},
            "unknown",
            id="unknown-state-word",
        ),
        pytest.param(
            {"container_state": "absent", "container_running": False, "container_exists": True},
            "unknown",
            id="exists-state-contradiction",
        ),
        pytest.param(
            {"container_state": "stopped", "container_running": False, "container_exists": True},
            "stopped",
            id="consistent-exists",
        ),
    ],
)
def test_unmeasured_and_contradictory_payloads_are_unknown(
    entry: Dict[str, Any], expected: str
) -> None:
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
    assert protocol_state.protocol_summary({"telemt": entry}, "telemt") == {
        "container_exists": True,
        "container_running": True,
    }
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


# Canonical base64 encodings of distinct 32-byte keys; the pinned parser rejects
# keys whose length, alphabet or padding bits differ from this grammar.
PEER_A = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
PEER_B = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
PEER_C = "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI="
SPACED_PEER_A = PEER_A[:10] + " " + PEER_A[10:20] + "\t" + PEER_A[20:]
INTERFACE = "[Interface]\nPrivateKey = serverKey=\nListenPort = 55424\nTable = off\n"


def _peer(key: str, extra: str = "") -> str:
    return f"\n[Peer]\nPublicKey = {key}\nAllowedIPs = 10.100.0.2/32\n{extra}"


def _check_key_rule(reader: Callable[[str], List[str]]) -> None:
    cases = [
        ("single", INTERFACE + _peer(PEER_A), [PEER_A]),
        ("duplicate-sections", INTERFACE + _peer(PEER_A) + _peer(PEER_A), [PEER_A, PEER_A]),
        ("neighbour-kept", INTERFACE + _peer(PEER_A) + _peer(PEER_B), [PEER_A, PEER_B]),
        (
            "last-assignment-wins",
            INTERFACE + "\n[Peer]\nPublicKey = " + PEER_A + "\nPublicKey = " + PEER_B + "\n",
            [PEER_B],
        ),
        (
            "commented-directive",
            INTERFACE + "\n[Peer]\n# PublicKey = " + PEER_B + "\nPublicKey = " + PEER_A + "\n",
            [PEER_A],
        ),
        ("inline-comment", INTERFACE + _peer(PEER_A + " # office link"), [PEER_A]),
        (
            "annotated-header",
            INTERFACE + "\n[Peer] # office link\nPublicKey = " + PEER_A + "\n",
            [PEER_A],
        ),
        ("lowercase-directive", INTERFACE + "\n[peer]\npublickey = " + PEER_A + "\n", [PEER_A]),
        ("padded-key", INTERFACE + "\n[Peer]\nPublicKey = " + SPACED_PEER_A + "\n", [PEER_A]),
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


_MALFORMED_PUBLIC_KEY_CASES = [
    pytest.param("PublicKey =\n", "empty PublicKey assignment", id="empty-final-assignment"),
    pytest.param("PublicKey = # no value\n", "empty PublicKey assignment", id="comment-only-final"),
    pytest.param("PublicKey = \t   \n", "empty PublicKey assignment", id="whitespace-only-final"),
    pytest.param(f"PublicKey = {PEER_A};\n", "invalid PublicKey value", id="semicolon-after-key"),
    pytest.param("PublicKey = not-a-key\n", "invalid PublicKey value", id="short-malformed-key"),
    pytest.param(
        "PublicKey = " + "B" * 43 + "=\n", "invalid PublicKey value", id="noncanonical-padding-bits"
    ),
]


@pytest.mark.parametrize("tail, match", _MALFORMED_PUBLIC_KEY_CASES)
def test_malformed_publickey_directives_are_refused(tail: str, match: str) -> None:
    text = INTERFACE + "\n[Peer]\nPublicKey = " + PEER_A + "\n" + tail
    with pytest.raises(ValueError, match=match):
        protocol_state.effective_peer_keys(text)
    with pytest.raises(ValueError, match=match):
        protocol_state.count_effective_declarations(text, PEER_A)


def test_malformed_publickey_before_valid_assignment_is_refused() -> None:
    text = INTERFACE + "\n[Peer]\nPublicKey = " + PEER_A + ";\nPublicKey = " + PEER_B + "\n"
    with pytest.raises(ValueError, match="invalid PublicKey value"):
        protocol_state.effective_peer_keys(text)


def test_duplicate_sections_with_malformed_key_are_refused() -> None:
    text = INTERFACE + _peer(PEER_A) + "\n[Peer]\nPublicKey = " + PEER_B + ";\n"
    with pytest.raises(ValueError, match="invalid PublicKey value"):
        protocol_state.effective_peer_keys(text)
    with pytest.raises(ValueError, match="invalid PublicKey value"):
        protocol_state.count_effective_declarations(text, PEER_A)
    empty = INTERFACE + _peer(PEER_A) + "\n[Peer]\nPublicKey =\n"
    with pytest.raises(ValueError, match="empty PublicKey assignment"):
        protocol_state.effective_peer_keys(empty)


def test_semicolon_is_not_a_comment_in_the_pinned_grammar() -> None:
    text = INTERFACE + "\n[Peer]\nPublicKey = " + PEER_A + "; # note\n"
    with pytest.raises(ValueError) as excinfo:
        protocol_state.effective_peer_keys(text)
    message = str(excinfo.value)
    assert "invalid PublicKey value" in message
    assert PEER_A not in message and PEER_A + ";" not in message


def test_key_grammar_refusals() -> None:
    with pytest.raises(ValueError, match="refusing to interpret configuration section"):
        protocol_state.effective_peer_keys(
            INTERFACE + _peer(PEER_A) + "\n[Group]\nPublicKey = " + PEER_B + "\n"
        )
    with pytest.raises(ValueError, match="has no PublicKey"):
        protocol_state.effective_peer_keys(INTERFACE + "\n[Peer]\nAllowedIPs = 10.100.0.9/32\n")
    text = INTERFACE + _peer(PEER_A)
    with pytest.raises(ValueError, match="empty"):
        protocol_state.count_effective_declarations(text, "")
    with pytest.raises(ValueError, match="not representable"):
        protocol_state.count_effective_declarations(text, PEER_A[:20] + " " + PEER_A[20:])
    with pytest.raises(ValueError, match="not representable"):
        protocol_state.count_effective_declarations(text, PEER_A + "#x")
    with pytest.raises(ValueError, match="not a valid peer public key"):
        protocol_state.count_effective_declarations(text, PEER_A + ";")
    with pytest.raises(ValueError, match="not a valid peer public key"):
        protocol_state.count_effective_declarations(text, "not-a-key")


def _naive_assignment_reader(config_text: str) -> List[str]:
    """A reader that keeps every PublicKey assignment and never drops whitespace."""
    keys = []
    for line in config_text.split("\n"):
        stripped = line.strip()
        if stripped.lower().startswith("publickey =") and not stripped.startswith("#"):
            keys.append(stripped.split("=", 1)[1].strip())
    return keys


def _permissive_reader(config_text: str) -> List[str]:
    """The old oracle behavior: ignore empty assignments and accept malformed text."""
    keys = []
    for line in config_text.split("\n"):
        cleaned = line.split("#", 1)[0]
        cleaned = "".join(ch for ch in cleaned if ch not in " \t\r\n\v\f")
        if cleaned.lower().startswith("publickey="):
            value = cleaned[len("publickey=") :]
            if value:
                keys.append(value)
    return keys


def test_key_matrix_catches_a_naive_assignment_reader() -> None:
    with pytest.raises(AssertionError):
        _check_key_rule(_naive_assignment_reader)
    text = INTERFACE + "\n[Peer]\nPublicKey = " + PEER_A + "\nPublicKey = " + PEER_B + "\n"
    assert _naive_assignment_reader(text) == [PEER_A, PEER_B]
    assert protocol_state.effective_peer_keys(text) == [PEER_B]


def test_refusal_matrix_catches_a_permissive_old_reader() -> None:
    empty = INTERFACE + "\n[Peer]\nPublicKey = " + PEER_A + "\nPublicKey =\n"
    assert _permissive_reader(empty) == [PEER_A]
    with pytest.raises(ValueError, match="empty PublicKey assignment"):
        protocol_state.effective_peer_keys(empty)
    semicolon = INTERFACE + "\n[Peer]\nPublicKey = " + PEER_A + ";\n"
    assert _permissive_reader(semicolon) == [PEER_A + ";"]
    with pytest.raises(ValueError, match="invalid PublicKey value"):
        protocol_state.effective_peer_keys(semicolon)


def test_parse_mtproxyl_doc_bytes_preserves_exact_bytes() -> None:
    raw = b"# one\r\nPROXY_PORT='443'\n# two"  # mixed endings, no trailing newline
    assert protocol_state.parse_mtproxyl_doc_bytes(raw) == raw
    assert protocol_state.parse_mtproxyl_doc_bytes(bytearray(raw)) == raw
    assert protocol_state.parse_mtproxyl_doc_bytes("# one\r\nPROXY_PORT='443'\n# two") == raw
    with pytest.raises(UnicodeEncodeError):
        protocol_state.parse_mtproxyl_doc_bytes("\udcff")
    with pytest.raises(TypeError):
        protocol_state.parse_mtproxyl_doc_bytes(443)


# Canonical live-configuration comparison (#1072): `awg showconf` lists peers in
# kernel order, so only the peer order is insignificant; every field stays exact.
LIVE_INTERFACE = "[Interface]\nPrivateKey = serverPrivateKey=\nListenPort = 55424\n"
LIVE_PSK = "cHJlc2hhcmVkLWtleS1ub3QtYS1wZWVyLWtleS0wMDE="
LIVE_PSK_OTHER = "cHJlc2hhcmVkLWtleS1ub3QtYS1wZWVyLWtleS0wMDI="


def _live_peer(key: str, *, allowed: str = "10.8.1.2/32", extra: str = "") -> str:
    return f"\n[Peer]\nPublicKey = {key}\nAllowedIPs = {allowed}\n{extra}"


def _live_config(*peers: str) -> str:
    return LIVE_INTERFACE + "".join(peers)


_LIVE_PEER_A = _live_peer(
    PEER_A,
    allowed="10.8.1.2/32",
    extra=f"PresharedKey = {LIVE_PSK}\nEndpoint = 172.17.0.1:38661\n",
)
_LIVE_PEER_B = _live_peer(PEER_B, allowed="10.8.1.3/32", extra="PersistentKeepalive = 25\n")
_LIVE_BASELINE = _live_config(_LIVE_PEER_A, _LIVE_PEER_B)


def _live_mutation(old: str, new: str) -> str:
    return _LIVE_BASELINE.replace(old, new, 1)


def test_canonical_live_config_ignores_peer_order_blank_lines_and_spacing() -> None:
    ordered = _live_config(_LIVE_PEER_A, _LIVE_PEER_B)
    reordered = _live_config(_LIVE_PEER_B, _LIVE_PEER_A)
    assert ordered != reordered, "the raw reads must differ only by peer order"
    assert protocol_state.canonical_live_config(ordered) == protocol_state.canonical_live_config(
        reordered
    )
    respaced = ordered.replace("\n[Peer]", "\n\n[Peer]").replace(" = ", "=  ").rstrip("\n")
    assert protocol_state.canonical_live_config(respaced) == protocol_state.canonical_live_config(
        ordered
    )


@pytest.mark.parametrize(
    "text",
    [
        pytest.param(_LIVE_BASELINE + _live_peer(PEER_C), id="added-peer"),
        pytest.param(_live_config(_LIVE_PEER_A), id="missing-peer"),
        pytest.param(_LIVE_BASELINE + _LIVE_PEER_B, id="duplicate-peer"),
        pytest.param(_live_mutation(PEER_B, PEER_C), id="changed-peer-key"),
        pytest.param(
            _live_mutation("AllowedIPs = 10.8.1.3/32", "AllowedIPs = 10.8.1.4/32"),
            id="changed-allowedips",
        ),
        pytest.param(
            _live_mutation("Endpoint = 172.17.0.1:38661", "Endpoint = 172.17.0.1:38662"),
            id="changed-endpoint",
        ),
        pytest.param(_live_mutation(LIVE_PSK, LIVE_PSK_OTHER), id="changed-preshared-key"),
        pytest.param(_live_mutation("PersistentKeepalive = 25\n", ""), id="removed-field"),
        pytest.param(
            _live_mutation(
                "PersistentKeepalive = 25\n", "PersistentKeepalive = 25\nPreUp = /bin/true\n"
            ),
            id="added-extra-field",
        ),
        pytest.param(
            _live_mutation("ListenPort = 55424", "ListenPort = 55425"),
            id="changed-interface-field",
        ),
    ],
)
def test_canonical_live_config_detects_real_changes(text: str) -> None:
    assert protocol_state.canonical_live_config(text) != protocol_state.canonical_live_config(
        _LIVE_BASELINE
    ), "a real live change compared equal"


def test_canonical_live_config_keeps_line_order_inside_a_peer() -> None:
    first = protocol_state.canonical_live_config(
        _live_config("\n[Peer]\nPublicKey = " + PEER_A + "\nPublicKey = " + PEER_B + "\n")
    )
    second = protocol_state.canonical_live_config(
        _live_config("\n[Peer]\nPublicKey = " + PEER_B + "\nPublicKey = " + PEER_A + "\n")
    )
    assert first != second, "swapping last-wins PublicKey assignments compared equal"


def test_canonical_live_config_accepts_an_interface_without_peers() -> None:
    alone = protocol_state.canonical_live_config(LIVE_INTERFACE)
    assert alone == protocol_state.canonical_live_config(LIVE_INTERFACE + "\n")
    assert alone != protocol_state.canonical_live_config(_live_config(_live_peer(PEER_A)))


_REFUSED_LIVE_CONFIGS = [
    pytest.param("", id="empty"),
    pytest.param("\n\n  \n", id="blank-only"),
    pytest.param(_live_peer(PEER_A), id="no-interface-section"),
    pytest.param(LIVE_INTERFACE + LIVE_INTERFACE, id="two-interface-sections"),
    pytest.param("ListenPort = 55424\n" + LIVE_INTERFACE, id="line-before-any-section"),
    pytest.param(LIVE_INTERFACE + "\n[Peer]\nAllowedIPs = 10.8.1.9/32\n", id="peer-no-key"),
    pytest.param(LIVE_INTERFACE + "\n[Peer]\nPublicKey = not-a-key\n", id="invalid-key"),
    pytest.param(LIVE_INTERFACE + "\n[Peer]\nPublicKey =\n", id="empty-key"),
    pytest.param(
        LIVE_INTERFACE + "\n[Group]\nPublicKey = " + PEER_A + "\n", id="unsupported-section"
    ),
]


@pytest.mark.parametrize("text", _REFUSED_LIVE_CONFIGS)
def test_canonical_live_config_refuses_unrepresentable_text(text: str) -> None:
    with pytest.raises(ValueError):
        protocol_state.canonical_live_config(text)


@pytest.mark.parametrize("value", [None, b"[Interface]\n", 55424], ids=["none", "bytes", "int"])
def test_canonical_live_config_refuses_non_text(value: Any) -> None:
    with pytest.raises(TypeError, match="configuration text must be str"):
        protocol_state.canonical_live_config(value)


SENSITIVE_PRIVATE = "SYNTH_PRIVATE_KEY_MARKER_7A1C4E9F"
SENSITIVE_PSK = "SYNTH_PRESHARED_KEY_MARKER_3B8D2F6A"
SENSITIVE_PUBLIC = "U1lOVEhfUFVCTElDX0tFWV9NQVJLRVJfMDAwMDAwMDE="
SENSITIVE_ENDPOINT = "203.0.113.9:51820"
SENSITIVE_CONFIG = (
    f"[Interface]\nPrivateKey = {SENSITIVE_PRIVATE}\nListenPort = 55424\n"
    f"\n[Peer]\nPublicKey = {SENSITIVE_PUBLIC}\nPresharedKey = {SENSITIVE_PSK}\n"
    f"Endpoint = {SENSITIVE_ENDPOINT}\nAllowedIPs = 10.99.0.2/32\n"
)


def test_protocol_state_parser_rejections_keep_specific_reasons() -> None:
    invalid_public = SENSITIVE_PUBLIC + ";"
    malformed = SENSITIVE_CONFIG.replace(SENSITIVE_PUBLIC, invalid_public)
    spaced_public = SENSITIVE_PUBLIC[:20] + " " + SENSITIVE_PUBLIC[20:]
    calls: List[tuple[Callable[[], Any], str]] = [
        (lambda: protocol_state.effective_peer_keys(malformed), "invalid PublicKey value"),
        (
            lambda: protocol_state.count_effective_declarations(malformed, SENSITIVE_PUBLIC),
            "invalid PublicKey value",
        ),
        (
            lambda: protocol_state.count_effective_declarations(SENSITIVE_CONFIG, spaced_public),
            "not representable",
        ),
        (
            lambda: protocol_state.count_effective_declarations(SENSITIVE_CONFIG, invalid_public),
            "not a valid peer public key",
        ),
        (
            lambda: protocol_state.effective_peer_keys(
                SENSITIVE_CONFIG + f"\n[Group] # {SENSITIVE_PRIVATE}\n"
            ),
            "refusing to interpret configuration section",
        ),
        (
            lambda: protocol_state.effective_peer_keys(
                SENSITIVE_CONFIG + f"PublicKey = # {SENSITIVE_PSK}\n"
            ),
            "empty PublicKey assignment",
        ),
        (
            lambda: protocol_state.canonical_live_config(
                SENSITIVE_CONFIG + f"\n[Group] # {SENSITIVE_PRIVATE}\n"
            ),
            "refusing to interpret configuration section",
        ),
        (
            lambda: protocol_state.canonical_live_config(
                f"PrivateKey = {SENSITIVE_PRIVATE}\n" + SENSITIVE_CONFIG
            ),
            "line outside any section",
        ),
        (lambda: protocol_state.canonical_live_config(malformed), "invalid PublicKey value"),
    ]
    for call, match in calls:
        with pytest.raises(ValueError, match=match):
            call()
