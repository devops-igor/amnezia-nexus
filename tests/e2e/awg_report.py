"""Closed observations produced by AWG lifecycle checks (no report rendering)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Operation(Enum):
    """An actual operation in the lifecycle or its cleanup."""

    PRIMARY = "primary"
    SAVED_READ = "saved configuration readback"
    LIVE_READ = "live interface readback"
    PANEL = "panel client oracle"
    PEER_BLOCK = "saved peer block"
    SERVER_OPEN = "open server page"
    SERVER_CHECK = "check server"
    ROW = "observe connection row"
    TOAST = "observe toggle toast"
    TOGGLE_CLICK = "toggle click"
    TOGGLE_WAIT = "toggle response wait"
    TOGGLE_REQUEST = "toggle request"
    TOGGLE_RESPONSE = "toggle response"
    ADD_USER = "create test user"
    ADD_AWG = "add AWG connection"
    REPEAT = "repeat enable"
    CYCLE = "disable/enable cycle"
    REFUSAL = "unsupported protocol refusal"
    ADD_VLESS = "add VLESS probe connection"
    APPLY = "failed apply"
    OBSERVE = "failed observation"
    RESTORE = "restore AWG binaries"
    CHECK_QUICK = "awg-quick command available"
    CHECK_AWG = "awg command available"
    ENABLE = "peer enabled before cleanup"
    DELETE = "delete test user"
    AFTER_DELETE = "oracle after delete"


class Reason(Enum):
    """Fixed reason codes and fixed display templates."""

    UNKNOWN = "unexpected failure; detail withheld"
    TIMEOUT = "timeout"
    DECODE = "not valid UTF-8 at byte offset {}"
    COMMAND_EXIT = "command exited {}"
    SAVED_EXITS = "both saved reads failed (command exits {}, {})"
    COMMAND_PATH = "command did not return an absolute path"
    INVALID_SECTION = "parser: refusing to interpret configuration section"
    OUTSIDE_SECTION = "parser: configuration line outside any section"
    INTERFACE_COUNT = "parser: expected exactly one [Interface] section, found {}"
    NO_KEY = "parser: [Peer] section has no PublicKey"
    EMPTY_KEY = "parser: empty PublicKey assignment"
    INVALID_KEY = "parser: invalid PublicKey value"
    EMPTY_TARGET = "parser: peer public key is empty"
    TARGET_GRAMMAR = "parser: peer public key is not representable in the configuration grammar"
    TARGET_INVALID = "parser: not a valid peer public key"
    PAYLOAD = "unexpected connections payload"
    HTTP_STATUS = "HTTP status {}, expected {}"
    HTTP_REFUSAL = "HTTP status {}, expected refusal (400–599)"
    DIRECTION = "direction mismatch (actual {}, expected {})"
    NON_BOOLEAN_DIRECTION = "direction is not boolean (expected {})"
    PROTOCOL = "protocol mismatch"
    CLIENT_ID = "client identifier mismatch"
    RESPONSE_STATUS = "response status is not ok"
    COUNT = "declaration count {}, expected {}"
    MATCHES = "match count {}, expected {}"
    SAVED_CHANGED = "saved configuration bytes changed"
    LIVE_CHANGED = "running interface changed"
    PEER_CHANGED = "saved peer block bytes changed"
    MEMBERSHIP_CHANGED = "panel client membership changed"
    ALLOWED_IPS = "peer block lacks the panel client's AllowedIPs line"
    NO_PEER_IP = "panel client has no peer IP"
    PEER_STILL_LISTED = "deleted user's peer is still listed by the panel"


@dataclass(frozen=True, slots=True)
class Finding:
    """A reason and its observation candidates, validated by the report policy."""

    operation: Operation
    reason: Reason = Reason.UNKNOWN
    values: tuple[int | bool, ...] = ()
    cleanup_step: Operation | None = None


class AWGFailure(AssertionError):
    """Fail a lifecycle check with structured observations, not captured text."""

    def __init__(self, *findings: Finding) -> None:
        super().__init__("AWG lifecycle check failed")
        self.findings = findings


class AWGParseError(ValueError):
    """Retain the parser's ValueError contract with a fixed reason code."""

    def __init__(self, reason: Reason, *values: int) -> None:
        super().__init__(reason.value.format(*values))
        self.reason = reason
        self.values = values
