"""Redaction helpers for AWG configuration and key material in diagnostics (#1072).

The AWG lifecycle suite compares saved configuration bytes, raw ``[Peer]``
blocks and canonical live snapshots exactly, but a failed assertion or helper
error must not echo those values: an ``[Interface]`` carries the server
``PrivateKey`` and every ``[Peer]`` carries ``PublicKey``, ``PresharedKey`` and
``Endpoint``. Panel payloads add ``clientPrivateKey`` and ``psk`` fields.

Three layers keep raw values out of every pytest report sink:

* ``SensitiveStr``/``SensitiveList``/``SensitiveDict`` are transparent
  subclasses whose ``repr``, ``str`` and format views are redacted. Pytest
  renders the *function arguments* of every frame in a failing traceback, so
  the suite and the configuration helpers carry these wrappers instead of raw
  strings; parsing, equality, hashing and JSON encoding keep working because
  the underlying containers and string data are untouched.
* ``assert_sensitive_equal()`` / ``assert_sensitive_contains()`` perform the
  exact comparison and raise a sanitized ``AssertionError`` themselves,
  dropping the raw arguments from their frame first. Do not inline
  ``Redacted(...) == Redacted(...)`` in a test-module ``assert``: pytest's
  assertion rewriting prints call arguments and value diffs of a failing
  comparison, which would echo the raw value even though ``Redacted``'s own
  ``repr`` is safe.
* ``describe_payload()`` renders panel JSON as field names, lengths and counts
  without any string value. ``wrap_payload()`` applies the containers
  recursively so a response body or a nested container reached through
  ``.get()`` keeps redacting, and ``SensitiveResponse`` exposes a Playwright
  response's status/JSON body with a redacted ``repr``.
* ``SensitiveBytes``, ``decode_sensitive_text()`` and ``SafeCommandResult``
  form the command/readback boundary: captured stdout/stderr bytes never
  expose their content through ``repr``/``str``/format, strict UTF-8 decode
  raises a redacted ``ValueError`` instead of a ``UnicodeDecodeError`` holding
  the raw bytes, and a failing traceback frame can therefore hold the command
  result safely.

Keeping this module free of Playwright imports lets the offline suite exercise
the exact helpers the live suite uses.
"""

from __future__ import annotations

import hashlib
from typing import Any

_MAX_PAYLOAD_DEPTH = 4
_MAX_PAYLOAD_ITEMS = 4
_DIGEST_CHARS = 12


def _display_type(value: Any) -> str:
    """Return the plain container/string type name, hiding wrapper subclasses."""
    if isinstance(value, str):
        return "str"
    if isinstance(value, (bytes, bytearray, memoryview)):
        return "bytes"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, tuple):
        return "tuple"
    if isinstance(value, list):
        return "list"
    if isinstance(value, dict):
        return "dict"
    if isinstance(value, (set, frozenset)):
        return "set"
    return type(value).__name__


def _raw_payload(value: Any) -> bytes:
    """Encode a value's raw content for hashing only; never rendered."""
    if isinstance(value, str):
        return b"S" + value.encode("utf-8", "surrogatepass")
    if isinstance(value, (bytes, bytearray, memoryview)):
        return b"B" + bytes(value)
    if isinstance(value, (list, tuple)):
        return b"L(" + b",".join(_raw_payload(item) for item in value) + b")"
    if isinstance(value, dict):
        parts = sorted(_raw_payload(key) + b":" + _raw_payload(item) for key, item in value.items())
        return b"D(" + b",".join(parts) + b")"
    if value is None:
        return b"N"
    if isinstance(value, bool):
        return b"T" if value else b"F"
    if isinstance(value, (int, float)):
        return b"#" + repr(value).encode("ascii")
    return (
        b"O"
        + type(value).__name__.encode("ascii")
        + b":"
        + repr(value).encode("utf-8", "surrogatepass")
    )


def _digest(value: Any) -> str:
    """Hash one value so equal values hash alike without revealing content."""
    return hashlib.sha256(_raw_payload(value)).hexdigest()


def _size(value: Any) -> str:
    """Describe a value's size without showing any of its content."""
    if isinstance(value, str):
        return f"len={len(value)}"
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"bytes={len(bytes(value))}"
    if isinstance(value, (list, tuple, set, frozenset, dict)):
        return f"items={len(value)}"
    return "scalar"


def describe_sensitive(value: Any, label: str = "") -> str:
    """Return safe context (type, size, digest) for a value, never the value.

    Args:
        value: A sensitive configuration string, peer block, canonical live
            snapshot, peer key or payload.
        label: Optional short field label to prefix the description with.

    Returns:
        A human-readable descriptor such as
        ``saved config: <redacted str len=1843 sha256:1a2b3c4d5e6f>``.
    """
    prefix = f"{label}: " if label else ""
    digest = _digest(value)[:_DIGEST_CHARS]
    return f"{prefix}<redacted {_display_type(value)} {_size(value)} sha256:{digest}>"


def mask_text(value: Any) -> Any:
    """Return a string value as :class:`SensitiveStr` so frames render redacted.

    Non-string values (for example ``None``) pass through unchanged, which
    keeps optional-argument call sites simple.
    """
    if isinstance(value, str) and not isinstance(value, SensitiveStr):
        return SensitiveStr(value)
    return value


class Redacted:
    """A sensitive value whose equality is exact and whose printout is safe.

    Comparisons are the same Python equality the raw values had, so wrapping
    never weakens an assertion. ``repr()``, ``str()`` and formatting expose
    only type, size and a truncated sha256 digest. Comparison against an
    unwrapped value raises ``TypeError`` rather than silently yielding a false
    result.
    """

    __slots__ = ("_value",)

    def __init__(self, value: Any) -> None:
        self._value = value

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Redacted):
            raise TypeError("Redacted compares only with Redacted")
        return self._value == other._value

    def __repr__(self) -> str:
        return describe_sensitive(self._value)

    __str__ = __repr__


class SensitiveStr(str):
    """A string that keeps full ``str`` behaviour but renders redacted."""

    __slots__ = ()

    def __new__(cls, value: Any = "") -> "SensitiveStr":
        # ``str(obj)`` would call this class's own ``__str__`` and copy the
        # redacted view; extract the raw content deliberately instead.
        raw = str.__str__(value) if isinstance(value, str) else str(value)
        return str.__new__(cls, raw)

    def __repr__(self) -> str:
        return describe_sensitive(self)

    __str__ = __repr__

    def __format__(self, format_spec: str) -> str:
        return describe_sensitive(self)


class SensitiveBytes(bytes):
    """Bytes that keep full ``bytes`` behaviour but render redacted."""

    __slots__ = ()

    def __new__(cls, value: Any = b"") -> "SensitiveBytes":
        if value is None:
            value = b""
        if isinstance(value, str):
            value = value.encode("utf-8", "surrogateescape")
        return bytes.__new__(cls, bytes(value))

    def __repr__(self) -> str:
        return describe_sensitive(bytes(self))

    __str__ = __repr__

    def __format__(self, format_spec: str) -> str:
        return describe_sensitive(bytes(self))

    def decode(self, encoding: str = "utf-8", errors: str = "strict") -> str:
        """Decode with redacted views; strict failures go through the safe boundary."""
        if errors == "strict":
            return decode_sensitive_text(self, f"command output ({encoding})")
        return SensitiveStr(bytes.decode(self, encoding, errors))


def decode_sensitive_text(raw: Any, what: str) -> SensitiveStr:
    """Strictly decode command output bytes without exposing their content.

    Args:
        raw: Raw command output (``SensitiveBytes`` or plain bytes).
        what: Safe label naming the readback, e.g. the container and path.

    Returns:
        The decoded text as a redacting :class:`SensitiveStr`.

    Raises:
        ValueError: The bytes are not valid UTF-8. The message names the
            failure kind, byte offset and the input's type, size and sha256
            digest. The raw bytes and decoded text are dropped from the frame
            before raising, and the failed decode is not chained.
    """
    detail = None
    text = None
    try:
        text = bytes(raw).decode("utf-8", "strict")
    except UnicodeDecodeError as exc:
        detail = f"{exc.reason} at byte {exc.start}"
    if detail is not None:
        description = describe_sensitive(raw)
        del raw, text
        raise ValueError(f"{what}: not valid UTF-8 ({detail}); {description}")
    result = SensitiveStr(text)
    del raw, text
    return result


class SafeCommandResult:
    """A completed command whose captured bytes never render in diagnostics.

    Replaces ``subprocess.CompletedProcess`` at the helper boundary:
    ``stdout``/``stderr`` are :class:`SensitiveBytes` and ``repr`` prints only
    the exit code and output digests, so a failing traceback frame can hold the
    result without echoing credentials. Use :meth:`text` for strict UTF-8
    readback conversion.
    """

    __slots__ = ("args", "returncode", "stdout", "stderr")

    def __init__(self, args: Any, returncode: Any, stdout: Any, stderr: Any) -> None:
        self.args = tuple(args) if isinstance(args, (list, tuple)) else (args,)
        self.returncode = int(returncode) if returncode is not None else -1
        self.stdout = stdout if isinstance(stdout, SensitiveBytes) else SensitiveBytes(stdout)
        self.stderr = stderr if isinstance(stderr, SensitiveBytes) else SensitiveBytes(stderr)

    @classmethod
    def from_result(cls, result: Any) -> "SafeCommandResult":
        """Wrap a raw ``CompletedProcess`` (or return an already safe result)."""
        if isinstance(result, cls):
            return result
        return cls(
            getattr(result, "args", ()),
            getattr(result, "returncode", -1),
            getattr(result, "stdout", b"") or b"",
            getattr(result, "stderr", b"") or b"",
        )

    def text(self, what: str) -> str:
        """Return stdout decoded strictly as a redacting string."""
        return decode_sensitive_text(self.stdout, what)

    def __repr__(self) -> str:
        return (
            f"<command exit={self.returncode} args={list(self.args)!r} "
            f"stdout={self.stdout!r} stderr={self.stderr!r}>"
        )

    __str__ = __repr__


class SensitiveList(list):
    """A list that keeps full ``list`` behaviour but renders redacted."""

    __slots__ = ()

    def __repr__(self) -> str:
        return describe_sensitive(self)

    __str__ = __repr__

    def __format__(self, format_spec: str) -> str:
        return describe_sensitive(self)


class SensitiveDict(dict):
    """A dict that keeps full ``dict`` behaviour but renders redacted."""

    __slots__ = ()

    def __repr__(self) -> str:
        return describe_sensitive(self)

    __str__ = __repr__

    def __format__(self, format_spec: str) -> str:
        return describe_sensitive(self)


def wrap_payload(value: Any) -> Any:
    """Wrap panel payload containers so every nested value renders redacted.

    Dictionaries become ``SensitiveDict`` and lists ``SensitiveList``
    recursively; scalar values stay plain so comparisons, formatting, ``str()``
    and JSON encoding keep their exact behaviour. A payload held in a test
    frame, a traceback local or an assertion message therefore prints shapes
    and digests instead of keys, PSKs or configurations.
    """
    if isinstance(value, dict):
        return SensitiveDict({key: wrap_payload(item) for key, item in value.items()})
    if isinstance(value, list):
        return SensitiveList(wrap_payload(item) for item in value)
    if isinstance(value, tuple):
        return tuple(wrap_payload(item) for item in value)
    return value


class SensitiveResponse:
    """Expose a Playwright response without rendering its payload material.

    ``repr`` reports only the status, ``request_json()`` returns the request's
    parsed body wrapped by :func:`wrap_payload`, and ``json()`` wraps the
    response body. The underlying response is kept private so a failing
    traceback with ``--showlocals`` cannot echo its request or body.
    """

    __slots__ = ("_response",)

    def __init__(self, response: Any) -> None:
        self._response = response

    @property
    def status(self) -> int:
        return self._response.status

    def json(self) -> Any:
        return wrap_payload(self._response.json())

    def request_json(self) -> Any:
        return wrap_payload(self._response.request.post_data_json or {})

    def __repr__(self) -> str:
        return f"<redacted response status={getattr(self._response, 'status', 'unknown')}>"

    __str__ = __repr__


def assert_sensitive_equal(actual: Any, expected: Any, what: str) -> None:
    """Assert two sensitive values are exactly equal, reporting only safe context.

    The comparison is plain Python equality of the raw values, so assertion
    strength is unchanged. On mismatch the raised ``AssertionError`` carries
    the caller's ``what`` label plus each side's type, size and sha256 prefix
    -- never the values. The raw operands are dropped from this frame before
    the raise, because pytest renders the function arguments of every frame in
    a failing traceback.
    """
    left = Redacted(actual)
    right = Redacted(expected)
    del actual, expected
    if left == right:
        return
    raise AssertionError(f"{what}: actual {left!r} != expected {right!r}")


def assert_sensitive_contains(haystack: str, needle: str, what: str) -> None:
    """Assert ``needle`` occurs exactly in ``haystack`` without rendering either."""
    found = needle in haystack
    haystack_detail = describe_sensitive(haystack)
    needle_detail = describe_sensitive(needle)
    del haystack, needle
    if found:
        return
    raise AssertionError(f"{what}: missing {needle_detail} in {haystack_detail}")


def _describe_item(value: Any, depth: int) -> str:
    """Describe one payload node without printing any string value."""
    if isinstance(value, str):
        return f"str(len={len(value)})"
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"bytes(len={len(bytes(value))})"
    if value is None or isinstance(value, (bool, int, float)):
        return repr(value)
    if isinstance(value, dict):
        keys = sorted(value, key=str)
        if depth >= _MAX_PAYLOAD_DEPTH:
            return f"dict(items={len(keys)})"
        shown = keys[:_MAX_PAYLOAD_ITEMS]
        body = ", ".join(f"{key!r}: {_describe_item(value[key], depth + 1)}" for key in shown)
        if len(keys) > len(shown):
            body += f", ... {len(keys) - len(shown)} more"
        return "{" + body + "}"
    if isinstance(value, (list, tuple)):
        if depth >= _MAX_PAYLOAD_DEPTH:
            return f"{_display_type(value)}(items={len(value)})"
        shown = list(value)[:_MAX_PAYLOAD_ITEMS]
        body = ", ".join(_describe_item(item, depth + 1) for item in shown)
        if len(value) > len(shown):
            body += f", ... {len(value) - len(shown)} more"
        return "[" + body + "]"
    return f"<redacted {type(value).__name__}>"


def describe_payload(payload: Any) -> str:
    """Return a redacted structural summary of a panel payload.

    Field names, container shapes, counts, lengths and non-string scalars
    (status codes, booleans) stay visible so a failed test is actionable;
    every string value -- keys, configs, PSKs, endpoints -- is replaced by
    its length only.
    """
    return _describe_item(payload, 0)
