"""Redact authentication material from pytest failure output.

Playwright renders the headers of a failed request into the ``Call log`` section
of the exception it raises, so ``cookie``, ``X-CSRF-Token`` and ``Authorization``
values reach the console, the short summary and any machine-readable report of a
failing E2E test. This module is the pytest plugin that rewrites each report
before pytest renders it, so every rendered sink is filtered at one boundary.

Redaction is anchored on header names rather than on known values, so it also
covers values this process never held (a cookie echoed back by a proxy, a CSRF
token rotated mid-run) and the casing variants Playwright may emit. Values
registered with :func:`register_secret` are removed as bare substrings too, which
covers a credential a test prints without its header name.

The plugin imports nothing from Playwright, performs no I/O and never logs the
content it discards: it is safe to activate for every pytest run in the
repository.
"""

from __future__ import annotations

import os
import re
import warnings
from collections.abc import Generator
from pathlib import Path
from typing import Any, List, Literal, Optional

import pytest

from tests.e2e.awg_report import AWGFailure, Finding, Operation, Reason

REDACTED = "<redacted>"

# Header names whose value carries a session or request-authenticity claim.
_SENSITIVE_NAMES = (
    "set-cookie",
    "cookie",
    "authorization",
    "proxy-authorization",
    "x-csrf-token",
    "x-xsrf-token",
    "csrf-token",
    "x-csrftoken",
)
_SENSITIVE_RE = re.compile(
    r"(?i)\b(?P<name>" + "|".join(_SENSITIVE_NAMES) + r")(?P<sep>\s*:\s*)(?P<value>.*)"
)
# Any ``name: value`` line, sensitive or not, ends a folded header value.
_HEADER_LINE_RE = re.compile(r"^\s*(?:[-*]\s*)*(?:[A-Za-z0-9!#$%&'*+.^_`|~-]+)\s*:")
# A new call-log entry (``  - → POST http://…``) ends a folded header value.
_ENTRY_LINE_RE = re.compile(r"^\s*-\s*(?:→|->)")

# A credential shorter than this, or one containing whitespace, cannot be told
# apart from ordinary output; redacting it would destroy the failure detail this
# filter exists to preserve.
_MIN_SECRET_LEN = 8
_MAX_REGISTERED = 16
_MAX_DEPTH = 6

_registered: List[str] = []


def register_secret(value: Any) -> None:
    """Register a live credential for bare-substring redaction.

    Called by the E2E fixtures as they read session cookies and CSRF tokens, so
    a value that escapes into captured stdout or a traceback is still removed
    even without a header name in front of it.
    """
    text = value if isinstance(value, str) else ""
    if len(text) < _MIN_SECRET_LEN or any(char.isspace() for char in text):
        return
    if text in _registered:
        return
    if len(_registered) >= _MAX_REGISTERED:
        _registered.pop(0)
    _registered.append(text)


def redact(text: str) -> str:
    """Return ``text`` with authentication header values and secrets removed."""
    if not text:
        return text
    result = _redact_headers(text)
    for secret in _registered:
        if secret in result:
            result = result.replace(secret, REDACTED)
    return result


def _redact_headers(text: str) -> str:
    """Replace every sensitive header value, including folded continuation lines.

    A sensitive header whose own value is empty still opens a fold: the wire
    format lets the credential arrive on the following indented line, so the
    continuation must be consumed rather than treated as ordinary text.
    """
    out: List[str] = []
    folding = False
    for line in text.splitlines(keepends=True):
        body, ending = _split_ending(line)
        match = _SENSITIVE_RE.search(body)
        if match:
            out.append(body[: match.start("value")] + REDACTED + ending)
            # Empty value is not "no fold": a folded credential follows.
            folding = True
            continue
        if folding:
            if (
                not body.strip()
                or _HEADER_LINE_RE.match(body)
                or _ENTRY_LINE_RE.match(body)
                or not body[:1].isspace()
            ):
                # A continuation line is indented by definition; anything that is
                # blank, a new header, a new call-log entry, or unindented ends
                # the fold so ordinary traceback lines are not destroyed.
                folding = False
            else:
                stripped = body.lstrip()
                out.append(body[: len(body) - len(stripped)] + REDACTED + ending)
                continue
        out.append(line)
    return "".join(out)


def _split_ending(line: str) -> "tuple[str, str]":
    """Split a line into its body and its trailing newline sequence."""
    body = line.rstrip("\r\n")
    return body, line[len(body) :]


# ── Report rewriting ──────────────────────────────────────────────────


class _Unscrubbable(Exception):
    """A rendered field holds sensitive text that could not be replaced."""


def scrub_report(report: Any, excinfo: Optional[Any] = None) -> None:
    """Redact every rendered field of one pytest report; fail closed on error.

    Any field whose sensitive text cannot be verifiably replaced escalates to
    :func:`_withhold`, so a repr that rejects assignment can never leave
    credentials rendered. Silence is treated as failure, never as success.

    If even whole-detail replacement is refused, the report cannot be made safe
    and this raises :class:`_Unscrubbable` deliberately: aborting the run is the
    only remaining way to avoid rendering the credential. Visible run failure is
    strictly preferable to a clean-looking log with a live secret in it.
    """
    try:
        _scrub_sections(report)
        longrepr = getattr(report, "longrepr", None)
        if isinstance(longrepr, str):
            fixed = redact(longrepr)
            if fixed != longrepr:
                report.longrepr = fixed
                if redact(getattr(report, "longrepr", "") or "") != getattr(
                    report, "longrepr", None
                ):
                    raise _Unscrubbable("longrepr replacement not applied")
        else:
            _scrub(longrepr, 0, set())
        _verify_report(report)
    except Exception:
        _withhold(report, excinfo)


def _verify_report(report: Any) -> None:
    """Confirm no sensitive text survives in anything the report will render."""
    longrepr = getattr(report, "longrepr", None)
    if isinstance(longrepr, str):
        if redact(longrepr) != longrepr:
            raise _Unscrubbable("longrepr still sensitive")
        return
    if longrepr is not None and _contains_sensitive(longrepr, 0, set()):
        raise _Unscrubbable("repr tree still sensitive")


def _contains_sensitive(repr_obj: Any, depth: int, seen: set) -> bool:
    """Return True if any rendered string field still needs redaction."""
    if repr_obj is None or depth > _MAX_DEPTH or id(repr_obj) in seen:
        return False
    if isinstance(repr_obj, str):
        return redact(repr_obj) != repr_obj
    seen.add(id(repr_obj))
    if isinstance(repr_obj, (list, tuple)):
        return any(_contains_sensitive(item, depth + 1, seen) for item in repr_obj)
    for field in (
        "message",
        "extraline",
        "lines",
        "reprcrash",
        "reprtraceback",
        "reprfileloc",
        "reprlocals",
        "reprfuncargs",
        "chain",
        "reprentries",
        "sections",
    ):
        if _contains_sensitive(getattr(repr_obj, field, None), depth + 1, seen):
            return True
    return False


def _scrub_sections(holder: Any) -> None:
    """Redact a report's captured-output sections, from which capstdout derives."""
    sections = getattr(holder, "sections", None)
    if not isinstance(sections, list):
        return
    for index, entry in enumerate(sections):
        if isinstance(entry, tuple) and len(entry) == 2 and isinstance(entry[1], str):
            sections[index] = (entry[0], redact(entry[1]))


def _scrub(repr_obj: Any, depth: int, seen: set) -> None:
    """Walk the pytest repr tree, rewriting every string field it renders."""
    if repr_obj is None or depth > _MAX_DEPTH or id(repr_obj) in seen:
        return
    if isinstance(repr_obj, str):
        return
    seen.add(id(repr_obj))
    if isinstance(repr_obj, (list, tuple)):
        for item in repr_obj:
            _scrub(item, depth + 1, seen)
        return
    _scrub_sections(repr_obj)
    message = getattr(repr_obj, "message", None)
    if isinstance(message, str):
        fixed_message = redact(message)
        if fixed_message != message:
            _replace_field(repr_obj, "message", fixed_message)
    lines = getattr(repr_obj, "lines", None)
    if isinstance(lines, (list, tuple)):
        fixed_lines = _redact_lines(lines)
        if fixed_lines != list(lines):
            _replace_field(repr_obj, "lines", fixed_lines)
    args = getattr(repr_obj, "args", None)
    if isinstance(args, list):
        _scrub_funcargs(args)
    for field in (
        "message",
        "extraline",
        "reprcrash",
        "reprtraceback",
        "reprfileloc",
        "reprlocals",
        "reprfuncargs",
        "chain",
        "reprentries",
        "sections",
    ):
        child = getattr(repr_obj, field, None)
        if child is not None:
            _scrub(child, depth + 1, seen)


def _redact_lines(lines: Any) -> List[Any]:
    """Redact a rendered line list as one block so fold state crosses lines.

    ``ReprEntry.lines`` is a list of separate strings; redacting each in isolation
    cannot see that a later line continues a folded header and would leak the
    credential (#735 R2 P1). Joining for one pass keeps the fold state intact.
    """
    if not all(isinstance(item, str) for item in lines):
        return [redact(item) if isinstance(item, str) else item for item in lines]
    joined = "".join(lines)
    redacted = redact(joined)
    if redacted == joined:
        return list(lines)
    # Re-split on the same boundaries the caller supplied.
    out: List[str] = []
    cursor = 0
    for item in lines:
        out.append(redacted[cursor : cursor + len(item)])
        cursor += len(item)
    if cursor != len(redacted) or "".join(out) != redacted:
        # Boundaries shifted (a value's length changed mid-line); fall back to
        # the whole redacted text as one element rather than risk a partial cut.
        return [redacted]
    return out


def _replace_field(repr_obj: Any, field: str, value: Any) -> None:
    """Assign a scrubbed value and verify the read-back, or raise to escalate.

    ``AttributeError`` from a read-only property used to be swallowed, which left
    the sensitive original rendered while the run looked clean. Any refusal — or
    a write that silently does not take — is now an error the caller escalates to
    whole-detail replacement.
    """
    setattr(repr_obj, field, value)
    if getattr(repr_obj, field, None) != value:
        raise _Unscrubbable(f"{field} replacement not applied")


def _scrub_funcargs(args: List[Any]) -> None:
    """Redact rendered function-argument values (``name = value`` pairs)."""
    for index, entry in enumerate(args):
        if isinstance(entry, tuple) and len(entry) == 2:
            name, value = entry
            fixed = redact(str(value))
            if fixed != str(value):
                args[index] = (name, fixed)


def _withhold(report: Any, excinfo: Optional[Any]) -> None:
    """Fail closed: withhold all rendered detail but keep identity and error type.

    The test is still reported as failed with its own node id and exception type,
    so the exit status and the identity of the failure survive a broken filter;
    only the detail that could not be scrubbed is dropped.

    Replacement is verified. If the report cannot be rewritten at all, the
    sensitive text is still reachable, so the condition is id-detected for
    :func:`_verify_report` to catch and the failure is reported once rather than
    silently accepted.
    """
    name = "failure"
    if excinfo is not None:
        try:
            name = type(excinfo.value).__name__ or name
        except Exception:
            pass
    withheld = f"{name}: failure detail withheld (privacy filter error)"
    applied = True
    try:
        report.longrepr = withheld
        applied = getattr(report, "longrepr", None) == withheld
    except Exception:
        applied = False
    try:
        report.sections = []
    except Exception:
        applied = False
    if not applied:
        raise _Unscrubbable("report rejects whole-detail replacement")


# ── Card B: project a new report, rather than scrub a rendered one ─────

_AWG_MARKER = "awg_report_private"
_AWG_MODULE = "test_awg_peer_lifecycle.py"
_AWG_ITEM = "test_awg_peer_lifecycle"
_AWG_IDENTITIES = pytest.StashKey[tuple[str, tuple[str, int, str]]]()
_POLICY_REFUSAL = "AWG privacy policy: unsupported test configuration"
_POLICY_ABORT = "AWG privacy policy: protected report aborted; detail withheld"


def pytest_configure(config: pytest.Config) -> None:
    """Register the item-scoped protection marker."""
    config.addinivalue_line("markers", f"{_AWG_MARKER}: project an allowlisted AWG report")


def is_protected_item(item: pytest.Item) -> bool:
    """Whether the item was enrolled before fixture execution."""
    return _AWG_IDENTITIES in item.stash


def _check_options(item: pytest.Item) -> None:
    config = item.config
    if (
        config.getoption("capture", None) != "fd"
        or any(
            config.getoption(name, False)
            for name in (
                "usepdb",
                "trace",
                "debug",
                "fulltrace",
                "setuponly",
                "setupshow",
                "setupplan",
                "runxfail",
                "log_cli_level",
                "log_file",
                "playwright_debug",
                "numprocesses",
            )
        )
        or (
            config.pluginmanager.hasplugin("logging")
            and any(config.getini(name) for name in ("log_cli", "log_file"))
        )
        or any(
            config.getoption(name, "off") != "off" for name in ("tracing", "screenshot", "video")
        )
        or any(os.environ.get(name) for name in ("PYTEST_DEBUG", "PWDEBUG", "DEBUG"))
        # The stock faulthandler's hook takes no CallInfo and only cancels
        # its timer. Do not admit interactive hooks that can render exceptions.
        or any(
            hook.argnames or hook.kwargnames
            for hook in item.ihook.pytest_exception_interact.get_hookimpls()
        )
        or item.get_closest_marker("xfail") is not None
        # Unlike record_property, these fixtures write straight into JUnit.
        or {"record_xml_attribute", "record_testsuite_property"}.intersection(
            getattr(item, "fixturenames", ())
        )
    ):
        raise pytest.UsageError(_POLICY_REFUSAL)


@pytest.hookimpl(tryfirst=True)
def pytest_collection_finish(session: pytest.Session) -> None:
    """Bind the shipped item and validate all selected protected identities."""
    lifecycle_path = Path(__file__).with_name(_AWG_MODULE).resolve()
    for item in session.items:
        marked = item.get_closest_marker(_AWG_MARKER) is not None
        if (
            item.path.name == _AWG_MODULE
            and item.path.resolve() == lifecycle_path
            and (getattr(item, "originalname", None) != _AWG_ITEM or not marked)
        ):
            raise pytest.UsageError(_POLICY_REFUSAL)
        if not marked:
            continue
        _check_options(item)
        path, line, name = item.location
        # No generated/non-browser IDs become report data. The offline fixtures
        # use source-defined function names and no parameters.
        if (
            not re.fullmatch(r"[A-Za-z0-9_./-]+", path)
            or not re.fullmatch(
                r"test_[a-zA-Z0-9_]+(?:\[(?:chromium|firefox|webkit)[0-9]{0,3}\])?", name
            )
            or item.nodeid != f"{path}::{name}"
        ):
            raise pytest.UsageError(_POLICY_REFUSAL)
        item.stash[_AWG_IDENTITIES] = (item.nodeid, (path, line or 0, name))


@pytest.hookimpl(wrapper=True, trylast=True)
def pytest_runtest_protocol(
    item: pytest.Item, nextitem: pytest.Item | None
) -> Generator[None, object, object]:
    """Isolate item warnings before the stock warnings wrapper notifies reporters."""
    if not is_protected_item(item):
        return (yield)
    with warnings.catch_warnings(record=True):
        try:
            return (yield)
        except BaseException:
            # An abort in makereport (or a raw pytest exit/interrupt) unwinds the
            # stock runner before its normal teardown. Run the existing teardown
            # hook under FD capture, not sessionfinish's uncaptured cleanup.
            try:
                item.ihook.pytest_runtest_teardown(item=item, nextitem=None)
            except BaseException:
                pass  # The run is already failing; no raw cleanup detail escapes.
    pytest.exit(_POLICY_ABORT, returncode=pytest.ExitCode.INTERNAL_ERROR)


# Every observation has an exact type and a reason-specific bound. No str/repr
# on caller objects, exceptions, or fields selected by the caller.
_STATUS = (0, 999)
_EXIT = (-255, 255)
_COUNT = (0, 2**31 - 1)
_OBSERVATIONS = {
    Reason.DECODE: (_COUNT,),
    Reason.COMMAND_EXIT: (_EXIT,),
    Reason.SAVED_EXITS: (_EXIT, _EXIT),
    Reason.INTERFACE_COUNT: (_COUNT,),
    Reason.HTTP_STATUS: (_STATUS, _STATUS),
    Reason.HTTP_REFUSAL: (_STATUS,),
    Reason.DIRECTION: (None, None),  # exact bool, not an int or a string
    Reason.NON_BOOLEAN_DIRECTION: (None,),
    Reason.COUNT: (_COUNT, _COUNT),
    Reason.MATCHES: (_COUNT, _COUNT),
}
_CLEANUP_STEPS = frozenset(
    {
        Operation.RESTORE,
        Operation.CHECK_QUICK,
        Operation.CHECK_AWG,
        Operation.ENABLE,
        Operation.DELETE,
        Operation.AFTER_DELETE,
    }
)


def _finding_text(finding: Finding, phase: str, fallback: str) -> str:
    if (
        type(finding) is not Finding
        or type(finding.operation) is not Operation
        or type(finding.reason) is not Reason
        or (finding.cleanup_step is not None and type(finding.cleanup_step) is not Operation)
        or finding.cleanup_step is not None
        and finding.cleanup_step not in _CLEANUP_STEPS
        or type(finding.values) is not tuple
    ):
        return fallback
    schema = _OBSERVATIONS.get(finding.reason, ())
    if len(finding.values) != len(schema):
        return fallback
    for value, bounds in zip(finding.values, schema):
        if bounds is None:
            if type(value) is not bool:
                return fallback
        elif type(value) is not int or not bounds[0] <= value <= bounds[1]:
            return fallback
    operation = phase if finding.operation is Operation.PRIMARY else finding.operation.value
    label = f"AWG {operation}"
    if finding.cleanup_step is not None:
        step = finding.cleanup_step.value
        label = f"AWG cleanup {step}"
        if finding.operation is not finding.cleanup_step:
            label += f" ({operation})"
    return f"{label}: {finding.reason.value.format(*finding.values)}"


def _failure_text(exc: BaseException, phase: str) -> str:
    fallback = f"AWG {phase}: unexpected failure; detail withheld"
    # Exact type matters: a dependency or subclass cannot supply a renderer.
    if type(exc) is not AWGFailure:
        return fallback
    findings = exc.findings
    if type(findings) is not tuple or not 1 <= len(findings) <= 7:
        return fallback
    return "\n".join(_finding_text(finding, phase, fallback) for finding in findings)


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_makereport(
    item: pytest.Item, call: pytest.CallInfo[None]
) -> pytest.TestReport | None:
    """Return a fresh stock report without invoking stock traceback construction."""
    if not is_protected_item(item):
        return None
    try:
        return _build_protected_report(item, call)
    except BaseException:
        # Wrappers (including old-style get_result wrappers) must not even
        # see the exception from failed construction. Abort after its handler
        # exits, so the protected call is not attached as implicit context.
        pass
    pytest.exit(_POLICY_ABORT, returncode=pytest.ExitCode.INTERNAL_ERROR)


def _build_protected_report(item: pytest.Item, call: pytest.CallInfo[None]) -> pytest.TestReport:
    nodeid, location = item.stash[_AWG_IDENTITIES]
    excinfo = call.excinfo
    phase = call.when
    if phase == "collect":
        pytest.exit(_POLICY_ABORT, returncode=pytest.ExitCode.INTERNAL_ERROR)
    outcome: Literal["passed", "failed", "skipped"] = "passed"
    reason: str | tuple[str, int, str] | None = None
    if item.get_closest_marker("xfail") is not None or (
        excinfo is not None and excinfo.errisinstance(pytest.xfail.Exception)
    ):
        pytest.exit(_POLICY_ABORT, returncode=pytest.ExitCode.INTERNAL_ERROR)
    if excinfo is not None:
        if excinfo.errisinstance(pytest.skip.Exception):
            outcome = "skipped"
            reason = (location[0], location[1] + 1, "Skipped: AWG prerequisite unavailable")
        else:
            outcome = "failed"
            reason = _failure_text(excinfo.value, phase)
    return pytest.TestReport(
        nodeid,
        location,
        {},
        outcome,
        reason,
        phase,
        duration=call.duration,
        start=call.start,
        stop=call.stop,
    )


@pytest.hookimpl(specname="pytest_runtest_makereport", hookwrapper=True, tryfirst=True)
def pytest_scrub_generic_report(
    item: pytest.Item, call: pytest.CallInfo[None]
) -> Generator[None, Any, None]:
    """Keep the established authentication scrubber on unclassified reports only."""
    outcome = yield
    if not is_protected_item(item):
        report = outcome.get_result()
        if hasattr(report, "longrepr") and hasattr(report, "sections"):
            scrub_report(report, getattr(call, "excinfo", None))
