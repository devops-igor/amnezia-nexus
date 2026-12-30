"""Exercise the item-scoped policy in stock terminal and JUnit reporters."""

from __future__ import annotations

import os
import subprocess
import sys
import xml.etree.ElementTree as ET
from importlib.util import find_spec
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MODES = (
    pytest.param((), id="default"),
    pytest.param(("--showlocals",), id="locals"),
    pytest.param(
        ("--showlocals", "-vvv", "--tb=long", "-o", "verbosity_assertions=2"), id="verbose"
    ),
)
CANARY = "mauve-origami-orchestra"
PUBLIC = "U1lOVEhfUFVCTElDX0tFWV9NQVJLRVJfMDAwMDAwMDE="
PRIVATE = "SYNTH_PRIVATE_KEY_MARKER_7A1C4E9F"
PSK = "SYNTH_PRESHARED_KEY_MARKER_3B8D2F6A"
ENDPOINT = "203.0.113.9:51820"
ADDRESS = "192.0.2.2"
FRAGMENT = "synthetic-config-marker-42cb9ce8"
URI = "vpn://synthetic-provisioning-uri-fbcb08de"
INTERFACE = f"[Interface]\nPrivateKey = {PRIVATE}\nListenPort = 55424\n# {FRAGMENT}\n"
PEER = (
    f"\n[Peer]\nPublicKey = {PUBLIC}\nPresharedKey = {PSK}\n"
    f"Endpoint = {ENDPOINT}\nAllowedIPs = {ADDRESS}/32\n"
)
CONFIG = INTERFACE + PEER
MARKERS = (
    PUBLIC,
    PUBLIC[:30],
    PRIVATE,
    PRIVATE[8:],
    PSK,
    PSK[8:],
    ENDPOINT,
    ADDRESS,
    FRAGMENT,
    "ListenPort = 55424",
    URI,
    URI[6:],
    CANARY,
    CONFIG,
)

_CANARY_CHILD = """
import logging
import os
import warnings

import pytest


def trigger(assertion=False):
    marker = os.environ["CANARY"]
    retained_local = marker + "-local"
    try:
        raise LookupError(marker + "-context")
    except LookupError:
        cause = ValueError(marker + "-cause")
        cause.add_note(marker + "-note")
        if assertion:
            assert retained_local == "expected", marker + "-assertion"
        raise RuntimeError(marker + "-message") from cause


@pytest.fixture
def noisy(request, record_property):
    marker = os.environ["CANARY"]
    with open(os.environ["SENTINEL"], "w", encoding="utf-8") as sentinel:
        sentinel.write("entered")
    print(marker + "-stdout")
    os.write(2, (marker + "-fd").encode())
    logging.warning("%s-log", marker)
    warnings.warn(marker + "-warning")
    record_property("canary", marker + "-property")
    if request.node.name == "test_setup_error":
        trigger()
    yield
    if request.node.name == "test_teardown_error":
        trigger()
    if request.node.name in ("test_abort", "test_raw_exit"):
        with open(os.environ["SENTINEL"] + "-finalized", "w", encoding="utf-8") as sentinel:
            sentinel.write("finalized")
        os.write(2, (marker + "-abort-cleanup").encode())
        warnings.warn(marker + "-abort-cleanup-warning")
        trigger()


@pytest.mark.awg_report_private
def test_canary(noisy):
    trigger()


@pytest.mark.awg_report_private
def test_assertion(noisy):
    trigger(assertion=True)


@pytest.mark.awg_report_private
def test_setup_error(noisy):
    pass


@pytest.mark.awg_report_private
def test_teardown_error(noisy):
    pass


@pytest.mark.awg_report_private
def test_pass(noisy):
    pass


@pytest.mark.awg_report_private
def test_invalid_facts():
    from tests.e2e.awg_report import AWGFailure, Finding, Operation, Reason
    raise AWGFailure(Finding(Operation.TOGGLE_REQUEST, Reason.DIRECTION, (os.environ["CANARY"], False)))


@pytest.mark.awg_report_private
def test_warning_as_error():
    warnings.warn(os.environ["CANARY"], RuntimeWarning)


@pytest.mark.awg_report_private
def test_abort(noisy, monkeypatch):
    marker = os.environ["CANARY"]
    def reject_report(*args, **kwargs):
        raise RuntimeError(marker + "-construction")
    monkeypatch.setattr(pytest, "TestReport", reject_report)
    trigger()


@pytest.mark.awg_report_private
def test_raw_exit(noisy):
    pytest.exit(os.environ["CANARY"])


@pytest.mark.awg_report_private
def test_junit_bypass(noisy, record_testsuite_property):
    record_testsuite_property("test", os.environ["CANARY"])


@pytest.mark.awg_report_private
@pytest.mark.xfail(reason="ordinary xfail marker")
def test_xfail_mark(noisy):
    trigger()


def test_unclassified(noisy):
    trigger()
"""


def _run(
    directory: Path,
    node: str,
    mode: tuple[str, ...],
    *extra: str,
    actual_item: bool = False,
    defect: str = "",
    qualification: bool = False,
) -> tuple[subprocess.CompletedProcess[str], Path]:
    report = directory / "report.xml"
    env = {
        **os.environ,
        "PYTHONPATH": str(ROOT),
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "CANARY": CANARY,
        "SENTINEL": str(directory / "entered"),
        "AWG_REPORT_CASE": defect,
    }
    for key in ("PYTEST_ADDOPTS", "PYTEST_PLUGINS", "E2E_TESTING", "E2E_REQUIRE_DATAPLANE"):
        env.pop(key, None)
    if qualification:
        env["E2E_TESTING"] = "1"
    cwd = ROOT if actual_item else directory
    plugins: list[str] = []
    if defect:
        if actual_item and find_spec("pytest_playwright"):
            if find_spec("pytest_asyncio"):
                plugins.extend(("-p", "pytest_asyncio.plugin"))
            plugins.extend(
                ("-p", "pytest_playwright.pytest_playwright", "--output", str(directory / "pw"))
            )
        plugins.extend(("-p", "tests.e2e_awg_report_fixtures"))
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-c",
            str(ROOT / "pyproject.toml"),
            f"--rootdir={cwd}",
            "-p",
            "no:cacheprovider",
            *plugins,
            "-o",
            "junit_logging=all",
            f"--junitxml={report}",
            *mode,
            *extra,
            node,
        ],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    return result, report


def _xml_text(tree: ET.ElementTree[ET.Element]) -> str:
    return "\n".join(
        part
        for element in tree.iter()
        for part in (
            element.tag,
            *element.attrib.values(),
            *element.attrib.keys(),
            element.text,
            element.tail,
        )
        if part is not None
    )


@pytest.fixture
def scratch_suite(tmp_path: Path) -> Path:
    """Use the production root conftest and the repository's default configuration."""
    (tmp_path / "conftest.py").write_bytes((ROOT / "conftest.py").read_bytes())
    (tmp_path / "test_cases.py").write_text(_CANARY_CHILD, encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize(
    "node,phase,outcome",
    (
        ("test_canary", "call", "failure"),
        ("test_assertion", "call", "failure"),
        ("test_invalid_facts", "call", "failure"),
        ("test_warning_as_error", "call", "failure"),
        ("test_setup_error", "setup", "error"),
        ("test_teardown_error", "teardown", "error"),
        ("test_pass", "call", "passed"),
        ("test_unclassified", "call", "failure"),
    ),
)
def test_canary_policy(
    scratch_suite: Path, mode: tuple[str, ...], node: str, phase: str, outcome: str
) -> None:
    """Protect all phases and successful capture without altering a stock control."""
    extra = ("-W", "error::RuntimeWarning") if node == "test_warning_as_error" else ()
    child, report = _run(scratch_suite, f"test_cases.py::{node}", mode, *extra)
    assert child.returncode == (0 if outcome == "passed" else 1)
    tree = ET.parse(report)
    (case,) = tree.findall(".//testcase")
    assert case.get("name") == node
    if node == "test_unclassified":
        assert CANARY + "-message" in child.stdout
        assert CANARY + "-message" in _xml_text(tree)
        assert case.find("failure") is not None
        return
    for sink in (child.stdout, child.stderr, _xml_text(tree)):
        assert CANARY not in sink
    assert case.find("skipped") is None
    if outcome == "passed":
        assert case.find("error") is None and case.find("failure") is None
        assert "1 passed" in child.stdout
    else:
        reason = f"AWG {phase}: unexpected failure; detail withheld"
        assert reason in child.stdout
        outcome_element = case.find(outcome)
        assert outcome_element is not None
        assert reason in (outcome_element.text or "")
        assert reason in outcome_element.get("message", "")


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("bypass", ("-s", "--capture=tee-sys", "--log-cli-level=INFO", "--pdb"))
def test_refuses_before_setup(scratch_suite: Path, mode: tuple[str, ...], bypass: str) -> None:
    """Reject unsafe options before any fixture side effects."""
    child, report = _run(scratch_suite, "test_cases.py::test_pass", mode, bypass)
    assert child.returncode != 0
    assert "AWG privacy policy: unsupported test configuration" in child.stderr
    assert not (scratch_suite / "entered").exists()
    assert CANARY not in child.stdout and CANARY not in child.stderr
    if report.exists():
        tree = ET.parse(report)
        assert not tree.findall(".//testcase")
        assert CANARY not in _xml_text(tree)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("node", ("test_abort", "test_raw_exit"))
def test_abort_is_constant(scratch_suite: Path, mode: tuple[str, ...], node: str) -> None:
    """The report constructor and raw abort messages never reach an error renderer."""
    child, report = _run(scratch_suite, f"test_cases.py::{node}", mode)
    assert child.returncode == 3
    assert "AWG privacy policy: protected report aborted; detail withheld" in (
        child.stdout + child.stderr
    )
    assert (scratch_suite / "entered").exists()
    assert (scratch_suite / "entered-finalized").exists()
    for sink in (child.stdout, child.stderr, _xml_text(ET.parse(report))):
        assert CANARY not in sink
        assert "INTERNALERROR>" not in sink


_ACTUAL_ITEM = "tests/e2e/test_awg_peer_lifecycle.py::test_awg_peer_lifecycle"
_LIFECYCLE_CASES = {
    "r4_click": ("AWG toggle click: timeout",),
    "method": ("AWG toggle response wait: timeout",),
    "url": ("AWG toggle response wait: timeout",),
    "direction": ("AWG toggle request: direction mismatch (actual True, expected False)",),
    "lookalike": ("AWG toggle request: direction is not boolean (expected False)",),
    "protocol": ("AWG toggle request: protocol mismatch",),
    "peer_id": ("AWG toggle request: client identifier mismatch",),
    "post_add": ("AWG open server page: unexpected failure; detail withheld",),
    "compound": (
        "AWG toggle click: timeout",
        "AWG cleanup delete test user: unexpected failure; detail withheld",
        "AWG cleanup oracle after delete: deleted user's peer is still listed by the panel",
    ),
    "cleanup_only": (
        "AWG cleanup delete test user: unexpected failure; detail withheld",
        "AWG cleanup oracle after delete: deleted user's peer is still listed by the panel",
    ),
    "saved_decode": (
        f"AWG saved configuration readback: not valid UTF-8 at byte offset {len(CONFIG.encode())}",
    ),
    "live_decode": (
        f"AWG live interface readback: not valid UTF-8 at byte offset {len(CONFIG.encode())}",
    ),
    "bad_key": ("AWG saved configuration readback: parser: invalid PublicKey value",),
    "bad_section": (
        "AWG live interface readback: parser: refusing to interpret configuration section",
    ),
    "saved_nonzero": (
        "AWG saved configuration readback: both saved reads failed (command exits 49, 50)",
    ),
    "live_nonzero": ("AWG live interface readback: command exited 51",),
    "live_timeout": ("AWG live interface readback: timeout",),
    "allowed_ips": ("AWG saved peer block: peer block lacks the panel client's AllowedIPs line",),
    "saved_drift": ("AWG repeat enable: saved configuration bytes changed",),
    "live_drift": ("AWG repeat enable: running interface changed",),
    "peer_drift": ("AWG disable/enable cycle: saved peer block bytes changed",),
    "duplicate": ("AWG saved configuration readback: declaration count 2, expected 1",),
    "stale": ("AWG live interface readback: declaration count 0, expected 1",),
    "pass": (),
}


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("node", ("test_junit_bypass", "test_xfail_mark", "marker_removed"))
def test_refuses_unprotected_report_paths(
    scratch_suite: Path, mode: tuple[str, ...], node: str
) -> None:
    """No fixture entry after enrollment loss, xfail or a direct JUnit writer."""
    if node == "marker_removed":
        child, report = _run(scratch_suite, _ACTUAL_ITEM, mode, actual_item=True, defect=node)
    else:
        child, report = _run(scratch_suite, f"test_cases.py::{node}", mode)
    assert child.returncode == 4
    assert "AWG privacy policy: unsupported test configuration" in child.stderr
    assert not (scratch_suite / "entered").exists()
    tree = ET.parse(report)
    _assert_clean(child, tree)
    assert not tree.findall(".//testcase")


def _assert_clean(
    child: subprocess.CompletedProcess[str], tree: ET.ElementTree[ET.Element]
) -> None:
    for sink in (child.stdout, child.stderr, _xml_text(tree)):
        assert not any(marker in sink for marker in MARKERS)


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("defect", _LIFECYCLE_CASES)
def test_shipped_item_report(tmp_path: Path, mode: tuple[str, ...], defect: str) -> None:
    """Collect the shipped item normally; only its external seams stand in."""
    installed = find_spec("pytest_playwright") is not None
    browsers = (
        ("chromium", "firefox", "webkit") if installed and defect == "pass" else ("chromium",)
    )
    extra = (
        tuple(arg for browser in browsers for arg in ("--browser", browser)) if installed else ()
    )
    child, xml = _run(
        tmp_path, _ACTUAL_ITEM, mode, "-m", "e2e", *extra, actual_item=True, defect=defect
    )
    reasons = _LIFECYCLE_CASES[defect]
    assert child.returncode == (1 if reasons else 0), (child.stdout, child.stderr)
    tree = ET.parse(xml)
    _assert_clean(child, tree)
    cases = tree.findall(".//testcase")
    expected_names = (
        [f"test_awg_peer_lifecycle[{name}]" for name in browsers]
        if installed
        else ["test_awg_peer_lifecycle"]
    )
    assert [case.get("name") for case in cases] == expected_names
    assert not (tmp_path / "entered-screenshot").exists()
    assert (tmp_path / "entered").exists() and (tmp_path / "entered-delete").exists()
    for case in cases:
        assert case.find("error") is None and case.find("skipped") is None
        failure = case.find("failure")
        if reasons:
            assert failure is not None
            for reason in reasons:
                assert reason in child.stdout
                assert reason in (failure.text or "") and reason in failure.get("message", "")
        else:
            assert failure is None
    if not reasons:
        assert f"{len(browsers)} passed" in child.stdout
    if defect == "cleanup_only":
        assert "AWG call:" not in child.stdout


@pytest.mark.parametrize("mode", MODES)
@pytest.mark.parametrize("qualification", (True, False))
def test_prerequisite_outcomes(tmp_path: Path, mode: tuple[str, ...], qualification: bool) -> None:
    """The shipped require() still fails qualification and skips otherwise."""
    child, xml = _run(
        tmp_path,
        _ACTUAL_ITEM,
        mode,
        "-rs",
        actual_item=True,
        defect="missing",
        qualification=qualification,
    )
    assert child.returncode == int(qualification), (child.stdout, child.stderr)
    tree = ET.parse(xml)
    _assert_clean(child, tree)
    (case,) = tree.findall(".//testcase")
    assert case.get("name", "").split("[")[0] == "test_awg_peer_lifecycle"
    assert case.find("error") is None
    outcome = "failure" if qualification else "skipped"
    reason = (
        "AWG call: unexpected failure; detail withheld"
        if qualification
        else "AWG prerequisite unavailable"
    )
    record = case.find(outcome)
    assert record is not None and reason in record.get("message", "")
    assert reason in child.stdout
    assert case.find("skipped" if qualification else "failure") is None


@pytest.mark.parametrize("mode", MODES)
def test_exact_positive_helper_results(scratch_suite: Path, mode: tuple[str, ...]) -> None:
    """A matching real toggle and strict readback return original values."""
    source = """
import pytest
from tests.e2e_awg_report_fixtures import PUBLIC, CONFIG, suite

@pytest.mark.awg_report_private
def test_exact_results(world):
    world.enabled = world.saved = world.live = False
    response = suite._click_toggle(world, world.locator("row"), 1, PUBLIC, True)
    assert response.status == 200 and response.request.post_data_json["client_id"] == PUBLIC
    reading = suite._oracle("amnezia-awg2", PUBLIC)
    assert reading["config"] == reading["live"] == CONFIG
    assert reading["live_canonical"] == suite.canonical_live_config(CONFIG)
    assert reading["file_key"] == reading["live_key"] == reading["file_total"] == reading["live_total"] == 1
"""
    (scratch_suite / "test_cases.py").write_text(source, encoding="utf-8")
    child, xml = _run(scratch_suite, "test_cases.py::test_exact_results", mode, defect="pass")
    assert child.returncode == 0 and "1 passed" in child.stdout, (child.stdout, child.stderr)
    tree = ET.parse(xml)
    _assert_clean(child, tree)
    (case,) = tree.findall(".//testcase")
    assert case.get("name") == "test_exact_results"
    assert all(case.find(outcome) is None for outcome in ("error", "failure", "skipped"))
