"""Deterministic guards for the hosted-only SNI lifecycle opt-in (issue #1135).

A manual ``scripts/run_e2e_lifecycle.sh`` invocation must keep the original
Stage 3 selection and never require the controlled SNI fixture. Only the
hosted ``e2e-dev.yml`` workflow sets ``E2E_SNI_CONTROLLED=1``; that run first
validates the fixture and then includes the SNI suite.

The runtime cases run the real lifecycle script against stub ``pytest``,
``curl`` and ``python3`` binaries on PATH, so they exercise the shell list
selection and validation order without a host, container or network.
"""

from __future__ import annotations

import os
import stat
import subprocess
import textwrap
from pathlib import Path
from typing import Dict, List, Optional

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts" / "run_e2e_lifecycle.sh"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "e2e-dev.yml"
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
SNI_SUITE = "tests/e2e/test_sni_controlled_verification.py"
DEFAULT_STAGE3 = [
    "tests/e2e/test_users.py",
    "tests/e2e/test_connections.py",
    "tests/e2e/test_my_connections.py",
    "tests/e2e/test_multiprotocol_clients.py",
    "tests/e2e/test_share.py",
    "tests/e2e/test_servers.py",
    "tests/e2e/test_vpn_diagnostics.py",
    "tests/e2e/test_vpn_health_surface.py",
    "tests/e2e/test_traffic.py",
    "tests/e2e/test_multiprotocol_server.py",
]


def _write_stub(path: Path, body: str) -> None:
    path.write_text(textwrap.dedent(body), encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _run_lifecycle(
    tmp_path: Path, *, sni_opt_in: Optional[str] = None, validate_rc: int = 0
) -> tuple[subprocess.CompletedProcess, List[str], List[str]]:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    pytest_log = tmp_path / "pytest.log"
    python_log = tmp_path / "python.log"
    order_log = tmp_path / "order.log"
    _write_stub(
        bindir / "pytest",
        f"""\
        #!/bin/sh
        printf '%s\\n' "$*" >> "{pytest_log}"
        printf 'pytest %s\\n' "$*" >> "{order_log}"
        exit 0
        """,
    )
    _write_stub(
        bindir / "curl",
        f"""\
        #!/bin/sh
        printf 'curl %s\\n' "$*" >> "{order_log}"
        exit 0
        """,
    )
    _write_stub(
        bindir / "python3",
        f"""\
        #!/bin/sh
        printf '%s\\n' "$*" >> "{python_log}"
        printf 'python %s\\n' "$*" >> "{order_log}"
        if [ "$1" = "-m" ] && [ "$2" = "tests.e2e.sni_fixture" ] && [ "$3" = "validate" ]; then
          exit {validate_rc}
        fi
        exit 0
        """,
    )
    env: Dict[str, str] = {
        **os.environ,
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
        "E2E_DIAGNOSTICS_DIR": str(tmp_path / "diagnostics"),
        "TMPDIR": str(tmp_path),
    }
    for key in ("E2E_SNI_CONTROLLED", "E2E_PANEL_LOG_PATH", "E2E_PANEL_LOG_CONTAINER"):
        env.pop(key, None)
    if sni_opt_in is not None:
        env["E2E_SNI_CONTROLLED"] = sni_opt_in
    result = subprocess.run(
        [str(SCRIPT)],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        env=env,
        timeout=120,
        check=False,
    )
    calls = pytest_log.read_text(encoding="utf-8").splitlines() if pytest_log.exists() else []
    python_calls = (
        python_log.read_text(encoding="utf-8").splitlines() if python_log.exists() else []
    )
    return result, calls, python_calls


def _stage3_args(calls: List[str]) -> List[str]:
    assert len(calls) == 3, f"expected three stage invocations, got {calls}"
    return calls[2].split()


@pytest.mark.parametrize("sni_value", [None, "0", ""])
def test_manual_lifecycle_keeps_the_original_stage3_list_and_skips_the_fixture(
    tmp_path: Path, sni_value: Optional[str]
) -> None:
    result, calls, python_calls = _run_lifecycle(tmp_path, sni_opt_in=sni_value)
    assert result.returncode == 0, result.stderr
    stage3 = _stage3_args(calls)
    assert stage3 == [f"{REPO_ROOT}/{path}" for path in DEFAULT_STAGE3] + [
        "-v",
        "-m",
        "e2e",
    ]
    assert not any(SNI_SUITE in call for call in calls)
    assert not any("sni_fixture" in call for call in python_calls)


def test_opted_in_lifecycle_validates_first_then_includes_the_sni_suite(
    tmp_path: Path,
) -> None:
    result, calls, python_calls = _run_lifecycle(tmp_path, sni_opt_in="1")
    assert result.returncode == 0, result.stderr
    assert python_calls[0] == "-m tests.e2e.sni_fixture validate"
    order = (tmp_path / "order.log").read_text(encoding="utf-8").splitlines()
    assert order[0] == "python -m tests.e2e.sni_fixture validate"
    assert order[1].startswith("curl "), "fixture validation must precede the readiness probe"
    assert "test_setup.py" in order[2] and order[2].startswith("pytest ")
    stage3 = _stage3_args(calls)
    assert stage3 == [f"{REPO_ROOT}/{path}" for path in DEFAULT_STAGE3] + [
        f"{REPO_ROOT}/{SNI_SUITE}",
        "-v",
        "-m",
        "e2e",
    ]


def test_opted_in_lifecycle_fails_closed_before_any_stage_on_validation_error(
    tmp_path: Path,
) -> None:
    result, calls, python_calls = _run_lifecycle(tmp_path, sni_opt_in="1", validate_rc=1)
    assert result.returncode == 1
    assert "controlled SNI fixture prerequisite validation failed" in result.stderr
    assert "refusing to run" in result.stderr
    assert calls == [], "no stage may run when fixture validation fails"
    assert python_calls == ["-m tests.e2e.sni_fixture validate"]


def test_workflow_validates_before_prepare_and_clean_slate_deployment() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    validate_step = text.index("name: Validate Controlled SNI Fixture Prerequisites")
    validate_command = text.index("python3 -m tests.e2e.sni_fixture validate")
    prepare_step = text.index("name: Prepare Controlled SNI Fixture")
    clean_slate = text.index("name: Clean-Slate Deployment")
    assert validate_step < validate_command < prepare_step < clean_slate


def test_only_the_hosted_workflow_sets_the_sni_opt_in() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    assert workflow.count("E2E_SNI_CONTROLLED") == 1
    assert 'E2E_SNI_CONTROLLED="1"' in workflow
    for path in sorted(WORKFLOWS.glob("*.yml")):
        if path == WORKFLOW:
            continue
        text = path.read_text(encoding="utf-8")
        assert (
            "E2E_SNI_CONTROLLED" not in text
        ), f"{path.name} must not opt the manual lifecycle into the hosted-only SNI fixture"


def test_script_documents_the_opt_in_and_help_lists_it() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "E2E_SNI_CONTROLLED" in text
    assert "Set to 1 only by the hosted lifecycle workflow" in text
    result = subprocess.run(
        [str(SCRIPT), "--help"],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "E2E_SNI_CONTROLLED" in result.stdout
