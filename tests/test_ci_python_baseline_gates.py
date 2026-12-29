"""Offline contract for the Python baseline gate job in ci.yml.

Issue #1177: the repo-wide Black, Flake8 and mypy gates and the controls in
``tests/test_python_baseline_gates.py`` had no workflow, so a formatting or
type regression was only caught on somebody's machine. The job read here runs
all four commands and fails the build on any of them.

The job also installs the repository's Python test prerequisites, read from the
same ``tests/e2e/requirements.txt`` the browser job uses, because ``mypy .``
type-checks ``tests/e2e/**`` and their playwright import has to resolve for the
gate to check those files; the missing prerequisite, not a mypy override, is
what made the job fail on unchanged files. It installs no browser, which this
job does not run.

The job block is extracted from the workflow verbatim, so this contract cannot
drift from what GitHub executes. Nothing here runs the toolchain, downloads a
package or writes outside the repository: it only reads the YAML text.
"""

from __future__ import annotations

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"

JOB_ID = "python-baseline-gates"
# The browser job installs the same requirements file, so both jobs read one
# definition of the repository's Python test prerequisites.
BROWSER_JOB_ID = "e2e-hosted"
TEST_REQUIREMENTS = "tests/e2e/requirements.txt"
TEST_REQUIREMENTS_FLAG = f"-r {TEST_REQUIREMENTS}"
MYPY_GATE = "python -m mypy --no-incremental --cache-dir /dev/null ."
MYPY_GATE_LINE = f"run: {MYPY_GATE}"
BROWSER_DOWNLOAD = "playwright install"
GATE_COMMANDS = (
    "python -m black --check .",
    "python -m flake8 .",
    MYPY_GATE,
)
CONTROLS_SUITE = "tests/test_python_baseline_gates.py"
CONTRACT_SUITE = "tests/test_ci_python_baseline_gates.py"
PINS = {"black": "26.12.0", "flake8": "7.5.0", "mypy": "2.5.0", "pytest": "8.3.4"}
# Anything that turns a failing gate into a green or skipped run.
ESCAPE_HATCHES = ("continue-on-error", "|| true", "|| :", "set +e")

pytestmark = pytest.mark.skipif(
    not CI_WORKFLOW.is_file(), reason="repository workflows not present"
)


def workflow_text() -> str:
    return CI_WORKFLOW.read_text(encoding="utf-8")


def job_block(job_id: str = JOB_ID) -> str:
    """Return the top-level job block verbatim (its key is indented two spaces)."""
    text = workflow_text()
    marker = f"\n  {job_id}:\n"
    assert marker in text, f"ci.yml declares no {job_id} job"
    lines = text[text.index(marker) + 1 :].splitlines()
    block = [lines[0]]
    for line in lines[1:]:
        # A top-level job key or between-job comment ends the block.
        if line.strip() and len(line) - len(line.lstrip()) <= 2:
            break
        block.append(line)
    return "\n".join(block)


def logical_lines(block: str) -> list[str]:
    """Executable lines, comments dropped and shell continuations joined."""
    out: list[str] = []
    buffer = ""
    for raw in block.splitlines():
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.endswith("\\"):
            buffer += stripped[:-1].rstrip() + " "
            continue
        out.append(buffer + stripped)
        buffer = ""
    if buffer:
        out.append(buffer)
    return out


def installs_test_prerequisites(line: str) -> bool:
    """Whether a logical line pip-installs the repo's Python test prerequisites.

    The gate job installs them in the same pip invocation as its pinned
    toolchain, so one resolution keeps the pins effective while playwright
    resolves for mypy; the browser job installs the same file on its own.
    """
    tokens = line.split()
    if "pip" not in tokens or "install" not in tokens:
        return False
    return any(
        tokens[index] == "-r" and index + 1 < len(tokens) and tokens[index + 1] == TEST_REQUIREMENTS
        for index in range(len(tokens))
    )


def contract_violations(block: str) -> list[str]:
    """Everything wrong with a candidate job block; empty means it holds."""
    problems: list[str] = []
    lines = logical_lines(block)
    for command in GATE_COMMANDS:
        if f"run: {command}" not in lines:
            problems.append(f"gate command missing: {command}")
    for suite in (CONTROLS_SUITE, CONTRACT_SUITE):
        if not any(suite in line and "pytest" in line for line in lines):
            problems.append(f"suite not selected by pytest: {suite}")
    code = "\n".join(lines)
    for token in ESCAPE_HATCHES:
        if token in code:
            problems.append(f"escape hatch present: {token}")
    if any(line.startswith("if:") for line in lines):
        problems.append("job or step is conditional, so a gate can be skipped")
    if "go test" in code:
        problems.append("a Go suite runs in this Python-only job")
    for tool, version in PINS.items():
        if f"{tool}=={version}" not in code:
            problems.append(f"{tool} is not pinned to {version}")
    prerequisites_at = next(
        (index for index, line in enumerate(lines) if installs_test_prerequisites(line)), None
    )
    if prerequisites_at is None:
        problems.append(
            "repo Python test prerequisites not installed, so mypy cannot resolve "
            f"tests/e2e imports: {TEST_REQUIREMENTS_FLAG}"
        )
    elif MYPY_GATE_LINE in lines and lines.index(MYPY_GATE_LINE) < prerequisites_at:
        problems.append("repo Python test prerequisites installed after the mypy gate runs")
    if BROWSER_DOWNLOAD in code:
        problems.append("a browser download runs in this Python-only job")
    return problems


def test_the_baseline_gate_job_honours_its_contract():
    assert contract_violations(job_block()) == []


def test_the_job_runs_on_the_workflow_triggers():
    """No job-level `on:`: the job inherits the workflow's triggers."""
    text = workflow_text()
    for trigger in ("pull_request:", "push:"):
        assert trigger in text, f"workflow does not trigger on {trigger}"
    assert contract_violations(job_block()) == []


def test_an_unreadable_job_id_fails_instead_of_passing():
    with pytest.raises(AssertionError, match="declares no missing-job job"):
        job_block("missing-job")


def test_both_python_jobs_install_the_same_test_prerequisites():
    """One requirements file feeds every job that installs Python test deps."""
    for job_id in (JOB_ID, BROWSER_JOB_ID):
        lines = logical_lines(job_block(job_id))
        assert any(installs_test_prerequisites(line) for line in lines), job_id


MUTATIONS = {
    "black gate deleted": (
        lambda block: "\n".join(
            line for line in block.splitlines() if line.strip() != "run: python -m black --check ."
        ),
        "gate command missing: python -m black --check .",
    ),
    "flake8 gate deleted": (
        lambda block: "\n".join(
            line for line in block.splitlines() if line.strip() != "run: python -m flake8 ."
        ),
        "gate command missing: python -m flake8 .",
    ),
    "mypy gate deleted": (
        lambda block: "\n".join(
            line for line in block.splitlines() if line.strip() != MYPY_GATE_LINE
        ),
        f"gate command missing: {MYPY_GATE}",
    ),
    "controls suite deselected": (
        lambda block: block.replace(CONTROLS_SUITE, "tests/other.py"),
        f"suite not selected by pytest: {CONTROLS_SUITE}",
    ),
    "mypy pin dropped": (
        lambda block: block.replace("mypy==2.5.0", "mypy"),
        "mypy is not pinned to 2.5.0",
    ),
    "test prerequisites not installed": (
        lambda block: block.replace(TEST_REQUIREMENTS_FLAG, "-r tests/other-requirements.txt"),
        "repo Python test prerequisites not installed",
    ),
    "test prerequisites installed after mypy": (
        lambda block: block.replace(f" \\\n            {TEST_REQUIREMENTS_FLAG}", "")
        + f"\n      - run: python -m pip install {TEST_REQUIREMENTS_FLAG}",
        "repo Python test prerequisites installed after the mypy gate runs",
    ),
    "browser download added": (
        lambda block: block + "\n      - run: python -m playwright install --with-deps chromium",
        "a browser download runs",
    ),
    "gate allowed to fail": (
        lambda block: block.replace(
            "run: python -m flake8 .", "run: python -m flake8 .\n        continue-on-error: true"
        ),
        "escape hatch present: continue-on-error",
    ),
    "gate made conditional": (
        lambda block: block.replace(
            "- name: Lint with Flake8", "- name: Lint with Flake8\n        if: false"
        ),
        "job or step is conditional",
    ),
    "go suite added": (lambda block: block + "\n      - run: go test ./...", "a Go suite runs"),
}


@pytest.mark.parametrize("mutation", sorted(MUTATIONS))
def test_a_weakened_job_fails_the_contract(mutation: str):
    weaken, expected = MUTATIONS[mutation]
    intact = job_block()
    weakened = weaken(intact)
    assert weakened != intact, "mutation did not apply"
    problems = contract_violations(weakened)
    assert any(expected in problem for problem in problems), f"{mutation} missed: {problems}"
