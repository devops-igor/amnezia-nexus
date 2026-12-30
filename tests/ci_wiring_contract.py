"""Reviewed whole-file fingerprint and approved-layout contract for ``ci.yml``.

Issue #1177: the repo-wide Black, Flake8 and mypy gates and the controls in
``tests/test_python_baseline_gates.py`` had no workflow, so a formatting or
type regression was only caught on somebody's machine. The guarded job runs all
four commands and fails the build on any of them; it also installs the
repository's Python test prerequisites (the same ``tests/e2e/requirements.txt``
the browser job installs) because ``mypy .`` type-checks ``tests/e2e/**`` and
their playwright import has to resolve. It runs no browser.

Drift decision: the reviewed bytes of ``.github/workflows/ci.yml`` are pinned
by one literal SHA-256 over the whole file. Any byte change -- a re-spelled
YAML key, a workflow-wide ``env`` or ``defaults.run``, a comment, a gate
removal, a branch filter, a line ending -- fails the fingerprint check until
the author reviews the workflow diff and updates the reference in the same
reviewed change. There is no auto-rebaseline, environment override or
runtime-derived reference, and the decision never parses the candidate YAML,
so an alternate spelling cannot keep the bytes equal.

The approved-layout assertions below are named facts about the reviewed bytes
(canonical triggers, job headers, pinned setup, unmet prerequisites, unmasked
gates and the single pytest invocation). They run after the fingerprint
matched; they are not a parser fed unknown candidate YAML and not the drift
detector.

Limit: this is drift detection when the guard executes. A workflow-level
change that stops both the baseline and the privacy jobs from running at all
is outside what these test files can observe.

``scripts/check_e2e_surface_selection.py`` imports
``tests/test_ci_offline_discovery.py`` on a gate path that runs before any
package is installed, so this module imports only the standard library.
``tests/test_ci_offline_discovery.py`` is the separately scheduled consumer
and ``tests/test_ci_python_baseline_gates.py`` the pytest suite over this
module; both call the same checks. Nothing here runs the toolchain, downloads
a package or writes outside the repository: it only hashes and inspects bytes.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CI_WORKFLOW_RELATIVE_PATH = ".github/workflows/ci.yml"
CI_WORKFLOW = REPO_ROOT / CI_WORKFLOW_RELATIVE_PATH

# Reviewed SHA-256 of the whole ci.yml, bytes exactly as committed (LF endings).
# Rebaseline only in the same reviewed change as the intended workflow edit.
CI_WORKFLOW_SHA256 = "c6fb38c0d814f83fdf53579dcaf38653f00ea67c60aeb7a2676083aa384ab254"

JOB_ID = "python-baseline-gates"
INDEPENDENT_LANE_JOB_ID = "diagnostics-privacy"
BROWSER_JOB_ID = "e2e-hosted"

TEST_REQUIREMENTS = "tests/e2e/requirements.txt"
TEST_REQUIREMENTS_FLAG = f"-r {TEST_REQUIREMENTS}"
CONTROLS_SUITE = "tests/test_python_baseline_gates.py"
CONTRACT_SUITE = "tests/test_ci_python_baseline_gates.py"
INDEPENDENT_LANE_GUARD_SUITE = "tests/test_ci_offline_discovery.py"
BASELINE_SUITES = (CONTROLS_SUITE, CONTRACT_SUITE)
PINS = {"black": "26.12.0", "flake8": "7.5.0", "mypy": "2.5.0", "pytest": "8.3.4"}
PINNED_TOOLCHAIN = " ".join(f"{tool}=={version}" for tool, version in PINS.items())

# Tokens that turn a failing gate into a green or skipped run.
ESCAPE_HATCHES = ("continue-on-error", "|| true", "|| :", "||:", "; true", "set +e")

_SHA256_RE = re.compile(r"[0-9a-f]{64}")


# ── Whole-file fingerprint ────────────────────────────────────────────


def fingerprint_violations(
    candidate_bytes: bytes, reference: str = CI_WORKFLOW_SHA256
) -> list[str]:
    """Compare candidate workflow bytes with the reviewed whole-file fingerprint.

    ``reference`` defaults to the reviewed module literal; an explicit argument
    exists so tests can prove a missing or malformed reference fails closed.
    """
    if not isinstance(reference, str) or not _SHA256_RE.fullmatch(reference):
        return [
            f"{CI_WORKFLOW_RELATIVE_PATH}: reference fingerprint is not a 64-character "
            f"lowercase SHA-256: {reference!r}"
        ]
    observed = hashlib.sha256(candidate_bytes).hexdigest()
    if observed != reference:
        return [
            f"{CI_WORKFLOW_RELATIVE_PATH}: SHA-256 fingerprint mismatch: expected "
            f"{reference}, observed {observed}. Review the workflow diff before "
            "updating the reference fingerprint."
        ]
    return []


def workflow_fingerprint_violations(path: Path = CI_WORKFLOW) -> list[str]:
    """Hash the workflow file's exact bytes; a missing or unreadable file fails."""
    try:
        candidate_bytes = path.read_bytes()
    except OSError as exc:
        return [f"{CI_WORKFLOW_RELATIVE_PATH}: cannot read workflow bytes: {exc}"]
    return fingerprint_violations(candidate_bytes)


# ── Approved layout: canonical snippets of the reviewed bytes ─────────

APPROVED_TRIGGERS = (
    "on:\n"
    "  pull_request:\n"
    "    branches:\n"
    "      - main\n"
    "  push:\n"
    "    branches:\n"
    "      - main\n"
    "  workflow_dispatch:\n"
)

BASELINE_JOB_HEADER = (
    "  python-baseline-gates:\n"
    "    name: Python Baseline Gates\n"
    "    runs-on: ubuntu-latest\n"
    "    timeout-minutes: 10\n"
)
PRIVACY_JOB_HEADER = (
    "  diagnostics-privacy:\n"
    "    name: Offline Diagnostics Privacy Gate\n"
    "    runs-on: ubuntu-latest\n"
    "    timeout-minutes: 10\n"
)
BROWSER_JOB_HEADER = (
    "  e2e-hosted:\n"
    "    name: Hosted Browser E2E (panel-only, no DEV)\n"
    "    runs-on: ubuntu-latest\n"
    "    timeout-minutes: 20\n"
)

PINNED_SETUP_PYTHON = (
    "      - name: Set up Python\n"
    "        uses: actions/setup-python@v7\n"
    "        with:\n"
    "          python-version: '3.12'\n"
)
BASELINE_INSTALL = (
    "      - name: Install pinned Python gate toolchain\n"
    "        run: |\n"
    "          python -m pip install --upgrade pip\n"
    "          # Repo test prerequisites resolve playwright for mypy; one resolution keeps pins.\n"
    f"          python -m pip install {PINNED_TOOLCHAIN} \\\n"
    f"            {TEST_REQUIREMENTS_FLAG}\n"
)
BASELINE_BLACK = (
    "      - name: Check formatting with Black\n" "        run: python -m black --check .\n"
)
BASELINE_FLAKE8 = "      - name: Lint with Flake8\n" "        run: python -m flake8 .\n"
BASELINE_MYPY = (
    "      - name: Type-check with mypy\n"
    "        run: python -m mypy --no-incremental --cache-dir /dev/null .\n"
)
BASELINE_PYTEST = (
    "      - name: Run the Python baseline gate controls\n"
    "        run: |\n"
    "          python -m pytest -p no:cacheprovider \\\n"
    f"            {CONTROLS_SUITE} \\\n"
    f"            {CONTRACT_SUITE}\n"
)
BASELINE_APPROVED_SEQUENCE = (
    ("pinned Python 3.12 setup", PINNED_SETUP_PYTHON),
    ("pinned toolchain and repo test prerequisites", BASELINE_INSTALL),
    ("unmasked Black gate", BASELINE_BLACK),
    ("unmasked Flake8 gate", BASELINE_FLAKE8),
    ("unmasked mypy gate", BASELINE_MYPY),
    ("single pytest invocation selecting both suites", BASELINE_PYTEST),
)
BROWSER_REQUIREMENTS = (
    "      - name: Install test prerequisites\n"
    "        run: |\n"
    "          python -m pip install --upgrade pip\n"
    f"          python -m pip install -r {TEST_REQUIREMENTS}\n"
    "          python -m playwright install --with-deps chromium\n"
)
PRIVACY_PYTEST_HEADER = (
    "      - name: Run Offline Diagnostics Privacy Suite\n"
    "        run: |\n"
    "          python -m pip install --upgrade pip\n"
    "          python -m pip install pytest==8.3.4\n"
    "          python -m pytest -p no:cacheprovider \\\n"
)
PRIVACY_DISCOVERY_LINE = f"            {INDEPENDENT_LANE_GUARD_SUITE} \\\n"


def _line_count(text: str, expected: str) -> int:
    return sum(1 for line in text.splitlines() if line == expected)


def _job_block(text: str, job_id: str) -> str | None:
    """Verbatim top-level job block, or None unless the job key is declared once."""
    header = f"\n  {job_id}:\n"
    if text.count(header) != 1:
        return None
    lines = text[text.index(header) + 1 :].splitlines()
    block = [lines[0]]
    for line in lines[1:]:
        if line.strip() and len(line) - len(line.lstrip()) <= 2:
            break
        block.append(line)
    return "\n".join(block)


def _workflow_trigger_problems(text: str) -> list[str]:
    problems: list[str] = []
    if _line_count(text, "on:") != 1:
        problems.append("workflow must declare exactly one top-level `on:` block")
    if _line_count(text, "jobs:") != 1:
        problems.append("workflow must declare exactly one top-level `jobs:` block")
    if text.count(APPROVED_TRIGGERS) != 1:
        problems.append(
            "approved `on:` triggers must cover pull_request to main, push to main "
            "and workflow_dispatch"
        )
    return problems


def _ordered_sequence_problems(block: str) -> list[str]:
    problems: list[str] = []
    if not block.startswith(BASELINE_JOB_HEADER):
        problems.append(f"`{JOB_ID}` job header is not the approved header")
    position = -1
    for label, snippet in BASELINE_APPROVED_SEQUENCE:
        count = block.count(snippet)
        if count != 1:
            problems.append(f"`{JOB_ID}`: {label} missing or not unique ({count})")
            continue
        offset = block.index(snippet)
        if offset < position:
            problems.append(f"`{JOB_ID}`: {label} is out of the approved order")
        position = max(position, offset)
    if block.count("python -m pytest") != 1:
        problems.append(f"`{JOB_ID}`: must contain exactly one pytest invocation")
    if block.count("pytest") != 2:
        problems.append(
            f"`{JOB_ID}`: only the pytest pin and the single pytest invocation may "
            "mention pytest"
        )
    if not block.rstrip().endswith(BASELINE_PYTEST.rstrip()):
        problems.append(f"`{JOB_ID}`: no step may follow the guarded pytest step")
    return problems


def _forbidden_job_problems(block: str) -> list[str]:
    problems: list[str] = []
    for hatch in ESCAPE_HATCHES:
        if hatch in block:
            problems.append(f"`{JOB_ID}`: failure-masking token present: {hatch}")
    if any(line.strip().startswith("if:") for line in block.splitlines()):
        problems.append(f"`{JOB_ID}`: job or step is conditional")
    if "playwright install" in block:
        problems.append(f"`{JOB_ID}`: a browser download runs in this job")
    if any(token in block for token in ("go test", "go build", "actions/setup-go")):
        problems.append(f"`{JOB_ID}`: a Go invocation runs in this job")
    return problems


def _baseline_job_problems(text: str) -> list[str]:
    baseline = _job_block(text, JOB_ID)
    if baseline is None:
        return [f"workflow must declare exactly one `  {JOB_ID}:` job"]
    return _ordered_sequence_problems(baseline) + _forbidden_job_problems(baseline)


def _privacy_job_problems(text: str) -> list[str]:
    privacy = _job_block(text, INDEPENDENT_LANE_JOB_ID)
    if privacy is None:
        return [f"workflow must declare exactly one `  {INDEPENDENT_LANE_JOB_ID}:` job"]
    problems: list[str] = []
    if not privacy.startswith(PRIVACY_JOB_HEADER):
        problems.append(f"`{INDEPENDENT_LANE_JOB_ID}` job header is not the approved header")
    if privacy.count(PRIVACY_PYTEST_HEADER) != 1:
        problems.append(
            f"`{INDEPENDENT_LANE_JOB_ID}`: pytest step header is not the approved shape"
        )
    if privacy.count(PRIVACY_DISCOVERY_LINE) != 1:
        problems.append(
            f"`{INDEPENDENT_LANE_JOB_ID}`: discovery guard suite selection line is "
            "not the approved shape"
        )
    return problems


def _browser_job_problems(text: str) -> list[str]:
    browser = _job_block(text, BROWSER_JOB_ID)
    if browser is None:
        return [f"workflow must declare exactly one `  {BROWSER_JOB_ID}:` job"]
    problems: list[str] = []
    if not browser.startswith(BROWSER_JOB_HEADER):
        problems.append(f"`{BROWSER_JOB_ID}` job header is not the approved header")
    if browser.count(BROWSER_REQUIREMENTS) != 1:
        problems.append(
            f"`{BROWSER_JOB_ID}`: shared {TEST_REQUIREMENTS} install before playwright "
            "is not the approved shape"
        )
    return problems


def approved_layout_violations(candidate_bytes: bytes) -> list[str]:
    """Named assertions over the reviewed ci.yml layout.

    Run after ``fingerprint_violations`` matched: these are stable facts about
    the approved bytes, not a parser for candidate YAML and not the drift
    detector.
    """
    try:
        text = candidate_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        return [f"{CI_WORKFLOW_RELATIVE_PATH}: not UTF-8 text: {exc}"]
    return (
        _workflow_trigger_problems(text)
        + _baseline_job_problems(text)
        + _privacy_job_problems(text)
        + _browser_job_problems(text)
    )


# ── Whole-workflow byte mutations (candidates derived in memory) ──────
# Every mutation decodes the candidate bytes, asserts its anchor is unique and
# returns new bytes; the checkout is never written.

_BASELINE_STEP_AND_RUN = "      - name: Run the Python baseline gate controls\n" "        run: |\n"
_BASELINE_STEP_COMMENT = (
    "      # The controls drive the real mypy configuration; the install above lets\n"
    "      # them run, and the contract suite reads this job to keep the gates wired.\n"
)
_BASELINE_JOB_AND_STEPS = BASELINE_JOB_HEADER + "    steps:\n"
_WORKFLOW_ENV = "env:\n  GOFLAGS: -tags=with_utls\n"


def _replace_once(needle: str, replacement: str) -> Callable[[bytes], bytes]:
    """Mutation that replaces exactly one occurrence of ``needle``."""

    def mutate(candidate: bytes) -> bytes:
        text = candidate.decode("utf-8")
        assert text.count(needle) == 1, f"mutation anchor is not unique: {needle!r}"
        return text.replace(needle, replacement, 1).encode("utf-8")

    return mutate


def _append_text(extra: str) -> Callable[[bytes], bytes]:
    def mutate(candidate: bytes) -> bytes:
        return candidate + extra.encode("utf-8")

    return mutate


def _guarded_step_property_before_run(property_text: str) -> Callable[[bytes], bytes]:
    replacement = (
        "      - name: Run the Python baseline gate controls\n" + property_text + "        run: |\n"
    )
    return _replace_once(_BASELINE_STEP_AND_RUN, replacement)


def _guarded_step_env_after_run(env_key: str, value: str) -> Callable[[bytes], bytes]:
    """Append an `env` property after the guarded run block (step comments dropped)."""
    replacement = BASELINE_PYTEST + f"        {env_key}:\n          PYTEST_ADDOPTS: {value}\n"
    return _replace_once(_BASELINE_STEP_COMMENT + BASELINE_PYTEST, replacement)


def _crlf_line_endings(candidate: bytes) -> bytes:
    assert b"\r" not in candidate
    return candidate.replace(b"\n", b"\r\n")


def _drop_final_newline(candidate: bytes) -> bytes:
    assert candidate.endswith(b"\n")
    return candidate[:-1]


def _inline_main_branch_lists(candidate: bytes) -> bytes:
    text = candidate.decode("utf-8")
    block = "    branches:\n      - main\n"
    assert text.count(block) == 2, "expected the pull_request and push branch lists"
    return text.replace(block, "    branches: [main]\n").encode("utf-8")


def _out_of_order_prerequisites(candidate: bytes) -> bytes:
    text = candidate.decode("utf-8")
    assert text.count(BASELINE_INSTALL) == 1
    without_requirements = BASELINE_INSTALL.replace(
        f" \\\n            {TEST_REQUIREMENTS_FLAG}\n", "\n"
    )
    text = text.replace(BASELINE_INSTALL, without_requirements, 1)
    assert text.count(BASELINE_MYPY) == 1
    late_step = (
        "\n      - name: Install test prerequisites late\n"
        f"        run: python -m pip install {TEST_REQUIREMENTS_FLAG}\n"
    )
    return text.replace(BASELINE_MYPY, BASELINE_MYPY + late_step, 1).encode("utf-8")


def _guarded_step_with_command(command: str) -> Callable[[bytes], bytes]:
    replacement = (
        "      - name: Run the Python baseline gate controls\n"
        "        run: |\n"
        f"          {command}\n"
    )
    return _replace_once(BASELINE_PYTEST, replacement)


WORKFLOW_MUTATIONS: dict[str, Callable[[bytes], bytes]] = {
    # Quoted step property: same YAML key, different spelling than `env:`.
    'quoted step "env" with PYTEST_ADDOPTS --collect-only': _guarded_step_env_after_run(
        '"env"', "--collect-only"
    ),
    'quoted step "env" with PYTEST_ADDOPTS -k deselecting controls': (
        _guarded_step_env_after_run('"env"', "-k 'not test_python_baseline_gates'")
    ),
    # Plain step, job and workflow environments.
    "plain step env PYTEST_ADDOPTS --collect-only": _guarded_step_property_before_run(
        "        env:\n          PYTEST_ADDOPTS: --collect-only\n"
    ),
    "plain step env PYTEST_ADDOPTS -k deselecting controls": (
        _guarded_step_property_before_run(
            "        env:\n" "          PYTEST_ADDOPTS: \"-k 'not test_python_baseline_gates'\"\n"
        )
    ),
    "job env PYTEST_ADDOPTS --collect-only": _replace_once(
        _BASELINE_JOB_AND_STEPS,
        BASELINE_JOB_HEADER + "    env:\n      PYTEST_ADDOPTS: --collect-only\n    steps:\n",
    ),
    "privacy job env PYTEST_ADDOPTS --collect-only": _replace_once(
        PRIVACY_JOB_HEADER,
        PRIVACY_JOB_HEADER + "    env:\n      PYTEST_ADDOPTS: --collect-only\n",
    ),
    "workflow env PYTEST_ADDOPTS --collect-only": _replace_once(
        _WORKFLOW_ENV, _WORKFLOW_ENV + "  PYTEST_ADDOPTS: --collect-only\n"
    ),
    "step env PYTEST_DISABLE_PLUGIN_AUTOLOAD": _guarded_step_property_before_run(
        "        env:\n          PYTEST_DISABLE_PLUGIN_AUTOLOAD: '1'\n"
    ),
    # Alternate YAML shapes for the same effective environment or defaults.
    "flow-form step env PYTEST_ADDOPTS --collect-only": _guarded_step_property_before_run(
        "        env: {PYTEST_ADDOPTS: --collect-only}\n"
    ),
    "step env mapping anchored earlier and used through an alias": _replace_once(
        _BASELINE_STEP_AND_RUN,
        "      - name: Anchor pytest environment\n"
        "        env: &pytest_environment\n"
        "          PYTEST_ADDOPTS: --collect-only\n"
        '        run: "true"\n'
        "\n"
        "      - name: Run the Python baseline gate controls\n"
        "        env: *pytest_environment\n"
        "        run: |\n",
    ),
    "quoted workflow-scope env key": _replace_once(
        _WORKFLOW_ENV, '"env":\n  GOFLAGS: -tags=with_utls\n'
    ),
    "workflow defaults.run.working-directory": _replace_once(
        _WORKFLOW_ENV,
        _WORKFLOW_ENV + "defaults:\n  run:\n    working-directory: tests\n",
    ),
    "workflow defaults.run.shell": _replace_once(
        _WORKFLOW_ENV,
        _WORKFLOW_ENV
        + "defaults:\n  run:\n    shell: bash --noprofile --norc -e -o pipefail {0}\n",
    ),
    "guarded step shell override": _guarded_step_property_before_run(
        "        shell: bash --noprofile --norc -e -o pipefail {0}\n"
    ),
    "guarded step working-directory override": _guarded_step_property_before_run(
        "        working-directory: tests\n"
    ),
    # Direct pytest argv drift.
    "direct argv --collect-only added": _replace_once(
        BASELINE_PYTEST,
        BASELINE_PYTEST.replace(
            "pytest -p no:cacheprovider", "pytest -p no:cacheprovider --collect-only"
        ),
    ),
    "direct argv -k deselects the controls": _replace_once(
        BASELINE_PYTEST,
        BASELINE_PYTEST.replace(
            "pytest -p no:cacheprovider",
            "pytest -p no:cacheprovider -k 'not test_python_baseline_gates'",
        ),
    ),
    "--ignore drops the controls suite": _replace_once(
        BASELINE_PYTEST,
        BASELINE_PYTEST.replace(
            "pytest -p no:cacheprovider",
            f"pytest -p no:cacheprovider --ignore {CONTROLS_SUITE}",
        ),
    ),
    "controls suite path replaced": _replace_once(
        BASELINE_PYTEST,
        BASELINE_PYTEST.replace(CONTROLS_SUITE, "tests/other_controls.py"),
    ),
    "controls suite path moved into an inline comment": _replace_once(
        BASELINE_PYTEST,
        "      - name: Run the Python baseline gate controls\n"
        "        run: |\n"
        "          python -m pytest -p no:cacheprovider \\\n"
        f"            {CONTRACT_SUITE}  # {CONTROLS_SUITE}\n",
    ),
    "pytest step replaced by an echo of both suite paths": _guarded_step_with_command(
        f'echo "python -m pytest {CONTROLS_SUITE} {CONTRACT_SUITE}"'
    ),
    "alternate interpreter python3 -m pytest": _replace_once(
        BASELINE_PYTEST,
        BASELINE_PYTEST.replace("python -m pytest", "python3 -m pytest"),
    ),
    "guarded step changes directory before pytest": _replace_once(
        BASELINE_PYTEST,
        BASELINE_PYTEST.replace("python -m pytest", "cd tests && python -m pytest"),
    ),
    "guarded step masks pytest failure with ; true": _replace_once(
        BASELINE_PYTEST,
        BASELINE_PYTEST.replace(f"{CONTRACT_SUITE}\n", f"{CONTRACT_SUITE} ; true\n"),
    ),
    "guarded step expands $PYTEST_ADDOPTS in the command": _replace_once(
        BASELINE_PYTEST,
        BASELINE_PYTEST.replace(
            "pytest -p no:cacheprovider", "pytest -p no:cacheprovider $PYTEST_ADDOPTS"
        ),
    ),
    "guarded step exports PYTEST_ADDOPTS before pytest": _replace_once(
        BASELINE_PYTEST,
        BASELINE_PYTEST.replace(
            "          python -m pytest",
            "          export PYTEST_ADDOPTS=--collect-only\n          python -m pytest",
        ),
    ),
    "guarded step sources an env file before pytest": _replace_once(
        BASELINE_PYTEST,
        BASELINE_PYTEST.replace(
            "          python -m pytest",
            "          source ./env.sh\n          python -m pytest",
        ),
    ),
    "earlier step writes PYTEST_ADDOPTS to GITHUB_ENV": _replace_once(
        _BASELINE_STEP_AND_RUN,
        "      - name: Prepare pytest environment\n"
        '        run: echo "PYTEST_ADDOPTS=--collect-only" >> "$GITHUB_ENV"\n'
        "\n" + _BASELINE_STEP_AND_RUN,
    ),
    # Trigger drift.
    "push branch filter drops main": _replace_once(
        "  push:\n    branches:\n      - main\n",
        "  push:\n    branches:\n      - release-preview\n",
    ),
    "pull_request branch filter drops main": _replace_once(
        "  pull_request:\n    branches:\n      - main\n",
        "  pull_request:\n    branches:\n      - release-preview\n",
    ),
    # Comment-only edits still drift.
    "comment-only change inside the baseline job": _replace_once(
        "      # One step per gate, so a failure names which contract broke.\n",
        "      # One step per gate, so a failure names which contract broke.\n"
        "      # Reviewer note: the gates stay unchanged.\n",
    ),
    "comment-only change elsewhere in the workflow": _replace_once(
        "name: Continuous Integration\n",
        "name: Continuous Integration\n# Reviewer note: header unchanged.\n",
    ),
    # Previously accepted forms are now intentional drift negatives.
    "safe step env PYTHONUNBUFFERED": _guarded_step_property_before_run(
        "        env:\n          PYTHONUNBUFFERED: '1'\n"
    ),
    "inline main branch lists": _inline_main_branch_lists,
    # Gate removal, pin and prerequisite changes, added tools.
    "black gate step deleted": _replace_once(BASELINE_BLACK, ""),
    "flake8 gate step deleted": _replace_once(BASELINE_FLAKE8, ""),
    "mypy gate step deleted": _replace_once(BASELINE_MYPY, ""),
    "mypy pin dropped": _replace_once(
        PINNED_TOOLCHAIN, PINNED_TOOLCHAIN.replace("mypy==2.5.0", "mypy")
    ),
    "test prerequisites not installed": _replace_once(
        BASELINE_INSTALL,
        BASELINE_INSTALL.replace(TEST_REQUIREMENTS_FLAG, "-r tests/other-requirements.txt"),
    ),
    "test prerequisites installed after mypy": _out_of_order_prerequisites,
    "browser download added to baseline job": _replace_once(
        BASELINE_PYTEST,
        BASELINE_PYTEST + "\n      - name: Install browser\n"
        "        run: python -m playwright install --with-deps chromium\n",
    ),
    "go suite added to baseline job": _replace_once(
        BASELINE_PYTEST,
        BASELINE_PYTEST + "\n      - name: Run Go suite\n        run: go test ./...\n",
    ),
    "flake8 gate allowed to fail": _replace_once(
        BASELINE_FLAKE8, BASELINE_FLAKE8 + "        continue-on-error: true\n"
    ),
    "flake8 gate made conditional": _replace_once(
        BASELINE_FLAKE8,
        "      - name: Lint with Flake8\n"
        "        if: github.event_name == 'push'\n"
        "        run: python -m flake8 .\n",
    ),
    "baseline job made conditional": _replace_once(
        _BASELINE_JOB_AND_STEPS,
        BASELINE_JOB_HEADER + "    if: github.event_name == 'push'\n" + "    steps:\n",
    ),
    # Duplicate or missing canonical keys (boundary fixtures; duplicates are invalid).
    "duplicate on block appended": _append_text("\non:\n  push:\n    branches:\n      - main\n"),
    "quoted duplicate on key appended": _append_text('\n"on":\n  workflow_dispatch:\n'),
    "missing on block": _replace_once(APPROVED_TRIGGERS, ""),
    "duplicate baseline job key appended": _append_text(
        "\n  python-baseline-gates:\n    name: Duplicate Python Baseline Gates\n"
    ),
    "quoted duplicate baseline job key appended": _append_text(
        '\n  "python-baseline-gates":\n    name: Duplicate Baseline Gates\n'
    ),
    "missing baseline job": _replace_once(
        BASELINE_JOB_HEADER,
        "  python-baseline-gates-removed:\n    name: Python Baseline Gates\n",
    ),
    "missing privacy job": _replace_once(
        PRIVACY_JOB_HEADER,
        "  diagnostics-privacy-removed:\n    name: Offline Diagnostics Privacy Gate\n",
    ),
    # Byte-level boundaries.
    "UTF-8 BOM prepended": lambda candidate: b"\xef\xbb\xbf" + candidate,
    "CRLF line endings": _crlf_line_endings,
    "final newline removed": _drop_final_newline,
    "empty file": lambda candidate: b"",
}
