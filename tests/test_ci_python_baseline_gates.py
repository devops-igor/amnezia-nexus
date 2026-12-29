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

A mention is not execution. The pytest assertions read the step's real shell
argv: both suites must be positional arguments to a plain ``python -m pytest``
invocation, no option may collect without running or filter a suite out, and
the workflow triggers must target ``main`` for pull requests and pushes. The
triggers are walked as a YAML mapping by indentation, not searched for event
names.

``tests/test_ci_offline_discovery.py`` is selected by the separately scheduled
offline privacy job and invokes ``wiring_violations`` from here, so the guarded
pytest step cannot silence this guard by collecting only or deselecting its own
file.

The job block is extracted from the workflow verbatim, so this contract cannot
drift from what GitHub executes. Nothing here runs the toolchain, downloads a
package or writes outside the repository: it only reads the YAML text.
"""

from __future__ import annotations

import fnmatch
import re
import shlex
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"

JOB_ID = "python-baseline-gates"
INDEPENDENT_LANE_JOB_ID = "diagnostics-privacy"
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
# The offline privacy job selects this module; it invokes wiring_violations
# from here, so the guarded step cannot deselect the guard.
INDEPENDENT_LANE_GUARD_SUITE = "tests/test_ci_offline_discovery.py"
BASELINE_SUITES = (CONTROLS_SUITE, CONTRACT_SUITE)
PINS = {"black": "26.12.0", "flake8": "7.5.0", "mypy": "2.5.0", "pytest": "8.3.4"}
# Anything that turns a failing gate into a green or skipped run.
ESCAPE_HATCHES = ("continue-on-error", "|| true", "|| :", "||:", "; true", "set +e")

# pytest options that exit 0 without executing the selected tests, and options
# that can drop a suite from the run. Abbreviations pytest accepts are covered
# by the prefixes; every other option is refused because effective execution is
# then unproven.
COLLECTION_ONLY_OPTIONS = ("--collect-only", "--co", "--collect")
SELECTION_FILTER_PREFIXES = (
    "-k",
    "-m",
    "--ignore",
    "--ignore-glob",
    "--deselect",
    "--lf",
    "--last-failed",
    "--ff",
    "--failed-first",
    "--sw",
    "--stepwise",
    "--sw-skip",
    "--stepwise-skip",
)
ALLOWED_PYTEST_OPTION = "-p"
ALLOWED_PYTEST_VALUE = "no:cacheprovider"

# The exact pytest invocation this contract guards, as it appears in ci.yml.
BASELINE_PYTEST_COMMAND = (
    "python -m pytest -p no:cacheprovider \\\n"
    "            tests/test_python_baseline_gates.py \\\n"
    "            tests/test_ci_python_baseline_gates.py"
)

# Shell command separators: a segment is judged on its own command word.
_SHELL_SEPARATORS = re.compile(r"&&|\|\||[;|]")
_RUN_KEY_RE = re.compile(r"^[ \t]*(?:-\s*)?run:\s*")
_CONTROL_PREFIXES = frozenset({"if", "then", "elif", "else", "do", "while", "until", "!", "time"})
_COMMAND_WRAPPERS = frozenset({"sudo", "command", "exec", "env"})
_ASSIGNMENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

pytestmark = pytest.mark.skipif(
    not CI_WORKFLOW.is_file(), reason="repository workflows not present"
)


def workflow_text() -> str:
    return CI_WORKFLOW.read_text(encoding="utf-8")


def job_block_from_text(text: str, job_id: str = JOB_ID) -> str:
    """Return the top-level job block verbatim (its key is indented two spaces)."""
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


def job_block(job_id: str = JOB_ID) -> str:
    return job_block_from_text(workflow_text(), job_id)


def _strip_comment(raw: str) -> str:
    """Drop a `#` comment, keeping a `#` inside a quoted value."""
    quote: str | None = None
    for index, char in enumerate(raw):
        if quote:
            if char == quote:
                quote = None
            continue
        if char in ("'", '"'):
            quote = char
        elif char == "#" and (index == 0 or raw[index - 1].isspace()):
            return raw[:index]
    return raw


def logical_lines(block: str) -> list[str]:
    """Executable lines, comments dropped and shell continuations joined."""
    out: list[str] = []
    buffer = ""
    for raw in block.splitlines():
        stripped = _strip_comment(raw).strip()
        if not stripped:
            continue
        if stripped.endswith("\\"):
            buffer += stripped[:-1].rstrip() + " "
            continue
        out.append(buffer + stripped)
        buffer = ""
    if buffer:
        out.append(buffer)
    return out


def shell_segments(block: str) -> list[str]:
    """The job's executable shell command segments, in source order."""
    segments: list[str] = []
    for line in logical_lines(block):
        line = _RUN_KEY_RE.sub("", line, count=1)
        for part in _SHELL_SEPARATORS.split(line):
            part = part.strip()
            if part:
                segments.append(part)
    return segments


def _segment_tokens(segment: str) -> list[str]:
    try:
        return shlex.split(segment)
    except ValueError:
        return []


def _resolved_command(tokens: list[str]) -> list[str]:
    """Tokens from the command word onward, past control words and wrappers."""
    index = 0
    while index < len(tokens) and tokens[index] in _CONTROL_PREFIXES:
        index += 1
    while index < len(tokens) and (
        tokens[index] in _COMMAND_WRAPPERS
        or _ASSIGNMENT_RE.match(tokens[index])
        or tokens[index].startswith("-")
    ):
        index += 1
    return tokens[index:]


def _runs_pytest(tokens: list[str]) -> bool:
    command = _resolved_command(tokens)
    if not command:
        return False
    if command[0] == "pytest":
        return True
    interpreter = command[0].split("/")[-1]
    return interpreter.startswith("python") and command[1:3] == ["-m", "pytest"]


def _pytest_invocations(block: str) -> list[tuple[list[str], list[str]]]:
    """Each segment that invokes pytest, as (raw tokens, resolved command)."""
    found: list[tuple[list[str], list[str]]] = []
    for segment in shell_segments(block):
        tokens = _segment_tokens(segment)
        if _runs_pytest(tokens):
            found.append((tokens, _resolved_command(tokens)))
    return found


def _pytest_argv_violations(argv: list[str]) -> tuple[list[str], list[str]]:
    """Problems with pytest's own arguments, and the positional targets it gets."""
    problems: list[str] = []
    targets: list[str] = []
    index = 0
    while index < len(argv):
        token = argv[index]
        if token == ALLOWED_PYTEST_OPTION:
            value = argv[index + 1] if index + 1 < len(argv) else ""
            if value != ALLOWED_PYTEST_VALUE:
                problems.append(
                    f"pytest plugin option is not the allowed cache disable: {token} {value}".rstrip()
                )
            index += 2
            continue
        if token.startswith("-"):
            if token.split("=", 1)[0] in COLLECTION_ONLY_OPTIONS:
                problems.append(f"pytest only collects, it runs no tests: {token}")
            elif any(token.startswith(prefix) for prefix in SELECTION_FILTER_PREFIXES):
                problems.append(f"pytest selection filter can drop the baseline suites: {token}")
            else:
                problems.append(
                    f"unrecognised pytest option, so effective execution is not proven: {token}"
                )
            index += 1
            continue
        targets.append(token)
        index += 1
    return problems, targets


def pytest_selection_violations(block: str, required_suites: tuple[str, ...]) -> list[str]:
    """Problems with the job's pytest invocations and the suites they execute."""
    problems: list[str] = []
    invocations = _pytest_invocations(block)
    if not invocations:
        return [
            "job runs no python -m pytest invocation, so "
            f"{', '.join(required_suites)} never execute"
        ]
    executed: set[str] = set()
    for raw, command in invocations:
        if command[0] != "python" or command[1:3] != ["-m", "pytest"]:
            problems.append(
                "pytest runs under something other than python -m pytest: " + " ".join(command[:3])
            )
            continue
        if raw != command:
            problems.append(
                "pytest invocation is wrapped or in a compound command: " + " ".join(raw[:4])
            )
            continue
        argv_problems, targets = _pytest_argv_violations(command[3:])
        problems.extend(argv_problems)
        executed.update(targets)
    for suite in required_suites:
        if suite not in executed:
            problems.append(f"suite not selected by pytest: {suite}")
    return problems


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
    problems.extend(pytest_selection_violations(block, BASELINE_SUITES))
    code = "\n".join(lines)
    for token in ESCAPE_HATCHES:
        if token in code:
            problems.append(f"escape hatch present: {token}")
    if any(line.startswith("if:") for line in lines):
        problems.append("job or step is conditional, so a gate can be skipped")
    if any(line.startswith("working-directory:") for line in lines):
        problems.append("the job overrides the working directory")
    for segment in shell_segments(block):
        tokens = _segment_tokens(segment)
        if tokens and tokens[0] == "cd":
            problems.append("a step changes the working directory: " + segment)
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


# ── Workflow triggers, walked as a YAML mapping ─────────────────────


def _yaml_lines(text: str) -> list[str]:
    """Comment-free, non-blank workflow lines, indentation preserved."""
    lines: list[str] = []
    for raw in text.splitlines():
        line = _strip_comment(raw).rstrip()
        if line.strip():
            lines.append(line)
    return lines


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip())


def _child_block(lines: list[str], index: int, indent: int) -> list[str]:
    """The lines nested under lines[index], one level deeper than `indent`."""
    block: list[str] = []
    for line in lines[index + 1 :]:
        if _indent(line) <= indent:
            break
        block.append(line)
    return block


def _key_index(block: list[str], indent: int, key: str) -> int | None:
    """The index of the `key:` line at exactly `indent`, or None."""
    prefix = " " * indent + key + ":"
    for index, line in enumerate(block):
        if line == prefix or line.startswith(prefix + " "):
            return index
    return None


def _list_items(block: list[str], indent: int, key: str) -> list[str] | None:
    """The list under `key:` at `indent` in either YAML spelling, or None."""
    index = _key_index(block, indent, key)
    if index is None:
        return None
    inline = block[index][len(" " * indent) + len(key) + 1 :].strip()
    if inline:
        assert inline.startswith("[") and inline.endswith("]"), f"unsupported {key}: {inline}"
        return [item.strip().strip("'\"") for item in inline[1:-1].split(",") if item.strip()]
    items: list[str] = []
    for line in _child_block(block, index, indent):
        stripped = line.strip()
        if not stripped.startswith("- "):
            break
        items.append(stripped[2:].strip().strip("'\""))
    return items


def _event_block(on_block: list[str], event: str) -> list[str]:
    index = _key_index(on_block, 2, event)
    if index is None:
        return []
    return _child_block(on_block, index, 2)


def trigger_violations(text: str) -> list[str]:
    """Problems with the triggers deciding whether the gate runs for `main`."""
    problems: list[str] = []
    lines = _yaml_lines(text)
    on_index = next(
        (i for i, line in enumerate(lines) if _indent(line) == 0 and line.strip() == "on:"), None
    )
    if on_index is None:
        return ["workflow declares no top-level `on:` trigger block"]
    on_block = _child_block(lines, on_index, 0)
    events = [line.strip().split(":", 1)[0] for line in on_block if _indent(line) == 2]

    if "pull_request" not in events:
        problems.append("workflow does not trigger on pull_request")
    else:
        block = _event_block(on_block, "pull_request")
        branches = _list_items(block, 4, "branches")
        ignored = _list_items(block, 4, "branches-ignore")
        if branches is not None and "main" not in branches:
            problems.append(f"pull_request branch filter excludes main: {branches}")
        if ignored is not None and any(fnmatch.fnmatchcase("main", p) for p in ignored):
            problems.append("pull_request branches-ignore excludes main")

    if "push" not in events:
        problems.append("workflow does not trigger on push")
    else:
        block = _event_block(on_block, "push")
        branches = _list_items(block, 4, "branches")
        ignored = _list_items(block, 4, "branches-ignore")
        if branches is None:
            problems.append("push declares no branches list naming main")
        elif "main" not in branches:
            problems.append(f"push branch filter excludes main: {branches}")
        if ignored is not None and any(fnmatch.fnmatchcase("main", p) for p in ignored):
            problems.append("push branches-ignore excludes main")
    return problems


def independent_lane_violations(text: str) -> list[str]:
    """The separately scheduled offline job must run this wiring guard itself.

    ``tests/test_ci_offline_discovery.py`` is selected by that job and calls
    ``wiring_violations``, so the guarded step cannot deselect the guard.
    """
    block = job_block_from_text(text, INDEPENDENT_LANE_JOB_ID)
    return pytest_selection_violations(block, (INDEPENDENT_LANE_GUARD_SUITE,))


def wiring_violations(text: str) -> list[str]:
    """Everything wrong with a candidate workflow text; empty means it holds."""
    problems = trigger_violations(text)
    problems.extend(contract_violations(job_block_from_text(text)))
    problems.extend(independent_lane_violations(text))
    return problems


# ── Contracts over the shipped workflow ─────────────────────────────


def test_the_baseline_gate_job_honours_its_contract():
    assert contract_violations(job_block()) == []


def test_the_normal_workflow_passes_the_wiring_guard():
    """Accepted control: shipped triggers, guarded job and independent lane."""
    assert wiring_violations(workflow_text()) == []


def test_the_job_runs_on_the_workflow_triggers():
    """No job-level `on:`: the job inherits the workflow's main-targeted triggers."""
    assert trigger_violations(workflow_text()) == []
    assert contract_violations(job_block()) == []


def test_inline_main_branch_lists_are_parsed_as_triggers():
    """Both YAML spellings of the branch list are read, not just one layout."""
    count = workflow_text().count("      - main\n")
    inline = workflow_text().replace("    branches:\n      - main\n", "    branches: [main]\n")
    assert count == 2 and inline.count("branches: [main]") == 2
    assert trigger_violations(inline) == []


def test_the_independent_offline_lane_runs_effective_pytest_for_this_guard():
    """The guarded pytest step is not the only place this guard can run."""
    assert independent_lane_violations(workflow_text()) == []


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


# ── Whole-workflow mutation fixtures (numbered) ─────────────────────
# Each candidate is derived from the workflow read at the boundary; the
# checkout itself is never written.


def _weaken_baseline_pytest(command: str):
    def weaken(text: str) -> str:
        assert text.count(BASELINE_PYTEST_COMMAND) == 1, "mutation anchor is not unique"
        return text.replace(BASELINE_PYTEST_COMMAND, command, 1)

    return weaken


def _replace_once(needle: str, replacement: str):
    def weaken(text: str) -> str:
        assert text.count(needle) == 1, f"mutation anchor is not unique: {needle!r}"
        return text.replace(needle, replacement, 1)

    return weaken


WORKFLOW_MUTATIONS = {
    "M01 --collect-only added to the baseline pytest step": (
        _weaken_baseline_pytest(
            BASELINE_PYTEST_COMMAND.replace(
                "pytest -p no:cacheprovider", "pytest -p no:cacheprovider --collect-only", 1
            )
        ),
        "pytest only collects",
    ),
    "M02 -k filter deselecting the controls suite": (
        _weaken_baseline_pytest(
            BASELINE_PYTEST_COMMAND.replace(
                "pytest -p no:cacheprovider",
                "pytest -p no:cacheprovider -k 'not test_python_baseline_gates'",
                1,
            )
        ),
        "pytest selection filter",
    ),
    "M03 controls suite moved into an inline comment": (
        _weaken_baseline_pytest(
            "python -m pytest -p no:cacheprovider \\\n"
            "            tests/test_ci_python_baseline_gates.py  "
            "# tests/test_python_baseline_gates.py"
        ),
        f"suite not selected by pytest: {CONTROLS_SUITE}",
    ),
    "M03b pytest step replaced by an echo of both paths": (
        _weaken_baseline_pytest(
            'echo "python -m pytest tests/test_python_baseline_gates.py '
            'tests/test_ci_python_baseline_gates.py"'
        ),
        "runs no python -m pytest invocation",
    ),
    "M04 --ignore drops the controls suite": (
        _weaken_baseline_pytest(
            BASELINE_PYTEST_COMMAND.replace(
                "pytest -p no:cacheprovider",
                "pytest -p no:cacheprovider --ignore tests/test_python_baseline_gates.py",
                1,
            )
        ),
        "pytest selection filter",
    ),
    "M05 push.branches no longer includes main": (
        _replace_once(
            "  push:\n    branches:\n      - main\n",
            "  push:\n    branches:\n      - release-preview\n",
        ),
        "push branch filter excludes main",
    ),
    "M06 pull_request branches narrowed to a non-main branch": (
        _replace_once(
            "  pull_request:\n    branches:\n      - main\n",
            "  pull_request:\n    branches:\n      - release-preview\n",
        ),
        "pull_request branch filter excludes main",
    ),
    "M07 working-directory override on the pytest step": (
        _replace_once(
            "      - name: Run the Python baseline gate controls\n",
            "      - name: Run the Python baseline gate controls\n        working-directory: tests\n",
        ),
        "overrides the working directory",
    ),
    "M08 cd before the pytest invocation": (
        _weaken_baseline_pytest("cd tests && " + BASELINE_PYTEST_COMMAND),
        "changes the working directory",
    ),
    "M09 alternate interpreter python3": (
        _weaken_baseline_pytest(
            BASELINE_PYTEST_COMMAND.replace("python -m pytest", "python3 -m pytest", 1)
        ),
        "other than python -m pytest",
    ),
    "M10 failure masking with ; true": (
        _weaken_baseline_pytest(BASELINE_PYTEST_COMMAND + " ; true"),
        "escape hatch present: ; true",
    ),
}


@pytest.mark.parametrize("mutation", sorted(WORKFLOW_MUTATIONS))
def test_a_weakened_workflow_fails_the_wiring_guard(mutation: str):
    weaken, expected = WORKFLOW_MUTATIONS[mutation]
    intact = workflow_text()
    weakened = weaken(intact)
    assert weakened != intact, "mutation did not apply"
    problems = wiring_violations(weakened)
    assert any(expected in problem for problem in problems), f"{mutation} missed: {problems}"
