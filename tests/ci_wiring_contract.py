"""Stdlib-only oracle for the Python baseline gate job in ci.yml.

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

The guarded step's effective environment is joined from the workflow, job and
step ``env`` mappings with GitHub precedence. pytest prepends ``PYTEST_ADDOPTS``
before argv and reads other ``PYTEST_*`` variables itself, so any effective
pytest-affecting variable is refused, as are the indirect channels (a
``$GITHUB_ENV`` write anywhere in the job, shell variable expansion in the
pytest command, or a pytest variable assigned inside the step).

This module is the oracle and its mutation fixtures, and it imports nothing
outside the standard library. ``scripts/check_e2e_surface_selection.py``
imports ``tests/test_ci_offline_discovery.py`` on a gate path that runs before
any package is installed, and that module exercises the same oracle from the
separately scheduled offline privacy lane; a third-party import here would fail
that path before pytest exists. ``tests/test_ci_python_baseline_gates.py`` is
the pytest suite over this module.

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

# pytest reads these from the process environment before argv is parsed:
# PYTEST_ADDOPTS prepends options, PYTEST_PLUGINS loads plugin modules and
# PYTEST_DISABLE_PLUGIN_AUTOLOAD can drop autoloaded ones. PYTHONPATH can shadow
# the modules pytest imports while collecting.
PYTEST_ENV_PREFIX = "PYTEST_"
PYTEST_AFFECTING_ENV = frozenset({"PYTHONPATH"})
# Shell builtins/commands that can change the pytest step's own environment
# (for example sourcing a file that exports PYTEST_ADDOPTS).
SHELL_ENV_COMMANDS = frozenset({"export", "unset", "source", ".", "set", "declare"})
# Channels that inject environment into the job's later steps.
JOB_ENV_CHANNELS = ("GITHUB_ENV", "::set-env")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_ENV_ASSIGNMENT_RE = re.compile(r"(?:^|[\s;&|])([A-Za-z_][A-Za-z0-9_]*)=")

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


def contract_violations(block: str, workflow_env: dict[str, str] | None = None) -> list[str]:
    """Everything wrong with a candidate job block; empty means it holds.

    ``workflow_env`` carries the workflow-level ``env`` mapping, which the job
    block alone cannot show; ``wiring_violations`` always supplies it.
    """
    problems: list[str] = []
    lines = logical_lines(block)
    for command in GATE_COMMANDS:
        if f"run: {command}" not in lines:
            problems.append(f"gate command missing: {command}")
    problems.extend(pytest_selection_violations(block, BASELINE_SUITES))
    problems.extend(_block_env_violations(block, workflow_env or {}))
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


def _is_pytest_affecting_env(name: str) -> bool:
    upper = name.upper()
    return upper.startswith(PYTEST_ENV_PREFIX) or upper in PYTEST_AFFECTING_ENV


def _unquote_scalar(raw: str) -> str | None:
    """A plain YAML scalar value; None for syntax this oracle cannot read."""
    if raw == "":
        return ""
    if raw[0] in "{[|>&*!":
        return None
    if raw[0] in "'\"":
        if len(raw) < 2 or raw[-1] != raw[0]:
            return None
        inner = raw[1:-1]
        if raw[0] == "'":
            return inner.replace("''", "'")
        return inner.replace('\\"', '"').replace("\\\\", "\\")
    return raw


def _env_mapping(lines: list[str], index: int, key_indent: int) -> dict[str, str] | None:
    """The block mapping under an ``env:`` line, or None when unreadable.

    Flow mappings, block scalars and tags are refused rather than guessed at:
    an environment this oracle cannot read is one it cannot prove harmless.
    Keys are upper-cased because the guard names environment variables.
    """
    header = lines[index]
    if _indent(header) != key_indent or not header.strip().startswith("env:"):
        return None
    if header.strip()[len("env:") :].strip():
        return None
    mapping: dict[str, str] = {}
    for line in lines[index + 1 :]:
        if _indent(line) <= key_indent:
            break
        stripped = line.strip()
        if ":" not in stripped:
            return None
        name, raw = stripped.split(":", 1)
        name = name.strip()
        if not _ENV_NAME_RE.match(name):
            return None
        value = _unquote_scalar(raw.strip())
        if value is None:
            return None
        mapping[name.upper()] = value
    return mapping


def _workflow_env(text: str) -> tuple[dict[str, str], list[str]]:
    """The workflow-level ``env`` mapping, plus any parse problem."""
    lines = _yaml_lines(text)
    for index, line in enumerate(lines):
        if _indent(line) == 0 and line.strip().startswith("env:"):
            parsed = _env_mapping(lines, index, 0)
            if parsed is None:
                return {}, ["workflow env mapping could not be parsed as a plain mapping"]
            return parsed, []
    return {}, []


def _job_step_blocks(block: str) -> list[list[str]] | None:
    """The job's step blocks, each re-indented so its properties align."""
    lines = _yaml_lines(block)
    if not lines:
        return None
    property_indent = _indent(lines[0]) + 2
    steps_index = next(
        (
            index
            for index, line in enumerate(lines)
            if _indent(line) == property_indent and line.strip() == "steps:"
        ),
        None,
    )
    if steps_index is None:
        return None
    steps: list[list[str]] = []
    item_indent: int | None = None
    current: list[str] | None = None
    for line in lines[steps_index + 1 :]:
        if _indent(line) <= property_indent:
            break
        stripped = line.strip()
        if stripped == "-" or stripped.startswith("- "):
            if item_indent is None:
                item_indent = _indent(line)
            if _indent(line) == item_indent:
                content = stripped[1:].lstrip()
                current = [" " * (item_indent + 2) + content]
                steps.append(current)
                continue
        if current is None:
            return None
        current.append(line)
    return steps


def _step_run_and_env(
    step_lines: list[str],
) -> tuple[list[str], dict[str, str] | None, bool]:
    """One step's run texts, its env mapping, and whether that env was unreadable."""
    prop_indent = _indent(step_lines[0])
    runs: list[str] = []
    env: dict[str, str] | None = None
    env_unreadable = False
    index = 0
    while index < len(step_lines):
        line = step_lines[index]
        if _indent(line) != prop_indent:
            index += 1
            continue
        stripped = line.strip()
        if stripped.startswith("run:"):
            inline = stripped[len("run:") :].strip()
            if inline and inline not in ("|", "|-", "|+", ">", ">-", ">+"):
                runs.append(inline)
                index += 1
                continue
            body: list[str] = []
            index += 1
            while index < len(step_lines) and _indent(step_lines[index]) > prop_indent:
                body.append(step_lines[index].strip())
                index += 1
            runs.append("\n".join(body))
            continue
        if stripped.startswith("env:"):
            parsed = _env_mapping(step_lines, index, prop_indent)
            if parsed is None:
                env_unreadable = True
            else:
                env = parsed
            index += 1
            continue
        index += 1
    return runs, env, env_unreadable


def _block_env_violations(block: str, workflow_env: dict[str, str]) -> list[str]:
    """Environment channels that reach this job's pytest steps.

    Effective env is ``workflow < job < step`` per GitHub's precedence, so a
    lower layer is still refused unless a higher layer clears it. A write to
    ``$GITHUB_ENV`` in any step of the job reaches later steps and is outside
    that mapping, so the job may not use the step-file channel at all.
    """
    problems: list[str] = []
    lines = _yaml_lines(block)
    for line in lines:
        if any(channel in line for channel in JOB_ENV_CHANNELS):
            problems.append("job writes environment through a step file channel: " + line.strip())

    property_indent = _indent(lines[0]) + 2 if lines else 0
    job_env: dict[str, str] = {}
    for index, line in enumerate(lines):
        if _indent(line) == property_indent and line.strip().startswith("env:"):
            parsed = _env_mapping(lines, index, property_indent)
            if parsed is None:
                problems.append("job env mapping could not be parsed as a plain mapping")
            else:
                job_env = parsed
            break

    steps = _job_step_blocks(block)
    if steps is None:
        problems.append("job steps could not be parsed to read their environment")
        return problems

    for step_lines in steps:
        runs, step_env, env_unreadable = _step_run_and_env(step_lines)
        invocations = [found for run in runs for found in _pytest_invocations(run)]
        if not invocations:
            continue
        if env_unreadable:
            problems.append("pytest step env mapping could not be parsed as a plain mapping")
        effective = {**workflow_env, **job_env, **(step_env or {})}
        for name, value in sorted(effective.items()):
            if not value.strip():
                continue
            if _is_pytest_affecting_env(name):
                problems.append(
                    f"pytest environment can change collection or selection: {name}={value}"
                )
        for run in runs:
            for segment in shell_segments(run):
                tokens = _segment_tokens(segment)
                if _runs_pytest(tokens):
                    if "$" in segment or "`" in segment:
                        problems.append("pytest command expands shell variables: " + segment)
                    continue
                command = _resolved_command(tokens)
                if command and command[0] in SHELL_ENV_COMMANDS:
                    problems.append(
                        "pytest step runs a shell command that changes its environment: " + segment
                    )
            for match in _ENV_ASSIGNMENT_RE.finditer(run):
                if _is_pytest_affecting_env(match.group(1)):
                    problems.append(
                        "pytest step assigns a pytest environment variable: "
                        + match.group(0).strip()
                    )
    return problems


def independent_lane_violations(text: str) -> list[str]:
    """The separately scheduled offline job must run this wiring guard itself.

    ``tests/test_ci_offline_discovery.py`` is selected by that job and calls
    ``wiring_violations``, so the guarded step cannot deselect the guard. Its
    pytest step environment is held to the same contract as the baseline job.
    """
    block = job_block_from_text(text, INDEPENDENT_LANE_JOB_ID)
    problems = pytest_selection_violations(block, (INDEPENDENT_LANE_GUARD_SUITE,))
    workflow_env, _ = _workflow_env(text)
    problems.extend(_block_env_violations(block, workflow_env))
    return problems


def wiring_violations(text: str) -> list[str]:
    """Everything wrong with a candidate workflow text; empty means it holds."""
    problems = trigger_violations(text)
    workflow_env, env_problems = _workflow_env(text)
    problems.extend(env_problems)
    problems.extend(contract_violations(job_block_from_text(text), workflow_env))
    problems.extend(independent_lane_violations(text))
    return problems


# ── Job-block mutation fixtures ─────────────────────────────────────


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


def _baseline_step_env(*entries: str):
    """Add an ``env`` mapping to the guarded baseline pytest step."""

    def weaken(text: str) -> str:
        anchor = "      - name: Run the Python baseline gate controls\n        run: |\n"
        assert text.count(anchor) == 1, "mutation anchor is not unique"
        mapping = "".join(f"          {entry}\n" for entry in entries)
        replacement = (
            "      - name: Run the Python baseline gate controls\n"
            "        env:\n" + mapping + "        run: |\n"
        )
        return text.replace(anchor, replacement, 1)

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
    "M11 step-level PYTEST_ADDOPTS --collect-only": (
        _baseline_step_env("PYTEST_ADDOPTS: --collect-only"),
        "pytest environment can change collection or selection",
    ),
    "M12 step-level PYTEST_ADDOPTS -k deselects the controls": (
        _baseline_step_env("PYTEST_ADDOPTS: \"-k 'not test_python_baseline_gates'\""),
        "pytest environment can change collection or selection",
    ),
    "M13 job-level PYTEST_ADDOPTS on the baseline job": (
        _replace_once(
            "  python-baseline-gates:\n"
            "    name: Python Baseline Gates\n"
            "    runs-on: ubuntu-latest\n"
            "    timeout-minutes: 10\n"
            "    steps:\n",
            "  python-baseline-gates:\n"
            "    name: Python Baseline Gates\n"
            "    runs-on: ubuntu-latest\n"
            "    timeout-minutes: 10\n"
            "    env:\n"
            "      PYTEST_ADDOPTS: --collect-only\n"
            "    steps:\n",
        ),
        "pytest environment can change collection or selection",
    ),
    "M14 workflow-level PYTEST_ADDOPTS --collect-only": (
        _replace_once(
            "env:\n  GOFLAGS: -tags=with_utls\n",
            "env:\n  GOFLAGS: -tags=with_utls\n  PYTEST_ADDOPTS: --collect-only\n",
        ),
        "pytest environment can change collection or selection",
    ),
    "M15 earlier step writes PYTEST_ADDOPTS to GITHUB_ENV": (
        _replace_once(
            "      - name: Run the Python baseline gate controls\n",
            "      - name: Prepare pytest environment\n"
            '        run: echo "PYTEST_ADDOPTS=--collect-only" >> "$GITHUB_ENV"\n'
            "\n"
            "      - name: Run the Python baseline gate controls\n",
        ),
        "job writes environment through a step file channel",
    ),
    "M16 guarded step expands $PYTEST_ADDOPTS in the command": (
        _weaken_baseline_pytest(
            BASELINE_PYTEST_COMMAND.replace(
                "pytest -p no:cacheprovider",
                "pytest -p no:cacheprovider $PYTEST_ADDOPTS",
                1,
            )
        ),
        "pytest command expands shell variables",
    ),
    "M17 step-level PYTEST_DISABLE_PLUGIN_AUTOLOAD": (
        _baseline_step_env("PYTEST_DISABLE_PLUGIN_AUTOLOAD: '1'"),
        "pytest environment can change collection or selection",
    ),
    "M18 guarded step exports PYTEST_ADDOPTS before pytest": (
        _weaken_baseline_pytest(
            "export PYTEST_ADDOPTS=--collect-only\n" "            " + BASELINE_PYTEST_COMMAND
        ),
        "pytest step assigns a pytest environment variable",
    ),
    "M19 independent lane job-level PYTEST_ADDOPTS": (
        _replace_once(
            "  diagnostics-privacy:\n"
            "    name: Offline Diagnostics Privacy Gate\n"
            "    runs-on: ubuntu-latest\n"
            "    timeout-minutes: 10\n",
            "  diagnostics-privacy:\n"
            "    name: Offline Diagnostics Privacy Gate\n"
            "    runs-on: ubuntu-latest\n"
            "    timeout-minutes: 10\n"
            "    env:\n"
            "      PYTEST_ADDOPTS: --collect-only\n",
        ),
        "pytest environment can change collection or selection",
    ),
    "M20 guarded step sources an env file before pytest": (
        _weaken_baseline_pytest("source ./env.sh\n" "            " + BASELINE_PYTEST_COMMAND),
        "shell command that changes its environment",
    ),
}


# Workflow changes that touch the guarded step but leave it wired: these must
# still be accepted, so the environment guard cannot pass by rejecting
# everything.
ACCEPTED_WORKFLOW_MUTATIONS = {
    "safe step env PYTHONUNBUFFERED": _baseline_step_env("PYTHONUNBUFFERED: '1'"),
}
