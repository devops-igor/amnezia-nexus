"""Guards for the page-to-suite map and the selection-completeness check (issue #1010).

The browser selection on a pull request is an explicit list, and an explicit list
fails open: it runs only the suites somebody remembered to name. #1008 changed the
VPN page and made its chart module lazy, its pull request ran only the suites it
added, `Lifecycle E2E Verification` failed on main afterwards, and the pull request
that caused it was green.

`scripts/check_e2e_surface_selection.py` closes that direction, and
``tests/e2e/surface_map.toml`` is what it reads. These tests hold the map to
account, so the map cannot rot into a declaration nobody checks:

* every served template, script, stylesheet and locale bundle is declared, so a
  new page or asset cannot be added without saying which page it belongs to,
* every suite named in the map is a real suite that `runner_map.toml` assigns to a
  runner, so a typo or a deleted suite fails here instead of silently requiring
  nothing,
* every surface either has coverage or records why it has none, so a page without
  a suite is a stated gap rather than a silent one,
* the check is red against a selection that leaves a touched page unrun — whether
  the suite it omits is this job's or one that nothing runs before merge — green
  against a selection that runs the page's coverage, and quiet when no page is
  touched.

The check is exercised against synthetic selections as well as the real workflow,
so neither direction depends on how the workflow happens to read today.
"""

from __future__ import annotations

import re
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.check_e2e_surface_selection import (  # noqa: E402
    SURFACE_MAP,
    changed_paths,
    evaluate,
    load_surface_map,
    main,
)
from scripts import check_e2e_surface_selection as gate  # noqa: E402

E2E_DIR = REPO_ROOT / "tests" / "e2e"

# The directories whose files make up a served page. Every file here renders or
# styles a page an operator looks at, so every one of them must be placed in the
# map; nothing in this list is an internal helper.
SERVED_DIRS = ("web/templates", "web/static", "web/translations")

# The VPN chart module #1008 made lazy, named directly so the incident case below
# does not depend on a surface's declaration order.
VPN_CHART_MODULE = "web/static/js/vpn/charts.js"


def _map() -> dict:
    return load_surface_map()


def _owners() -> dict[str, str]:
    data = tomllib.loads((E2E_DIR / "runner_map.toml").read_text(encoding="utf-8"))
    return {suite: runner["name"] for runner in data.get("runner", []) for suite in runner["paths"]}


def _coverage() -> dict[str, dict]:
    return gate.runner_coverage()


def _vpn_surface() -> dict:
    return next(s for s in _map()["surface"] if s["name"] == "vpn")


def _served_files() -> set[str]:
    found: set[str] = set()
    for directory in SERVED_DIRS:
        for path in (REPO_ROOT / directory).rglob("*"):
            if path.is_file():
                found.add(path.relative_to(REPO_ROOT).as_posix())
    return found


# ── The map describes the whole served surface ──────────────────────


def test_every_served_file_is_declared_by_a_surface() -> None:
    """A new page or asset must say which page it belongs to, or this fails.

    Without this, adding a template is a silent way to create a page the
    completeness check cannot see, which is the same omission as before with a
    different shape.
    """
    declared = set(gate.declared_sources(_map()))
    on_disk = _served_files()
    undeclared = sorted(on_disk - declared)
    assert not undeclared, (
        "these served files are not declared in tests/e2e/surface_map.toml, so the "
        "browser selection cannot require their page's suites: " + ", ".join(undeclared)
    )


def test_every_declared_source_exists() -> None:
    """A stale entry would require suites for a file that no longer exists."""
    missing = sorted(
        path for path in gate.declared_sources(_map()) if not (REPO_ROOT / path).is_file()
    )
    assert not missing, f"surface_map.toml declares files that do not exist: {missing}"


def test_every_surface_names_its_pages_and_label() -> None:
    for surface in _map()["surface"]:
        assert surface["pages"], f"surface {surface['name']} names no page"
        assert surface["label"].strip(), f"surface {surface['name']} has an empty label"


# ── The map agrees with the runner map ──────────────────────────────


def test_every_suite_in_the_map_is_a_real_suite_with_a_runner() -> None:
    """A typo here would silently require nothing, so it is checked by name."""
    owners = _owners()
    unknown = sorted({s for surface in _map()["surface"] for s in surface["suites"]} - set(owners))
    assert not unknown, (
        "these suites are named in surface_map.toml but runner_map.toml assigns them to no "
        f"runner: {unknown}"
    )


def test_every_surface_without_suites_records_why() -> None:
    """A page with no suite must say so, so absence is a recorded gap."""
    silent = [
        surface["name"]
        for surface in _map()["surface"]
        if not surface["suites"] and not (surface.get("reason") or "").strip()
    ]
    assert not silent, f"these surfaces have no suites and no reason: {silent}"


def test_no_runner_is_missing_from_the_map() -> None:
    """Every suite a runner runs must be placed, or its page coverage is unmapped.

    The map is per page, not per runner, so this asserts the load-bearing fact: every
    suite is either named by a surface or recorded as unscoped with a reason. A suite
    that covers a page but is declared nowhere would let a change to that page pass
    the check, because the check can only require what the map names.
    """
    data = _map()
    mapped = {suite for surface in data["surface"] for suite in surface["suites"]}
    unscoped = {entry["name"] for entry in data.get("unscoped_suite") or []}
    unmapped = sorted(set(_owners()) - mapped - unscoped)
    assert not unmapped, (
        "these suites run but surface_map.toml neither maps them to a page nor records why "
        f"they are unscoped, so a change to the page they cover would not require them: {unmapped}"
    )


def test_every_unscoped_suite_records_a_reason_and_really_runs() -> None:
    data = _map()
    owners = _owners()
    for entry in data.get("unscoped_suite") or []:
        assert (entry.get("reason") or "").strip(), f"{entry['name']} has no reason"
        assert entry["name"] in owners, f"{entry['name']} is not a suite any runner runs"
        assert entry["name"] not in {
            suite for surface in data["surface"] for suite in surface["suites"]
        }, f"{entry['name']} is both mapped to a page and declared unscoped"


# ── The check itself, red and green ────────────────────────────────


def _repo_with(
    commit_files: dict[str, str], pre_base: dict[str, str] | None = None
) -> tuple[Path, str, str]:
    """A throwaway repository: one base commit, then one commit changing files.

    Built outside the worktree so the check is exercised against revisions that do
    not exist here and the tests never touch this checkout. Returns the repository,
    the base commit and the head commit.

    ``pre_base`` writes files into the fixture's initial state, which is how a
    case models a repository whose runners are already arranged differently (for
    example a lifecycle runner moved onto pull requests). Files committed by
    ``commit_files`` are the pull request's own change.
    """
    import tempfile

    root = Path(tempfile.mkdtemp(prefix="surface-selection-"))
    (root / "tests" / "e2e").mkdir(parents=True)

    # The two maps and every workflow are copies of the real ones, so the fixture
    # exercises the declarations that ship rather than a hand-built shape of them.
    # The workflows matter because runner reach (pull request or after merge) is
    # read from the runner's own trigger, not declared twice.
    for name, source in (
        ("surface_map.toml", SURFACE_MAP),
        ("runner_map.toml", E2E_DIR / "runner_map.toml"),
    ):
        (root / "tests" / "e2e" / name).write_bytes(source.read_bytes())
    workflows = root / ".github" / "workflows"
    workflows.mkdir(parents=True)
    for workflow in sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml")):
        (workflows / workflow.name).write_bytes(workflow.read_bytes())

    for path, content in (pre_base or {}).items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")

    def git(*args: str) -> str:
        result = subprocess.run(
            ["git", *args], cwd=root, capture_output=True, text=True, check=True
        )
        return result.stdout.strip()

    git("init", "-q", ".")
    git("config", "user.email", "surface-selection@example.invalid")
    git("config", "user.name", "surface selection fixture")
    git("add", "-A")
    git("commit", "-q", "-m", "base")
    base = git("rev-parse", "HEAD")

    for path, content in commit_files.items():
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    git("add", "-A")
    git("commit", "-q", "-m", "change")
    return root, base, git("rev-parse", "HEAD")


def _coverage_for(root: Path) -> dict[str, dict]:
    """Runner reach for a fixture repository, read from its own copies."""
    return gate.runner_coverage(root / "tests" / "e2e" / "runner_map.toml", root)


# The suite #1008's pull request needed and did not run.
DIAGNOSTICS = "tests/e2e/test_vpn_diagnostics.py"


def test_the_incident_change_fails_and_names_the_diagnostics_suite_and_its_runner() -> None:
    """#1008's own omission, with #1008's own selection: it must not exit zero.

    The change is the one that made the chart module lazy. The selection is the
    one the hosted job really passes, which names the merged-page suite and not
    the diagnostics suite. `Lifecycle E2E Verification` failed on main after that
    merge, and every check on the pull request was green — so this case asserts
    the gate is red, and says which suite covers the page and which runner owns
    it, rather than reporting coverage that arrives afterwards.
    """
    root, base, head = _repo_with({VPN_CHART_MODULE: "// make charts lazy\n"})
    selection = gate.selection_from_workflow()
    assert DIAGNOSTICS not in selection, (
        "the real selection now names the diagnostics suite, so this fixture no longer "
        "reproduces the incident; keep the selection as it ships when it does"
    )

    result = evaluate(root, base, head, _map(), _coverage_for(root), selection=selection)

    unmet = {requirement["suite"]: requirement for requirement in result["unmet"]}
    assert DIAGNOSTICS in unmet, (
        "a VPN page change passed although nothing on the pull request runs the suite "
        f"that covers its chart module; unmet was {sorted(unmet)}"
    )
    requirement = unmet[DIAGNOSTICS]
    assert requirement["state"] == "post_merge", (
        "the diagnostics suite must be reported as running after merge, not as coverage "
        f"of this pull request: {requirement['state']}"
    )
    assert (
        requirement["owner"] == "dev-lifecycle"
    ), f"the message must name the runner that owns the suite, got {requirement['owner']!r}"
    assert requirement["label"] == _vpn_surface()["label"]
    assert VPN_CHART_MODULE in requirement["via"]


def test_the_incident_change_passes_once_that_coverage_runs_on_a_pull_request() -> None:
    """The green direction, on the same change: the gate is not simply always red.

    Modelling the lifecycle runner onto pull requests is the remedy the failure
    message offers, so it is also the control that proves the verdict follows
    coverage rather than a hardcoded answer: same change, same selection, and the
    page is covered because its owning runner now runs before merge.
    """
    original = (REPO_ROOT / ".github" / "workflows" / "e2e-dev.yml").read_text(encoding="utf-8")
    moved = original.replace("'on':\n  push:", "'on':\n  pull_request:\n  push:", 1)
    assert moved != original, "e2e-dev.yml no longer starts its events with a push trigger"

    root, base, head = _repo_with(
        {VPN_CHART_MODULE: "// make charts lazy\n"},
        pre_base={".github/workflows/e2e-dev.yml": moved},
    )
    selection = gate.selection_from_workflow()

    result = evaluate(root, base, head, _map(), _coverage_for(root), selection=selection)

    assert result["unmet"] == [], (
        "with the owning runner on pull requests the page is checked before merge, so "
        f"nothing may be reported unrun: {[r['suite'] for r in result['unmet']]}"
    )
    assert DIAGNOSTICS in result["elsewhere"], (
        "the diagnostics suite should be reported as checked by that other pull-request "
        f"runner, got {result['elsewhere']}"
    )


def test_a_page_change_without_its_own_suites_fails_and_names_them() -> None:
    """A suite this job owns is named with the page it covers."""
    surface = _vpn_surface()
    source = surface["sources"][0]
    root, base, head = _repo_with({source: "<!-- changed -->\n"})

    result = evaluate(root, base, head, _map(), _coverage_for(root), selection=())

    assert result["unmet"], (
        f"a change to {source} required no suite; the vpn surface declares "
        f"{surface['suites']} and the selection was empty"
    )
    named = {requirement["suite"] for requirement in result["unmet"]}
    selectable = {s for s in surface["suites"] if _coverage()[s]["runner"] == gate.DEFAULT_RUNNER}
    assert selectable <= named, (
        "the failure must name every suite of this page this job owns; "
        f"expected at least {sorted(selectable)}, got {sorted(named)}"
    )
    assert surface["label"] in {
        requirement["label"] for requirement in result["unmet"]
    }, "the failure must name the page that requires the suite"


def test_a_suite_another_pull_request_runner_owns_is_not_demanded_here() -> None:
    """A suite that already runs on this pull request is not this job's to select.

    Demanding it from a job that cannot run it is the failure mode that gets a gate
    switched off, and it is a different fact from a suite nothing runs at all.
    """
    surface = _vpn_surface()
    root, base, head = _repo_with({surface["sources"][0]: "<!-- changed -->\n"})
    coverage = _coverage_for(root)
    elsewhere = sorted(s for s in surface["suites"] if coverage[s]["runner"] != gate.DEFAULT_RUNNER)
    # Pretend those suites run on this pull request, on another runner.
    for suite in elsewhere:
        coverage[suite] = dict(coverage[suite], pre_merge=True)

    result = evaluate(root, base, head, _map(), coverage, selection=())

    assert set(result["elsewhere"]) >= set(elsewhere)
    unmet = {requirement["suite"] for requirement in result["unmet"]}
    assert not unmet & set(elsewhere), (
        "a suite checked elsewhere on this pull request was reported unrun: "
        f"{sorted(unmet & set(elsewhere))}"
    )


def test_a_change_that_touches_no_page_requires_nothing() -> None:
    """No page, no browser work: the cost rule the issue asks to preserve."""
    root, base, head = _repo_with({"internal/handlers/pages.go": "package handlers\n"})

    result = evaluate(root, base, head, _map(), _coverage_for(root), selection=())
    assert result["requirements"] == []
    assert result["unmet"] == []
    assert result["reached"] == []


def test_a_shared_shell_change_requires_every_surface() -> None:
    """The shell is loaded by every page, so it reaches every surface."""
    shared = (_map().get("shared") or {})["sources"]
    assert shared, "the map declares no shared shell"
    root, base, head = _repo_with({shared[0]: "/* changed */\n"})

    result = evaluate(root, base, head, _map(), _coverage_for(root), selection=())
    reached = {entry["surface"]["name"] for entry in result["reached"]}
    assert reached == {surface["name"] for surface in _map()["surface"]}


# ── The regression is wired to the real workflow ────────────────────


def test_the_check_is_run_in_the_job_that_owns_the_selection() -> None:
    """A gate that no workflow runs is green by absence, which is the old defect."""
    runner = next(r for r in _owners().items() if r[0] == "tests/e2e/test_auth.py")[1]
    assert runner == gate.DEFAULT_RUNNER, (
        f"the guarded runner {gate.DEFAULT_RUNNER!r} no longer owns a known suite, so this "
        "test's premise is stale"
    )

    workflow = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "scripts/check_e2e_surface_selection.py" in workflow, (
        "ci.yml never runs scripts/check_e2e_surface_selection.py, so the selection is "
        "unchecked exactly as it was before this issue"
    )
    assert (
        "tests/test_e2e_surface_selection.py" in workflow
    ), "ci.yml never runs this module, so the map can rot without a failure"


def test_the_workflow_selection_is_read_from_the_real_file() -> None:
    """The check must read the selection the job really passes, not a copy."""
    selection = gate.selection_from_workflow()
    assert selection, "the check read no E2E_PATHS selection from ci.yml"
    owners = _owners()
    unknown = sorted(selection - set(owners))
    assert not unknown, f"ci.yml selects suites runner_map.toml does not own: {unknown}"


# ── The regression's dependency is installed before it runs ─────────


def _job_steps(workflow: str, job_id: str) -> list[dict]:
    """The steps of one job, in file order: ``name`` and the step's own text.

    Read from the workflow text so the order under test is the order CI executes,
    not the order a comment claims. Steps are the ``- name:`` entries at the job's
    step indentation; anything between them belongs to the step above.
    """
    assert f"\n  {job_id}:\n" in workflow, f"ci.yml declares no {job_id} job"
    block = workflow.split(f"\n  {job_id}:\n", 1)[1]
    steps: list[dict] = []
    for line in block.splitlines():
        stripped = line.strip()
        indent = len(line) - len(line.lstrip())
        if stripped and indent == 2 and stripped.endswith(":"):
            break  # the next job started
        if line.startswith("      - ") and stripped.startswith("- name:"):
            steps.append({"name": stripped.split(":", 1)[1].strip(), "lines": []})
        elif steps:
            steps[-1]["lines"].append(stripped)
    return [{"name": step["name"], "text": "\n".join(step["lines"])} for step in steps]


def _installs_pytest(step: dict) -> bool:
    """Whether this step's run text asks pip for pytest."""
    return "pip install" in step["text"] and "pytest" in step["text"]


def _runs_the_selection_regression(step: dict) -> bool:
    """Whether this step executes this suite, as opposed to naming it."""
    return re.search(r"pytest[^\n]*tests/test_e2e_surface_selection\.py", step["text"]) is not None


def _pytest_precedes_the_regression(
    workflow: str, job_id: str = "e2e-hosted"
) -> tuple[bool, list[str]]:
    """Whether the regression's dependency is installed before it runs.

    Returns the verdict and the step names, so a failure names the order it saw
    rather than only that something was wrong.
    """
    steps = _job_steps(workflow, job_id)
    regression = [i for i, step in enumerate(steps) if _runs_the_selection_regression(step)]
    installs = [i for i, step in enumerate(steps) if _installs_pytest(step)]
    names = [step["name"] for step in steps]
    if not regression:
        return False, names
    if not installs:
        return False, names
    return min(installs) < min(regression), names


def test_the_selection_regression_step_runs_after_pytest_is_installed() -> None:
    """The recorded F1011-02: on a clean runner the step found no pytest.

    A developer machine has pytest preinstalled, so the wiring error is invisible
    locally and only appears on a hosted runner — which is why this asserts the
    order from the workflow file itself rather than trusting a local run.
    """
    workflow = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    ordered, names = _pytest_precedes_the_regression(workflow)
    assert ordered, (
        "the selection regression runs before pytest is installed, so it fails on a clean "
        f"runner for a reason unrelated to the selection; steps are {names}"
    )


def _swap_steps(workflow: str, job_id: str, first: int, second: int) -> str:
    """The same workflow with two of one job's steps exchanged, for a RED control."""
    header = f"\n  {job_id}:\n"
    assert header in workflow
    before, block = workflow.split(header, 1)
    lines = block.splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines) if line.startswith("      - name:")]
    bounds = starts + [len(lines)]
    spans = [(bounds[i], bounds[i + 1]) for i in range(len(starts))]
    low, high = sorted(((spans[first]), (spans[second])))
    rebuilt = (
        lines[: low[0]]
        + lines[high[0] : high[1]]
        + lines[low[1] : high[0]]
        + lines[low[0] : low[1]]
        + lines[high[1] :]
    )
    return before + header + "".join(rebuilt)


def test_the_order_check_fails_when_the_regression_moves_before_its_install() -> None:
    """The order guard must be able to fail, or it protects nothing.

    The recorded defect is reproduced by exchanging the two steps in the real
    workflow text, then asking the same question the green test asks. A guard that
    passes both texts would be reading a formality rather than an order.
    """
    workflow = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    steps = _job_steps(workflow, "e2e-hosted")
    install = next(i for i, s in enumerate(steps) if _installs_pytest(s))
    regression = next(i for i, s in enumerate(steps) if _runs_the_selection_regression(s))
    assert install < regression, "the shipped order is already the defect; see the test above"

    moved = _swap_steps(workflow, "e2e-hosted", install, regression)
    assert moved != workflow, "the fixture did not change the workflow text"

    ordered, names = _pytest_precedes_the_regression(moved)
    assert not ordered, (
        "the order check accepted a workflow whose regression step runs before pytest is "
        f"installed, so it cannot catch F1011-02; steps were {names}"
    )


def test_the_main_entry_point_exits_one_on_a_short_selection() -> None:
    """The exit status the workflow sees, in both directions.

    A check that decides correctly but exits zero cannot fail a job, so this pins
    the status as well as the verdict, against a throwaway repository.
    """
    surface = _vpn_surface()
    root, base, head = _repo_with({surface["sources"][0]: "<!-- changed -->\n"})
    owned = sorted(s for s in surface["suites"] if _owners().get(s) == gate.DEFAULT_RUNNER)

    def run(selection: str) -> int:
        return main(
            [
                "--repo-root",
                str(root),
                "--base-ref",
                base,
                "--head-ref",
                head,
                "--surface-map",
                str(root / "tests" / "e2e" / "surface_map.toml"),
                "--selection",
                selection,
            ]
        )

    assert run("tests/e2e/test_auth.py") == 1, "a selection omitting the page's suite exited zero"
    # Naming this job's suites is not enough while a covering suite runs only after
    # merge: the pull request would still have checked nothing for that page.
    assert run(" ".join(owned)) == 1, (
        "a selection naming only this job's suites exited zero although the page's "
        "diagnostics coverage runs after merge"
    )
    # The complete selection includes every suite, and then the page is covered.
    full = sorted({*owned, *surface["suites"]})
    assert run(" ".join(full)) == 1, (
        "a selection naming every suite still exited zero; a suite nothing runs before "
        "merge cannot be satisfied by adding it to this job's list"
    )
    assert run("") == 1, "an empty selection exited zero"


def test_changed_paths_ignores_deletions_but_keeps_renames(tmp_path: Path) -> None:
    """A deletion does not change what a page renders; a move is the new path."""
    root, base, head = _repo_with({"web/static/js/vpn/charts.js": "// moved\n"})
    subprocess.run(
        ["git", "mv", "web/static/js/vpn/charts.js", "web/static/js/vpn/charts_moved.js"],
        cwd=root,
        capture_output=True,
        check=True,
    )
    subprocess.run(["git", "commit", "-qam", "move"], cwd=root, capture_output=True, check=True)
    moved = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, check=True
    ).stdout.strip()

    paths = changed_paths(root, base, moved)
    assert "web/static/js/vpn/charts_moved.js" in paths, paths
    assert (
        "web/static/js/vpn/charts.js" not in paths
    ), f"a renamed file was reported at its old path: {paths}"


# ── What an author actually reads ───────────────────────────────────


def test_the_failure_message_names_the_suite_the_page_the_file_and_the_runner(capsys) -> None:
    """The actionable requirement: which suite, for which page, because of what.

    A failure that says only "the selection is incomplete" leaves the author to
    work out the fix, which is how the original gap survived review. When the
    covering suite runs only after merge the message has to say so and name the
    runner, because "add it to E2E_PATHS" would not make it run.
    """
    surface = _vpn_surface()
    root, base, head = _repo_with({VPN_CHART_MODULE: "// make charts lazy\n"})

    code = main(
        [
            "--repo-root",
            str(root),
            "--base-ref",
            base,
            "--head-ref",
            head,
            "--surface-map",
            str(root / "tests" / "e2e" / "surface_map.toml"),
            "--selection",
            "",
        ]
    )
    printed = capsys.readouterr().out
    assert code == 1
    assert "tests/e2e/test_vpn_merged_page.py" in printed, printed
    assert DIAGNOSTICS in printed, printed
    assert surface["label"] in printed, printed
    assert VPN_CHART_MODULE in printed, (
        "the message must name the changed file, otherwise the author cannot tell which "
        f"of their edits pulled in this page: {printed}"
    )
    assert "E2E_PATHS" in printed, "the message must say where to add the suite"
    assert (
        "dev-lifecycle" in printed
    ), f"the message must name the runner that owns the post-merge suite: {printed}"
    assert "after merge" in printed, printed


def test_the_report_is_printed_in_every_outcome(capsys) -> None:
    """Each verdict prints what it decided, so a green run is not silent."""
    surface = _vpn_surface()
    owned = sorted(s for s in surface["suites"] if _owners().get(s) == gate.DEFAULT_RUNNER)

    # A page change whose whole coverage runs on this pull request.
    root, base, head = _repo_with(
        {surface["sources"][0]: "<!-- changed -->\n"},
        pre_base={
            ".github/workflows/e2e-dev.yml": (REPO_ROOT / ".github" / "workflows" / "e2e-dev.yml")
            .read_text(encoding="utf-8")
            .replace("'on':\n  push:", "'on':\n  pull_request:\n  push:", 1)
        },
    )
    assert (
        main(
            [
                "--repo-root",
                str(root),
                "--base-ref",
                base,
                "--head-ref",
                head,
                "--surface-map",
                str(root / "tests" / "e2e" / "surface_map.toml"),
                "--selection",
                " ".join(owned),
                "--explain",
            ]
        )
        == 0
    )
    complete = capsys.readouterr().out
    assert "the hosted-panel selection covers every touched surface" in complete, complete
    assert "must select" in complete, complete
    assert "also checked on this pull request by another runner" in complete, complete

    # A change that touches no page at all.
    root2, base2, head2 = _repo_with({"internal/handlers/pages.go": "package handlers\n"})
    assert (
        main(
            [
                "--repo-root",
                str(root2),
                "--base-ref",
                base2,
                "--head-ref",
                head2,
                "--surface-map",
                str(root2 / "tests" / "e2e" / "surface_map.toml"),
                "--selection",
                "",
            ]
        )
        == 0
    )
    quiet = capsys.readouterr().out
    assert "no browser suite is required" in quiet, quiet


def test_an_unreachable_base_ref_fails_the_gate_rather_than_passing(capsys) -> None:
    """Failing closed: an unresolvable base is an error, never a silent pass."""
    root, _base, head = _repo_with({"web/static/js/vpn/charts.js": "// changed\n"})

    code = main(
        [
            "--repo-root",
            str(root),
            "--base-ref",
            "does-not-exist",
            "--head-ref",
            head,
            "--surface-map",
            str(root / "tests" / "e2e" / "surface_map.toml"),
            "--selection",
            "",
        ]
    )
    assert code == 2, "an unresolvable base must not report a verdict"
    assert "merge base" in capsys.readouterr().err


def test_a_malformed_surface_map_fails_the_gate_rather_than_passing(tmp_path: Path, capsys) -> None:
    """A map the gate cannot read is an error, not an empty requirement list."""
    broken = tmp_path / "surface_map.toml"
    broken.write_text("[[surface]]\nname = 'x'\n", encoding="utf-8")

    code = main(["--surface-map", str(broken), "--selection", ""])
    assert code == 2, "a surface with no sources/suites must not be read as 'nothing required'"
    assert "surface" in capsys.readouterr().err
