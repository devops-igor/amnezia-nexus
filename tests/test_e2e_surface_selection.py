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
* the check itself is red against a selection that omits a required suite, green
  against one that includes it, and quiet when no page is touched.

The check is exercised against synthetic selections as well as the real workflow,
so neither direction depends on how the workflow happens to read today.
"""

from __future__ import annotations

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


def _map() -> dict:
    return load_surface_map()


def _owners() -> dict[str, str]:
    data = tomllib.loads((E2E_DIR / "runner_map.toml").read_text(encoding="utf-8"))
    return {suite: runner["name"] for runner in data.get("runner", []) for suite in runner["paths"]}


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


def _repo_with(commit_files: dict[str, str]) -> tuple[Path, str, str]:
    """A throwaway repository: one base commit, then one commit changing files.

    Built outside the worktree so the check is exercised against revisions that do
    not exist here and the tests never touch this checkout. Returns the repository,
    the base commit and the head commit.
    """
    import tempfile

    root = Path(tempfile.mkdtemp(prefix="surface-selection-"))
    (root / "tests" / "e2e").mkdir(parents=True)

    # The two maps are copies of the real ones, so the fixture exercises the map
    # that ships rather than a hand-built shape of it.
    for name, source in (
        ("surface_map.toml", SURFACE_MAP),
        ("runner_map.toml", E2E_DIR / "runner_map.toml"),
    ):
        (root / "tests" / "e2e" / name).write_bytes(source.read_bytes())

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


VPN_SUITES = ("tests/e2e/test_vpn_merged_page.py",)


def test_a_page_change_without_its_suites_fails_and_names_them() -> None:
    """The exact failure this issue exists for, driven from the map itself."""
    surface = next(s for s in _map()["surface"] if s["name"] == "vpn")
    source = surface["sources"][0]
    root, base, head = _repo_with({source: "<!-- changed -->\n"})

    result = evaluate(root, base, head, _map(), _owners(), selection=())
    assert result["missing"], (
        f"a change to {source} required no suite; the vpn surface declares "
        f"{surface['suites']} and the selection was empty"
    )
    named = {requirement["suite"] for requirement in result["missing"]}
    expected = {s for s in surface["suites"] if _owners().get(s) == gate.DEFAULT_RUNNER}
    assert named == expected, (
        "the failure must name every suite of this page that the guarded runner owns; "
        f"expected {sorted(expected)}, got {sorted(named)}"
    )
    assert surface["label"] in {
        requirement["label"] for requirement in result["missing"]
    }, "the failure must name the page that requires the suite"


def test_the_same_change_passes_when_its_suites_are_selected() -> None:
    """The green direction: the same change, with the required suites named."""
    surface = next(s for s in _map()["surface"] if s["name"] == "vpn")
    root, base, head = _repo_with({surface["sources"][0]: "<!-- changed -->\n"})

    owned = sorted(s for s in surface["suites"] if _owners().get(s) == gate.DEFAULT_RUNNER)
    assert owned, "the vpn surface has no suite on the guarded runner; the fixture assumes one"
    result = evaluate(root, base, head, _map(), _owners(), selection=owned)
    assert result["missing"] == [], f"a complete selection was reported short: {result['missing']}"


def test_a_change_that_touches_no_page_requires_nothing() -> None:
    """No page, no browser work: the cost rule the issue asks to preserve."""
    root, base, head = _repo_with({"internal/handlers/pages.go": "package handlers\n"})

    result = evaluate(root, base, head, _map(), _owners(), selection=())
    assert result["requirements"] == []
    assert result["missing"] == []
    assert result["reached"] == []


def test_a_shared_shell_change_requires_every_surface() -> None:
    """The shell is loaded by every page, so it reaches every surface."""
    shared = (_map().get("shared") or {})["sources"]
    assert shared, "the map declares no shared shell"
    root, base, head = _repo_with({shared[0]: "/* changed */\n"})

    result = evaluate(root, base, head, _map(), _owners(), selection=())
    reached = {entry["surface"]["name"] for entry in result["reached"]}
    assert reached == {surface["name"] for surface in _map()["surface"]}


def test_a_deferred_suite_is_not_demanded_from_a_runner_that_cannot_run_it() -> None:
    """A suite that needs a deployment is not missing from a panel-only selection.

    Demanding it would fail every pull request and the gate would be switched off,
    so the check reports where that coverage arrives instead.
    """
    surface = next(s for s in _map()["surface"] if s["name"] == "vpn")
    owners = _owners()
    deferred = sorted(s for s in surface["suites"] if owners.get(s) != gate.DEFAULT_RUNNER)
    assert deferred, "the vpn surface has no suite on another runner; the fixture assumes one"

    root, base, head = _repo_with({surface["sources"][0]: "<!-- changed -->\n"})
    result = evaluate(root, base, head, _map(), owners, selection=())
    demanded = {requirement["suite"] for requirement in result["missing"]}
    assert not demanded & set(deferred), (
        f"a suite owned by another runner was demanded from {gate.DEFAULT_RUNNER}: "
        f"{sorted(demanded & set(deferred))}"
    )
    assert set(deferred) <= set(result["deferred"])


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


def test_the_main_entry_point_exits_one_on_a_short_selection() -> None:
    """The exit status the workflow sees, in both directions.

    A check that decides correctly but exits zero cannot fail a job, so this pins
    the status as well as the verdict, against a throwaway repository.
    """
    surface = next(s for s in _map()["surface"] if s["name"] == "vpn")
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
    assert run(" ".join(owned)) == 0, "a selection naming the page's suite exited non-zero"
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


def test_the_failure_message_names_the_suite_the_page_and_the_file(capsys) -> None:
    """The actionable requirement: which suite, for which page, because of what.

    A failure that says only "the selection is incomplete" leaves the author to
    work out the fix, which is how the original gap survived review.
    """
    surface = next(s for s in _map()["surface"] if s["name"] == "vpn")
    source = surface["sources"][0]
    root, base, head = _repo_with({source: "<!-- changed -->\n"})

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
    assert surface["label"] in printed, printed
    assert source in printed, (
        "the message must name the changed file, otherwise the author cannot tell which "
        f"of their edits pulled in this page: {printed}"
    )
    assert "E2E_PATHS" in printed, "the message must say where to add the suite"


def test_the_report_is_printed_in_every_outcome(capsys) -> None:
    """Each verdict prints what it decided, so a green run is not silent."""
    surface = next(s for s in _map()["surface"] if s["name"] == "vpn")
    owned = sorted(s for s in surface["suites"] if _owners().get(s) == gate.DEFAULT_RUNNER)

    # A page change with a complete selection.
    root, base, head = _repo_with({surface["sources"][0]: "<!-- changed -->\n"})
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
