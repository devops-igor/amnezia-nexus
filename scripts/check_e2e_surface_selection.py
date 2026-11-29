#!/usr/bin/env python3
"""Fail a pull request whose browser selection omits a suite covering a page it changes.

The browser job in ``.github/workflows/ci.yml`` runs an explicit list of suites
(``E2E_PATHS``). An explicit list is what makes the job cheap, and it is also how
it fails open: it can only run the suites somebody remembered to name. When a
change made the VPN chart module lazy, the pull request ran the suites it added,
the list did not name the suite that already drove that page, every check was
green, and the merged change broke the lifecycle gate on ``main``.

This gate closes that direction. ``tests/e2e/surface_map.toml`` declares, for each
page or operator-facing surface, the files that render it and the suites that
cover it. Given the base and head revisions, a change touching a surface's files
requires that surface's suites to be in the selection, and the gate names the
suite to add and the page that requires it.

Scope is one runner's selection, not every suite in the repository. Both files
are joined here: ``runner_map.toml`` still owns which runner runs a suite, and
this gate asks only about the suites that runner owns. That matters because the
browser job runs panel-only, so a suite that needs a deployment cannot be added
to it — the gate would fail every pull request and be switched off. Suites a
change's pages need that run on the post-merge lifecycle runner are reported
under ``--explain`` as coverage that arrives after merge, and are not counted as
missing from a selection that cannot run them.

Everything here is local: the inputs are git and three committed files. No
network call, no runner API, no workflow API.

Exit status:
    0  the selection covers every touched surface
    1  a changed surface has a suite this runner owns that the selection omits
    2  the gate could not decide (bad arguments, missing map, unreadable git)
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Iterable, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent

# One definition of "this text selects suites". The runner-map guard and the
# offline discovery inventory already read E2E_PATHS through this parser, so the
# gate and the checks that protect the selection cannot disagree about what the
# selection is.
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tests.test_ci_offline_discovery import harness_selections_from_text  # noqa: E402

SURFACE_MAP = REPO_ROOT / "tests" / "e2e" / "surface_map.toml"
RUNNER_MAP = REPO_ROOT / "tests" / "e2e" / "runner_map.toml"
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"

# The runner whose selection is decided on a pull request; the gate's subject.
DEFAULT_RUNNER = "hosted-panel"


class GateError(RuntimeError):
    """The gate could not decide, as opposed to deciding that the selection is short."""


def _read_toml(path: Path, what: str) -> dict:
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise GateError(f"cannot read {what} at {path}: {exc}") from exc
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise GateError(f"{what} at {path} is not valid TOML: {exc}") from exc


def load_surface_map(path: Path = SURFACE_MAP) -> dict:
    """Read the surface map, failing closed on a malformed or empty declaration."""
    data = _read_toml(path, "the surface map")
    surfaces = data.get("surface") or []
    if not surfaces:
        raise GateError(f"the surface map at {path} declares no surfaces")
    for surface in surfaces:
        for key in ("name", "label", "sources", "suites"):
            if key not in surface:
                raise GateError(f"surface {surface.get('name', '<unnamed>')!r} has no {key!r}")
    return data


def suite_owners(path: Path = RUNNER_MAP) -> dict[str, str]:
    """Map every suite the runner map declares to the runner that runs it."""
    return {
        suite: runner["name"]
        for runner in _read_toml(path, "the runner map").get("runner", [])
        for suite in runner["paths"]
    }


def declared_sources(surface_map: dict) -> list[str]:
    """Every declared source path, shared ones included, in declaration order."""
    shared = surface_map.get("shared") or {}
    return list(shared.get("sources") or []) + [
        path for surface in surface_map["surface"] for path in surface["sources"]
    ]


def resolve_base(repo_root: Path, base_ref: str, head_ref: str) -> str:
    """Resolve the merge base, so the gate compares against where the branch left.

    A pull-request checkout usually has the base branch only as a remote-tracking
    ref, so the ref is tried as given and then as ``origin/<ref>``. Nothing is
    guessed past that: if neither resolves, the gate fails closed rather than
    comparing against some unrelated commit and reporting a verdict about it.
    """
    candidates = [base_ref] if base_ref.startswith("origin/") else [base_ref, f"origin/{base_ref}"]
    errors: list[str] = []
    for candidate in candidates:
        try:
            result = subprocess.run(
                ["git", "merge-base", candidate, head_ref],
                cwd=repo_root,
                capture_output=True,
                check=False,
            )
        except OSError as exc:
            raise GateError(f"could not run git: {exc}") from exc
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.decode("utf-8", "replace").strip().splitlines()[0]
        errors.append(
            result.stderr.decode("utf-8", "replace").strip() or f"no merge base with {candidate}"
        )
    raise GateError(f"could not resolve a merge base with {base_ref}: {'; '.join(errors)}")


def changed_paths(repo_root: Path, base_ref: str, head_ref: str) -> list[str]:
    """Added, modified, type-changed, copied and renamed paths between two revisions.

    Rename detection means a moved file is reported at its new path, which is the
    path the map is written against. A deletion is not a change to what a page
    renders, so ``--diff-filter=ACMRT`` leaves deletions out.
    """
    args = [
        "git",
        "diff",
        "--no-color",
        "--no-ext-diff",
        "-M",
        "--name-only",
        "--diff-filter=ACMRT",
    ]
    try:
        result = subprocess.run(
            [*args, base_ref, head_ref, "--"], cwd=repo_root, capture_output=True, check=False
        )
    except OSError as exc:
        raise GateError(f"could not run git: {exc}") from exc
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise GateError(f"git diff {base_ref} {head_ref} failed: {detail}")
    return [line for line in result.stdout.decode("utf-8", "replace").splitlines() if line.strip()]


def _matching(sources: Iterable[str], changed: set[str]) -> list[str]:
    """The declared paths this change actually touched, in declaration order."""
    return sorted(path for path in sources if path in changed)


def touched_surfaces(surface_map: dict, changed: Iterable[str]) -> list[dict]:
    """Surfaces the change reaches, each with the files that reached it.

    The shared block is the shell every layout page loads, so a change to it
    reaches every surface. That is reported on the surface as ``shared: True``
    so the message can say why a stylesheet touched nine pages.
    """
    changed_set = set(changed)
    shared_hits = _matching((surface_map.get("shared") or {}).get("sources") or [], changed_set)

    reached: list[dict] = []
    for surface in surface_map["surface"]:
        own_hits = _matching(surface["sources"], changed_set)
        if own_hits or shared_hits:
            reached.append(
                {
                    "surface": surface,
                    "own": own_hits,
                    "shared": shared_hits,
                    "shared_only": not own_hits,
                }
            )
    return reached


def requirements(reached: Iterable[dict], owners: dict[str, str], runner: str) -> list[dict]:
    """Suites this runner must select, one entry per (surface, suite).

    A surface's suites that a different runner owns are kept in ``deferred`` with
    that runner's name, so the gate can say what covers the page without
    demanding a suite this job cannot run.
    """
    out: list[dict] = []
    for entry in reached:
        surface = entry["surface"]
        for suite in surface["suites"]:
            owner = owners.get(suite, "<undeclared>")
            out.append(
                {
                    "surface": surface["name"],
                    "label": surface["label"],
                    "suite": suite,
                    "owner": owner,
                    "deferred": owner != runner,
                    "via": (
                        entry["shared"] if entry["shared_only"] else entry["own"] + entry["shared"]
                    ),
                    "shared": bool(entry["shared"]),
                    "shared_only": entry["shared_only"],
                }
            )
    return out


def missing_suites(reqs: Iterable[dict], selection: Iterable[str]) -> list[dict]:
    """Requirements this runner owns that the selection does not name.

    The harness runs exactly the files named in E2E_PATHS, so membership is the
    whole question: a suite the selection omits does not run.
    """
    selected = set(selection)
    seen: set[tuple[str, str]] = set()
    missing: list[dict] = []
    for requirement in reqs:
        if requirement["deferred"]:
            continue
        key = (requirement["surface"], requirement["suite"])
        if key in seen:
            continue
        seen.add(key)
        if requirement["suite"] not in selected:
            missing.append(requirement)
    return missing


def selection_from_workflow(path: Path = CI_WORKFLOW) -> set[str]:
    """The suites the browser job actually hands to the harness."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise GateError(f"cannot read the workflow at {path}: {exc}") from exc
    return harness_selections_from_text(text)


def describe(missing: Iterable[dict], limit: int = 4) -> list[str]:
    """Render one actionable line per missing suite.

    Each line names the suite to add, the page that requires it, and the file in
    the change that reached that page, so an author does not have to work out why
    the gate fired.
    """
    lines: list[str] = []
    for requirement in missing:
        touched = requirement["via"]
        via = ", ".join(touched[:limit]) + (
            f" and {len(touched) - limit} more" if len(touched) > limit else ""
        )
        if requirement["shared_only"]:
            because = f"it is loaded by every layout page, and it covers {requirement['label']}"
        else:
            because = f"it covers {requirement['label']}, which these files render"
        lines.append(f"  add {requirement['suite']}: this change touches {via}; {because}.")
    return lines


def evaluate(
    repo_root: Path,
    base_ref: str,
    head_ref: str,
    surface_map: dict,
    owners: dict[str, str],
    selection: Iterable[str],
    runner: str = DEFAULT_RUNNER,
) -> dict:
    """Decide the gate for one revision pair without printing anything."""
    merge_base = resolve_base(repo_root, base_ref, head_ref)
    changed = changed_paths(repo_root, merge_base, head_ref)
    reached = touched_surfaces(surface_map, changed)
    reqs = requirements(reached, owners, runner)
    return {
        "base_ref": base_ref,
        "head_ref": head_ref,
        "merge_base": merge_base,
        "runner": runner,
        "changed": changed,
        "reached": reached,
        "requirements": reqs,
        "missing": missing_suites(reqs, selection),
        "deferred": sorted({r["suite"] for r in reqs if r["deferred"]}),
        # Pages whose own files this change touches that no browser suite covers
        # on any runner. Reported by name: a page with no suite is a gap, not
        # coverage. A page reached only through the shared shell is not listed,
        # because the change did not touch that page's own files.
        "uncovered": [
            entry["surface"]["label"]
            for entry in reached
            if entry["own"] and not entry["surface"]["suites"]
        ],
    }


def _relative(path: Path) -> str:
    try:
        return path.relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return str(path)


def _parse_args(argv: Optional[list[str]]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Fail when a changed page has browser suites the selection omits.",
    )
    parser.add_argument(
        "--base-ref",
        help="Base revision to compare against (default: GITHUB_BASE_REF, else origin/main).",
    )
    parser.add_argument(
        "--head-ref",
        default="HEAD",
        help="Head revision to compare (default: HEAD).",
    )
    parser.add_argument(
        "--surface-map",
        default=str(SURFACE_MAP),
        help="Path to the surface map (default: tests/e2e/surface_map.toml).",
    )
    parser.add_argument(
        "--runner",
        default=DEFAULT_RUNNER,
        help=(
            "The runner_map runner whose selection is guarded (default: hosted-panel, "
            "the job that runs on a pull request)."
        ),
    )
    parser.add_argument(
        "--selection",
        help=(
            "Override the selection, space separated, instead of reading E2E_PATHS from "
            "the workflow. This is how the gate is exercised against a selection that "
            "omits a suite and one that includes it."
        ),
    )
    parser.add_argument(
        "--repo-root",
        default=str(REPO_ROOT),
        help=(
            "Repository to read the workflow and git revisions from (default: the one this "
            "script lives in). The regression fixtures point it at a throwaway repository."
        ),
    )
    parser.add_argument(
        "--explain",
        action="store_true",
        help="Print the changed files, touched surfaces and required suites, not only the verdict.",
    )
    return parser.parse_args(argv)


def _requirement_line(requirement: dict) -> str:
    """One explain line: the suite, where it runs, and the page it covers."""
    if requirement["deferred"]:
        where = "after merge on " + requirement["owner"]
    else:
        where = "this job"
    return f"  {requirement['suite']} ({where}) for {requirement['label']}"


def _report_deferred(result: dict) -> None:
    """Coverage for these pages that only a later runner provides."""
    deferred = [requirement for requirement in result["requirements"] if requirement["deferred"]]
    if not deferred:
        return
    owners = sorted({requirement["owner"] for requirement in deferred})
    print(
        "coverage that arrives after merge on "
        f"{', '.join(owners)}: {', '.join(sorted(r['suite'] for r in deferred))}"
    )


def _report_requirements(result: dict, explain: bool) -> None:
    """What this runner must select, and what arrives on a later runner."""
    reqs = result["requirements"]
    owned = {requirement["suite"] for requirement in reqs if not requirement["deferred"]}
    print(f"suites {result['runner']} must select: {len(owned)}")
    if explain:
        for requirement in reqs:
            print(_requirement_line(requirement))
    _report_deferred(result)


def _report_gaps(result: dict) -> None:
    """Pages this change touches that no browser suite covers at all."""
    if result["uncovered"]:
        print(
            "no browser suite covers: "
            + ", ".join(result["uncovered"])
            + " (recorded in the surface map as a gap)"
        )


def _report(result: dict, explain: bool) -> None:
    """Print what the change reached, what covers it, and where the gaps are."""
    reached = result["reached"]

    print(f"changed files: {len(result['changed'])}")
    if explain:
        for path in result["changed"]:
            print(f"  {path}")
    if not reached:
        print("no declared page or surface is touched; no browser suite is required")
        return

    print(f"touched surfaces: {', '.join(entry['surface']['name'] for entry in reached)}")
    _report_requirements(result, explain)
    _report_gaps(result)


def main(argv: Optional[list[str]] = None) -> int:
    args = _parse_args(argv)

    repo_root = Path(args.repo_root)
    # A pull request supplies its base branch; a local run falls back to origin/main.
    # Reading GITHUB_BASE_REF here means the workflow does not have to repeat it and
    # the two cannot name different bases.
    base_ref = args.base_ref or os.environ.get("GITHUB_BASE_REF") or "origin/main"
    surface_map_path = Path(args.surface_map)
    if not surface_map_path.is_absolute():
        surface_map_path = repo_root / surface_map_path

    try:
        surface_map = load_surface_map(surface_map_path)
        owners = suite_owners()
        if args.selection is None:
            selection: set[str] = selection_from_workflow()
        else:
            selection = set(args.selection.split())
        result = evaluate(
            repo_root, base_ref, args.head_ref, surface_map, owners, selection, args.runner
        )
    except GateError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 2

    _report(result, args.explain)
    if not result["reached"]:
        return 0
    if not result["missing"]:
        print(f"the {result['runner']} selection covers every touched surface")
        return 0

    print("")
    print(
        f"::error::the {result['runner']} browser selection omits {len(result['missing'])} "
        "suite(s) covering a page this change touches. Add them to E2E_PATHS in "
        f"{_relative(CI_WORKFLOW)}, or this pull request merges with that page unchecked."
    )
    for line in describe(result["missing"]):
        print(line)
    return 1


if __name__ == "__main__":
    sys.exit(main())
