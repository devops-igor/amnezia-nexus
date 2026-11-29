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

Scope is one runner's selection, not every suite in the repository, and coverage
is judged before the merge rather than after it. A suite another runner owns is
not a reason to call the selection complete: when the only suite covering a
changed page runs after merge, nothing on the pull request checks that page, and
that is precisely the state this gate exists to refuse. #1008 changed the lazy
chart module and the diagnostics suite that drives it ran only on the lifecycle
runner, so the pull request was green and ``main`` broke.

Three files decide it, and none of them is a new declaration.
``runner_map.toml`` owns which runner runs a suite, the runner's workflow owns
when that runner runs, and this gate joins them: a suite owned by a runner that
runs on pull requests is covered before merge even when a different pull-request
runner is the one selecting it, and a suite owned by a post-merge runner is not
covered at all. Moving a runner onto pull requests therefore stops its suites
being reported as uncovered without editing this gate.

Everything here is local: the inputs are git and four committed files. No
network call, no runner API, no workflow API.

Exit status:
    0  every touched surface's coverage runs on this pull request
    1  a touched surface is not covered before merge: a suite this runner owns
       that the selection omits, or a suite no pull-request gate runs
    2  the gate could not decide (bad arguments, missing map, unreadable git)
"""

from __future__ import annotations

import argparse
import os
import re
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

# A workflow declaring this event gates a pull request, so a suite it selects is
# checked before the change can merge. Any other trigger — a push to main, a
# manual dispatch — only runs after merge, whatever it selects.
PRE_MERGE_EVENT = "pull_request"

# A top-level YAML key, quoted or not: `on:`, `'on':`, `jobs:`. Deliberately not
# a YAML parser; the workflow text decides two things here and nothing else.
_TOP_KEY_RE = re.compile(r"""^(?P<key>'[^']*'|"[^"]*"|[A-Za-z_][\w.-]*):(?:\s*(.*))?$""")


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


def _event_names(text: str) -> set[str]:
    """Event names out of an ``on:`` value written inline or as a list."""
    cleaned = text.strip().strip("[]").replace("'", "").replace('"', "")
    return {part.strip() for part in cleaned.split(",") if part.strip()}


def _on_block_line(line: str) -> Optional[str]:
    """The event this line of an ``on:`` block contributes, or None for the rest.

    Three shapes matter: a blank or comment line (nothing), the next top-level key
    (``None`` after the block already ended, signalled by the caller), and an event
    written as ``name:`` or ``- name`` two spaces in. A deeper line configures an
    event already seen and contributes nothing new.
    """
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return None
    entry = stripped[2:] if stripped.startswith("- ") else stripped
    return entry.split(":", 1)[0]


def _declared_event_names(lines: list[str], start: int) -> Iterable[str]:
    """Every event name in an ``on:`` block, from the line after the key.

    A block ends at the next top-level key. Two spaces in is an event; deeper is
    that event's own configuration and names nothing; a blank line or a comment
    names nothing either.
    """
    for line in lines[start:]:
        if _TOP_KEY_RE.match(line):
            return
        if len(line) - len(line.lstrip()) not in (0, 2):
            continue
        name = _on_block_line(line)
        if name:
            yield from _event_names(name)


def workflow_events(path: Path) -> set[str]:
    """The events a workflow declares, read from its top-level ``on:`` key.

    Only the names are needed — whether a runner gates a pull request — so this
    reads that one key rather than pretending to parse YAML. An unreadable or
    absent key yields no events, which reports the runner as post-merge: the gate
    then demands coverage instead of assuming it.
    """
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise GateError(f"cannot read the workflow at {path}: {exc}") from exc

    lines = text.splitlines()
    for index, line in enumerate(lines):
        match = _TOP_KEY_RE.match(line)
        if not match or match.group("key").strip("'\"") != "on":
            continue
        events = _event_names(match.group(2) or "")
        events.update(_declared_event_names(lines, index + 1))
        return events
    return set()


def runner_coverage(runner_map: Path = RUNNER_MAP, root: Path = REPO_ROOT) -> dict[str, dict]:
    """Map every suite the runner map declares to its runner and that runner's reach.

    ``pre_merge`` is the load-bearing half: it says whether the runner that owns a
    suite runs on a pull request or only afterwards. It is read from the runner's
    own workflow, so moving a runner onto pull requests removes its suites from
    the gate's shortfall without editing this script, and no second declaration of
    "which runner runs when" is introduced here.
    """
    coverage: dict[str, dict] = {}
    for runner in _read_toml(runner_map, "the runner map").get("runner", []):
        pre_merge = PRE_MERGE_EVENT in workflow_events(root / runner["workflow"])
        for suite in runner["paths"]:
            coverage[suite] = {
                "runner": runner["name"],
                "label": runner["label"],
                "pre_merge": pre_merge,
            }
    return coverage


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


def requirements(reached: Iterable[dict], coverage: dict[str, dict], runner: str) -> list[dict]:
    """Suites covering the surfaces this change reaches, with where each one runs.

    Three cases, and only the first can be satisfied by adding a name to this
    job's selection:

    ``selectable``  this job owns the suite, so the pull request can run it;
    ``elsewhere``   another runner owns it and runs on pull requests too, so the
                    page is checked before merge by that runner's own selection;
    ``post_merge``  nothing runs it before the merge, so the page is unchecked
                    on this pull request however complete this job's selection is.

    The last case is why the gate cannot simply skip suites it does not own. It
    is not "coverage after merge"; on this pull request it is no coverage, which
    is the incident this gate exists to refuse.
    """
    out: list[dict] = []
    for entry in reached:
        surface = entry["surface"]
        for suite in surface["suites"]:
            owner = coverage.get(suite) or {
                "runner": "<undeclared>",
                "label": "<undeclared>",
                "pre_merge": False,
            }
            owned = owner["runner"] == runner
            out.append(
                {
                    "surface": surface["name"],
                    "label": surface["label"],
                    "suite": suite,
                    "owner": owner["runner"],
                    "owner_label": owner["label"],
                    "state": (
                        "selectable"
                        if owned
                        else ("elsewhere" if owner["pre_merge"] else "post_merge")
                    ),
                    "via": (
                        entry["shared"] if entry["shared_only"] else entry["own"] + entry["shared"]
                    ),
                    "shared": bool(entry["shared"]),
                    "shared_only": entry["shared_only"],
                }
            )
    return out


def uncovered(reqs: Iterable[dict], selection: Iterable[str]) -> list[dict]:
    """Requirements this pull request does not run, deduplicated by surface and suite.

    Membership is the whole question for a suite this job owns: the harness runs
    exactly the files named in E2E_PATHS, so a suite it omits does not run. A
    suite another pull-request runner owns counts as run — that runner selects it
    on the same pull request — while a suite that only runs after merge never
    counts, because nothing has checked the page when the merge happens.
    """
    selected = set(selection)
    seen: set[tuple[str, str]] = set()
    short: list[dict] = []
    for requirement in reqs:
        key = (requirement["surface"], requirement["suite"])
        if key in seen:
            continue
        seen.add(key)
        if requirement["state"] == "elsewhere":
            continue
        if requirement["state"] == "selectable" and requirement["suite"] in selected:
            continue
        short.append(requirement)
    return short


def selection_from_workflow(path: Path = CI_WORKFLOW) -> set[str]:
    """The suites the browser job actually hands to the harness."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise GateError(f"cannot read the workflow at {path}: {exc}") from exc
    return harness_selections_from_text(text)


def describe(unmet: Iterable[dict], limit: int = 4) -> list[str]:
    """Render one actionable line per uncovered suite.

    Each line names the suite, the page that requires it, the file in the change
    that reached that page, and where the suite can be routed, so an author does
    not have to work out why the gate fired or which of two fixes applies.
    """
    lines: list[str] = []
    for requirement in unmet:
        touched = requirement["via"]
        via = ", ".join(touched[:limit]) + (
            f" and {len(touched) - limit} more" if len(touched) > limit else ""
        )
        if requirement["shared_only"]:
            because = f"{via} is loaded by every layout page, and {requirement['suite']} covers {requirement['label']}"
        else:
            because = f"{via} renders {requirement['label']}, which {requirement['suite']} covers"
        if requirement["state"] == "selectable":
            action = f"add {requirement['suite']} to E2E_PATHS"
        else:
            action = (
                f"nothing on this pull request runs {requirement['suite']}; "
                f"{requirement['owner_label']!r} ({requirement['owner']}) runs it only after "
                "merge, so route this change to that runner or add a panel-only suite "
                f"covering {requirement['label']}"
            )
        lines.append(f"  - {because}.\n    {action}.")
    return lines


def evaluate(
    repo_root: Path,
    base_ref: str,
    head_ref: str,
    surface_map: dict,
    coverage: dict[str, dict],
    selection: Iterable[str],
    runner: str = DEFAULT_RUNNER,
) -> dict:
    """Decide the gate for one revision pair without printing anything."""
    merge_base = resolve_base(repo_root, base_ref, head_ref)
    changed = changed_paths(repo_root, merge_base, head_ref)
    reached = touched_surfaces(surface_map, changed)
    reqs = requirements(reached, coverage, runner)
    return {
        "base_ref": base_ref,
        "head_ref": head_ref,
        "merge_base": merge_base,
        "runner": runner,
        "changed": changed,
        "reached": reached,
        "requirements": reqs,
        "unmet": uncovered(reqs, selection),
        # Suites that do run on this pull request but are not this job's, kept
        # for the report so the verdict says where a page is checked as well as
        # where it is not.
        "elsewhere": sorted({r["suite"] for r in reqs if r["state"] == "elsewhere"}),
        # Pages whose own files this change touches that no browser suite covers
        # on any runner. Reported by name: a page with no suite is a gap, not
        # coverage. A page reached only through the shared shell is not listed,
        # because the change did not touch that page's own files.
        "uncovered_pages": [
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
    where = {
        "selectable": "this job",
        "elsewhere": "this pull request on " + requirement["owner"],
        "post_merge": "only after merge on " + requirement["owner"],
    }[requirement["state"]]
    return f"  {requirement['suite']} ({where}) for {requirement['label']}"


def _report_elsewhere(result: dict) -> None:
    """Coverage for these pages a different pull-request runner provides."""
    if not result["elsewhere"]:
        return
    print("also checked on this pull request by another runner: " + ", ".join(result["elsewhere"]))


def _report_requirements(result: dict, explain: bool) -> None:
    """What this job must select, and what runs elsewhere or not at all."""
    reqs = result["requirements"]
    owned = {requirement["suite"] for requirement in reqs if requirement["state"] == "selectable"}
    print(f"suites {result['runner']} must select: {len(owned)}")
    if explain:
        for requirement in reqs:
            print(_requirement_line(requirement))
    _report_elsewhere(result)


def _report_gaps(result: dict) -> None:
    """Pages this change touches that no browser suite covers at all."""
    if result["uncovered_pages"]:
        print(
            "no browser suite covers: "
            + ", ".join(result["uncovered_pages"])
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


def _report_shortfall(result: dict) -> None:
    """The actionable failure: what does not run, and where the author can route it."""
    print("")
    print(
        f"::error::{len(result['unmet'])} suite(s) covering a page this change touches do not "
        "run on this pull request. Coverage that only arrives after merge is not coverage "
        f"of this change; add the suites to E2E_PATHS in {_relative(CI_WORKFLOW)}, or route "
        "the change to the runner that runs them."
    )
    for line in describe(result["unmet"]):
        print(line)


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
        coverage = runner_coverage(repo_root / "tests" / "e2e" / "runner_map.toml", repo_root)
        if args.selection is None:
            selection: set[str] = selection_from_workflow()
        else:
            selection = set(args.selection.split())
        result = evaluate(
            repo_root, base_ref, args.head_ref, surface_map, coverage, selection, args.runner
        )
    except GateError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 2

    _report(result, args.explain)
    if not result["reached"]:
        return 0  # _report already said no declared page or surface is touched
    if result["unmet"]:
        _report_shortfall(result)
        return 1
    print(f"the {result['runner']} selection covers every touched surface")
    return 0


if __name__ == "__main__":
    sys.exit(main())
