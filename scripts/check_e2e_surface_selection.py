#!/usr/bin/env python3
"""Check that the hosted selection includes pre-merge suites for changed surfaces.

The surface map associates files with pages and suites. The runner map and
workflow triggers determine which suites run on pull requests. A missing suite
owned by the guarded PR runner blocks; post-merge coverage is reported only.
Deletions use the source associations recorded in the merge-base map.

Exit status: 0 = no mandatory suite omitted, 1 = selection shortfall,
2 = the gate could not decide.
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

SURFACE_MAP_PATH = "tests/e2e/surface_map.toml"
SURFACE_MAP = REPO_ROOT / SURFACE_MAP_PATH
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
    """Read and parse one TOML file, failing closed on unreadable or malformed text."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise GateError(f"cannot read {what} at {path}: {exc}") from exc
    return _parse_toml(text, f"{what} at {path}")


def _parse_toml(text: str, what: str) -> dict:
    """Parse TOML, reporting the file it came from rather than a bare exception."""
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise GateError(f"{what} is not valid TOML: {exc}") from exc


def _validate_surface_map(data: dict, what: str) -> dict:
    """Refuse a surface map that cannot be judged.

    A surface with no ``sources`` or no ``suites`` key is not an empty requirement:
    it is a declaration this gate cannot read, and reading it as "nothing required"
    is the fail-open this gate exists to close.
    """
    surfaces = data.get("surface") or []
    if not surfaces:
        raise GateError(f"{what} declares no surfaces")
    for surface in surfaces:
        for key in ("name", "label", "sources", "suites"):
            if key not in surface:
                raise GateError(f"surface {surface.get('name', '<unnamed>')!r} has no {key!r}")
    return data


def load_surface_map(path: Path = SURFACE_MAP) -> dict:
    """Read the surface map, failing closed on a malformed or empty declaration."""
    path = Path(path)
    return _validate_surface_map(_read_toml(path, "the surface map"), f"the surface map at {path}")


def map_at_revision(repository: Path, revision: str, path: str = SURFACE_MAP_PATH) -> dict:
    """The surface map as it stood in one revision.

    Used only for what the head map cannot answer: a file this change deletes is
    declared by nobody at head, so the revision that still carried it is the only
    place its page association survives. The path is read from that revision rather
    than from the worktree, so the answer describes the tree being judged.
    """
    try:
        result = subprocess.run(
            ["git", "show", f"{revision}:{path}"],
            cwd=repository,
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise GateError(f"could not run git: {exc}") from exc
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise GateError(f"cannot read {path} at {revision}: {detail}")
    what = f"{path} at {revision}"
    return _validate_surface_map(_parse_toml(result.stdout.decode("utf-8", "replace"), what), what)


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

    Read only the event names, not the workflow’s job conditions or event filters.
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
    own workflow, so no second declaration of "which runner runs when" is needed.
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


def _git_diff_paths(repo_root: Path, base_ref: str, head_ref: str, diff_filter: str) -> list[str]:
    """Paths between two revisions, restricted to the status letters given."""
    args = [
        "git",
        "diff",
        "--no-color",
        "--no-ext-diff",
        "-M",
        "--name-only",
        "-z",
        f"--diff-filter={diff_filter}",
        base_ref,
        head_ref,
        "--",
    ]
    try:
        result = subprocess.run(args, cwd=repo_root, capture_output=True, check=False)
    except OSError as exc:
        raise GateError(f"could not run git: {exc}") from exc
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise GateError(f"git diff {base_ref} {head_ref} failed: {detail}")
    return [os.fsdecode(path) for path in result.stdout.split(b"\0") if path]


def changed_paths(repo_root: Path, base_ref: str, head_ref: str) -> list[str]:
    """Added, modified, type-changed, copied and renamed paths between two revisions.

    Rename detection means a moved file is reported at its new path, which is the
    path the map is written against. Deletions are answered by
    ``deleted_paths`` instead, because a deleted file's page association only
    survives in the map as of the revision that still declared it.
    """
    return _git_diff_paths(repo_root, base_ref, head_ref, "ACMRT")


def deleted_paths(repo_root: Path, base_ref: str, head_ref: str) -> list[str]:
    """Paths this change removed.

    A removal is a change to the page as surely as an edit is: the module stopped
    being served, so whatever it drove changed. It cannot be matched against the
    head map, which no longer declares a file that is gone.
    """
    return _git_diff_paths(repo_root, base_ref, head_ref, "D")


def _matching(sources: Iterable[str], changed: set[str]) -> list[str]:
    """The declared paths this change actually touched, in declaration order."""
    return sorted(path for path in sources if path in changed)


def touched_surfaces(
    surface_map: dict,
    changed: Iterable[str],
    deleted: Iterable[str] = (),
    base_map: Optional[dict] = None,
) -> list[dict]:
    """Use the current map for edits and the merge-base map for deletions.

    Keep the historical surface even if its whole declaration was removed.
    Shared files reach every surface declared by their respective map.
    """
    edits = _surface_hits(surface_map, set(changed))
    removals = _surface_hits(base_map or surface_map, set(deleted))
    current = {surface["name"]: surface for surface in surface_map["surface"]}
    reached = []
    for name, entry in (removals | edits).items():
        removed = removals.get(name, {})
        edited = edits.get(name, {})
        reached.append(
            {
                "surface": current.get(name, entry["surface"]),
                "own": edited.get("own", []) + removed.get("own", []),
                "shared": edited.get("shared", []) + removed.get("shared", []),
                "deleted": removed.get("own", []) + removed.get("shared", []),
                "historical": name not in current,
            }
        )
    return reached


def _surface_hits(surface_map: dict, paths: set[str]) -> dict[str, dict]:
    shared = _matching(surface_map.get("shared", {}).get("sources", []), paths)
    reached = {}
    for surface in surface_map["surface"]:
        own = _matching(surface["sources"], paths)
        if own or shared:
            reached[surface["name"]] = {"surface": surface, "own": own, "shared": shared}
    return reached


def _suite_state(owner: Optional[dict], runner: str) -> str:
    if owner is None:
        return "retired"
    if not owner["pre_merge"]:
        return "post_merge"
    return "selectable" if owner["runner"] == runner else "elsewhere"


def requirements(reached: Iterable[dict], coverage: dict[str, dict], runner: str) -> list[dict]:
    """Classify mapped coverage by runner; only this PR job's suites are selectable."""
    out: list[dict] = []
    for entry in reached:
        surface = entry["surface"]
        for suite in surface["suites"]:
            owner = coverage.get(suite)
            if owner is None and not entry["historical"]:
                raise GateError(f"surface {surface['name']} names a suite with no runner: {suite}")
            out.append(
                {
                    "surface": surface["name"],
                    "label": surface["label"],
                    "suite": suite,
                    "owner": (owner or {}).get("runner"),
                    "state": _suite_state(owner, runner),
                    "via": sorted(set(entry["own"] + entry["shared"])),
                    "deleted": entry["deleted"],
                }
            )
    return out


def uncovered(reqs: Iterable[dict], selection: Iterable[str]) -> list[dict]:
    """Mandatory suites this job owns but does not select."""
    selected = set(selection)
    return [r for r in reqs if r["state"] == "selectable" and r["suite"] not in selected]


def selection_from_workflow(path: Path = CI_WORKFLOW) -> set[str]:
    """The suites the browser job actually hands to the harness."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise GateError(f"cannot read the workflow at {path}: {exc}") from exc
    return harness_selections_from_text(text)


def describe(unmet: Iterable[dict], limit: int = 4) -> list[str]:
    """Name the missing suite and the source change that requires it."""
    lines = []
    for req in unmet:
        paths = req["via"]
        via = ", ".join(f"{p} (deleted)" if p in req["deleted"] else p for p in paths[:limit])
        if len(paths) > limit:
            via += f" and {len(paths) - limit} more"
        lines.append(f"  - {req['label']}: {via}; add {req['suite']} to E2E_PATHS.")
    return lines


def base_surface_map(
    repo_root: Path, merge_base: str, path: str = SURFACE_MAP_PATH
) -> Optional[dict]:
    """The surface map at the merge base, or None when that revision has none.

    A deletion is the one case the head map cannot answer: the file is gone, so
    nobody declares it any more, and only the revision that still carried it says
    which page it belonged to. A base that predates the map simply has no
    association to offer — this gate is introduced by its own pull request, so its
    own base is exactly that revision — and the caller then judges a deletion
    against nothing rather than failing every change.
    """
    try:
        present = subprocess.run(
            ["git", "ls-tree", "--name-only", merge_base, "--", path],
            cwd=repo_root,
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise GateError(f"could not run git: {exc}") from exc
    if present.returncode != 0:
        raise GateError(f"cannot inspect {path} at {merge_base}")
    if not present.stdout:
        return None
    return map_at_revision(repo_root, merge_base, path)


def evaluate(
    repo_root: Path,
    base_ref: str,
    head_ref: str,
    surface_map: dict,
    coverage: dict[str, dict],
    selection: Iterable[str],
    runner: str = DEFAULT_RUNNER,
    map_path: str = SURFACE_MAP_PATH,
) -> dict:
    """Decide the gate for one revision pair without printing anything."""
    merge_base = resolve_base(repo_root, base_ref, head_ref)
    changed = changed_paths(repo_root, merge_base, head_ref)
    deleted = deleted_paths(repo_root, merge_base, head_ref)
    prior_map = base_surface_map(repo_root, merge_base, map_path) if deleted else None
    reached = touched_surfaces(surface_map, changed, deleted, prior_map)
    reqs = requirements(reached, coverage, runner)
    return {
        "base_ref": base_ref,
        "head_ref": head_ref,
        "merge_base": merge_base,
        "runner": runner,
        "changed": changed,
        "deleted": deleted,
        "reached": reached,
        "requirements": reqs,
        "unmet": uncovered(reqs, selection),
        # Suites that do run on this pull request but are not this job's, kept
        # for the report so the verdict says where a page is checked as well as
        # where it is not.
        "elsewhere": sorted({r["suite"] for r in reqs if r["state"] == "elsewhere"}),
        # Additional lifecycle coverage: suites that do cover a touched page but
        # only on a runner that runs after merge. Reported by name so an author
        # knows the page is exercised somewhere, and never gating, because no
        # selection this job could make would run them before the merge.
        "lifecycle": sorted({r["suite"] for r in reqs if r["state"] == "post_merge"}),
        # Pages whose own files this change touches that no browser suite covers
        # on any runner. Reported by name: a page with no suite is a gap, not
        # coverage. A page reached only through the shared shell is not listed,
        # because the change did not touch that page's own files.
        "uncovered_pages": [
            entry["surface"]["label"]
            for entry in reached
            if entry["own"] and not entry["surface"]["suites"]
        ],
        "unattributed_deletions": _unattributed_deletions(deleted, reached),
    }


def _unattributed_deletions(deleted: Iterable[str], reached: Iterable[dict]) -> list[str]:
    """Name removed web files whose previous association could not be recovered."""
    unattributed = {path for path in deleted if path.startswith("web/")}
    for entry in reached:
        unattributed.difference_update(entry["deleted"])
    return sorted(unattributed)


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
        default=SURFACE_MAP_PATH,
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
    where = {
        "selectable": "mandatory in this job",
        "elsewhere": f"pre-merge on {requirement['owner']}",
        "post_merge": f"after merge on {requirement['owner']}",
        "retired": "no current runner",
    }[requirement["state"]]
    return f"  {requirement['suite']} ({where}) for {requirement['label']}"


def _report_elsewhere(result: dict) -> None:
    """Coverage for these pages a different pull-request runner provides."""
    if not result["elsewhere"]:
        return
    print("also checked on this pull request by another runner: " + ", ".join(result["elsewhere"]))


def _report_lifecycle(result: dict) -> None:
    by_runner: dict[str, set[str]] = {}
    for req in result["requirements"]:
        if req["state"] == "post_merge":
            by_runner.setdefault(req["owner"], set()).add(req["suite"])
        elif req["state"] == "retired":
            print(_requirement_line(req))
    for runner, suites in sorted(by_runner.items()):
        print(
            f"additional lifecycle coverage after merge on {runner} (non-blocking): "
            + ", ".join(sorted(suites))
        )


def _report_requirements(result: dict, explain: bool) -> None:
    """What this job must select, and what runs elsewhere or after the merge."""
    reqs = result["requirements"]
    owned = {requirement["suite"] for requirement in reqs if requirement["state"] == "selectable"}
    print(f"suites {result['runner']} must select: {len(owned)}")
    if explain:
        for requirement in reqs:
            print(_requirement_line(requirement))
    _report_elsewhere(result)
    _report_lifecycle(result)


def _report_gaps(result: dict) -> None:
    """Pages this change touches that no browser suite covers at all."""
    if result["uncovered_pages"]:
        print(
            "no browser suite covers: "
            + ", ".join(result["uncovered_pages"])
            + " (recorded in the surface map as a gap)"
        )
    if result["unattributed_deletions"]:
        print(
            "deleted files with no surface association to recover: "
            + ", ".join(result["unattributed_deletions"])
        )


def _report(result: dict, explain: bool) -> None:
    """Print what the change reached, what covers it, and where the gaps are."""
    reached = result["reached"]

    deleted = result["deleted"]
    print(f"changed files: {len(result['changed']) + len(deleted)} ({len(deleted)} deleted)")
    if explain:
        for path in result["changed"]:
            print(f"  {path}")
        for path in result["deleted"]:
            print(f"  {path} (deleted)")
    if not reached:
        _report_gaps(result)
        print("no declared page or surface is touched; this gate requires no browser suite")
        return

    print(f"touched surfaces: {', '.join(entry['surface']['name'] for entry in reached)}")
    _report_requirements(result, explain)
    _report_gaps(result)


def _report_shortfall(result: dict) -> None:
    """The actionable failure: what this job omits, and where the author can route it."""
    print("")
    print(
        f"::error::Missing mandatory pre-merge coverage; update E2E_PATHS in {_relative(CI_WORKFLOW)}."
    )
    for line in describe(result["unmet"]):
        print(line)


def _map_path_for_git(surface_map_path: Path, repo_root: Path) -> str:
    """The surface map's path inside its repository, for reading it at a revision.

    The base revision is read through git, which names files repository-relative, so
    a caller's absolute path has to be expressed against the same root. A path
    outside the repository falls back to the default name: it can only describe the
    worktree the gate itself reads, not a revision of it.
    """
    try:
        return surface_map_path.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        return SURFACE_MAP_PATH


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
            selection: set[str] = selection_from_workflow(repo_root / _relative(CI_WORKFLOW))
        else:
            selection = set(args.selection.split())
        result = evaluate(
            repo_root,
            base_ref,
            args.head_ref,
            surface_map,
            coverage,
            selection,
            args.runner,
            map_path=_map_path_for_git(surface_map_path, repo_root),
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
    print(f"the {result['runner']} selection includes all required pre-merge suites")
    return 0


if __name__ == "__main__":
    sys.exit(main())
