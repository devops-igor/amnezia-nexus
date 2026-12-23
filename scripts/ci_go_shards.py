#!/usr/bin/env python3
"""Assign Go packages and split test groups to a CI shard using measured weights.

Usage:
    python3 scripts/ci_go_shards.py --shard 1 --shards 3
    python3 scripts/ci_go_shards.py --shard 1 --shards 3 --handler-groups
    python3 scripts/ci_go_shards.py --handler-group-regex 1
    python3 scripts/ci_go_shards.py --handler-group-size 1

The first form prints a space-separated list of Go packages for the shard, the
second the ``internal/handlers`` test-group numbers that shard owns, and the
third the anchored ``-run`` pattern one handler group executes.

``internal/handlers`` is not printed among the packages. A single
``go test -race`` invocation of that package ran 1147.301s in CI (and 1200.195s
on a failing runner) against the shard step's 20m per-package timeout, so its
top-level tests are split into deterministic groups. Each group is its own
``go test -race -run <group regex> ./internal/handlers`` invocation with its
own 20m timeout budget, which puts every invocation well inside the cap. Tests
are ordered by name and assigned round-robin to the groups: the partition is a
function of the test names alone, so every test belongs to exactly one group
and no caller has to hand-maintain a test list.

Assignment is deterministic: handler groups are spread one per shard
(round-robin), and the remaining whole packages are ordered by measured weight
(largest first, then name) and placed on the currently least-loaded shard. A
package with no measurement gets a small default weight, so a newly added
package is always assigned and can never be silently dropped.

The weights come from a real CI run, not from directory names: see
ci_go_shard_weights.json for the run and step they were measured in.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parents[1]
WEIGHTS_FILE = REPO_ROOT / "scripts" / "ci_go_shard_weights.json"
MODULE_PREFIX = "github.com/devops-igor/amnezia-nexus/"
DEFAULT_WEIGHT = 1.0
HANDLER_PACKAGE = "internal/handlers"
# The workflow sets GOFLAGS=-tags=with_utls for every job; enumeration asks for
# the same tag explicitly so the test set does not depend on the ambient env.
GO_BUILD_TAGS = "with_utls"

# Top-level tests are `func TestX(val *testing.T)`. Fuzz and Example functions
# run under different selectors (`-fuzz`, examples match -run); the split
# rejects them instead of silently leaving them out of every group.
_TEST_FUNC_RE = re.compile(
    r"^func (Test[A-Za-z0-9_]+)\s*\(\s*(?:\w+\s+)?\*testing\.T\s*\)", re.M
)
_OTHER_TEST_RE = re.compile(r"^func ((?:Fuzz|Example)[A-Za-z0-9_]*)\s*\(", re.M)


def go_packages() -> List[str]:
    """Return every package in the module, without the module prefix."""
    result = subprocess.run(
        ["go", "list", "./..."], cwd=REPO_ROOT, capture_output=True, text=True, check=True
    )
    return sorted(
        line.strip().removeprefix(MODULE_PREFIX)
        for line in result.stdout.splitlines()
        if line.strip()
    )


def load_weights() -> Dict[str, float]:
    data = json.loads(WEIGHTS_FILE.read_text(encoding="utf-8"))
    return {name: float(value) for name, value in data["weights"].items()}


def handler_group_weights() -> List[float]:
    """Per-group measured weights of internal/handlers; its length is the group count."""
    data = json.loads(WEIGHTS_FILE.read_text(encoding="utf-8"))
    weights = data.get("handler_group_weights")
    if not weights:
        raise ValueError("weights file must define a non-empty handler_group_weights list")
    return [float(weight) for weight in weights]


def handler_test_names() -> List[str]:
    """Return every top-level Test function the CI build compiles for internal/handlers."""
    template = "{{range .TestGoFiles}}{{.}}\n{{end}}{{range .XTestGoFiles}}{{.}}\n{{end}}"
    result = subprocess.run(
        [
            "go",
            "list",
            f"-tags={GO_BUILD_TAGS}",
            "-f",
            template,
            f"./{HANDLER_PACKAGE}",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    package_dir = REPO_ROOT / HANDLER_PACKAGE
    names: List[str] = []
    for filename in result.stdout.split():
        text = (package_dir / filename).read_text(encoding="utf-8")
        other = _OTHER_TEST_RE.findall(text)
        if other:
            raise ValueError(
                f"{HANDLER_PACKAGE}/{filename}: unsupported test kind(s) for the split groups: "
                f"{', '.join(other)}"
            )
        names.extend(_TEST_FUNC_RE.findall(text))
    if len(names) != len(set(names)):
        duplicates = sorted({name for name in names if names.count(name) > 1})
        raise ValueError(
            f"duplicate test function(s) in {HANDLER_PACKAGE}: {', '.join(duplicates)}"
        )
    if not names:
        raise ValueError(f"no test functions found in {HANDLER_PACKAGE}")
    return sorted(names)


def handler_groups() -> List[List[str]]:
    """Split internal/handlers tests into deterministic groups (ordered by name, round-robin)."""
    names = handler_test_names()
    count = len(handler_group_weights())
    buckets: List[List[str]] = [[] for _ in range(count)]
    for index, name in enumerate(names):
        buckets[index % count].append(name)
    return buckets


def handler_group_regex(group: int) -> str:
    """Anchored -run pattern selecting exactly one handler group (1-based group number)."""
    groups = handler_groups()
    if not 1 <= group <= len(groups):
        raise ValueError(f"group must be between 1 and {len(groups)}")
    return "^(" + "|".join(groups[group - 1]) + ")$"


@dataclass(frozen=True)
class Unit:
    """One CI test unit: a whole package, or one handler test group of that package."""

    package: str
    group: Optional[int] = None  # 1-based handler group; None means the whole package

    @property
    def key(self) -> str:
        return self.package if self.group is None else f"{self.package}#{self.group}"


def assign(
    packages: List[str],
    weights: Dict[str, float],
    shards: int,
    group_weights: Optional[List[float]] = None,
) -> List[List[Unit]]:
    """Return one sorted list of units per shard (1-based shard index = list index + 1)."""
    if shards < 1:
        raise ValueError("shards must be >= 1")
    if group_weights is None:
        group_weights = handler_group_weights()
    if HANDLER_PACKAGE in packages and not group_weights:
        raise ValueError(f"{HANDLER_PACKAGE} can only be assigned through its test groups")
    buckets: List[List[Unit]] = [[] for _ in range(shards)]
    loads = [0.0] * shards

    # Spread the handler groups across the shards first, one per shard when the
    # counts match, so no shard carries two serial handler invocations while
    # another carries none.
    for group, weight in enumerate(group_weights, start=1):
        index = (group - 1) % shards
        buckets[index].append(Unit(HANDLER_PACKAGE, group))
        loads[index] += weight

    whole = [package for package in packages if package != HANDLER_PACKAGE]
    ordered = sorted(whole, key=lambda name: (-weights.get(name, DEFAULT_WEIGHT), name))
    for package in ordered:
        index = min(range(shards), key=lambda i: (loads[i], i))
        buckets[index].append(Unit(package))
        loads[index] += weights.get(package, DEFAULT_WEIGHT)
    return [sorted(bucket, key=lambda unit: unit.key) for bucket in buckets]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Print Go packages or internal/handlers test groups for one CI shard"
    )
    parser.add_argument("--shard", type=int, help="1-based shard number")
    parser.add_argument("--shards", type=int, default=3, help="total number of shards")
    parser.add_argument("--list", action="store_true", help="print one package per line")
    parser.add_argument(
        "--handler-groups",
        action="store_true",
        help="print the internal/handlers test-group numbers assigned to the shard",
    )
    parser.add_argument(
        "--handler-group-regex",
        type=int,
        metavar="GROUP",
        help="print the anchored -run regex selecting one internal/handlers group",
    )
    parser.add_argument(
        "--handler-group-size",
        type=int,
        metavar="GROUP",
        help="print the number of tests in one internal/handlers group",
    )
    args = parser.parse_args(argv)

    group_request = args.handler_group_regex
    if group_request is None:
        group_request = args.handler_group_size
    if group_request is not None:
        groups = handler_groups()
        if not 1 <= group_request <= len(groups):
            print(f"group must be between 1 and {len(groups)}", file=sys.stderr)
            return 2
        if args.handler_group_regex is not None:
            print(handler_group_regex(group_request))
        else:
            print(len(groups[group_request - 1]))
        return 0

    if args.shard is None:
        print("--shard is required", file=sys.stderr)
        return 2
    if not 1 <= args.shard <= args.shards:
        print(f"shard must be between 1 and {args.shards}", file=sys.stderr)
        return 2

    buckets = assign(go_packages(), load_weights(), args.shards)
    units = buckets[args.shard - 1]
    if args.handler_groups:
        print(" ".join(str(unit.group) for unit in units if unit.group is not None))
        return 0
    selected = [f"./{unit.package}" for unit in units if unit.group is None]
    print("\n".join(selected) if args.list else " ".join(selected))
    return 0


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    sys.exit(main())
