"""Guards for the Go test shard assignment (issues #761 and #1168).

Sharding is only safe if it cannot lose a package or a test. These tests assert
that the assignment covers every package exactly once, that the slowest package
internal/handlers is split into deterministic groups covering every top-level
test exactly once, that the measured split is balanced, and that the workflow
runs the assignment rather than a hand-written list.
"""

from __future__ import annotations

import importlib.util
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SHARD_SCRIPT = REPO_ROOT / "scripts" / "ci_go_shards.py"
WEIGHTS_FILE = REPO_ROOT / "scripts" / "ci_go_shard_weights.json"
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"
SHARD_COUNT = 3
HANDLER_PACKAGE = "internal/handlers"
# Linux caps a single execve argument at 128 KiB; the group -run regex is one
# argument and must stay well below that.
MAX_GROUP_REGEX_CHARS = 100_000


def _load_module():
    spec = importlib.util.spec_from_file_location("ci_go_shards", SHARD_SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    # dataclasses resolves annotations through sys.modules[cls.__module__].
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _shards():
    module = _load_module()
    return module, module.assign(module.go_packages(), module.load_weights(), SHARD_COUNT)


def test_every_package_is_assigned_exactly_once() -> None:
    module, buckets = _shards()
    units = [unit for bucket in buckets for unit in bucket]
    whole = [unit.package for unit in units if unit.group is None]
    expected = set(module.go_packages())

    assert len(whole) == len(set(whole)), "a package is assigned to more than one shard"
    assert HANDLER_PACKAGE not in whole, (
        "internal/handlers must run as its own test groups, not as one whole-package invocation"
    )
    groups = module.handler_groups()
    handler_groups = sorted(unit.group for unit in units if unit.package == HANDLER_PACKAGE)
    assert handler_groups == list(range(1, len(groups) + 1)), (
        "every internal/handlers test group must be assigned to exactly one shard"
    )
    missing = sorted(expected - set(whole) - {HANDLER_PACKAGE})
    assert not missing, f"packages assigned to no shard: {missing}"
    unexpected = sorted(set(whole) - expected)
    assert not unexpected, f"shards reference unknown packages: {unexpected}"
    again = module.assign(module.go_packages(), module.load_weights(), SHARD_COUNT)
    assert again == buckets, "shard assignment must be deterministic"


def test_handler_groups_cover_every_test_exactly_once() -> None:
    module = _load_module()
    names = module.handler_test_names()
    groups = module.handler_groups()
    assigned = [name for group in groups for name in group]

    assert names, "no internal/handlers tests were discovered"
    assert len(assigned) == len(set(assigned)), "a handler test is assigned to more than one group"
    assert sorted(assigned) == names, (
        f"handler tests assigned to no group: {sorted(set(names) - set(assigned))}; "
        f"groups name unknown tests: {sorted(set(assigned) - set(names))}"
    )
    assert all(groups), "a handler group is empty"
    sizes = [len(group) for group in groups]
    assert max(sizes) - min(sizes) <= 1, f"handler groups are unbalanced by test count: {sizes}"
    assert module.handler_groups() == groups, "handler group assignment must be deterministic"


def test_handler_group_regex_selects_exactly_its_own_tests() -> None:
    module = _load_module()
    names = module.handler_test_names()
    groups = module.handler_groups()
    patterns = [re.compile(module.handler_group_regex(i)) for i in range(1, len(groups) + 1)]

    for name in names:
        # The names are literal alternatives in the regex; a name carrying a
        # regex metacharacter would silently change what -run selects.
        assert re.fullmatch(r"Test[A-Za-z0-9_]+", name), f"handler test name needs escaping: {name}"
    for pattern in patterns:
        assert len(pattern.pattern) < MAX_GROUP_REGEX_CHARS, (
            "the group -run regex would exceed a practical execve argument size"
        )
    for name in names:
        matched = [index + 1 for index, pattern in enumerate(patterns) if pattern.fullmatch(name)]
        assert len(matched) == 1, f"{name} matches handler groups {matched}, not exactly one"
    absent = "TestNotAnActualHandlerTestForShardGuard"
    assert absent not in names
    assert not any(pattern.fullmatch(absent) for pattern in patterns), (
        "a test that does not exist must not match a group -run regex"
    )


def test_every_shard_runs_one_handler_group_and_some_packages() -> None:
    """Each shard owns one handler group, so its two phases are bounded alike."""
    module, buckets = _shards()
    group_weights = module.handler_group_weights()
    assert len(group_weights) == SHARD_COUNT, (
        "the handler split is sized to the shard count so every shard carries one group"
    )
    for shard, bucket in enumerate(buckets, start=1):
        groups = [unit.group for unit in bucket if unit.group is not None]
        assert groups == [shard], f"shard {shard} would run handler groups {groups}"
        packages = [unit.package for unit in bucket if unit.group is None]
        assert packages, (
            f"shard {shard} has no whole packages; the package phase would run "
            "go test without package arguments"
        )


def test_shards_are_balanced_by_measured_weight() -> None:
    """An unbalanced split would leave one shard as the critical path."""
    module, buckets = _shards()
    weights = module.load_weights()
    group_weights = module.handler_group_weights()
    loads = [
        sum(
            weights.get(unit.package, module.DEFAULT_WEIGHT)
            if unit.group is None
            else group_weights[unit.group - 1]
            for unit in bucket
        )
        for bucket in buckets
    ]

    assert min(loads) > 0
    ratio = max(loads) / min(loads)
    assert ratio <= 1.25, f"shard loads are unbalanced ({[round(x, 1) for x in loads]})"


def test_weights_only_reference_known_packages() -> None:
    """A stale weight is a package that was renamed or removed; fail loudly."""
    module = _load_module()
    weights = module.load_weights()
    packages = set(module.go_packages())
    stale = sorted(set(weights) - packages)
    assert not stale, f"weights reference packages that no longer exist: {stale}"


def test_weights_are_measured_not_guessed() -> None:
    data = json.loads(WEIGHTS_FILE.read_text(encoding="utf-8"))
    assert "note" in data and "Measured" in data["note"], (
        "the weights file must record which run and step it was measured from"
    )
    assert data["weights"], "the weights file must not be empty"


def test_handler_group_weights_record_the_measured_package_total() -> None:
    module = _load_module()
    weights = module.load_weights()
    group_weights = module.handler_group_weights()

    assert HANDLER_PACKAGE in weights, "weights must record the measured internal/handlers total"
    assert len(group_weights) == SHARD_COUNT
    assert all(weight > 0 for weight in group_weights)
    assert abs(sum(group_weights) - weights[HANDLER_PACKAGE]) <= 1.0, (
        f"handler group weights {group_weights} do not sum to the measured "
        f"{HANDLER_PACKAGE} total {weights[HANDLER_PACKAGE]}"
    )
    assert max(group_weights) / min(group_weights) <= 1.25, (
        f"handler group weights are unbalanced: {group_weights}"
    )


def test_enumeration_uses_the_workflow_build_tags() -> None:
    """The split enumerates test files with the same build tags the race step compiles."""
    module = _load_module()
    text = CI_WORKFLOW.read_text(encoding="utf-8")
    assert f"GOFLAGS: -tags={module.GO_BUILD_TAGS}" in text, (
        "the shard enumeration must use the build tags the workflow compiles with"
    )


def test_package_phase_skip_list_does_not_name_handler_tests() -> None:
    """The handler group invocation has no -skip, so no excluded test may live there."""
    text = CI_WORKFLOW.read_text(encoding="utf-8")
    match = re.search(r"-skip '\^\(([^)]*)\)\$'", text)
    assert match, "the shard step no longer carries the host-boundary -skip list"
    skipped = set(match.group(1).split("|"))
    handlers = set(_load_module().handler_test_names())
    overlap = sorted(skipped & handlers)
    assert not overlap, (
        "internal/handlers tests excluded from the package phase would run unskipped "
        f"in their own group: {overlap}"
    )


def test_workflow_runs_the_shard_assignment() -> None:
    text = CI_WORKFLOW.read_text(encoding="utf-8")
    assert "scripts/ci_go_shards.py" in text, (
        "the workflow must derive its package list from the shard script, not a "
        "hand-written list that can drift from go list"
    )
    assert f"--shards {SHARD_COUNT}" in text
    assert "--handler-groups" in text, (
        "the workflow must ask the shard script which internal/handlers groups this shard owns"
    )
    assert "--handler-group-regex" in text, (
        "the workflow must derive each handler group's -run pattern from the shard script"
    )
    assert '-run "$regex"' in text and "./internal/handlers" in text, (
        "each handler group must run as its own go test invocation on internal/handlers"
    )
    assert text.count("go test -race -cover -count=1 -timeout=20m") == 2, (
        "both the package phase and the handler group phase must run with -race and the 20m cap"
    )
    assert "scripts/merge_coverprofiles.py" in text, (
        "the shard must merge its per-invocation profiles into the profile the aggregate consumes"
    )


def test_shard_gate_steps_run_even_when_the_race_step_fails() -> None:
    """A shard-3 race failure must not suppress the independent gates (#804).

    The native Caddy, Vision, AWG and Naive gates run as steps after the race
    step in shard 3. Without ``always()`` a database (or any shard-3) race
    failure skips them, so the run cannot show whether those obligations still
    hold. The step status still comes from the race step: ``always()`` only
    removes the suppression, it does not make a failed shard pass.
    """
    text = CI_WORKFLOW.read_text(encoding="utf-8")
    gates = (
        "Run Authentic Native Caddy Integration Tests",
        "Run Vision Tests (non-race)",
        "Run Automatic AWG Admission Consumers",
        "Verify Automatic Naive Consumer Prerequisites",
        "Run Automatic Naive Admission Consumers",
    )
    for name in gates:
        marker = f"- name: {name}"
        start = text.find(marker)
        assert start != -1, f"gate step not found: {name}"
        end = text.find("\n      - name:", start + len(marker))
        block = text[start : end if end != -1 else len(text)]
        assert "if: always() && matrix.shard == 3" in block, (
            f"{name} must run with always() so a race failure cannot suppress it"
        )
    assert "if: matrix.shard == 3" not in text, (
        "a shard-3 step still has the bare condition and would be skipped on failure"
    )
