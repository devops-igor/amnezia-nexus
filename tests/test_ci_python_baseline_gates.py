"""Offline contract for the Python baseline gate job in ci.yml.

Issue #1177: the repo-wide Black, Flake8 and mypy gates and the controls in
``tests/test_python_baseline_gates.py`` had no workflow, so a formatting or
type regression was only caught on somebody's machine. The job guarded here
runs all four commands and fails the build on any of them.

The drift decision is one reviewed SHA-256 over the exact bytes of
``.github/workflows/ci.yml``, plus named approved-layout assertions that run
after the fingerprint matched (``tests/ci_wiring_contract.py``). Any byte
change -- a re-spelled YAML key, a workflow-wide ``env`` or ``defaults.run``,
a comment, a gate removal, a branch filter, a line ending -- fails until the
author reviews the workflow diff and updates the reference in the same
reviewed change. There is no skip for a missing workflow: a missing reference
or unreadable workflow is an explicit failure.

The oracle lives in ``tests/ci_wiring_contract.py``, which imports nothing
outside the standard library: ``scripts/check_e2e_surface_selection.py`` runs
``tests/test_ci_offline_discovery.py`` on a path with no packages installed,
and that module runs this same check from the separately scheduled offline
privacy job.
"""

from __future__ import annotations

import hashlib
import re

import pytest

from tests.ci_wiring_contract import (
    CI_WORKFLOW,
    CI_WORKFLOW_RELATIVE_PATH,
    CI_WORKFLOW_SHA256,
    WORKFLOW_MUTATIONS,
    approved_layout_violations,
    fingerprint_violations,
    workflow_fingerprint_violations,
)

_SHA256_RE = re.compile(r"[0-9a-f]{64}")


# ── Contracts over the shipped workflow ─────────────────────────────


def test_the_shipped_workflow_matches_the_reviewed_fingerprint():
    """Accepted control: the committed ci.yml bytes equal the reviewed reference."""
    assert workflow_fingerprint_violations() == []


def test_the_shipped_workflow_layout_is_approved():
    """Layout facts hold on the bytes that matched the reviewed fingerprint."""
    assert workflow_fingerprint_violations() == []
    assert approved_layout_violations(CI_WORKFLOW.read_bytes()) == []


def test_the_reviewed_reference_is_a_sha256_literal():
    assert _SHA256_RE.fullmatch(CI_WORKFLOW_SHA256)


def test_a_drifted_workflow_names_the_path_and_both_fingerprints():
    candidate = CI_WORKFLOW.read_bytes() + b"\n# drift\n"
    problems = fingerprint_violations(candidate)
    assert len(problems) == 1
    assert CI_WORKFLOW_RELATIVE_PATH in problems[0]
    assert CI_WORKFLOW_SHA256 in problems[0]
    assert hashlib.sha256(candidate).hexdigest() in problems[0]
    assert "Review the workflow diff" in problems[0]


def test_a_missing_workflow_file_is_explicit_failure(tmp_path):
    problems = workflow_fingerprint_violations(tmp_path / "ci.yml")
    assert problems, "a missing workflow must fail, not pass"
    assert CI_WORKFLOW_RELATIVE_PATH in problems[0]
    assert "cannot read workflow bytes" in problems[0]


def test_a_missing_or_malformed_reference_is_explicit_failure():
    for reference in ("", None, "deadbeef", "Z" * 64, CI_WORKFLOW_SHA256.upper()):
        problems = fingerprint_violations(CI_WORKFLOW.read_bytes(), reference)
        assert problems, f"malformed reference must fail closed: {reference!r}"
        assert "reference fingerprint" in problems[0]


# ── Mutation fixtures over full-workflow bytes ──────────────────────


@pytest.mark.parametrize("mutation", sorted(WORKFLOW_MUTATIONS))
def test_a_workflow_byte_change_fails_the_fingerprint_check(mutation: str):
    intact = CI_WORKFLOW.read_bytes()
    candidate = WORKFLOW_MUTATIONS[mutation](intact)
    assert candidate != intact, "mutation did not apply"
    problems = fingerprint_violations(candidate)
    assert len(problems) == 1, f"{mutation}: {problems}"
    assert "SHA-256 fingerprint mismatch" in problems[0], f"{mutation}: {problems}"
    assert hashlib.sha256(candidate).hexdigest() in problems[0]


def test_the_layout_assertions_reject_a_superseded_gate_layout():
    """The named layout facts are live, not inert on a non-approved layout."""
    candidate = WORKFLOW_MUTATIONS["black gate step deleted"](CI_WORKFLOW.read_bytes())
    problems = approved_layout_violations(candidate)
    assert any("Black gate" in problem for problem in problems), problems
