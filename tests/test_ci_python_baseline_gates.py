"""Offline contract for the Python baseline gate job in ci.yml.

Issue #1177: the repo-wide Black, Flake8 and mypy gates and the controls in
``tests/test_python_baseline_gates.py`` had no workflow, so a formatting or
type regression was only caught on somebody's machine. The job read here runs
all four commands and fails the build on any of them.

The oracle lives in ``tests/ci_wiring_contract.py``, which imports nothing
outside the standard library: ``scripts/check_e2e_surface_selection.py`` runs
``tests/test_ci_offline_discovery.py`` on a path with no packages installed,
and that module runs this same oracle. This suite keeps the pytest-decorated
assertions over it.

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
offline privacy job and invokes ``wiring_violations`` from the oracle, so the
guarded pytest step cannot silence this guard by collecting only or deselecting
its own file.
"""

from __future__ import annotations

import pytest

from tests.ci_wiring_contract import (
    ACCEPTED_WORKFLOW_MUTATIONS,
    BROWSER_JOB_ID,
    CI_WORKFLOW,
    JOB_ID,
    MUTATIONS,
    WORKFLOW_MUTATIONS,
    contract_violations,
    independent_lane_violations,
    installs_test_prerequisites,
    job_block,
    logical_lines,
    trigger_violations,
    wiring_violations,
    workflow_text,
)

pytestmark = pytest.mark.skipif(
    not CI_WORKFLOW.is_file(), reason="repository workflows not present"
)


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


# ── Mutation fixtures (defined in tests/ci_wiring_contract.py) ──────


@pytest.mark.parametrize("mutation", sorted(MUTATIONS))
def test_a_weakened_job_fails_the_contract(mutation: str):
    weaken, expected = MUTATIONS[mutation]
    intact = job_block()
    weakened = weaken(intact)
    assert weakened != intact, "mutation did not apply"
    problems = contract_violations(weakened)
    assert any(expected in problem for problem in problems), f"{mutation} missed: {problems}"


@pytest.mark.parametrize("mutation", sorted(WORKFLOW_MUTATIONS))
def test_a_weakened_workflow_fails_the_wiring_guard(mutation: str):
    weaken, expected = WORKFLOW_MUTATIONS[mutation]
    intact = workflow_text()
    weakened = weaken(intact)
    assert weakened != intact, "mutation did not apply"
    problems = wiring_violations(weakened)
    assert any(expected in problem for problem in problems), f"{mutation} missed: {problems}"


@pytest.mark.parametrize("mutation", sorted(ACCEPTED_WORKFLOW_MUTATIONS))
def test_a_safe_workflow_environment_change_still_passes(mutation: str):
    change = ACCEPTED_WORKFLOW_MUTATIONS[mutation]
    intact = workflow_text()
    candidate = change(intact)
    assert candidate != intact, "mutation did not apply"
    problems = wiring_violations(candidate)
    assert problems == [], f"{mutation} rejected: {problems}"
