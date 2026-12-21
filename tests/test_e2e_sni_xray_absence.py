"""Offline contract tests for the SNI suite's Xray absence oracle.

The live suite claims that a refused install or a VLESS uninstall leaves no
Xray container. ``POST /api/servers/{id}/check`` answers HTTP 200 even when a
protocol's remote inspection failed: ``internal/handlers/server_containers.go``
reports ``{"status_unknown": true}`` (or omits the protocol) while AWG can still
report running. These tests drive the same browser-free predicate the live
suite asserts with, against those real contract shapes, so only an explicit
observed ``absent`` passes.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict

import pytest

from tests.e2e import sni_status

REPO_ROOT = Path(__file__).resolve().parents[1]
AWG_HEALTHY = {"container_running": True, "container_state": "running"}
XRAY_ABSENT = {"container_running": False, "container_state": "absent"}
XRAY_RUNNING = {"container_running": True, "container_state": "running"}
XRAY_STOPPED = {"container_running": False, "container_state": "stopped"}
XRAY_UNKNOWN = {"status_unknown": True}


def _check(vless: Dict[str, Any]) -> Dict[str, Any]:
    """Build one /check protocols map with healthy AWG beside the vless entry."""
    return {"awg": dict(AWG_HEALTHY), "vless": dict(vless)}


def test_explicit_absent_xray_passes_and_leaves_baseline_alone() -> None:
    """An explicit container_running=false / container_state=absent proves absence."""
    protocols = _check(XRAY_ABSENT)
    observation = sni_status.xray_observation(protocols)
    assert observation == {"state": "absent", "vless": dict(XRAY_ABSENT)}
    sni_status.require_xray_absent(observation, "after the refused install")
    assert sni_status.baseline_action(protocols) == "none"


def test_running_xray_fails_the_absence_oracle() -> None:
    """A running Xray container is never absence and is removed by the baseline."""
    protocols = _check(XRAY_RUNNING)
    observation = sni_status.xray_observation(protocols)
    assert observation["state"] == "running"
    with pytest.raises(AssertionError, match="running"):
        sni_status.require_xray_absent(observation, "after the refused install")
    assert sni_status.baseline_action(protocols) == "uninstall_vless"


def test_stopped_xray_fails_the_absence_oracle() -> None:
    """A stopped container still exists, so it is not absence."""
    protocols = _check(XRAY_STOPPED)
    observation = sni_status.xray_observation(protocols)
    assert observation["state"] == "stopped"
    with pytest.raises(AssertionError, match="stopped"):
        sni_status.require_xray_absent(observation, "after the VLESS uninstall")
    assert sni_status.baseline_action(protocols) == "uninstall_vless"


def test_status_unknown_marker_is_not_absence_even_with_healthy_awg() -> None:
    """The real unknown marker fails the oracle and forbids a baseline mutation."""
    protocols = _check(XRAY_UNKNOWN)
    assert protocols["awg"]["container_running"] is True
    observation = sni_status.xray_observation(protocols)
    assert observation == {"state": "unknown", "vless": {"status_unknown": True}}
    with pytest.raises(AssertionError, match="unknown"):
        sni_status.require_xray_absent(observation, "after the refused install")
    assert sni_status.baseline_action(protocols) == "refused_unknown"


def test_missing_vless_entry_is_not_absence_even_with_healthy_awg() -> None:
    """A protocol the panel omitted was not measured, so absence is not proved."""
    protocols = {"awg": dict(AWG_HEALTHY)}
    observation = sni_status.xray_observation(protocols)
    assert observation == {"state": "unknown", "vless": {}}
    with pytest.raises(AssertionError, match="unknown"):
        sni_status.require_xray_absent(observation, "after the refused install")
    assert sni_status.baseline_action(protocols) == "refused_unknown"


@pytest.mark.parametrize(
    "vless",
    [
        {},
        {"container_running": False},
        {"container_running": False, "container_state": None},
        {"container_state": "absent"},
        {"container_running": True, "container_state": "absent"},
        {"container_running": False, "container_state": "exited"},
        {"status_unknown": True, "container_running": False, "container_state": "absent"},
    ],
)
def test_partial_or_inconsistent_vless_status_is_unknown(vless: Dict[str, Any]) -> None:
    """A field the old predicate normalized to absent is unmeasured, not absent."""
    protocols = _check(vless)
    assert sni_status.xray_state(protocols) == "unknown"
    observation = sni_status.xray_observation(protocols)
    with pytest.raises(AssertionError, match="unknown"):
        sni_status.require_xray_absent(observation, "after the refused install")
    assert sni_status.baseline_action(protocols) == "refused_unknown"


def test_non_mapping_protocols_are_unknown() -> None:
    """A malformed /check body cannot be read as absence."""
    for protocols in ({}, {"vless": None}, {"vless": []}, {"vless": "absent"}):
        assert sni_status.xray_state(protocols) == "unknown", protocols
        with pytest.raises(AssertionError):
            sni_status.require_xray_absent(sni_status.xray_observation(protocols), "after refusal")


def test_observation_is_closed_and_asserts_what_it_retains() -> None:
    """Evidence keeps only the closed fields and the assertion reads that record."""
    protocols = _check({**XRAY_UNKNOWN, "error": "ssh failed", "container_name": "amnezia-xray"})
    observation = sni_status.xray_observation(protocols)
    assert observation == {"state": "unknown", "vless": {"status_unknown": True}}
    retained = json.loads(json.dumps(observation))
    assert retained == observation
    with pytest.raises(AssertionError):
        sni_status.require_xray_absent(retained, "after the VLESS uninstall")

    absent = json.loads(json.dumps(sni_status.xray_observation(_check(XRAY_ABSENT))))
    assert absent == {"state": "absent", "vless": dict(XRAY_ABSENT)}
    sni_status.require_xray_absent(absent, "after the VLESS uninstall")


def test_oracle_matches_the_panel_container_state_contract() -> None:
    """The predicate encodes the panel's real container-state vocabulary and marker."""
    models = (REPO_ROOT / "internal" / "models" / "models.go").read_text(encoding="utf-8")
    for state in sni_status.XRAY_STATES:
        assert re.search(rf'ContainerState[A-Za-z]+\s*=\s*"{state}"', models), state
    handlers = (REPO_ROOT / "internal" / "handlers" / "server_containers.go").read_text(
        encoding="utf-8"
    )
    assert 'protocolStatusUnknownKey = "status_unknown"' in handlers
    assert "statuses[proto] = map[string]any{protocolStatusUnknownKey: true}" in handlers
    xray = (REPO_ROOT / "internal" / "manager" / "xray" / "xray.go").read_text(encoding="utf-8")
    assert '"container_running"' in xray and '"container_state"' in xray
    for field in sni_status.XRAY_STATE_FIELDS:
        assert f'"{field}"' in handlers + xray
