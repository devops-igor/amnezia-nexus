"""Browser-free Xray container-state oracle for the controlled SNI suite.

``POST /api/servers/{id}/check`` reports each protocol's fresh container state
from ``internal/handlers/server_containers.go``. A measured protocol carries
``container_running`` and ``container_state`` (``running``, ``stopped`` or
``absent``, from ``internal/models/models.go``); a protocol whose remote
inspection failed is reported as ``{"status_unknown": true}``; a protocol with
no manager is omitted. An omitted entry or the unknown marker is an unmeasured
state, never an absence: only an explicit ``{"container_running": false,
"container_state": "absent"}`` proves no Xray container exists, and the healthy
state of an unrelated protocol (AWG) says nothing about it.

Keeping the predicate browser-free lets the offline suite test the same code
the live suite asserts with.
"""

from __future__ import annotations

from typing import Any, Dict

XRAY_STATE_FIELDS = ("container_running", "container_state", "status_unknown")
XRAY_STATES = ("running", "stopped", "absent")
XRAY_ABSENT = "absent"


def xray_summary(protocols: Dict[str, Any]) -> Dict[str, Any]:
    """Return only the closed Xray container fields ``/check`` reported."""
    vless = protocols.get("vless") if isinstance(protocols, dict) else None
    if not isinstance(vless, dict):
        return {}
    return {key: vless[key] for key in XRAY_STATE_FIELDS if key in vless}


def xray_state(protocols: Dict[str, Any]) -> str:
    """Classify ``/check``'s vless entry as running, stopped, absent or unknown.

    ``unknown`` covers every unmeasured outcome the real contract produces: a
    missing entry, the ``status_unknown`` marker, and fields that do not name
    one of the manager's measured container states. Only ``absent`` proves no
    Xray container exists on the deployment host.
    """
    vless = protocols.get("vless") if isinstance(protocols, dict) else None
    if not isinstance(vless, dict) or vless.get("status_unknown"):
        return "unknown"
    running, state = vless.get("container_running"), vless.get("container_state")
    if running is True:
        return "running" if state == "running" else "unknown"
    if running is False and state in ("stopped", "absent"):
        return state
    return "unknown"


def baseline_action(protocols: Dict[str, Any]) -> str:
    """Decide how the clean-protocol baseline may make Xray absent.

    ``none`` leaves an already absent Xray alone, ``uninstall_vless`` removes a
    known installed container (running or stopped) through the panel API, and
    ``refused_unknown`` forbids any mutation because the state was not
    measured.
    """
    state = xray_state(protocols)
    if state == XRAY_ABSENT:
        return "none"
    if state in ("running", "stopped"):
        return "uninstall_vless"
    return "refused_unknown"


def xray_observation(protocols: Dict[str, Any]) -> Dict[str, Any]:
    """Return the closed observation record one ``/check`` response supports."""
    return {"state": xray_state(protocols), "vless": xray_summary(protocols)}


def require_xray_absent(observation: Dict[str, Any], where: str) -> None:
    """Raise unless one retained observation proves Xray is explicitly absent."""
    assert observation.get("state") == XRAY_ABSENT, (
        f"Xray absence was not observed {where} "
        f"(state={observation.get('state')!r}): {observation.get('vless')!r}"
    )
