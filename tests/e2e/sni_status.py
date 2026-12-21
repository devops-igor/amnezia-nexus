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

from typing import Any, Callable, Dict, Tuple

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


def baseline_action_for_state(state: str) -> str:
    """Decide how the clean-protocol baseline may make Xray absent from a state.

    ``none`` leaves an already absent Xray alone, ``uninstall_vless`` removes a
    known installed container (running or stopped) through the panel API, and
    ``refused_unknown`` forbids any mutation because the state was not
    measured.
    """
    if state == XRAY_ABSENT:
        return "none"
    if state in ("running", "stopped"):
        return "uninstall_vless"
    return "refused_unknown"


def baseline_action(protocols: Dict[str, Any]) -> str:
    """Decide how the clean-protocol baseline may make Xray absent."""
    return baseline_action_for_state(xray_state(protocols))


def xray_observation(protocols: Dict[str, Any]) -> Dict[str, Any]:
    """Return the closed observation record one ``/check`` response supports."""
    return {"state": xray_state(protocols), "vless": xray_summary(protocols)}


def require_xray_absent(observation: Dict[str, Any], where: str) -> None:
    """Raise unless one retained observation proves Xray is explicitly absent."""
    assert observation.get("state") == XRAY_ABSENT, (
        f"Xray absence was not observed {where} "
        f"(state={observation.get('state')!r}): {observation.get('vless')!r}"
    )


def establish_baseline(
    observe: Callable[[], Dict[str, Any]],
    uninstall: Callable[[], Tuple[int, str]],
) -> Dict[str, Any]:
    """Normalize the deployment host to no Xray container and return evidence.

    ``observe`` returns one closed observation from ``xray_observation``;
    ``uninstall`` performs the panel VLESS uninstall and returns its HTTP
    status and structured error code. The returned record is truthful about
    what was observed: an already absent host is never uninstalled, an
    unmeasured state is never mutated, and only a second observation after the
    action can prove absence. Callers persist the record and assert on it.
    """
    before = observe()
    before_state = before.get("state")
    action = baseline_action_for_state(str(before_state))
    record: Dict[str, Any] = {
        "action": action,
        "before_state": before_state,
        "before": dict(before.get("vless") or {}),
        "after_state": None,
        "after": {},
        "uninstall_http_status": None,
        "uninstall_error": "",
    }
    if action == "refused_unknown":
        return record
    if action == "uninstall_vless":
        status, error = uninstall()
        record["uninstall_http_status"] = status
        record["uninstall_error"] = error
    after = observe()
    record["after_state"] = after.get("state")
    record["after"] = dict(after.get("vless") or {})
    return record


def require_baseline_absent(record: Dict[str, Any], where: str) -> None:
    """Raise unless one baseline record proves Xray is absent afterwards."""
    action = record.get("action")
    assert action in ("none", "uninstall_vless"), (
        f"baseline refused an unmeasured Xray state {where} "
        f"(state={record.get('before_state')!r}): {record.get('before')!r}"
    )
    if action == "uninstall_vless":
        assert record.get("uninstall_http_status") == 200, (
            f"baseline VLESS uninstall failed {where}: "
            f"{record.get('uninstall_http_status')} {record.get('uninstall_error')!r}"
        )
    assert record.get("after_state") == XRAY_ABSENT, (
        f"Xray absence was not observed {where} after baseline "
        f"(state={record.get('after_state')!r}): {record.get('after')!r}"
    )
