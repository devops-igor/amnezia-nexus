"""Browser-free helpers for the server-status process suite (#1072).

Host probes, the disposable AWG peer setup, restoration checks and every
failure message used by the lifecycle suite live here, so the offline guard
suites exercise the exact helpers the Playwright case calls.

Failure text is closed by construction: allowlisted protocol state words,
booleans, bounded counts and integer statuses only. No check response,
protocol map, connection payload, exception message or host stdout/stderr is
ever formatted into an exception or assertion message.
"""

from __future__ import annotations

import re
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlencode

from tests.e2e import protocol_fixtures
from tests.e2e.api import api_get, api_post
from tests.e2e.connections_payload import awg_clients_from_payload
from tests.e2e.prerequisites import require
from tests.e2e.protocol_state import ABSENT, PROTOCOLS, RUNNING, UNKNOWN, protocol_state

# Container protocols whose deployed container name matches
# models.ContainerNameForProtocol; telemt is a host CLI, not a container.
CONTAINER_NAMES = {"naive": "amnezia-caddy", "vless": "amnezia-xray"}
CONTAINER_PROTOCOLS = ("naive", "vless")
# Absence is looked for container protocols first: their witness is one container.
ABSENT_SEARCH_ORDER = ("vless", "naive", "telemt", "awg")
TELEMT_CLI = protocol_fixtures.TELEMT_CLI_PATH

CHECK_TIMEOUT_MS = 120_000
TOGGLE_TIMEOUT_MS = 120_000
TOAST_DEBOUNCE_TIMEOUT_MS = 5_000
UI_JS_PATH = Path(__file__).resolve().parents[2] / "web" / "static" / "js" / "ui.js"
_TOAST_DEBOUNCE_RE = re.compile(r"now\s*-\s*recentToasts\.get\(debounceKey\)\s*<\s*(\d+)")

_HOST_PROBE_TAG = "e2e-host-probe"
_HOST_PROBE_RESULTS = {
    f"{_HOST_PROBE_TAG}:present\n": True,
    f"{_HOST_PROBE_TAG}:absent\n": False,
}
# Mirrors the container probe in protocol_fixtures: a shell verdict tag proves
# the command ran, and an operational ``test`` error exits non-zero with no tag.
_HOST_PROBE_SCRIPT = (
    'test {flag} "$1"; rc=$?; if [ "$rc" -gt 1 ]; then exit "$rc"; fi; '
    'if [ "$rc" -eq 0 ]; then echo {tag}:present; else echo {tag}:absent; fi'
)


def _sudo(argv: List[str]) -> subprocess.CompletedProcess:
    """Run one host command through passwordless sudo, keeping its bytes."""
    return subprocess.run(["sudo", "-n", *argv], capture_output=True, timeout=60)


def host_path_state(path: str, flag: str = "-e") -> bool:
    """Return whether a host path matches the test flag, from a measured probe.

    A refused ``sudo`` also exits 1, so an exit status alone can never be read
    as "absent": only the probe's own verdict tag with a zero exit and clean
    stderr answers present/absent. Everything else is indeterminate and raises.
    """
    if flag not in ("-e", "-x", "-f"):
        raise ValueError(f"unsupported probe flag {flag!r}")
    script = _HOST_PROBE_SCRIPT.format(flag=flag, tag=_HOST_PROBE_TAG)
    proc = _sudo(["sh", "-c", script, "sh", path])
    out = proc.stdout.decode("utf-8", "replace")
    err = proc.stderr.decode("utf-8", "replace")
    if proc.returncode != 0 or err or out not in _HOST_PROBE_RESULTS:
        raise AssertionError(f"host probe {flag} {path} was indeterminate (exit {proc.returncode})")
    return _HOST_PROBE_RESULTS[out]


def docker_names() -> Set[str]:
    """Return every container name Docker reports on the host."""
    proc = _sudo(["docker", "ps", "-a", "--format", "{{.Names}}"])
    if proc.returncode != 0:
        raise AssertionError(f"docker ps -a exited {proc.returncode}")
    lines = proc.stdout.decode("utf-8", "replace").splitlines()
    return {line.strip() for line in lines if line.strip()}


def container_facts(name: str) -> Dict[str, Any]:
    """Return the measured running flag, start timestamp and restart count."""
    fmt = "{{.State.Running}}|{{.State.StartedAt}}|{{.RestartCount}}"
    proc = _sudo(["docker", "inspect", "--format", fmt, name])
    if proc.returncode != 0:
        raise AssertionError(f"docker inspect {name} exited {proc.returncode}")
    parts = proc.stdout.decode("utf-8", "replace").strip().split("|")
    if len(parts) != 3:
        raise AssertionError(f"docker inspect {name} returned an unexpected field count")
    running, started_at, restarts = parts
    try:
        restart_count = int(restarts)
    except ValueError:
        raise AssertionError(f"docker inspect {name} restart count is not an integer") from None
    return {
        "running": running == "true",
        "started_at": started_at,
        "restart_count": restart_count,
    }


def require_absent_on_host(proto: str) -> str:
    """Prove on the host that the protocol the check called absent really is."""
    names = docker_names()
    if proto == "telemt":
        if "telemt" in names:
            raise AssertionError("a telemt container exists although /check said absent")
        if host_path_state(TELEMT_CLI):
            raise AssertionError(f"{TELEMT_CLI} exists although /check reported telemt absent")
        return "no telemt container and no CLI binary"
    name = CONTAINER_NAMES[proto]
    if name in names:
        raise AssertionError(f"container {name} exists although /check said {proto} absent")
    return f"no {name} container"


# ── Closed report fields ──────────────────────────────────────────────


def closed_status(value: Any) -> str:
    """Return an HTTP or command status for a failure message, or ``unknown``."""
    return str(value) if type(value) is int else "unknown"


def _closed_bool(value: Any) -> str:
    if value is True:
        return "true"
    if value is False:
        return "false"
    return "not-boolean"


def closed_protocol_fields(protocols: Any, proto: str) -> str:
    """Return only allowlisted fields of one protocol entry as closed words."""
    entry = protocols.get(proto) if isinstance(protocols, dict) else None
    if not isinstance(entry, dict):
        return "no entry"
    parts: List[str] = []
    for field in ("container_exists", "container_running", "status_unknown"):
        if field in entry:
            parts.append(f"{field}={_closed_bool(entry[field])}")
    if "container_state" in entry:
        value = entry["container_state"]
        if value in ("running", "stopped", "absent"):
            parts.append(f"container_state={value}")
        else:
            parts.append("container_state=other")
    return " ".join(parts) if parts else "no allowlisted field"


def closed_state_summary(protocols: Any) -> str:
    """Return every known protocol's state word for a check response."""
    available = protocols if isinstance(protocols, dict) else {}
    parts: List[str] = []
    for proto in PROTOCOLS:
        if proto not in available:
            parts.append(f"{proto}=omitted")
        else:
            parts.append(f"{proto}={protocol_state(available, proto)}")
    return " ".join(parts)


def require_absent_protocol(protocols: Any) -> str:
    """Return the first genuinely absent protocol; fail with closed states."""
    for proto in ABSENT_SEARCH_ORDER:
        if protocol_state(protocols, proto) == ABSENT:
            return proto
    message = "no protocol is genuinely absent on the lifecycle host: " + closed_state_summary(
        protocols
    )
    require(False, message)
    raise AssertionError(message)


def check_measurement(body: Any) -> Tuple[bool, bool]:
    """Return whether a check body carries a connection and Docker measurement."""
    if not isinstance(body, dict):
        return False, False
    return body.get("connection") == "ok", body.get("docker_installed") is True


def check_measurement_summary(body: Any) -> str:
    """Describe a check response only with its two measured booleans."""
    connection_ok, docker_installed = check_measurement(body)
    return (
        f"connection_ok={_closed_bool(connection_ok)} "
        f"docker_installed={_closed_bool(docker_installed)}"
    )


def require_measured_check(body: Any, server_id: int) -> Dict[str, Any]:
    """Require a measured /check response; a failed probe never passes silently."""
    message = f"server {server_id} check is not a measured host: {check_measurement_summary(body)}"
    connection_ok, docker_installed = check_measurement(body)
    require(connection_ok and docker_installed, message)
    if not isinstance(body, dict):
        raise AssertionError(message)
    return body


def api_check(page: Any, base_url: str, csrf_token: str, server_id: int) -> Dict[str, Any]:
    """Run one fresh server check through the API and return its body."""
    url = base_url.rstrip("/") + f"/api/servers/{server_id}/check"
    result = api_post(page, url, {}, csrf_token, timeout=CHECK_TIMEOUT_MS)
    status = result.get("status")
    message = f"POST /api/servers/{server_id}/check answered status={closed_status(status)}"
    require(status == 200 and isinstance(result.get("body"), dict), message)
    body = result.get("body")
    if not isinstance(body, dict):
        raise AssertionError(message)
    return body


def toast_debounce_window_ms(source: Optional[str] = None) -> int:
    """Return the identical-toast debounce window declared by the shipped UI.

    ``UI.toast`` suppresses repeated identical type+message toasts from closure
    state, so the suite reads that window from the asset itself instead of
    carrying a second copy of the constant.
    """
    text = UI_JS_PATH.read_text(encoding="utf-8") if source is None else source
    match = _TOAST_DEBOUNCE_RE.search(text)
    if match is None:
        raise AssertionError("ui.js no longer declares the identical-toast debounce window")
    window_ms = int(match.group(1))
    if window_ms <= 0:
        raise AssertionError("ui.js declares a non-positive identical-toast debounce window")
    return window_ms


def toast_debounce_remaining_ms(
    last_toast_at_ms: Optional[int], now_ms: int, window_ms: int
) -> int:
    """Return how long until an identical toast passes the shipped debounce.

    The caller records a boundary at or after the last toast emission (the UI
    emits its completion toast before re-enabling the check button), so the
    remaining time computed from that boundary never admits a suppressed one.
    """
    if last_toast_at_ms is None:
        return 0
    return max(0, last_toast_at_ms + window_ms - now_ms)


def mark_check_toast_boundary(page: Any) -> None:
    """Record when the just-finished check's toast had already been emitted."""
    page.evaluate("() => { window.__e2eLastCheckToastAt = Date.now(); }")


def await_toast_debounce(page: Any) -> None:
    """Wait until the next identical toast is outside the shipped UI debounce."""
    window_ms = toast_debounce_window_ms()
    state = page.evaluate(
        "() => ({ at: typeof window.__e2eLastCheckToastAt === 'number'"
        " ? window.__e2eLastCheckToastAt : null, now: Date.now() })"
    )
    if not isinstance(state, dict):
        raise AssertionError("page returned no toast debounce state")
    now_ms = state.get("now")
    at_ms = state.get("at")
    if not isinstance(now_ms, (int, float)):
        raise AssertionError("page returned no clock for the toast debounce")
    if at_ms is not None and not isinstance(at_ms, (int, float)):
        raise AssertionError("page returned a non-numeric toast debounce boundary")
    last_at = None if at_ms is None else int(at_ms)
    now = int(now_ms)
    remaining = toast_debounce_remaining_ms(last_at, now, window_ms)
    if remaining <= 0:
        return
    page.wait_for_function(
        "deadline => Date.now() >= deadline",
        arg=now + remaining,
        timeout=remaining + TOAST_DEBOUNCE_TIMEOUT_MS,
    )


def awg_connections_from_response(response: Any) -> List[Dict[str, Any]]:
    """Validate an AWG connections response without echoing its content.

    The repository's payload parser is the single oracle: an explicit
    ``clients: null`` / ``connections: null`` listing is the healthy empty
    state, and a malformed payload is rejected with a closed reason.
    """
    status = getattr(response, "status", None)
    if status != 200:
        raise AssertionError(f"AWG connections answered status={closed_status(status)}")
    try:
        body = response.json()
    except Exception:
        raise AssertionError("AWG connections response body is not JSON") from None
    try:
        return awg_clients_from_payload(body)
    except ValueError as exc:
        raise AssertionError(f"AWG connections payload rejected: {exc}") from None


# ── Disposable AWG peer ───────────────────────────────────────────────

# The supported users listing serves at most 100 rows per page; the ownership
# reconciliation reads one bounded page and refuses anything larger.
USER_INVENTORY_PAGE_SIZE = 100
USER_QUERY_TIMEOUT_MS = 30_000


@dataclass
class DisposableUserAttempt:
    """Ownership record for one disposable AWG user creation attempt.

    The uniquely generated username is recorded before the create request is
    dispatched, so cleanup still owns the identity when the server committed
    the account but the acknowledgement was lost. ``user_id`` carries the
    server-assigned id once a create response acknowledges it.
    """

    username: str
    user_id: Optional[str] = None


def disposable_awg_name() -> str:
    """Return a cryptographic unique name for the disposable AWG user and peer."""
    return f"server-status-e2e-{uuid.uuid4().hex[:16]}"


def create_disposable_user(page: Any, csrf_token: str, attempt: DisposableUserAttempt) -> str:
    """Create the disposable AWG user owned by ``attempt``; return its server id.

    A transport failure or a missing acknowledgement leaves the attempt with no
    server id: cleanup still owns the recorded identity and reconciles it
    against the user inventory instead of treating the outcome as clean.
    """
    try:
        result = api_post(
            page,
            "/api/users/add",
            {
                "username": attempt.username,
                "password": "TestPass123!",
                "role": "user",
                "enabled": True,
            },
            csrf_token,
        )
    except Exception:
        raise AssertionError(
            "creating the disposable AWG user got no acknowledgement; "
            f"attempt={attempt.username} outcome=reconcile"
        ) from None
    status = result.get("status")
    if status != 200:
        raise AssertionError(
            f"creating the disposable AWG user answered status={closed_status(status)}; "
            f"attempt={attempt.username} outcome=reconcile"
        )
    body = result.get("body")
    user_id = body.get("user_id") if isinstance(body, dict) else None
    if not isinstance(user_id, str) or not user_id:
        raise AssertionError(
            "creating the disposable AWG user returned no user_id; "
            f"attempt={attempt.username} outcome=reconcile"
        )
    attempt.user_id = user_id
    return user_id


def _users_from_listing(listing: Any) -> List[Any]:
    """Return the user entries from a users-list response."""
    if isinstance(listing, list):
        return listing
    if isinstance(listing, dict):
        users = listing.get("users", [])
        if isinstance(users, list):
            return users
    return []


def confirm_disposable_user_listed(page: Any, username: str, user_id: str) -> None:
    """Confirm the created user is listed once under its owned server id.

    Verification only: the caller already owns ``user_id`` from the create
    acknowledgment, so a failed listing never loses cleanup ownership.
    """
    try:
        listing = api_get(page, "/api/users/?size=100")
    except Exception:
        raise AssertionError("the disposable AWG user listing query failed") from None
    users = _users_from_listing(listing)
    found = [u for u in users if isinstance(u, dict) and u.get("username") == username]
    if len(found) != 1:
        raise AssertionError("the disposable AWG user was not listed exactly once")
    listed_id = found[0].get("id")
    if listed_id is None or str(listed_id) != user_id:
        raise AssertionError("the disposable AWG user is listed under a different id")


def _unresolved_ownership(attempt: DisposableUserAttempt, reason: str) -> AssertionError:
    """Return the closed fail-closed failure for unresolved owned-user state."""
    return AssertionError(
        f"unresolved disposable AWG user ownership: attempt={attempt.username} {reason}"
    )


def _inventory_entries(listing: Any) -> List[Dict[str, Any]]:
    """Return one complete paginated users page; raise a closed reason otherwise.

    Only the supported paginated listing shape answers a whole page: the
    reported total must equal the rows returned, so a bounded single-page read
    cannot mistake a truncated inventory for the complete candidate set.
    """
    if not isinstance(listing, dict):
        raise ValueError("inventory=unavailable")
    users = listing.get("users")
    total = listing.get("total")
    if not isinstance(users, list) or any(not isinstance(user, dict) for user in users):
        raise ValueError("inventory=unavailable")
    if type(total) is not int:
        raise ValueError("inventory=unavailable")
    if total != len(users):
        raise ValueError("inventory=incomplete")
    return users


def reconcile_disposable_user(page: Any, attempt: DisposableUserAttempt) -> str:
    """Recover the server id of an owned user whose create was unacknowledged.

    Queries the supported users inventory for the exact generated identity and
    accepts only one complete page holding exactly one exact-username match.
    A failed or unreadable query, an incomplete page, no candidate and several
    candidates are all unresolved ownership: each raises with closed
    diagnostics instead of treating absence or failure as a clean release.
    """
    query = urlencode({"search": attempt.username, "role": "all", "size": USER_INVENTORY_PAGE_SIZE})
    try:
        listing = api_get(page, f"/api/users/?{query}", timeout=USER_QUERY_TIMEOUT_MS)
    except Exception:
        raise _unresolved_ownership(attempt, "inventory=unavailable") from None
    try:
        users = _inventory_entries(listing)
    except ValueError as exc:
        raise _unresolved_ownership(attempt, str(exc)) from None
    owned = [user for user in users if user.get("username") == attempt.username]
    if len(owned) != 1:
        raise _unresolved_ownership(attempt, f"candidates={len(owned)}")
    user_id = owned[0].get("id")
    if not isinstance(user_id, str) or not user_id:
        raise _unresolved_ownership(attempt, "candidates=1 id=unreadable")
    return user_id


def release_disposable_awg_user(
    page: Any,
    server_id: int,
    csrf_token: str,
    attempt: DisposableUserAttempt,
    owned_client_id: Optional[str],
) -> None:
    """Delete the disposable user owned by ``attempt``.

    An acknowledged server id is deleted directly. An attempt whose create
    acknowledgement was lost is first reconciled against the user inventory;
    unresolved ownership raises instead of reporting a clean release.
    """
    user_id = attempt.user_id
    if user_id is None:
        user_id = reconcile_disposable_user(page, attempt)
        attempt.user_id = user_id
    delete_disposable_awg_user(page, server_id, csrf_token, user_id, owned_client_id)


def add_disposable_awg_connection(
    page: Any, server_id: int, csrf_token: str, user_id: str, conn_name: str
) -> str:
    """Add the owned AWG connection and return its server-assigned peer id."""
    result = api_post(
        page,
        f"/api/users/{user_id}/connections/add",
        {"server_id": server_id, "protocol": "awg", "name": conn_name},
        csrf_token,
        timeout=TOGGLE_TIMEOUT_MS,
    )
    status = result.get("status")
    if status != 200:
        raise AssertionError(
            f"adding the disposable AWG connection answered status={closed_status(status)}"
        )
    body = result.get("body")
    connection = body.get("connection") if isinstance(body, dict) else None
    client_id: Optional[str] = None
    if isinstance(connection, dict):
        for key in ("client_id", "clientId"):
            value = connection.get(key)
            if isinstance(value, str) and value:
                client_id = value
                break
    if client_id is None:
        raise AssertionError("adding the disposable AWG connection returned no client_id")
    return client_id


def _client_identity_matches(client: Any, owned_client_id: str) -> bool:
    """Match an inventory entry by owned peer identity, never by display name."""
    if not isinstance(client, dict):
        return False
    for container in (client, client.get("userData")):
        if not isinstance(container, dict):
            continue
        for key in ("clientId", "client_id"):
            if container.get(key) == owned_client_id:
                return True
    return False


def delete_disposable_awg_user(
    page: Any, server_id: int, csrf_token: str, user_id: str, owned_client_id: Optional[str]
) -> None:
    """Delete the disposable user and prove its owned peer is no longer listed."""
    result = api_post(
        page, f"/api/users/{user_id}/delete", {}, csrf_token, timeout=TOGGLE_TIMEOUT_MS
    )
    status = result.get("status")
    if status != 200:
        raise AssertionError(
            f"deleting the disposable AWG user answered status={closed_status(status)}"
        )
    if owned_client_id is None:
        return
    body = api_get(page, f"/api/servers/{server_id}/connections?protocol=awg")
    try:
        clients = awg_clients_from_payload(body)
    except ValueError as exc:
        raise AssertionError(f"AWG connections payload rejected after delete: {exc}") from None
    if any(_client_identity_matches(client, owned_client_id) for client in clients):
        raise AssertionError(
            "the owned disposable AWG peer is still listed after delete "
            f"(entries={len(clients)})"
        )


# ── Restoration and final host state ─────────────────────────────────


def leave_container_running(
    page: Any, csrf_token: str, server_id: int, container_proto: str
) -> None:
    """Restore the owned container and require a measured running read-back."""
    name = CONTAINER_NAMES[container_proto]
    if name not in docker_names():
        raise AssertionError(f"owned container {name} is missing during teardown")
    # The already-running fast path is accepted only from measured Docker facts.
    if container_facts(name)["running"]:
        return
    try:
        result = api_post(
            page,
            f"/api/servers/{server_id}/container/toggle",
            {"protocol": container_proto, "action": "start"},
            csrf_token,
            timeout=TOGGLE_TIMEOUT_MS,
        )
    except Exception:
        # A transport error or lost acknowledgment is not proof the request
        # failed before changing the host: the measured read-back decides.
        panel_status = "transport-error"
    else:
        panel_status = (
            closed_status(result.get("status")) if isinstance(result, dict) else "unknown"
        )
    facts = container_facts(name)
    if not facts["running"]:
        proc = _sudo(["docker", "start", name])
        if proc.returncode != 0:
            raise AssertionError(
                f"restoring {name} failed: panel_status={panel_status} "
                f"docker_start_exit={proc.returncode}"
            )
        facts = container_facts(name)
    if not facts["running"]:
        raise AssertionError(f"{name} is still stopped after teardown: panel_status={panel_status}")


def assert_host_quiet(
    page: Any,
    base_url: str,
    csrf_token: str,
    server_id: int,
    telemt_ensured: bool,
    container_proto: Optional[str] = None,
) -> None:
    """Assert a measured final check with no unmeasured protocol and restored state."""
    body = api_check(page, base_url, csrf_token, server_id)
    connection_ok, docker_installed = check_measurement(body)
    if not (connection_ok and docker_installed):
        raise AssertionError(
            f"final check is not a measured host: {check_measurement_summary(body)}"
        )
    protocols = body.get("protocols")
    if not isinstance(protocols, dict):
        raise AssertionError("final check carries no protocol map")
    unknown = [
        proto
        for proto in PROTOCOLS
        if proto in protocols and protocol_state(protocols, proto) == UNKNOWN
    ]
    if unknown:
        raise AssertionError(
            "a protocol still reports unknown after teardown: " + ",".join(unknown)
        )
    if telemt_ensured:
        state = protocol_state(protocols, "telemt")
        if state != RUNNING:
            raise AssertionError(f"telemt is {state} after teardown")
    if container_proto is not None:
        name = CONTAINER_NAMES[container_proto]
        facts = container_facts(name)
        if not facts["running"]:
            raise AssertionError(f"{name} is not running after teardown")
        state = protocol_state(protocols, container_proto)
        if state != RUNNING:
            raise AssertionError(f"{container_proto} is {state} after teardown")
