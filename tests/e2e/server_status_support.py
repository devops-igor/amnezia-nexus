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

import subprocess
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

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


def disposable_awg_name() -> str:
    """Return a unique name for the disposable AWG user and connection."""
    return f"server-status-e2e-{uuid.uuid4().hex[:10]}"


def create_disposable_user(page: Any, csrf_token: str, username: str) -> str:
    """Create one disposable AWG user; return its id from the users list."""
    result = api_post(
        page,
        "/api/users/add",
        {"username": username, "password": "TestPass123!", "role": "user", "enabled": True},
        csrf_token,
    )
    status = result.get("status")
    if status != 200:
        raise AssertionError(
            f"creating the disposable AWG user answered status={closed_status(status)}"
        )
    listing = api_get(page, "/api/users/?size=100")
    if isinstance(listing, list):
        users = listing
    elif isinstance(listing, dict):
        users = listing.get("users", [])
    else:
        users = []
    found = [u for u in users if isinstance(u, dict) and u.get("username") == username]
    if len(found) != 1:
        raise AssertionError("the disposable AWG user was not listed exactly once")
    user_id = found[0].get("id")
    if user_id is None:
        raise AssertionError("the disposable AWG user has no id")
    return str(user_id)


def add_disposable_awg_connection(
    page: Any, server_id: int, csrf_token: str, user_id: str, conn_name: str
) -> None:
    """Add the owned AWG connection whose row the suite asserts."""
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


def delete_disposable_awg_user(
    page: Any, server_id: int, csrf_token: str, user_id: str, conn_name: str
) -> None:
    """Delete the disposable user and prove its connection is no longer listed."""
    result = api_post(
        page, f"/api/users/{user_id}/delete", {}, csrf_token, timeout=TOGGLE_TIMEOUT_MS
    )
    status = result.get("status")
    if status != 200:
        raise AssertionError(
            f"deleting the disposable AWG user answered status={closed_status(status)}"
        )
    body = api_get(page, f"/api/servers/{server_id}/connections?protocol=awg")
    try:
        clients = awg_clients_from_payload(body)
    except ValueError as exc:
        raise AssertionError(f"AWG connections payload rejected after delete: {exc}") from None
    if any(isinstance(client, dict) and client.get("name") == conn_name for client in clients):
        raise AssertionError("the disposable AWG connection is still listed after delete")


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
    result = api_post(
        page,
        f"/api/servers/{server_id}/container/toggle",
        {"protocol": container_proto, "action": "start"},
        csrf_token,
        timeout=TOGGLE_TIMEOUT_MS,
    )
    facts = container_facts(name)
    if not facts["running"]:
        proc = _sudo(["docker", "start", name])
        if proc.returncode != 0:
            raise AssertionError(
                f"restoring {name} failed: panel_status={closed_status(result.get('status'))} "
                f"docker_start_exit={proc.returncode}"
            )
        facts = container_facts(name)
    if not facts["running"]:
        raise AssertionError(f"{name} is still stopped after teardown")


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
