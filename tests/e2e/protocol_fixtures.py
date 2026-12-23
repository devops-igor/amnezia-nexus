"""Host-side fixtures for the panel-management process suites.

Every helper here acts on the disposable lifecycle runner, which is also the
managed host (``E2E_SERVER_HOST=172.17.0.1``: the job's own machine). The panel
runs in a container and reaches that host over real SSH; these helpers reach the
same host through passwordless sudo so a test can read the host's bytes, plant a
fault in a real binary and restore it. Nothing here imports product code or
replaces the panel's SSH/Docker path: the fault is planted on the host and the
panel's own request path produces the behaviour under test.

Every mutation records what it changed and is restored from a ``finally``. A
restore that cannot prove the original state is back raises instead of
returning, so a half-restored runner fails the run loudly rather than leaving
the next suite to discover it.
"""

from __future__ import annotations

import re
import subprocess
import time
from contextlib import contextmanager
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from tests.e2e.api import api_post
from tests.e2e.prerequisites import require
from tests.e2e.protocol_state import protocol_state

TELEMT_CLI_PATH = "/usr/local/bin/mtproxyl"
TELEMT_SETTINGS_PATH = "/opt/mtproxyl/settings.conf"
TELEMT_INSTALL_PORT = "443"

# The AWG container names the panel accepts; the live name is resolved from the
# host instead of assuming which of them an installation created.
AWG_CONTAINER_NAMES = ("amnezia-awg2", "amnezia-awg", "amnezia-awg-legacy")
AWG_BINARIES = ("awg-quick", "awg")
HIDDEN_SUFFIX = ".e2e-hidden"

INSTALL_TIMEOUT_MS = 300_000
CHECK_POLL_TIMEOUT_SECONDS = 120.0
CHECK_POLL_INTERVAL_SECONDS = 3.0
HOST_COMMAND_TIMEOUT_SECONDS = 60
VERSION_PROBE_TIMEOUT_SECONDS = 15

_ABSOLUTE_PATH = re.compile(r"^/[A-Za-z0-9_./+-]+$")

_DISABLED_CLI_MODES: Dict[str, int] = {}
_HIDDEN_AWG_BINARIES: Dict[Tuple[str, str], str] = {}


class FixtureError(RuntimeError):
    """A host fixture command or restore failed; never downgraded to a skip."""


class HostCommandError(FixtureError):
    """One host command failed; the message carries its exit code and stderr."""


def _run(
    argv: List[str],
    *,
    input_bytes: Optional[bytes] = None,
    timeout: float = HOST_COMMAND_TIMEOUT_SECONDS,
    check: bool = True,
) -> subprocess.CompletedProcess:
    try:
        proc = subprocess.run(
            argv,
            input=input_bytes,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise HostCommandError(f"{' '.join(argv)} could not be run: {exc}") from exc
    if check and proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", "replace").strip()
        raise HostCommandError(f"{' '.join(argv)} exited {proc.returncode}: {stderr}")
    return proc


def _sudo(
    argv: List[str],
    *,
    input_bytes: Optional[bytes] = None,
    timeout: float = HOST_COMMAND_TIMEOUT_SECONDS,
    check: bool = True,
) -> subprocess.CompletedProcess:
    """Run one host command through passwordless sudo."""
    return _run(["sudo", "-n", *argv], input_bytes=input_bytes, timeout=timeout, check=check)


def _require_absolute_path(path: str, what: str) -> str:
    if not isinstance(path, str) or not _ABSOLUTE_PATH.match(path):
        raise ValueError(f"{what} must be an absolute path without whitespace: {path!r}")
    if ".." in path.split("/"):
        raise ValueError(f"{what} must not contain a parent directory segment: {path!r}")
    return path


# ── Host file bytes ──────────────────────────────────────────────────


def host_bytes(remote_path: str) -> bytes:
    """Read one host file through sudo and return its exact bytes."""
    path = _require_absolute_path(remote_path, "remote_path")
    return _sudo(["cat", "--", path]).stdout


def host_write(remote_path: str, data: bytes, mode: int = 0o644) -> None:
    """Replace one host file with the exact bytes and file mode given."""
    path = _require_absolute_path(remote_path, "remote_path")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("host_write writes exact bytes; pass bytes, not text")
    if not isinstance(mode, int) or isinstance(mode, bool) or not 0 <= mode <= 0o7777:
        raise ValueError(f"mode must be an integer file mode: {mode!r}")
    _sudo(["tee", "--", path], input_bytes=bytes(data))
    _sudo(["chmod", f"{mode:04o}", "--", path])


def _file_mode(path: str) -> int:
    out = _sudo(["stat", "-c", "%a", "--", path]).stdout.decode("ascii", "replace").strip()
    try:
        return int(out, 8)
    except ValueError as exc:
        raise FixtureError(f"unexpected stat mode {out!r} for {path}") from exc


# ── MTProxyL (telemt) ────────────────────────────────────────────────


def telemt_version_evidence(cli_path: str = TELEMT_CLI_PATH) -> Dict[str, Any]:
    """Record non-secret evidence of the installed MTProxyL CLI.

    The binary digest is the version-independent identity of what the panel
    installed; the version text is recorded when the CLI answers a version
    probe and left empty (never invented) when it does not.
    """
    path = _require_absolute_path(cli_path, "cli_path")
    digest = _sudo(["sha256sum", "--", path]).stdout.decode("ascii", "replace").split()[0]
    size_text = _sudo(["stat", "-c", "%s", "--", path]).stdout.decode("ascii", "replace").strip()
    version = ""
    for args in (["--version"], ["version"]):
        proc = _sudo([path, *args], timeout=VERSION_PROBE_TIMEOUT_SECONDS, check=False)
        text = (proc.stdout + proc.stderr).decode("utf-8", "replace").strip()
        if proc.returncode == 0 and text:
            version = text.splitlines()[0].strip()
            break
    return {
        "cli_path": path,
        "cli_sha256": digest,
        "cli_size": int(size_text),
        "cli_version": version,
    }


def disable_telemt_cli(cli_path: str = TELEMT_CLI_PATH) -> int:
    """Make the installed CLI non-executable so its status probe fails.

    The file stays in place, so the panel's existence probe still answers and
    only the ``mtproxyl status --json`` probe fails. That is the per-protocol
    probe failure the unknown state is measured from: SSH and Docker stay
    healthy and the sibling protocols keep answering.

    Returns the original file mode, which :func:`restore_telemt_cli` restores.
    """
    path = _require_absolute_path(cli_path, "cli_path")
    if path in _DISABLED_CLI_MODES:
        raise FixtureError(f"telemt CLI at {path} is already disabled; restore it first")
    original = _file_mode(path)
    if original & 0o111 == 0:
        raise FixtureError(f"telemt CLI at {path} is not executable before disable (mode {original:04o})")
    disabled = original & ~0o111
    _DISABLED_CLI_MODES[path] = original
    _sudo(["chmod", f"{disabled:04o}", "--", path])
    actual = _file_mode(path)
    if actual != disabled:
        raise FixtureError(f"telemt CLI mode at {path} is {actual:04o}, expected {disabled:04o}")
    return original


def restore_telemt_cli(cli_path: str = TELEMT_CLI_PATH) -> int:
    """Restore the CLI mode recorded by :func:`disable_telemt_cli` and prove it."""
    path = _require_absolute_path(cli_path, "cli_path")
    original = _DISABLED_CLI_MODES.get(path)
    if original is None:
        raise FixtureError(f"telemt CLI at {path} was not disabled by this fixture")
    _sudo(["chmod", f"{original:04o}", "--", path])
    actual = _file_mode(path)
    if actual != original:
        raise FixtureError(f"telemt CLI mode at {path} is {actual:04o} after restore, expected {original:04o}")
    del _DISABLED_CLI_MODES[path]
    return original


@contextmanager
def telemt_cli_disabled(cli_path: str = TELEMT_CLI_PATH) -> Iterator[None]:
    """Disable the MTProxyL CLI for the block and restore it in ``finally``."""
    disable_telemt_cli(cli_path)
    try:
        yield
    finally:
        restore_telemt_cli(cli_path)


def _post_check(page: Any, base_url: str, csrf_token: str, server_id: int) -> Dict[str, Any]:
    url = base_url.rstrip("/") + f"/api/servers/{server_id}/check"
    result = api_post(page, url, {}, csrf_token)
    body = result.get("body")
    if result.get("status") != 200 or not isinstance(body, dict):
        raise FixtureError(
            f"POST /api/servers/{server_id}/check answered {result.get('status')}: {body!r}"
        )
    return body


def ensure_telemt_present(
    page: Any,
    base_url: str,
    csrf_token: str,
    server_id: int = 1,
) -> Dict[str, Any]:
    """Reuse an installed MTProxyL or install it through the panel endpoint.

    A telemt that is already running or stopped is reused. An explicitly
    absent telemt is installed through ``POST /api/servers/{id}/install`` and
    ``/check`` is polled a bounded number of times until the protocol reports
    running. An unmeasured state is never installed over and a protocol that
    does not reach running fails closed through :func:`require`.

    Returns an evidence record naming the measured states, the install HTTP
    status (``None`` when reused) and the installed CLI version evidence.
    """
    before = _post_check(page, base_url, csrf_token, server_id)
    require(
        before.get("connection") == "ok",
        f"server {server_id} check failed before ensuring telemt: "
        f"connection={before.get('connection')!r}",
    )
    state_before = protocol_state(before.get("protocols"), "telemt")
    record: Dict[str, Any] = {
        "server_id": server_id,
        "reused": False,
        "install_status": None,
        "state_before": state_before,
        "state_after": None,
    }
    if state_before == "running":
        record["reused"] = True
        record["state_after"] = "running"
        record.update(telemt_version_evidence())
        return record
    require(
        state_before == "absent",
        f"telemt state is {state_before!r}; refusing to reuse a stopped installation "
        "or install over an unmeasured protocol",
    )

    install_url = base_url.rstrip("/") + f"/api/servers/{server_id}/install"
    result = api_post(
        page,
        install_url,
        {"protocol": "telemt", "port": TELEMT_INSTALL_PORT},
        csrf_token,
        timeout=INSTALL_TIMEOUT_MS,
    )
    record["install_status"] = result.get("status")
    require(
        result.get("status") == 200,
        f"panel telemt install answered {result.get('status')}: {result.get('body')!r}",
    )

    deadline = time.monotonic() + CHECK_POLL_TIMEOUT_SECONDS
    state_after = "unknown"
    while True:
        after = _post_check(page, base_url, csrf_token, server_id)
        require(
            after.get("connection") == "ok",
            f"server {server_id} check failed while waiting for telemt: "
            f"connection={after.get('connection')!r}",
        )
        state_after = protocol_state(after.get("protocols"), "telemt")
        if state_after == "running" or time.monotonic() >= deadline:
            break
        time.sleep(CHECK_POLL_INTERVAL_SECONDS)
    record["state_after"] = state_after
    require(
        state_after == "running",
        f"telemt did not reach running after the panel install "
        f"(last state {state_after!r}, polled {CHECK_POLL_TIMEOUT_SECONDS:.0f}s)",
    )
    record.update(telemt_version_evidence())
    return record


# ── AWG container and binaries ───────────────────────────────────────


def select_awg_container(names: Iterable[str]) -> str:
    """Pick the one live AWG container name from host container names."""
    found = sorted({name.strip() for name in names if name.strip() in AWG_CONTAINER_NAMES})
    if len(found) != 1:
        raise FixtureError(
            f"expected exactly one AWG container among {sorted(AWG_CONTAINER_NAMES)}, found {found}"
        )
    return found[0]


def host_container_names() -> List[str]:
    """Return every container name Docker reports on the host."""
    out = _sudo(["docker", "ps", "-a", "--format", "{{.Names}}"]).stdout.decode("utf-8", "replace")
    return [line.strip() for line in out.splitlines() if line.strip()]


def awg_container(page: Any, base_url: str, csrf_token: str, server_id: int = 1) -> str:
    """Resolve the live AWG container name from ``/check`` and host Docker."""
    body = _post_check(page, base_url, csrf_token, server_id)
    require(
        body.get("connection") == "ok",
        f"server {server_id} check failed while resolving the AWG container: "
        f"connection={body.get('connection')!r}",
    )
    state = protocol_state(body.get("protocols"), "awg")
    require(
        state in ("running", "stopped"),
        f"AWG container must exist on the lifecycle host; /check reports {state!r}",
    )
    return select_awg_container(host_container_names())


def _container_binary_path(container: str, binary: str) -> str:
    proc = _sudo(
        ["docker", "exec", container, "sh", "-c", 'command -v "$1"', "sh", binary],
        check=False,
    )
    lines = proc.stdout.decode("utf-8", "replace").strip().splitlines()
    resolved = lines[0].strip() if lines else ""
    if proc.returncode != 0 or not resolved.startswith("/") or not _ABSOLUTE_PATH.match(resolved):
        raise FixtureError(
            f"cannot resolve {binary} inside container {container} (exit {proc.returncode})"
        )
    return resolved


def _container_test(container: str, flag: str, path: str) -> bool:
    proc = _sudo(
        ["docker", "exec", container, "sh", "-c", f'test {flag} "$1"', "sh", path],
        check=False,
    )
    return proc.returncode == 0


def hide_awg_binary(container: str, binary: str) -> str:
    """Move one AWG binary aside inside the disposable container.

    The binary is renamed in the same directory, so the container and its
    interface stay up and only the hidden command disappears. Hiding
    ``awg-quick`` makes the apply step fail after the config copy; hiding
    ``awg`` makes the running-interface observation unreadable.

    Returns the hidden path, which :func:`restore_awg_binary` restores.
    """
    if binary not in AWG_BINARIES:
        raise ValueError(f"binary must be one of {AWG_BINARIES}: {binary!r}")
    key = (container, binary)
    if key in _HIDDEN_AWG_BINARIES:
        raise FixtureError(f"{binary} in {container} is already hidden at {_HIDDEN_AWG_BINARIES[key]}")
    visible = _container_binary_path(container, binary)
    hidden = visible + HIDDEN_SUFFIX
    _sudo(["docker", "exec", container, "sh", "-c", 'mv "$1" "$2"', "sh", visible, hidden])
    # Record the hidden path before proving it, so a failed proof still leaves a
    # restore the caller's ``finally`` can run.
    _HIDDEN_AWG_BINARIES[key] = hidden
    if _container_test(container, "-x", visible):
        raise FixtureError(f"{visible} is still executable after hiding")
    if not _container_test(container, "-f", hidden):
        raise FixtureError(f"hidden binary {hidden} is missing inside container {container}")
    return hidden


def restore_awg_binary(container: str, binary: str) -> None:
    """Move a hidden AWG binary back and prove it is executable and on PATH."""
    if binary not in AWG_BINARIES:
        raise ValueError(f"binary must be one of {AWG_BINARIES}: {binary!r}")
    key = (container, binary)
    hidden = _HIDDEN_AWG_BINARIES.get(key)
    if hidden is None:
        raise FixtureError(f"{binary} in {container} is not hidden by this fixture")
    visible = hidden[: -len(HIDDEN_SUFFIX)]
    _sudo(["docker", "exec", container, "sh", "-c", 'mv "$1" "$2"', "sh", hidden, visible])
    if not _container_test(container, "-x", visible):
        raise FixtureError(f"{visible} is not executable after restore")
    resolved = _container_binary_path(container, binary)
    if resolved != visible:
        raise FixtureError(f"{binary} in {container} resolves to {resolved} after restore, expected {visible}")
    del _HIDDEN_AWG_BINARIES[key]


def restore_awg_binaries(container: str) -> None:
    """Restore every binary this fixture hid in ``container``, reporting all failures."""
    errors: List[str] = []
    pending = [key for key in list(_HIDDEN_AWG_BINARIES) if key[0] == container]
    for cname, binary in pending:
        try:
            restore_awg_binary(cname, binary)
        except FixtureError as exc:
            errors.append(str(exc))
    if errors:
        raise FixtureError("; ".join(errors))


@contextmanager
def awg_binary_hidden(container: str, binary: str) -> Iterator[None]:
    """Hide one AWG binary for the block and restore it in ``finally``."""
    hide_awg_binary(container, binary)
    try:
        yield
    finally:
        restore_awg_binary(container, binary)
