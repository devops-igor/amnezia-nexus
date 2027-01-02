"""Host-side fixtures for the panel-management process suites.

Helpers act on the disposable lifecycle runner (also the managed host) through
passwordless sudo, planting host faults the panel's own SSH/Docker path turns
into behaviour under test. Mutations record their before-state and restore even
on setup failure; an unprovable restore raises instead of returning.
"""

from __future__ import annotations

import re
import subprocess
import time
from contextlib import contextmanager
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple

from tests.e2e.api import api_post
from tests.e2e.prerequisites import require
from tests.e2e.protocol_state import protocol_state

TELEMT_CLI_PATH = "/usr/local/bin/mtproxyl"
TELEMT_SETTINGS_PATH = "/opt/mtproxyl/settings.conf"
TELEMT_INSTALL_PORT = "443"

# The AWG container names the panel accepts; the live one is resolved from the host.
AWG_CONTAINER_NAMES = ("amnezia-awg2", "amnezia-awg", "amnezia-awg-legacy")
AWG_BINARIES = ("awg-quick", "awg")
HIDDEN_SUFFIX = ".e2e-hidden"

# The panel's install route and install handler bound the request context to
# middleware.InstallRequestTimeout (15 minutes, internal/middleware/timeout.go).
# A shorter client timeout aborts an install the panel is still running and
# cancels the handler's own context, so the client waits out the server's full
# allowance plus a small response grace.
PANEL_INSTALL_ALLOWANCE_MS = 15 * 60 * 1000
INSTALL_RESPONSE_GRACE_MS = 60 * 1000
INSTALL_TIMEOUT_MS = PANEL_INSTALL_ALLOWANCE_MS + INSTALL_RESPONSE_GRACE_MS
CHECK_POLL_TIMEOUT_SECONDS = 120.0
CHECK_POLL_INTERVAL_SECONDS = 3.0
HOST_COMMAND_TIMEOUT_SECONDS = 60
VERSION_PROBE_TIMEOUT_SECONDS = 15

_ABSOLUTE_PATH = re.compile(r"^/[A-Za-z0-9_./+-]+$")

_DISABLED_CLI_MODES: Dict[str, Tuple[str, int]] = {}
_HIDDEN_AWG_BINARIES: Dict[Tuple[str, str], Tuple[str, str, bool]] = {}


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


def _resolve_referent(path: str) -> str:
    """Resolve the one target object a host path names, keeping symlinks links."""
    out = _sudo(["readlink", "-f", "--", path]).stdout.decode("utf-8", "replace").strip()
    if not out.startswith("/") or not _ABSOLUTE_PATH.match(out) or ".." in out.split("/"):
        raise FixtureError(f"cannot resolve host referent of {path}: {out!r}")
    return out


def _file_mode(path: str) -> int:
    out = _sudo(["stat", "-c", "%a", "--", path]).stdout.decode("ascii", "replace").strip()
    try:
        return int(out, 8)
    except ValueError as exc:
        raise FixtureError(f"unexpected stat mode {out!r} for {path}") from exc


def _cleanup_failure(cleanup: Callable[[], object]) -> Optional[str]:
    """Run one compensation step, returning its error message instead of hiding it."""
    try:
        cleanup()
    except FixtureError as exc:
        return str(exc)
    return None


# ── MTProxyL (telemt) ────────────────────────────────────────────────


def telemt_version_evidence(cli_path: str = TELEMT_CLI_PATH) -> Dict[str, Any]:
    """Record referent digest/size and the optional CLI version text (never invented)."""
    path = _require_absolute_path(cli_path, "cli_path")
    referent = _resolve_referent(path)
    digest = _sudo(["sha256sum", "--", referent]).stdout.decode("ascii", "replace").split()[0]
    size_text = (
        _sudo(["stat", "-c", "%s", "--", referent]).stdout.decode("ascii", "replace").strip()
    )
    version = ""
    for args in (["--version"], ["version"]):
        proc = _sudo([path, *args], timeout=VERSION_PROBE_TIMEOUT_SECONDS, check=False)
        text = (proc.stdout + proc.stderr).decode("utf-8", "replace").strip()
        if proc.returncode == 0 and text:
            version = text.splitlines()[0].strip()
            break
    return {
        "cli_path": path,
        "cli_referent": referent,
        "cli_sha256": digest,
        "cli_size": int(size_text),
        "cli_version": version,
    }


def disable_telemt_cli(cli_path: str = TELEMT_CLI_PATH) -> int:
    """Make the CLI referent non-executable without changing a symlink.

    A failed verification or lost command ack restores the original mode.
    """
    path = _require_absolute_path(cli_path, "cli_path")
    if path in _DISABLED_CLI_MODES:
        raise FixtureError(f"telemt CLI at {path} is already disabled; restore it first")
    referent = _resolve_referent(path)
    if any(owned == referent for owned, _ in _DISABLED_CLI_MODES.values()):
        raise FixtureError(f"telemt CLI target {referent} is already disabled through another path")
    original = _file_mode(referent)
    if original & 0o111 == 0:
        raise FixtureError(
            f"telemt CLI at {referent} is not executable before disable (mode {original:04o})"
        )
    disabled = original & ~0o111
    _DISABLED_CLI_MODES[path] = (referent, original)
    try:
        _sudo(["chmod", f"{disabled:04o}", "--", referent])
        actual = _file_mode(referent)
        if actual != disabled:
            raise FixtureError(
                f"telemt CLI mode at {referent} is {actual:04o}, expected {disabled:04o}"
            )
    except BaseException as exc:
        cleanup = _cleanup_failure(lambda: restore_telemt_cli(path))
        if cleanup is not None:
            raise FixtureError(f"{exc}; restoring {referent} failed: {cleanup}") from exc
        raise
    return original


def restore_telemt_cli(cli_path: str = TELEMT_CLI_PATH) -> int:
    """Restore the recorded CLI target mode and prove referent and mode."""
    path = _require_absolute_path(cli_path, "cli_path")
    owned = _DISABLED_CLI_MODES.get(path)
    if owned is None:
        raise FixtureError(f"telemt CLI at {path} was not disabled by this fixture")
    referent, original = owned
    if _resolve_referent(path) != referent:
        raise FixtureError(f"telemt CLI at {path} no longer resolves to {referent}")
    _sudo(["chmod", f"{original:04o}", "--", referent])
    actual = _file_mode(referent)
    if actual != original:
        raise FixtureError(
            f"telemt CLI mode at {referent} is {actual:04o} after restore, expected {original:04o}"
        )
    del _DISABLED_CLI_MODES[path]
    return original


def _restore_telemt_if_owned(path: str) -> None:
    if path in _DISABLED_CLI_MODES:
        restore_telemt_cli(path)


@contextmanager
def telemt_cli_disabled(cli_path: str = TELEMT_CLI_PATH) -> Iterator[None]:
    """Disable the CLI for the block and restore it even if setup fails after mutation."""
    path = _require_absolute_path(cli_path, "cli_path")
    try:
        disable_telemt_cli(path)
        yield
    except BaseException as exc:
        cleanup = _cleanup_failure(lambda: _restore_telemt_if_owned(path))
        if cleanup is not None:
            raise FixtureError(f"{exc}; restoring {path} failed: {cleanup}") from exc
        raise
    else:
        restore_telemt_cli(path)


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
    """Reuse a running MTProxyL or install an absent one through the panel.

    ``/check`` polls until running; stopped or unmeasured states fail closed.
    Returns measured states, install status and CLI version evidence.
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


_PROBE_TAG = "e2e-container-probe"
_PROBE_SCRIPT = (
    'test {flag} "$1"; rc=$?; if [ "$rc" -gt 1 ]; then exit "$rc"; fi; '
    'if [ "$rc" -eq 0 ]; then echo {tag}:present; else echo {tag}:absent; fi'
)
_PROBE_RESULTS = {f"{_PROBE_TAG}:present\n": True, f"{_PROBE_TAG}:absent\n": False}


def _container_test(container: str, flag: str, path: str) -> bool:
    """Return an explicit probe verdict; a failed observation raises, never absence."""
    script = _PROBE_SCRIPT.format(flag=flag, tag=_PROBE_TAG)
    proc = _sudo(["docker", "exec", container, "sh", "-c", script, "sh", path], check=False)
    out, err = (proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace"))
    if proc.returncode or err or out not in _PROBE_RESULTS:
        raise FixtureError(
            f"probe {flag} {path} in {container}: exit {proc.returncode} {out!r} {err!r}"
        )
    return _PROBE_RESULTS[out]


def hide_awg_binary(container: str, binary: str) -> str:
    """Move one AWG binary aside inside the disposable container.

    Ownership is recorded before the move and stays pending until the rename is
    proven settled; a path snapshot alone never releases it.
    """
    if binary not in AWG_BINARIES:
        raise ValueError(f"binary must be one of {AWG_BINARIES}: {binary!r}")
    key = (container, binary)
    if key in _HIDDEN_AWG_BINARIES:
        owned_hidden = _HIDDEN_AWG_BINARIES[key][1]
        raise FixtureError(f"{binary} in {container} is already hidden at {owned_hidden}")
    visible = _container_binary_path(container, binary)
    hidden = visible + HIDDEN_SUFFIX
    if _container_test(container, "-e", hidden):
        raise FixtureError(f"refusing to overwrite existing path {hidden} in {container}")
    _HIDDEN_AWG_BINARIES[key] = (visible, hidden, True)
    try:
        _sudo(["docker", "exec", container, "sh", "-c", 'mv "$1" "$2"', "sh", visible, hidden])
        if _container_test(container, "-x", visible):
            raise FixtureError(f"{visible} is still executable after hiding")
        if not _container_test(container, "-f", hidden):
            raise FixtureError(f"hidden binary {hidden} is missing inside container {container}")
        _HIDDEN_AWG_BINARIES[key] = (visible, hidden, False)
    except BaseException as exc:
        cleanup = _cleanup_failure(lambda: _reconcile_hidden_awg(container, binary))
        if cleanup is not None:
            raise FixtureError(
                f"{exc}; restoring {binary} in {container} failed: {cleanup}"
            ) from exc
        raise
    return hidden


def _reconcile_hidden_awg(container: str, binary: str) -> None:
    """Settle a dispatched hide against both paths; never clear on a snapshot."""
    key = (container, binary)
    owned = _HIDDEN_AWG_BINARIES.get(key)
    if owned is None:
        return
    visible, hidden, pending = owned
    visible_ok = _container_test(container, "-x", visible)
    hidden_ok = _container_test(container, "-f", hidden)
    if visible_ok == hidden_ok:
        raise FixtureError(
            f"cannot reconcile {binary} in {container}: visible={visible_ok}, hidden={hidden_ok}"
        )
    if not hidden_ok:
        if pending or not _awg_restored(container, binary, visible, hidden):
            raise FixtureError(
                f"cannot reconcile {binary} in {container}: hide effect unsettled; ownership retained"
            )
        del _HIDDEN_AWG_BINARIES[key]
        return
    _HIDDEN_AWG_BINARIES[key] = (visible, hidden, False)
    restore_awg_binary(container, binary)


def _awg_restored(container: str, binary: str, visible: str, hidden: str) -> bool:
    try:
        return (
            _container_test(container, "-x", visible)
            and not _container_test(container, "-f", hidden)
            and _container_binary_path(container, binary) == visible
        )
    except FixtureError:
        return False


def restore_awg_binary(container: str, binary: str) -> None:
    """Move a hidden AWG binary back and prove it is executable and on PATH."""
    if binary not in AWG_BINARIES:
        raise ValueError(f"binary must be one of {AWG_BINARIES}: {binary!r}")
    key = (container, binary)
    owned = _HIDDEN_AWG_BINARIES.get(key)
    if owned is None:
        raise FixtureError(f"{binary} in {container} is not hidden by this fixture")
    visible, hidden, pending = owned
    if pending:
        return _reconcile_hidden_awg(container, binary)
    try:
        _sudo(["docker", "exec", container, "sh", "-c", 'mv "$1" "$2"', "sh", hidden, visible])
    except HostCommandError as exc:
        if _awg_restored(container, binary, visible, hidden):
            del _HIDDEN_AWG_BINARIES[key]
            return
        raise FixtureError(f"restoring {binary} in {container} left it hidden: {exc}") from exc
    if not _container_test(container, "-x", visible):
        raise FixtureError(f"{visible} is not executable after restore")
    if _container_test(container, "-f", hidden):
        raise FixtureError(f"hidden path {hidden} still exists after restore")
    resolved = _container_binary_path(container, binary)
    if resolved != visible:
        raise FixtureError(
            f"{binary} in {container} resolves to {resolved} after restore, expected {visible}"
        )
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


def _restore_awg_if_hidden(container: str, binary: str) -> None:
    if (container, binary) in _HIDDEN_AWG_BINARIES:
        restore_awg_binary(container, binary)


@contextmanager
def awg_binary_hidden(container: str, binary: str) -> Iterator[None]:
    """Hide one AWG binary for the block and restore it even if setup fails."""
    try:
        hide_awg_binary(container, binary)
        yield
    except BaseException as exc:
        cleanup = _cleanup_failure(lambda: _restore_awg_if_hidden(container, binary))
        if cleanup is not None:
            raise FixtureError(
                f"{exc}; restoring {binary} in {container} failed: {cleanup}"
            ) from exc
        raise
    else:
        restore_awg_binary(container, binary)
