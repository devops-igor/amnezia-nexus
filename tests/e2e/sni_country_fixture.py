"""Controlled country SNI workflow fixture for the hosted Lifecycle E2E (issue #1141).

Builds on ``tests.e2e.sni_fixture`` (issue #1135) without modifying it. It owns
three disposable-runner facts the integrated country-aware Find Best SNIs
workflow needs:

* two locally bound policy-domain literals whose embedded-GeoDB country is
  ``de``, so one panel server row resolves its country through the real
  ``geodb.Lookup`` path and a host replacement changes the bound identity while
  keeping the same country catalog applicable;
* one controlled retained catalog snapshot for that country with two reference
  candidates (the global fixture target and one reference-only host that is not
  in REALITY_SCAN_DOMAINS);
* marker-scoped SQLite seeding and cleanup in the panel container's database,
  because the product intentionally exposes no catalog import path while the
  owner licence switch is disabled.

Every host mutation is confined to the disposable runner and fails closed. The
module performs no probe and no third-party network request.
"""

from __future__ import annotations

import json
import os
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from tests.e2e import sni_catalog_refresh_fixture as catalog_refresh
from tests.e2e import sni_country_db as dbseed
from tests.e2e import sni_fixture as fixture

COUNTRY = "de"
PRIMARY_HOST = "2.27.154.64"
REPLACEMENT_HOST = "2.27.166.64"
CONTROLLED_HOSTS = (PRIMARY_HOST, REPLACEMENT_HOST)
HOST_INTERFACE = "nexus-sni-ct0"
# Linux IFNAMSIZ includes the terminating NUL, so a usable name is <= 15 bytes.
HOST_INTERFACE_MAX = 15
HOST_OWNERSHIP_PATH = fixture.STATE_DIR / "country-hosts.json"
HOST_OWNERSHIP_TAG = "nexus-sni-country-hosts"
REFERENCE_HOST = "sni-reference-only.sni-fixture.test"
CATALOG_OK_HOST = fixture.OK_HOST
CATALOG_ENTRIES = ((fixture.OK_HOST, 1000), (REFERENCE_HOST, 2000))
PLANNED_DNS_EXTRA = {REFERENCE_HOST: [fixture.DEAD_ADDRESS]}
DB_SCRIPT = Path(__file__).resolve().with_name("sni_country_db.py")
DOCKER_INSPECT_FORMAT = (
    '{{range .Mounts}}{{if eq .Destination "/app/data"}}{{.Source}}{{end}}{{end}}'
)


class CountryFixtureUnavailable(RuntimeError):
    """The disposable-runner preconditions for the country fixture are not met."""


def snapshot_month(now: Optional[datetime] = None) -> str:
    """Return the current UTC YYYYMM snapshot name (fresh under SnapshotStale)."""
    moment = now or datetime.now(timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y%m")


def snapshot_stale(snapshot: str, now: Optional[datetime] = None) -> bool:
    """Mirror snicatalog.SnapshotStale so the seed cannot become stale silently."""
    if len(snapshot) != 6 or not snapshot.isdigit() or not 1 <= int(snapshot[4:]) <= 12:
        return True
    year, month = int(snapshot[:4]), int(snapshot[4:])
    month += 2
    year += (month - 1) // 12
    month = (month - 1) % 12 + 1
    stale_from = datetime(year, month, 15, tzinfo=timezone.utc)
    moment = now or datetime.now(timezone.utc)
    return moment.astimezone(timezone.utc) >= stale_from


def snapshot_source_url(snapshot: str) -> str:
    """Return the fixture-owned provenance URL stored for the seeded snapshot."""
    return f"{dbseed.CATALOG_SOURCE_PREFIX}/{COUNTRY}/{snapshot}.csv.gz"


def seed_environment(now: Optional[datetime] = None) -> Dict[str, Any]:
    """Return the closed catalog seed record used for one run."""
    moment = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    snapshot = snapshot_month(moment)
    return {
        "country": COUNTRY,
        "snapshot": snapshot,
        "source_url": snapshot_source_url(snapshot),
        "imported_at": moment.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "entries": [f"{host}:{bucket}" for host, bucket in CATALOG_ENTRIES],
    }


def _run(cmd: List[str], check: bool = True) -> subprocess.CompletedProcess:
    """Run one host command with a bounded timeout."""
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if check and result.returncode != 0:
        raise CountryFixtureUnavailable(
            f"{cmd[0]} exited {result.returncode}: {(result.stderr or '').strip()[:200]}"
        )
    return result


def _sudo(cmd: List[str], check: bool = True) -> subprocess.CompletedProcess:
    """Run one host command through passwordless sudo."""
    return _run(["sudo", "-n", *cmd], check=check)


# ── Host address ownership ───────────────────────────────────────────


def _new_host_ownership() -> Dict[str, object]:
    return {
        "schema": 1,
        "fixture": HOST_OWNERSHIP_TAG,
        "interface": HOST_INTERFACE,
        "addresses": list(CONTROLLED_HOSTS),
    }


def read_host_ownership() -> Optional[Dict[str, object]]:
    """Return validated host-address ownership metadata, or None when absent."""
    try:
        data = json.loads(HOST_OWNERSHIP_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if (
        not isinstance(data, dict)
        or data.get("schema") != 1
        or data.get("fixture") != HOST_OWNERSHIP_TAG
        or data.get("interface") != HOST_INTERFACE
        or list(data.get("addresses") or []) != list(CONTROLLED_HOSTS)
    ):
        return None
    return data


def _write_host_ownership() -> None:
    HOST_OWNERSHIP_PATH.parent.mkdir(parents=True, exist_ok=True)
    temp = HOST_OWNERSHIP_PATH.with_suffix(".tmp")
    temp.write_text(
        json.dumps(_new_host_ownership(), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.replace(temp, HOST_OWNERSHIP_PATH)


def _host_interface_exists() -> bool:
    shown = _run(["ip", "link", "show", HOST_INTERFACE], check=False)
    if shown.returncode == 0:
        return True
    message = f"{shown.stdout or ''}{shown.stderr or ''}".strip().lower()
    if "does not exist" in message or "cannot find device" in message:
        return False
    raise CountryFixtureUnavailable(
        f"cannot inspect interface {HOST_INTERFACE}: {message[:200]!r}"
    )


def _route_line(address: str) -> str:
    lines = _run(["ip", "route", "get", address]).stdout.strip().splitlines()
    return lines[0].strip() if lines else ""


def assert_local_routes() -> Dict[str, str]:
    """Assert every controlled server host literal is a local address."""
    observed: Dict[str, str] = {}
    for address in CONTROLLED_HOSTS:
        line = _route_line(address)
        if not line.startswith(f"local {address} "):
            raise CountryFixtureUnavailable(
                f"{address} is not bound locally (ip route get: {line!r}); refusing to use it"
            )
        observed[address] = line
    return observed


def prepare_host_addresses() -> Dict[str, str]:
    """Bind the controlled GeoDB host literals on the owned dummy interface."""
    if not 0 < len(HOST_INTERFACE) <= HOST_INTERFACE_MAX:
        raise CountryFixtureUnavailable(
            f"HOST_INTERFACE {HOST_INTERFACE!r} exceeds Linux IFNAMSIZ-1 ({HOST_INTERFACE_MAX})"
        )
    ownership = read_host_ownership()
    if not _host_interface_exists():
        if ownership is not None:
            # A previous run created ownership metadata but not the interface:
            # rewriting it re-claims the exact same resources.
            ownership = None
        for address in CONTROLLED_HOSTS:
            line = _route_line(address)
            if line.startswith(f"local {address} "):
                raise CountryFixtureUnavailable(
                    f"{address} is already local ({line!r}) and not fixture-owned; refusing"
                )
        _write_host_ownership()
        _sudo(["ip", "link", "add", HOST_INTERFACE, "type", "dummy"])
        _sudo(["ip", "link", "set", HOST_INTERFACE, "up"])
    elif ownership is None:
        raise CountryFixtureUnavailable(
            f"interface {HOST_INTERFACE} already exists and is not fixture-owned; refusing"
        )
    for address in CONTROLLED_HOSTS:
        _sudo(["ip", "addr", "replace", f"{address}/32", "dev", HOST_INTERFACE])
    return assert_local_routes()


def remove_host_addresses() -> str:
    """Remove the owned dummy interface and its ownership metadata."""
    ownership = read_host_ownership()
    if ownership is None:
        if _host_interface_exists():
            return "not-owned"
        return "already-removed"
    if not _host_interface_exists():
        HOST_OWNERSHIP_PATH.unlink(missing_ok=True)
        return "already-removed"
    _sudo(["ip", "link", "del", HOST_INTERFACE])
    if _host_interface_exists():
        raise CountryFixtureUnavailable(f"{HOST_INTERFACE} was not removed")
    HOST_OWNERSHIP_PATH.unlink(missing_ok=True)
    return "removed"


def host_cleanup_complete(value: str) -> bool:
    """Whether one host-address cleanup result is a confirmed-complete value."""
    return value.startswith(("removed", "already-removed", "not-owned"))


# ── Panel database fixture rows ──────────────────────────────────────


def panel_db_path() -> str:
    """Resolve the panel container's SQLite database path on the runner host."""
    inspected = _run(
        ["docker", "inspect", "-f", DOCKER_INSPECT_FORMAT, "amnezia-panel"], check=False
    )
    lines = (inspected.stdout or "").strip().splitlines()
    source = lines[0].strip() if lines else ""
    if inspected.returncode != 0 or not source:
        raise CountryFixtureUnavailable(
            "amnezia-panel has no /app/data mount; refusing to locate its database"
        )
    db_path = os.path.join(source, "panel.db")
    if not os.path.isabs(db_path):
        raise CountryFixtureUnavailable(f"panel database path {db_path!r} is not absolute")
    return db_path


def _db_json(args: List[str]) -> Dict[str, Any]:
    result = _sudo(["python3", str(DB_SCRIPT), *args])
    try:
        payload = json.loads((result.stdout or "").strip().splitlines()[-1])
    except (ValueError, IndexError) as exc:
        raise CountryFixtureUnavailable(
            f"panel database fixture returned invalid JSON: {(result.stdout or '')[:200]!r}"
        ) from exc
    if not isinstance(payload, dict):
        raise CountryFixtureUnavailable("panel database fixture returned a non-object payload")
    return payload


def seed_catalog(db_path: str, seed: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Write the controlled country snapshot and its reference entries."""
    record = seed or seed_environment()
    if not seed_is_fresh(record):
        raise CountryFixtureUnavailable("refusing to seed a stale or invalid snapshot month")
    return _db_json(
        [
            "seed",
            db_path,
            record["country"],
            record["snapshot"],
            record["source_url"],
            record["imported_at"],
            *record["entries"],
        ]
    )


def seed_is_fresh(seed: Dict[str, Any]) -> bool:
    """Whether one seed record names a valid, non-stale fixture country snapshot."""
    snapshot = str(seed.get("snapshot") or "")
    source = str(seed.get("source_url") or "")
    return (
        seed.get("country") == COUNTRY
        and not snapshot_stale(snapshot)
        and source.startswith(f"{dbseed.CATALOG_SOURCE_PREFIX}/{COUNTRY}/")
        and len(seed.get("entries") or []) == len(CATALOG_ENTRIES)
    )


def _refresh_configured() -> bool:
    """Whether the hosted catalog refresh fixture base is configured."""
    return bool(os.environ.get(catalog_refresh.BASE_URL_ENV, "").strip())


def remove_fixture(db_path: str) -> Dict[str, Any]:
    """Remove every fixture-owned database row and return its cleanup summary.

    A hosted panel refresh stores the fixture-served country snapshot under the
    fixture HTTP base rather than the seeded marker, so that country is removed
    with its own owned source prefix in the same pass.
    """
    removed = _db_json(["remove", db_path, COUNTRY, dbseed.SERVER_NAME_PREFIX])
    if _refresh_configured():
        removed["refresh"] = _db_json(
            [
                "remove",
                db_path,
                catalog_refresh.COUNTRY,
                dbseed.SERVER_NAME_PREFIX,
                catalog_refresh.source_prefix(),
            ]
        )
    return removed


def fixture_status(db_path: str) -> Dict[str, Any]:
    """Report the fixture-owned database rows currently present."""
    status = _db_json(["status", db_path, COUNTRY, dbseed.SERVER_NAME_PREFIX])
    if _refresh_configured():
        refresh = _db_json(
            [
                "status",
                db_path,
                catalog_refresh.COUNTRY,
                dbseed.SERVER_NAME_PREFIX,
                catalog_refresh.source_prefix(),
            ]
        )
        status["refresh_snapshots"] = int(refresh.get("fixture_snapshots") or 0)
        status["refresh_entries"] = int(refresh.get("entries") or 0)
    return status


def get_fingerprint(db_path: str, server_id: int) -> Optional[str]:
    """Return the stored known_hosts fingerprint of one fixture server."""
    return _db_json(["fingerprint-get", db_path, str(int(server_id))]).get("fingerprint")


def set_fingerprint(db_path: str, server_id: int, fingerprint: str) -> Dict[str, Any]:
    """Replace the stored known_hosts fingerprint of one fixture server."""
    return _db_json(["fingerprint-set", db_path, str(int(server_id)), fingerprint])


def cleanup_failures(status: Dict[str, Any]) -> List[str]:
    """Return the fixture-owned database rows a cleanup did not remove."""
    failures: List[str] = []
    if int(status.get("fixture_snapshots") or 0) != 0:
        failures.append("catalog_snapshot")
    if int(status.get("entries") or 0) != 0:
        failures.append("catalog_entries")
    if int(status.get("refresh_snapshots") or 0) != 0:
        failures.append("refresh_catalog_snapshot")
    if int(status.get("refresh_entries") or 0) != 0:
        failures.append("refresh_catalog_entries")
    if status.get("fixture_servers"):
        failures.append("servers")
    related = status.get("related") or {}
    for table, count in sorted(related.items()):
        if int(count or 0) != 0:
            failures.append(table)
    return failures


def assert_cleanup_complete(status: Dict[str, Any]) -> None:
    """Raise unless every fixture-owned database row is gone."""
    failures = cleanup_failures(status)
    if failures:
        raise CountryFixtureUnavailable(
            f"country fixture database cleanup is incomplete: {', '.join(failures)}: {status}"
        )


def resolve_control_credentials() -> Dict[str, str]:
    """Read the runner SSH account/key the hosted lifecycle workflow provides."""
    user = os.environ.get("E2E_SERVER_SSH_USER", "").strip() or "ubuntu"
    key_path = os.environ.get("E2E_SERVER_SSH_KEY", "").strip() or str(
        Path.home() / ".ssh" / "id_ed25519"
    )
    try:
        key_text = Path(key_path).read_text(encoding="utf-8")
    except OSError as exc:
        raise CountryFixtureUnavailable(
            f"controlled server SSH key {key_path!r} is not readable: {exc}"
        ) from exc
    if "PRIVATE KEY" not in key_text:
        raise CountryFixtureUnavailable(f"{key_path!r} is not a private key")
    return {"username": user, "private_key": key_text, "key_path": key_path}
