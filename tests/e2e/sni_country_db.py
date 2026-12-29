"""SQLite fixture seeding/cleanup for the controlled country SNI E2E (issue #1141).

The hosted Lifecycle E2E panel container stores its SQLite database on a named
docker volume. The product has no API that imports a catalog snapshot while the
owner licence switch is disabled, so this fixture module writes one controlled
country snapshot and its reference candidates directly into the panel database,
and removes exactly the rows it owns afterwards. It never touches another
country's catalog rows or a server whose name does not carry the fixture prefix.

Run as a standalone script (``python3 sni_country_db.py <command> <db_path> ...``)
so the test helper can invoke it through ``sudo -n python3`` against the
root-owned docker volume file. Standard library only.
"""

from __future__ import annotations

import json
import re
import sqlite3
import sys
from typing import Any, Dict, List, Optional

CATALOG_SOURCE_PREFIX = "https://sni-fixture.invalid/crux-country"
SERVER_NAME_PREFIX = "sni-country-e2e-"
SERVER_TABLES = (
    "user_connections",
    "backend_tunnels",
    "awg_ip_allocations",
    "peer_lifecycle",
    "sni_evidence_cache",
    "sni_server_authorizations",
    "sni_server_authorization_generations",
    "known_hosts",
    "servers",
)

_HOSTNAME = re.compile(r"^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$")


class FixtureSeedError(ValueError):
    """A fixture seed or cleanup request violated its closed contract."""


def _connect(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path, timeout=15)
    conn.execute("PRAGMA busy_timeout=15000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _valid_country(country: str) -> bool:
    return len(country) == 2 and country.isalpha() and country.islower()


def _valid_snapshot(snapshot: str) -> bool:
    return len(snapshot) == 6 and snapshot.isdigit() and 1 <= int(snapshot[4:]) <= 12


def _parse_entries(raw_entries: List[str]) -> List[tuple[str, int]]:
    entries: List[tuple[str, int]] = []
    seen = set()
    for raw in raw_entries:
        host, sep, bucket = raw.partition(":")
        if not sep:
            raise FixtureSeedError(f"entry {raw!r} is not host:bucket")
        host = host.strip().lower()
        if not _HOSTNAME.match(host):
            raise FixtureSeedError(f"entry hostname {host!r} is not a valid DNS hostname")
        try:
            parsed = int(bucket)
        except ValueError as exc:
            raise FixtureSeedError(f"entry bucket {bucket!r} is not an integer") from exc
        if parsed <= 0:
            raise FixtureSeedError(f"entry bucket {parsed} must be positive")
        if host in seen:
            raise FixtureSeedError(f"duplicate fixture entry {host!r}")
        seen.add(host)
        entries.append((host, parsed))
    if not entries:
        raise FixtureSeedError("at least one fixture catalog entry is required")
    return entries


def seed(
    db_path: str,
    country: str,
    snapshot: str,
    source_url: str,
    imported_at: str,
    raw_entries: List[str],
) -> Dict[str, Any]:
    """Replace this fixture's country snapshot and entries after a guard check."""
    if not _valid_country(country):
        raise FixtureSeedError(f"country {country!r} is not a lowercase two-letter code")
    if not _valid_snapshot(snapshot):
        raise FixtureSeedError(f"snapshot {snapshot!r} is not a YYYYMM month")
    prefix = f"{CATALOG_SOURCE_PREFIX}/{country}/"
    if not source_url.startswith(prefix):
        raise FixtureSeedError(
            f"source_url {source_url!r} is outside the fixture catalog marker {prefix!r}"
        )
    if not imported_at.strip():
        raise FixtureSeedError("imported_at is required")
    entries = _parse_entries(raw_entries)

    conn = _connect(db_path)
    try:
        with conn:
            rows = conn.execute(
                "SELECT snapshot, source_url FROM sni_catalog_snapshots WHERE country = ?",
                (country,),
            ).fetchall()
            for stored_snapshot, stored_source in rows:
                if not str(stored_source or "").startswith(prefix):
                    raise FixtureSeedError(
                        "refusing to overwrite a retained catalog snapshot that is not "
                        f"fixture-owned (country={country}, snapshot={stored_snapshot})"
                    )
            conn.execute("DELETE FROM sni_catalog_entries WHERE country = ?", (country,))
            conn.execute("DELETE FROM sni_catalog_snapshots WHERE country = ?", (country,))
            conn.execute(
                "INSERT INTO sni_catalog_snapshots "
                "(country, snapshot, source_url, imported_at, entry_count) VALUES (?, ?, ?, ?, ?)",
                (country, snapshot, source_url, imported_at, len(entries)),
            )
            conn.executemany(
                "INSERT INTO sni_catalog_entries (country, hostname, popularity_bucket) "
                "VALUES (?, ?, ?)",
                [(country, host, bucket) for host, bucket in entries],
            )
        stored = conn.execute(
            "SELECT snapshot, source_url, entry_count FROM sni_catalog_snapshots "
            "WHERE country = ?",
            (country,),
        ).fetchone()
        return {
            "seeded": True,
            "country": country,
            "snapshot": stored[0],
            "source_url": stored[1],
            "entry_count": stored[2],
            "entries": [host for host, _bucket in entries],
        }
    finally:
        conn.close()


def _fixture_server_ids(conn: sqlite3.Connection, server_prefix: str) -> List[int]:
    rows = conn.execute(
        "SELECT id FROM servers WHERE name LIKE ? ORDER BY id",
        (server_prefix + "%",),
    ).fetchall()
    return [int(row[0]) for row in rows]


def _owned_source_prefix(country: str, source_prefix: Optional[str]) -> str:
    """Return the source_url prefix that marks fixture-owned snapshots.

    The seeded country snapshot carries the fixture marker. A panel refresh
    downloads from the hosted fixture HTTP server instead, so its stored
    source_url names that base; the caller passes that base as the prefix so
    cleanup still recognises exactly the rows it owns.
    """
    if source_prefix is None:
        return f"{CATALOG_SOURCE_PREFIX}/{country}/"
    trimmed = source_prefix.strip()
    if not trimmed.startswith(("http://", "https://")) or not trimmed.endswith("/"):
        raise FixtureSeedError(f"source_prefix {source_prefix!r} is not an http(s) base URL prefix")
    return trimmed


def remove(
    db_path: str,
    country: str,
    server_prefix: str = SERVER_NAME_PREFIX,
    source_prefix: Optional[str] = None,
) -> Dict[str, Any]:
    """Delete exactly this fixture's catalog rows and fixture-named servers."""
    if not _valid_country(country):
        raise FixtureSeedError(f"country {country!r} is not a lowercase two-letter code")
    if not server_prefix:
        raise FixtureSeedError("server_prefix is required")
    prefix = _owned_source_prefix(country, source_prefix)
    conn = _connect(db_path)
    try:
        with conn:
            fixture_snapshots = conn.execute(
                "SELECT snapshot FROM sni_catalog_snapshots WHERE country = ? AND source_url LIKE ?",
                (country, prefix + "%"),
            ).fetchall()
            removed_entries = 0
            if fixture_snapshots:
                removed_entries = conn.execute(
                    "DELETE FROM sni_catalog_entries WHERE country = ?",
                    (country,),
                ).rowcount
                conn.execute(
                    "DELETE FROM sni_catalog_snapshots WHERE country = ? AND source_url LIKE ?",
                    (country, prefix + "%"),
                )
            server_ids = _fixture_server_ids(conn, server_prefix)
            removed_servers: Dict[str, int] = {}
            if server_ids:
                placeholders = ",".join("?" for _ in server_ids)
                for table in SERVER_TABLES:
                    removed_servers[table] = conn.execute(
                        (
                            f"DELETE FROM {table} WHERE server_id IN ({placeholders})"
                            if table != "servers"
                            else f"DELETE FROM {table} WHERE id IN ({placeholders})"
                        ),
                        server_ids,
                    ).rowcount
        remaining = conn.execute(
            "SELECT COUNT(*) FROM sni_catalog_snapshots WHERE country = ? AND source_url LIKE ?",
            (country, prefix + "%"),
        ).fetchone()[0]
        remaining_servers = _fixture_server_ids(conn, server_prefix)
        return {
            "removed_snapshots": len(fixture_snapshots),
            "removed_entries": removed_entries,
            "removed_servers": removed_servers,
            "fixture_snapshot_remaining": int(remaining),
            "fixture_servers_remaining": remaining_servers,
        }
    finally:
        conn.close()


def status(
    db_path: str,
    country: str,
    server_prefix: str = SERVER_NAME_PREFIX,
    source_prefix: Optional[str] = None,
) -> Dict[str, Any]:
    """Report the current fixture-owned and surrounding rows without mutating anything."""
    if not _valid_country(country):
        raise FixtureSeedError(f"country {country!r} is not a lowercase two-letter code")
    prefix = _owned_source_prefix(country, source_prefix)
    conn = _connect(db_path)
    try:
        snapshots = [
            {"snapshot": row[0], "source_url": row[1], "entry_count": int(row[2])}
            for row in conn.execute(
                "SELECT snapshot, source_url, entry_count FROM sni_catalog_snapshots "
                "WHERE country = ? ORDER BY snapshot",
                (country,),
            ).fetchall()
        ]
        entries = int(
            conn.execute(
                "SELECT COUNT(*) FROM sni_catalog_entries WHERE country = ?",
                (country,),
            ).fetchone()[0]
        )
        fixture_snapshot = conn.execute(
            "SELECT COUNT(*) FROM sni_catalog_snapshots WHERE country = ? AND source_url LIKE ?",
            (country, prefix + "%"),
        ).fetchone()[0]
        server_ids = _fixture_server_ids(conn, server_prefix)
        related: Dict[str, int] = {}
        server_rows: List[Dict[str, Any]] = []
        if server_ids:
            placeholders = ",".join("?" for _ in server_ids)
            for table in SERVER_TABLES:
                if table == "servers":
                    continue
                related[table] = int(
                    conn.execute(
                        f"SELECT COUNT(*) FROM {table} WHERE server_id IN ({placeholders})",
                        server_ids,
                    ).fetchone()[0]
                )
            for server_id, name in conn.execute(
                f"SELECT id, name FROM servers WHERE id IN ({placeholders}) ORDER BY id",
                server_ids,
            ).fetchall():
                row: Dict[str, Any] = {"id": int(server_id), "name": name}
                for table in (
                    "sni_server_authorizations",
                    "sni_evidence_cache",
                    "known_hosts",
                ):
                    row[table] = int(
                        conn.execute(
                            f"SELECT COUNT(*) FROM {table} WHERE server_id = ?",
                            (server_id,),
                        ).fetchone()[0]
                    )
                generation = conn.execute(
                    "SELECT generation FROM sni_server_authorization_generations WHERE server_id = ?",
                    (server_id,),
                ).fetchone()
                row["generation"] = int(generation[0]) if generation else 0
                server_rows.append(row)
        return {
            "country": country,
            "snapshots": snapshots,
            "entries": entries,
            "fixture_snapshots": int(fixture_snapshot),
            "fixture_servers": server_ids,
            "related": related,
            "server_rows": server_rows,
        }
    finally:
        conn.close()


def get_fingerprint(db_path: str, server_id: int) -> Dict[str, Any]:
    """Return the stored verified host fingerprint of one fixture server."""
    conn = _connect(db_path)
    try:
        row = conn.execute(
            "SELECT fingerprint FROM known_hosts WHERE server_id = ?", (int(server_id),)
        ).fetchone()
        return {"server_id": int(server_id), "fingerprint": row[0] if row else None}
    finally:
        conn.close()


def set_fingerprint(db_path: str, server_id: int, fingerprint: str) -> Dict[str, Any]:
    """Replace the stored known_hosts fingerprint for one existing fixture server."""
    if not fingerprint.strip():
        raise FixtureSeedError("fingerprint must not be empty")
    conn = _connect(db_path)
    try:
        with conn:
            exists = conn.execute(
                "SELECT 1 FROM servers WHERE id = ?", (int(server_id),)
            ).fetchone()
            if not exists:
                raise FixtureSeedError(f"server {server_id} does not exist")
            updated = conn.execute(
                "UPDATE known_hosts SET fingerprint = ? WHERE server_id = ?",
                (fingerprint, int(server_id)),
            ).rowcount
            if updated == 0:
                conn.execute(
                    "INSERT INTO known_hosts (server_id, fingerprint) VALUES (?, ?)",
                    (int(server_id), fingerprint),
                )
        return {"server_id": int(server_id), "updated": int(updated)}
    finally:
        conn.close()


def main(argv: List[str]) -> int:
    """CLI: seed | remove | status | fingerprint-get | fingerprint-set."""
    if len(argv) < 3:
        print(
            "usage: sni_country_db.py seed|remove|status|fingerprint-get|fingerprint-set <db_path> ...",
            file=sys.stderr,
        )
        return 2
    command, db_path = argv[1], argv[2]
    try:
        if command == "seed" and len(argv) >= 7:
            result = seed(db_path, argv[3], argv[4], argv[5], argv[6], argv[7:])
        elif command == "remove" and len(argv) in (4, 5, 6):
            result = remove(
                db_path,
                argv[3],
                argv[4] if len(argv) >= 5 else SERVER_NAME_PREFIX,
                argv[5] if len(argv) == 6 else None,
            )
        elif command == "status" and len(argv) in (4, 5, 6):
            result = status(
                db_path,
                argv[3],
                argv[4] if len(argv) >= 5 else SERVER_NAME_PREFIX,
                argv[5] if len(argv) == 6 else None,
            )
        elif command == "fingerprint-get" and len(argv) == 4:
            result = get_fingerprint(db_path, int(argv[3]))
        elif command == "fingerprint-set" and len(argv) == 5:
            result = set_fingerprint(db_path, int(argv[3]), argv[4])
        else:
            print(f"invalid arguments for {command}", file=sys.stderr)
            return 2
    except (FixtureSeedError, sqlite3.Error, ValueError) as exc:
        print(f"sni country fixture database error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
