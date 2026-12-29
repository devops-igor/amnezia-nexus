"""Offline contract tests for the controlled country SNI workflow E2E (issue #1141).

These exercise the fixture's marker-scoped SQLite seed/cleanup against a real
temporary database built from the repository schema, the host-address ownership
and cleanup rules through an injected command runner, the pinned GeoDB country
of the controlled server host literals, and the workflow/lifecycle wiring that
keeps the new suite hosted-only. No browser, container, sudo or network is used.
"""

from __future__ import annotations

import ast
import bisect
import gzip
import json
import socket
import sqlite3
import struct
import tomllib
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import pytest

from tests.e2e import sni_catalog_refresh_fixture as catalog_refresh
from tests.e2e import sni_country_db as dbseed
from tests.e2e import sni_country_fixture as country_fixture
from tests.e2e import sni_fixture as fixture

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA = REPO_ROOT / "internal" / "database" / "schema.sql"
GEODB = REPO_ROOT / "internal" / "geodb" / "ip2asn.bin.gz"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "e2e-dev.yml"
CI_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "ci.yml"
LIFECYCLE = REPO_ROOT / "scripts" / "run_e2e_lifecycle.sh"
RUNNER_MAP = REPO_ROOT / "tests" / "e2e" / "runner_map.toml"
SURFACE_MAP = REPO_ROOT / "tests" / "e2e" / "surface_map.toml"
COUNTRY_SUITE = "tests/e2e/test_sni_country_workflow.py"
COMPONENT_SUITE = "tests/e2e/test_sni_controlled_verification.py"
OFFLINE_SUITE = "tests/test_e2e_sni_country_workflow.py"


def _schema_db(tmp_path: Path) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    path = tmp_path / "panel.db"
    conn = sqlite3.connect(path)
    try:
        conn.executescript(SCHEMA.read_text(encoding="utf-8"))
        conn.commit()
    finally:
        conn.close()
    return path


def _connect(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _insert_server(conn: sqlite3.Connection, name: str, host: str = "192.0.2.10") -> int:
    cur = conn.execute(
        "INSERT INTO servers (name, host, ssh_user, ssh_port, protocols) VALUES (?, ?, ?, ?, ?)",
        (name, host, "ubuntu", 22, "{}"),
    )
    assert cur.lastrowid is not None
    return int(cur.lastrowid)


def _seed_fixture(path: Path, seed: Dict[str, Any]) -> Dict[str, Any]:
    return dbseed.seed(
        str(path),
        seed["country"],
        seed["snapshot"],
        seed["source_url"],
        seed["imported_at"],
        seed["entries"],
    )


def test_seed_status_remove_roundtrip_preserves_unrelated_rows(tmp_path: Path) -> None:
    db_path = _schema_db(tmp_path)
    conn = _connect(db_path)
    try:
        with conn:
            conn.execute(
                "INSERT INTO sni_catalog_snapshots "
                "(country, snapshot, source_url, imported_at, entry_count) "
                "VALUES ('us', '202611', 'https://upstream.example/us/202611.csv.gz', "
                "'2026-11-05T00:00:00Z', 1)"
            )
            conn.execute(
                "INSERT INTO sni_catalog_entries (country, hostname, popularity_bucket) "
                "VALUES ('us', 'example.com', 1000)"
            )
            unrelated_id = _insert_server(conn, "production-server")
            fixture_id = _insert_server(
                conn, "sni-country-e2e-control", country_fixture.PRIMARY_HOST
            )
            conn.execute(
                "INSERT INTO known_hosts (server_id, fingerprint) VALUES (?, 'SHA256:fixture')",
                (fixture_id,),
            )
            conn.execute(
                "INSERT INTO sni_server_authorizations "
                "(server_id, domain, country, snapshot, server_host, host_fingerprint, "
                "permission_confirmed, authorized_at) VALUES (?, ?, 'de', '202611', ?, "
                "'SHA256:fixture', 1, '2026-12-01T00:00:00Z')",
                (fixture_id, country_fixture.REFERENCE_HOST, country_fixture.PRIMARY_HOST),
            )
            conn.execute(
                "INSERT INTO sni_server_authorization_generations (server_id, generation) "
                "VALUES (?, 3)",
                (fixture_id,),
            )
            conn.execute(
                "INSERT INTO sni_evidence_cache (server_id, engine_profile, deployment_host, "
                "network_context, domain, status, compatibility, resolved_ips, tls13, x25519, "
                "alpn_h2, negotiation_measured, group_unobserved, observation_count, "
                "success_count, success_rate, measured_at, observed_at, expires_at) VALUES "
                "(?, 'legacy', ?, 'ctx', ?, 'ok', 'compatible', '[]', 1, 1, 1, 1, 0, 1, 1, "
                "1.0, '2026-12-01T00:00:00Z', '2026-12-01T00:00:00Z', "
                "'2026-12-01T00:10:00Z')",
                (fixture_id, country_fixture.PRIMARY_HOST, fixture.OK_HOST),
            )
    finally:
        conn.close()

    seed = country_fixture.seed_environment()
    seeded = _seed_fixture(db_path, seed)
    assert seeded["snapshot"] == seed["snapshot"] and seeded["entry_count"] == 2
    status = dbseed.status(str(db_path), country_fixture.COUNTRY)
    assert status["fixture_snapshots"] == 1 and status["entries"] == 2
    assert status["fixture_servers"] == [fixture_id]
    row = status["server_rows"][0]
    assert row["sni_server_authorizations"] == 1
    assert row["sni_evidence_cache"] == 1
    assert row["known_hosts"] == 1 and row["generation"] == 3

    # A second seed is idempotent for the same fixture marker.
    assert _seed_fixture(db_path, seed)["entry_count"] == 2
    assert dbseed.status(str(db_path), country_fixture.COUNTRY)["entries"] == 2

    removed = dbseed.remove(str(db_path), country_fixture.COUNTRY)
    assert removed["removed_snapshots"] == 1 and removed["removed_entries"] == 2
    assert removed["fixture_snapshot_remaining"] == 0
    assert removed["fixture_servers_remaining"] == []
    after = dbseed.status(str(db_path), country_fixture.COUNTRY)
    assert after["fixture_snapshots"] == 0 and after["entries"] == 0
    assert after["fixture_servers"] == [] and after["server_rows"] == []
    assert all(value == 0 for value in after["related"].values())
    assert country_fixture.cleanup_failures(after) == []

    conn = _connect(db_path)
    try:
        us_snapshot = conn.execute(
            "SELECT source_url FROM sni_catalog_snapshots WHERE country = 'us'"
        ).fetchone()
        assert us_snapshot == ("https://upstream.example/us/202611.csv.gz",)
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM sni_catalog_entries WHERE country = 'us'"
            ).fetchone()[0]
            == 1
        )
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM servers WHERE name = 'production-server'"
            ).fetchone()[0]
            == 1
        )
        assert (
            conn.execute("SELECT COUNT(*) FROM servers WHERE id = ?", (unrelated_id,)).fetchone()[0]
            == 1
        )
    finally:
        conn.close()

    # Removing again is an idempotent no-op.
    again = dbseed.remove(str(db_path), country_fixture.COUNTRY)
    assert again["removed_snapshots"] == 0 and again["removed_servers"] == {}


def test_seed_refuses_unowned_snapshot_and_invalid_inputs(tmp_path: Path) -> None:
    db_path = _schema_db(tmp_path)
    conn = _connect(db_path)
    try:
        with conn:
            conn.execute(
                "INSERT INTO sni_catalog_snapshots "
                "(country, snapshot, source_url, imported_at, entry_count) "
                "VALUES ('de', '202610', 'https://upstream.example/de/202610.csv.gz', "
                "'2026-10-05T00:00:00Z', 1)"
            )
            conn.execute(
                "INSERT INTO sni_catalog_entries (country, hostname, popularity_bucket) "
                "VALUES ('de', 'real.example', 1000)"
            )
    finally:
        conn.close()
    seed = country_fixture.seed_environment()
    with pytest.raises(dbseed.FixtureSeedError):
        _seed_fixture(db_path, seed)
    status = dbseed.status(str(db_path), country_fixture.COUNTRY)
    assert status["fixture_snapshots"] == 0 and status["entries"] == 1
    assert status["snapshots"][0]["source_url"] == "https://upstream.example/de/202610.csv.gz"

    empty_db = _schema_db(tmp_path / "second")
    with pytest.raises(dbseed.FixtureSeedError):
        dbseed.seed(
            str(empty_db),
            "DE",
            seed["snapshot"],
            seed["source_url"],
            seed["imported_at"],
            seed["entries"],
        )
    with pytest.raises(dbseed.FixtureSeedError):
        dbseed.seed(
            str(empty_db),
            "de",
            seed["snapshot"],
            "https://elsewhere.example/de/snap.csv.gz",
            seed["imported_at"],
            seed["entries"],
        )
    with pytest.raises(dbseed.FixtureSeedError):
        dbseed.seed(
            str(empty_db), "de", "202613", seed["source_url"], seed["imported_at"], seed["entries"]
        )
    for entries in ([], ["sni-ok.sni-fixture.test"], ["bad host:1000"], ["h.example:0"]):
        with pytest.raises(dbseed.FixtureSeedError):
            dbseed.seed(
                str(empty_db),
                "de",
                seed["snapshot"],
                seed["source_url"],
                seed["imported_at"],
                entries,
            )


def test_fingerprint_get_and_set_for_fixture_server(tmp_path: Path) -> None:
    db_path = _schema_db(tmp_path)
    conn = _connect(db_path)
    try:
        with conn:
            sid = _insert_server(conn, "sni-country-e2e-one")
            conn.execute(
                "INSERT INTO known_hosts (server_id, fingerprint) VALUES (?, 'SHA256:original')",
                (sid,),
            )
    finally:
        conn.close()
    assert dbseed.get_fingerprint(str(db_path), sid)["fingerprint"] == "SHA256:original"
    dbseed.set_fingerprint(str(db_path), sid, "SHA256:changed")
    assert dbseed.get_fingerprint(str(db_path), sid)["fingerprint"] == "SHA256:changed"
    with pytest.raises(dbseed.FixtureSeedError):
        dbseed.set_fingerprint(str(db_path), 9999, "SHA256:missing")
    with pytest.raises(dbseed.FixtureSeedError):
        dbseed.set_fingerprint(str(db_path), sid, "   ")


def test_snapshot_month_freshness_and_seed_contract() -> None:
    december = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
    assert country_fixture.snapshot_month(december) == "202612"
    assert country_fixture.snapshot_stale("202612", december) is False
    assert (
        country_fixture.snapshot_stale("202610", datetime(2026, 12, 14, tzinfo=timezone.utc))
        is False
    )
    assert (
        country_fixture.snapshot_stale("202610", datetime(2026, 12, 15, tzinfo=timezone.utc))
        is True
    )
    assert country_fixture.snapshot_stale("202613", december) is True
    assert country_fixture.snapshot_stale("bad", december) is True

    seed = country_fixture.seed_environment(december)
    assert seed["country"] == "de" and seed["snapshot"] == "202612"
    assert seed["source_url"] == ("https://sni-fixture.invalid/crux-country/de/202612.csv.gz")
    assert seed["entries"] == [
        f"{fixture.OK_HOST}:1000",
        f"{country_fixture.REFERENCE_HOST}:2000",
    ]
    assert country_fixture.seed_is_fresh(seed) is True
    stale = {**seed, "snapshot": "202501"}
    assert country_fixture.seed_is_fresh(stale) is False
    assert country_fixture.seed_is_fresh({**seed, "country": "us"}) is False

    assert fixture.OK_HOST == country_fixture.CATALOG_OK_HOST
    assert country_fixture.REFERENCE_HOST.endswith("." + fixture.ZONE)
    assert country_fixture.REFERENCE_HOST not in fixture.FIXTURE_HOSTS
    records = fixture.validate_records(
        {**fixture.default_records(), **country_fixture.PLANNED_DNS_EXTRA}
    )
    assert records[country_fixture.REFERENCE_HOST] == [fixture.DEAD_ADDRESS]


def test_controlled_hosts_are_geodb_country_literals() -> None:
    raw = gzip.open(GEODB, "rb").read()
    ranges = []
    for offset in range(0, len(raw), 14):
        start, end, _asn, c1, c2 = struct.unpack(">IIIBB", raw[offset : offset + 14])
        ranges.append((start, end, chr(c1) + chr(c2)))
    starts = [row[0] for row in ranges]

    def lookup(address: str) -> str:
        value = struct.unpack(">I", socket.inet_aton(address))[0]
        index = bisect.bisect_right(starts, value) - 1
        assert index >= 0 and ranges[index][0] <= value <= ranges[index][1], address
        return ranges[index][2]

    assert lookup(country_fixture.PRIMARY_HOST) == "DE"
    assert lookup(country_fixture.REPLACEMENT_HOST) == "DE"
    assert country_fixture.PRIMARY_HOST != country_fixture.REPLACEMENT_HOST
    reserved = set(fixture.LOCAL_ADDRESSES) | {fixture.REFUSED_ADDRESS}
    assert country_fixture.PRIMARY_HOST not in reserved
    assert country_fixture.REPLACEMENT_HOST not in reserved


def test_panel_db_path_resolves_only_the_container_data_mount(monkeypatch: Any) -> None:
    calls: List[List[str]] = []

    def docker_ok(cmd: List[str], check: bool = True) -> Any:
        calls.append(cmd)
        return type(
            "Result",
            (),
            {"returncode": 0, "stdout": "/var/lib/docker/volumes/p/_data\n", "stderr": ""},
        )()

    monkeypatch.setattr(country_fixture, "_run", docker_ok)
    assert country_fixture.panel_db_path() == "/var/lib/docker/volumes/p/_data/panel.db"
    assert calls[0][:3] == ["docker", "inspect", "-f"]
    assert calls[0][-1] == "amnezia-panel"

    def docker_empty(cmd: List[str], check: bool = True) -> Any:
        return type("Result", (), {"returncode": 0, "stdout": "\n", "stderr": ""})()

    monkeypatch.setattr(country_fixture, "_run", docker_empty)
    with pytest.raises(country_fixture.CountryFixtureUnavailable):
        country_fixture.panel_db_path()

    def docker_failed(cmd: List[str], check: bool = True) -> Any:
        return type("Result", (), {"returncode": 1, "stdout": "", "stderr": "no such container"})()

    monkeypatch.setattr(country_fixture, "_run", docker_failed)
    with pytest.raises(country_fixture.CountryFixtureUnavailable):
        country_fixture.panel_db_path()


def test_db_json_invokes_the_standalone_script_through_sudo(monkeypatch: Any) -> None:
    calls: List[List[str]] = []
    payload = {"removed_snapshots": 1}

    def fake_sudo(cmd: List[str], check: bool = True) -> Any:
        calls.append(cmd)
        return type(
            "Result", (), {"returncode": 0, "stdout": json.dumps(payload) + "\n", "stderr": ""}
        )()

    monkeypatch.setattr(country_fixture, "_sudo", fake_sudo)
    assert country_fixture.remove_fixture("/var/lib/x/panel.db") == payload
    assert calls[-1] == [
        "python3",
        str(country_fixture.DB_SCRIPT),
        "remove",
        "/var/lib/x/panel.db",
        country_fixture.COUNTRY,
        dbseed.SERVER_NAME_PREFIX,
    ]
    seed = country_fixture.seed_environment()
    country_fixture.seed_catalog("/var/lib/x/panel.db", seed)
    assert calls[-1][2] == "seed"
    assert calls[-1][4:] == [
        seed["country"],
        seed["snapshot"],
        seed["source_url"],
        seed["imported_at"],
        *seed["entries"],
    ]

    def bad_json(cmd: List[str], check: bool = True) -> Any:
        return type("Result", (), {"returncode": 0, "stdout": "not-json\n", "stderr": ""})()

    monkeypatch.setattr(country_fixture, "_sudo", bad_json)
    with pytest.raises(country_fixture.CountryFixtureUnavailable):
        country_fixture.remove_fixture("/var/lib/x/panel.db")


class HostRunner:
    """Fake iproute2/sudo boundary for the country host-address fixture."""

    def __init__(self, tmp_path: Path) -> None:
        self.interface_exists = False
        self.local_routes: Dict[str, str] = {}
        self.sudo_calls: List[List[str]] = []
        self.fail_delete = False

    def run(self, cmd: List[str], check: bool = True) -> Any:
        if cmd[:3] == ["ip", "link", "show"] and len(cmd) == 4:
            return self._result(
                cmd,
                0 if self.interface_exists else 1,
                (
                    f"9: {country_fixture.HOST_INTERFACE}: <BROADCAST>\n"
                    if self.interface_exists
                    else ""
                ),
                "" if self.interface_exists else "Device does not exist.\n",
            )
        if cmd[:3] == ["ip", "route", "get"]:
            address = cmd[3]
            route = self.local_routes.get(address)
            if route is not None:
                return self._result(cmd, 0, route + "\n", "")
            return self._result(cmd, 0, f"{address} via 192.0.2.1 dev eth0 src 192.0.2.5\n", "")
        return self._result(cmd, 0, "", "")

    def sudo(self, cmd: List[str], check: bool = True) -> Any:
        self.sudo_calls.append(cmd)
        if cmd[:3] == ["ip", "link", "add"]:
            self.interface_exists = True
        elif cmd[:3] == ["ip", "link", "del"]:
            if self.fail_delete:
                return self._result(cmd, 1, "", "operation failed\n")
            self.interface_exists = False
            self.local_routes.clear()
        elif cmd[:2] == ["ip", "addr"]:
            address = cmd[3].split("/", 1)[0]
            self.local_routes[address] = (
                f"local {address} dev {country_fixture.HOST_INTERFACE} table local"
            )
        return self._result(cmd, 0, "", "")

    def _result(self, cmd: List[str], rc: int, out: str, err: str) -> Any:
        return type("Result", (), {"returncode": rc, "stdout": out, "stderr": err})()


def test_host_interface_name_fits_linux_ifnamsiz(monkeypatch: Any, tmp_path: Path) -> None:
    """The owned dummy interface name must fit Linux IFNAMSIZ-1 (15 bytes)."""
    assert 0 < len(country_fixture.HOST_INTERFACE) <= 15

    runner = HostRunner(tmp_path)
    monkeypatch.setattr(country_fixture, "HOST_OWNERSHIP_PATH", tmp_path / "ownership.json")
    monkeypatch.setattr(country_fixture, "_run", runner.run)
    monkeypatch.setattr(country_fixture, "_sudo", runner.sudo)
    monkeypatch.setattr(country_fixture, "HOST_INTERFACE", "nexus-sni-overlong0")
    with pytest.raises(country_fixture.CountryFixtureUnavailable):
        country_fixture.prepare_host_addresses()
    assert runner.sudo_calls == []


def test_prepare_host_addresses_binds_owned_interface_and_cleans_up(
    monkeypatch: Any, tmp_path: Path
) -> None:
    runner = HostRunner(tmp_path)
    ownership = tmp_path / "state" / "country-hosts.json"
    monkeypatch.setattr(country_fixture, "HOST_OWNERSHIP_PATH", ownership)
    monkeypatch.setattr(country_fixture, "_run", runner.run)
    monkeypatch.setattr(country_fixture, "_sudo", runner.sudo)

    routes = country_fixture.prepare_host_addresses()
    assert set(routes) == set(country_fixture.CONTROLLED_HOSTS)
    assert country_fixture.read_host_ownership() is not None
    assert runner.sudo_calls[0] == [
        "ip",
        "link",
        "add",
        country_fixture.HOST_INTERFACE,
        "type",
        "dummy",
    ]
    bind_calls = [cmd for cmd in runner.sudo_calls if cmd[:2] == ["ip", "addr"]]
    assert [cmd[3] for cmd in bind_calls] == [
        f"{host}/32" for host in country_fixture.CONTROLLED_HOSTS
    ]
    assert country_fixture.remove_host_addresses() == "removed"
    assert not ownership.exists() and not runner.interface_exists
    assert country_fixture.remove_host_addresses() == "already-removed"
    assert country_fixture.host_cleanup_complete("removed")
    assert country_fixture.host_cleanup_complete("already-removed")
    assert country_fixture.host_cleanup_complete("not-owned")
    assert not country_fixture.host_cleanup_complete("error:boom")


def test_prepare_host_addresses_refuses_unowned_state(monkeypatch: Any, tmp_path: Path) -> None:
    runner = HostRunner(tmp_path)
    monkeypatch.setattr(country_fixture, "HOST_OWNERSHIP_PATH", tmp_path / "ownership.json")
    monkeypatch.setattr(country_fixture, "_run", runner.run)
    monkeypatch.setattr(country_fixture, "_sudo", runner.sudo)

    runner.interface_exists = True
    with pytest.raises(country_fixture.CountryFixtureUnavailable):
        country_fixture.prepare_host_addresses()
    assert runner.sudo_calls == []

    runner.interface_exists = False
    runner.local_routes[country_fixture.PRIMARY_HOST] = (
        f"local {country_fixture.PRIMARY_HOST} dev lo table local"
    )
    with pytest.raises(country_fixture.CountryFixtureUnavailable):
        country_fixture.prepare_host_addresses()
    assert runner.sudo_calls == []

    runner.local_routes.clear()
    runner.local_routes[country_fixture.PRIMARY_HOST] = "192.0.2.1 via 192.0.2.1 dev eth0"
    with pytest.raises(country_fixture.CountryFixtureUnavailable):
        country_fixture.assert_local_routes()


def test_remove_host_addresses_never_removes_unowned_interface(
    monkeypatch: Any, tmp_path: Path
) -> None:
    runner = HostRunner(tmp_path)
    monkeypatch.setattr(country_fixture, "HOST_OWNERSHIP_PATH", tmp_path / "ownership.json")
    monkeypatch.setattr(country_fixture, "_run", runner.run)
    monkeypatch.setattr(country_fixture, "_sudo", runner.sudo)
    runner.interface_exists = True
    assert country_fixture.remove_host_addresses() == "not-owned"
    assert runner.sudo_calls == []

    runner.interface_exists = False
    assert country_fixture.remove_host_addresses() == "already-removed"


def test_cleanup_failures_reports_remaining_fixture_rows() -> None:
    clean = {
        "fixture_snapshots": 0,
        "entries": 0,
        "fixture_servers": [],
        "related": {"known_hosts": 0, "sni_evidence_cache": 0},
    }
    assert country_fixture.cleanup_failures(clean) == []
    country_fixture.assert_cleanup_complete(clean)
    for change, expected in (
        ({"fixture_snapshots": 1}, "catalog_snapshot"),
        ({"entries": 2}, "catalog_entries"),
        ({"fixture_servers": [4]}, "servers"),
        ({"related": {"known_hosts": 1}}, "known_hosts"),
    ):
        dirty = {**clean, **change}
        assert expected in country_fixture.cleanup_failures(dirty)
        with pytest.raises(country_fixture.CountryFixtureUnavailable):
            country_fixture.assert_cleanup_complete(dirty)


def test_control_credentials_resolve_from_workflow_environment(
    monkeypatch: Any, tmp_path: Path
) -> None:
    key = tmp_path / "id_ed25519"
    key.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----\n")
    monkeypatch.setenv("E2E_SERVER_SSH_USER", "runner-user")
    monkeypatch.setenv("E2E_SERVER_SSH_KEY", str(key))
    creds = country_fixture.resolve_control_credentials()
    assert creds["username"] == "runner-user" and creds["key_path"] == str(key)
    assert "PRIVATE KEY" in creds["private_key"]

    monkeypatch.setenv("E2E_SERVER_SSH_KEY", str(tmp_path / "missing-key"))
    with pytest.raises(country_fixture.CountryFixtureUnavailable):
        country_fixture.resolve_control_credentials()


def test_workflow_and_lifecycle_wire_the_country_suite_hosted_only() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    assert workflow.count("E2E_SNI_CONTROLLED") == 1
    assert 'E2E_SNI_CONTROLLED="1"' in workflow
    validate = workflow.index("python3 -m tests.e2e.sni_fixture validate")
    prepare = workflow.index("python3 -m tests.e2e.sni_fixture prepare")
    deploy = workflow.index("name: Clean-Slate Deployment")
    serve = workflow.index("python3 -m tests.e2e.sni_fixture serve")
    assert validate < prepare < deploy < serve
    scan_domains = (
        "sni-ok.sni-fixture.test,sni-badcert.sni-fixture.test,sni-dead.sni-fixture.test,"
        "sni-moved.sni-fixture.test,sni-refused.sni-fixture.test"
    )
    assert "REALITY_SCAN_DOMAINS=${SCAN_DOMAINS}" in workflow
    assert f'SCAN_DOMAINS="{scan_domains}"' in workflow
    assert country_fixture.REFERENCE_HOST not in scan_domains
    # The hosted panel downloads its catalog snapshot from the local fixture
    # base only, and the shipped default-on refresh switch stays unset.
    assert 'SNI_CATALOG_BASE="http://172.17.0.1:18080"' in workflow
    assert "SNI_CATALOG_UPSTREAM_BASE_URL=${SNI_CATALOG_BASE}" in workflow
    assert 'echo "E2E_SNI_CATALOG_BASE_URL=${SNI_CATALOG_BASE}" >> "$GITHUB_ENV"' in workflow
    assert "- SNI_CATALOG_REFRESH_ENABLED" not in workflow
    assert "test-artifacts/sni-country-verification/" in workflow
    assert "e2e-sni-country-verification-${{ github.run_id }}" in workflow

    script = LIFECYCLE.read_text(encoding="utf-8")
    opt_in_line = next(line for line in script.splitlines() if "SNI_OPT_IN:+" in line)
    assert opt_in_line.index(COUNTRY_SUITE) < opt_in_line.index(COMPONENT_SUITE)

    runner_map = tomllib.loads(RUNNER_MAP.read_text(encoding="utf-8"))
    lifecycle = next(runner for runner in runner_map["runner"] if runner["name"] == "dev-lifecycle")
    assert COUNTRY_SUITE in lifecycle["paths"] and COMPONENT_SUITE in lifecycle["paths"]

    surface_map = tomllib.loads(SURFACE_MAP.read_text(encoding="utf-8"))
    surfaces = {surface["name"]: surface for surface in surface_map["surface"]}
    for name in ("servers", "sni-catalog"):
        assert COUNTRY_SUITE in surfaces[name]["suites"], name

    ci = CI_WORKFLOW.read_text(encoding="utf-8")
    assert OFFLINE_SUITE in ci


def test_country_suite_establishes_xray_free_baseline_before_scanning() -> None:
    """Every scanning country test depends on the baseline fixture, which proves absence."""
    source = (REPO_ROOT / COUNTRY_SUITE).read_text(encoding="utf-8")
    tree = ast.parse(source)
    functions = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}
    baseline = functions["xray_free_baseline"]
    assert any("fixture" in ast.unparse(d) for d in baseline.decorator_list)
    baseline_args = [arg.arg for arg in baseline.args.args]
    assert {"authenticated_page", "csrf_token", "controlled_server"} <= set(baseline_args)
    baseline_calls = [ast.unparse(n.func) for n in ast.walk(baseline) if isinstance(n, ast.Call)]
    assert "_establish_xray_free_baseline" in baseline_calls
    assert "sni_status.require_baseline_absent" in baseline_calls
    assert "_awg_healthy" in baseline_calls

    establish = functions["_establish_xray_free_baseline"]
    establish_calls = [ast.unparse(n.func) for n in ast.walk(establish) if isinstance(n, ast.Call)]
    assert "sni_status.establish_baseline" in establish_calls
    assert "_record_baseline" in establish_calls
    establish_source = ast.get_source_segment(source, establish) or ""
    assert '{"protocol": "vless"}' in establish_source
    assert "/uninstall" in establish_source
    record_source = ast.get_source_segment(source, functions["_record_baseline"]) or ""
    assert "_evidence_add" in record_source and '"protocol_baseline"' in record_source

    scanning = {
        name: node
        for name, node in functions.items()
        if name.startswith("test_")
        and (
            "_scan(" in (ast.get_source_segment(source, node) or "")
            or "#vlessScanBtn" in (ast.get_source_segment(source, node) or "")
            or "/reality/auto-scan" in (ast.get_source_segment(source, node) or "")
        )
    }
    assert scanning, "no scanning country tests found"
    for name, node in scanning.items():
        args = [arg.arg for arg in node.args.args]
        assert "xray_free_baseline" in args, f"{name} scans without the xray-free baseline"


def test_country_suite_evidence_cache_expectations_match_evidence_eligibility() -> None:
    """Failure-only scans assert 0 cache rows; positive compatible scans assert persistence."""
    source = (REPO_ROOT / COUNTRY_SUITE).read_text(encoding="utf-8")
    tree = ast.parse(source)
    functions = {
        node.name: ast.get_source_segment(source, node) or ""
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
    }
    failure = functions["test_permission_attestation_and_revocation_scan_admission"]
    assert '["sni_evidence_cache"] == 0' in failure
    assert '["sni_evidence_cache"] >= 1' not in failure
    assert '"tls_failed", "transport_failure"' in failure
    assert '"no_cached_evidence"' in failure
    positive = functions["test_country_catalog_context_scan_admission_and_default_refresh"]
    assert 'persisted.get("cached") is True' in positive
    assert '["sni_evidence_cache"] >= 1' in positive


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_catalog_refresh_fixture_serves_listing_snapshot_and_refuses_unknown(
    monkeypatch: Any,
) -> None:
    """The local catalog upstream answers the importer's two paths and nothing else."""
    port = _free_port()
    monkeypatch.setenv(catalog_refresh.BASE_URL_ENV, f"http://127.0.0.1:{port}")
    server = catalog_refresh.CatalogFixtureServer(snapshot="202612").start()
    try:
        base = catalog_refresh.base_url()
        directory = f"{base}/data/country/{catalog_refresh.COUNTRY}"
        with urllib.request.urlopen(f"{directory}?ref=main", timeout=5) as response:
            listing = json.loads(response.read().decode("utf-8"))
        assert listing == [{"name": "202612.csv.gz", "size": 128}]

        with urllib.request.urlopen(
            f"{base}/data/country/{catalog_refresh.COUNTRY}/202612.csv.gz", timeout=5
        ) as response:
            compressed = response.read()
        rows = gzip.decompress(compressed).decode("utf-8").splitlines()
        assert rows == [
            "origin,rank",
            f"{catalog_refresh.ORIGIN},{catalog_refresh.BUCKET}",
            f"{catalog_refresh.SKIPPED_ORIGIN},1000",
        ]
        assert catalog_refresh.ORIGIN.startswith("https://")
        assert catalog_refresh.SKIPPED_ORIGIN.startswith("http://")
        assert catalog_refresh.snapshot_url("202612") == (
            f"{base}/data/country/{catalog_refresh.COUNTRY}/202612.csv.gz"
        )

        with pytest.raises(urllib.error.HTTPError) as missing:
            urllib.request.urlopen(f"{base}/data/country/at", timeout=5)
        assert missing.value.code == 404
        assert server.requests() == [
            f"/data/country/{catalog_refresh.COUNTRY}",
            f"/data/country/{catalog_refresh.COUNTRY}/202612.csv.gz",
            "/data/country/at",
        ]
    finally:
        server.stop()


def test_catalog_refresh_fixture_refuses_missing_or_unusable_base(
    monkeypatch: Any,
) -> None:
    """The fixture base comes from the workflow; a missing or non-http value fails closed."""
    monkeypatch.delenv(catalog_refresh.BASE_URL_ENV, raising=False)
    with pytest.raises(catalog_refresh.CatalogFixtureUnavailable):
        catalog_refresh.base_url()
    for raw in ("fixture.example", "ftp://fixture.example:21", "http://fixture.example"):
        monkeypatch.setenv(catalog_refresh.BASE_URL_ENV, raw)
        with pytest.raises(catalog_refresh.CatalogFixtureUnavailable):
            catalog_refresh.base_url()


def test_refresh_country_cleanup_removes_only_its_owned_source_prefix(
    tmp_path: Path, monkeypatch: Any
) -> None:
    """Cleanup deletes the refreshed fixture country and keeps other catalogs."""
    db_path = _schema_db(tmp_path)
    monkeypatch.setenv(catalog_refresh.BASE_URL_ENV, "http://127.0.0.1:18080")
    base = catalog_refresh.base_url()
    source = f"{base}/data/country/{catalog_refresh.COUNTRY}/202612.csv.gz"
    conn = _connect(db_path)
    try:
        with conn:
            conn.execute(
                "INSERT INTO sni_catalog_snapshots "
                "(country, snapshot, source_url, imported_at, entry_count) "
                "VALUES ('de', '202612', "
                "'https://sni-fixture.invalid/crux-country/de/202612.csv.gz', "
                "'2026-12-01T00:00:00Z', 1)"
            )
            conn.execute(
                "INSERT INTO sni_catalog_entries (country, hostname, popularity_bucket) "
                "VALUES ('de', 'sni-ok.sni-fixture.test', 1000)"
            )
            conn.execute(
                "INSERT INTO sni_catalog_snapshots "
                "(country, snapshot, source_url, imported_at, entry_count) "
                "VALUES (?, '202612', ?, '2026-12-01T00:00:00Z', 1)",
                (catalog_refresh.COUNTRY, source),
            )
            conn.execute(
                "INSERT INTO sni_catalog_entries (country, hostname, popularity_bucket) "
                "VALUES (?, ?, ?)",
                (catalog_refresh.COUNTRY, catalog_refresh.HOSTNAME, catalog_refresh.BUCKET),
            )
    finally:
        conn.close()

    # A foreign source prefix does not own the row: nothing is removed.
    status = dbseed.status(
        str(db_path),
        catalog_refresh.COUNTRY,
        dbseed.SERVER_NAME_PREFIX,
        "https://upstream.example/",
    )
    assert status["fixture_snapshots"] == 0 and status["entries"] == 1
    untouched = dbseed.remove(
        str(db_path),
        catalog_refresh.COUNTRY,
        dbseed.SERVER_NAME_PREFIX,
        "https://upstream.example/",
    )
    assert untouched["removed_snapshots"] == 0 and untouched["removed_entries"] == 0

    owned = dbseed.status(
        str(db_path),
        catalog_refresh.COUNTRY,
        dbseed.SERVER_NAME_PREFIX,
        catalog_refresh.source_prefix(),
    )
    assert owned["fixture_snapshots"] == 1 and owned["entries"] == 1
    removed = dbseed.remove(
        str(db_path),
        catalog_refresh.COUNTRY,
        dbseed.SERVER_NAME_PREFIX,
        catalog_refresh.source_prefix(),
    )
    assert removed["removed_snapshots"] == 1 and removed["removed_entries"] == 1
    after = dbseed.status(
        str(db_path),
        catalog_refresh.COUNTRY,
        dbseed.SERVER_NAME_PREFIX,
        catalog_refresh.source_prefix(),
    )
    assert after["fixture_snapshots"] == 0 and after["entries"] == 0

    # The other country's snapshot and entries are untouched.
    other = dbseed.status(str(db_path), "de")
    assert other["fixture_snapshots"] == 1 and other["entries"] == 1

    with pytest.raises(dbseed.FixtureSeedError):
        dbseed.remove(str(db_path), catalog_refresh.COUNTRY, dbseed.SERVER_NAME_PREFIX, "not-a-url")
