"""Offline contracts for the embedded GeoDB refresh pipeline (issue #1194).

These tests exercise the real conversion, overlay and validation code in
``scripts/refresh_geodb.py`` and the freshness checker in
``scripts/check_geodb_freshness.py`` against the shipped snapshot, metadata,
overlay, tests and workflow. No network, GitHub API or browser is used; the
alert path runs a stub ``gh`` executable on ``PATH``.
"""

from __future__ import annotations

import bisect
import gzip
import hashlib
import ipaddress
import json
import os
import re
import stat
import struct
import textwrap
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Sequence, Tuple

import pytest

from scripts import check_geodb_freshness as freshness
from scripts import refresh_geodb as refresh
from tests.test_ci_offline_discovery import selections_from_text

REPO_ROOT = Path(__file__).resolve().parents[1]
GEODB_DIR = REPO_ROOT / "internal" / "geodb"
GEODB_ASSET = GEODB_DIR / "ip2asn.bin.gz"
GEODB_META = GEODB_DIR / "ip2asn.meta.json"
GEODB_OVERLAY = GEODB_DIR / "geofeed_overlay.tsv"
GEODB_SOURCE = GEODB_DIR / "geodb.go"
GEODB_README = GEODB_DIR / "README.md"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "geodb-freshness.yml"
FETCHED_AT = "2027-01-01T00:00:00Z"
NOW = datetime(2027, 1, 2, 0, 0, 0, tzinfo=timezone.utc)


def _row(start: str, end: str, asn: int, country: str, description: str = "fixture") -> str:
    return f"{start}\t{end}\t{asn}\t{country}\t{description}"


SMALL_TSV = (
    "\n".join(
        [
            _row("10.0.0.0", "10.0.0.255", 64500, "DE"),
            _row("10.0.1.0", "10.0.3.255", 0, "None", "Not routed"),
            _row("10.0.4.0", "10.0.5.255", 64501, "FR"),
            _row("10.0.6.0", "10.0.6.255", 64502, "Unknown"),
            _row("10.0.7.0", "10.0.7.255", 64503, "US"),
        ]
    )
    + "\n"
)

SPLIT_OVERLAY = "10.0.4.0/24\tNL\tRIPE test\n10.0.5.0/24\tBE\tRIPE test\n"
# Gzip header followed by corrupt deflate data; gzip.decompress raises zlib.error.
CORRUPT_DEFLATE_PAYLOAD = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03" + b"\xff" * 8


def _payload(tsv: str = SMALL_TSV, *, compressed: bool = True) -> bytes:
    raw = tsv.encode("utf-8")
    return gzip.compress(raw, compresslevel=9, mtime=0) if compressed else raw


class Table:
    """Independent lookup over decoded records, mirroring geodb.Lookup."""

    def __init__(self, records: Sequence[refresh.RangeRecord]) -> None:
        self.records = list(records)
        self.starts = [record.start for record in self.records]

    def lookup(self, address: str) -> Tuple[int, str] | None:
        value = int(ipaddress.IPv4Address(address))
        index = bisect.bisect_right(self.starts, value) - 1
        if index < 0 or self.records[index].end < value:
            return None
        record = self.records[index]
        return record.asn, record.country


def _write_snapshot(
    tmp_path: Path, payload: bytes, overlay: str, *, fetched_at: str = FETCHED_AT
) -> Tuple[Path, Path, Path]:
    overlay_path = tmp_path / "overlay.tsv"
    overlay_path.write_text(overlay, encoding="utf-8")
    result = refresh.build_refresh(payload, overlay, fetched_at=fetched_at)
    asset_path = tmp_path / "ip2asn.bin.gz"
    meta_path = tmp_path / "ip2asn.meta.json"
    refresh.write_refresh(result, asset_path, meta_path)
    return asset_path, meta_path, overlay_path


def _evaluate(
    asset: Path,
    meta: Path,
    overlay: Path,
    payload: bytes | None,
    *,
    now: datetime = NOW,
    max_age_days: int = freshness.DEFAULT_MAX_AGE_DAYS,
) -> freshness.FreshnessReport:
    return freshness.evaluate_freshness(
        asset_path=asset,
        meta_path=meta,
        overlay_path=overlay,
        payload=payload,
        now=now,
        max_age_days=max_age_days,
    )


def _gh_stub(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Install a stub gh on PATH that logs argv and serves canned responses."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    stub = bin_dir / "gh"
    stub.write_text(
        textwrap.dedent("""\
            #!/usr/bin/env python3
            import json, os, sys
            log = os.environ["GH_STUB_LOG"]
            with open(log, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(sys.argv[1:]) + "\\n")
            if sys.argv[1:3] == ["issue", "list"]:
                sys.stdout.write(os.environ.get("GH_STUB_LIST", "[]"))
                sys.exit(int(os.environ.get("GH_STUB_LIST_RC", "0")))
            if sys.argv[1:3] == ["issue", "create"]:
                sys.stdout.write(
                    os.environ.get(
                        "GH_STUB_CREATE", "https://github.com/example/repo/issues/7\\n"
                    )
                )
                sys.exit(int(os.environ.get("GH_STUB_CREATE_RC", "0")))
            sys.exit(1)
            """),
        encoding="utf-8",
    )
    stub.chmod(stub.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    log_path = tmp_path / "gh.log"
    monkeypatch.setenv("GH_STUB_LOG", str(log_path))
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    return log_path


# ── Conversion, overlay and validation ────────────────────────────────


def test_conversion_skips_unrouted_and_marks_unknown_explicitly() -> None:
    result = refresh.build_refresh(_payload(), "", fetched_at=FETCHED_AT)
    records = result.records
    assert [(r.start, r.end, r.asn, r.country) for r in records] == [
        (
            int(ipaddress.IPv4Address("10.0.0.0")),
            int(ipaddress.IPv4Address("10.0.0.255")),
            64500,
            "DE",
        ),
        (
            int(ipaddress.IPv4Address("10.0.4.0")),
            int(ipaddress.IPv4Address("10.0.5.255")),
            64501,
            "FR",
        ),
        (
            int(ipaddress.IPv4Address("10.0.6.0")),
            int(ipaddress.IPv4Address("10.0.6.255")),
            64502,
            "--",
        ),
        (
            int(ipaddress.IPv4Address("10.0.7.0")),
            int(ipaddress.IPv4Address("10.0.7.255")),
            64503,
            "US",
        ),
    ]
    table = Table(records)
    assert table.lookup("10.0.1.0") is None
    assert table.lookup("10.0.3.255") is None
    assert table.lookup("10.0.6.0") == (64502, "--")
    assert result.meta["upstream_rows"] == 5
    assert result.meta["upstream_routed_rows"] == 4
    assert result.meta["upstream_unrouted_rows"] == 1
    assert result.meta["record_count"] == 4

    # Records are 14-byte big-endian units; the gzip encoding is deterministic.
    assert len(result.raw) == 4 * refresh.RECORD_SIZE
    first = result.raw[: refresh.RECORD_SIZE]
    assert first[8:12] == struct.pack(">I", 64500)
    assert first[12:14] == b"DE"
    assert refresh.decode_records(result.raw) == records
    assert result.compressed[:10] == b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff"
    assert refresh.encode_gzip(result.raw) == result.compressed


def test_overlay_splits_covering_record_and_keeps_asn_and_neighbours() -> None:
    result = refresh.build_refresh(_payload(), SPLIT_OVERLAY, fetched_at=FETCHED_AT)
    records = result.records
    assert len(records) == 5
    table = Table(records)
    assert table.lookup("10.0.0.255") == (64500, "DE")
    assert table.lookup("10.0.4.0") == (64501, "NL")
    assert table.lookup("10.0.4.255") == (64501, "NL")
    assert table.lookup("10.0.5.0") == (64501, "BE")
    assert table.lookup("10.0.5.255") == (64501, "BE")
    assert table.lookup("10.0.7.0") == (64503, "US")
    assert table.lookup("10.0.1.0") is None
    coverage = sum(r.end - r.start + 1 for r in records)
    base = refresh.parse_upstream_tsv(_payload())
    assert coverage == sum(r.end - r.start + 1 for r in base.records)


@pytest.mark.parametrize(
    ("overlay_text", "reason"),
    [
        ("10.0.8.0/24\tNL\tsrc\n", "not covered"),
        ("10.0.0.0/23\tNL\tsrc\n", "leaves upstream coverage"),
        ("10.0.4.0/23\tNL\tsrc\n10.0.5.0/24\tBE\tsrc\n", "overlap"),
        ("10.0.4.0/24\tNL\tsrc\n10.0.4.0/24\tBE\tsrc\n", "duplicate"),
        ("10.0.4.1/24\tNL\tsrc\n", "canonical"),
        ("2001:db8::/32\tNL\tsrc\n", "canonical"),
        ("10.0.4.0/24\tnl\tsrc\n", "uppercase"),
        ("10.0.4.0/24\tNL\t\n", "source"),
        ("10.0.4.0/24\tNL\n", "3 tab-separated fields"),
    ],
)
def test_overlay_rejects_invalid_entries(overlay_text: str, reason: str) -> None:
    with pytest.raises(refresh.GeoDBRefreshError) as excinfo:
        refresh.build_refresh(_payload(), overlay_text, fetched_at=FETCHED_AT)
    assert reason in str(excinfo.value)


def test_overlay_rejects_prefix_spanning_multiple_origin_asns() -> None:
    tsv = (
        "\n".join(
            [
                _row("10.0.0.0", "10.0.0.255", 64500, "DE"),
                _row("10.0.1.0", "10.0.1.255", 64501, "DE"),
            ]
        )
        + "\n"
    )
    with pytest.raises(refresh.GeoDBRefreshError) as excinfo:
        refresh.build_refresh(_payload(tsv), "10.0.0.0/23\tNL\tsrc\n", fetched_at=FETCHED_AT)
    assert "multiple origin ASNs" in str(excinfo.value)


def test_fetch_upstream_success_and_failure_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    class FakeResponse:
        def __init__(self, status: int, body: bytes) -> None:
            self.status = status
            self.body = body

        def __enter__(self) -> "FakeResponse":
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

        def read(self) -> bytes:
            return self.body

    seen: List[Tuple[str, float]] = []
    responses = [
        FakeResponse(200, b"tsv-payload"),
        FakeResponse(404, b""),
        FakeResponse(200, b""),
    ]

    def fake_urlopen(request: object, timeout: float = 0.0) -> FakeResponse:
        seen.append((str(getattr(request, "full_url", "")), timeout))
        return responses.pop(0)

    monkeypatch.setattr(refresh.urllib.request, "urlopen", fake_urlopen)
    assert (
        refresh.fetch_upstream("https://example.invalid/data.tsv.gz", timeout=7) == b"tsv-payload"
    )
    assert seen[0] == ("https://example.invalid/data.tsv.gz", 7)
    assert seen[0][0].startswith("https://example.invalid/data.tsv.gz")
    with pytest.raises(refresh.GeoDBRefreshError, match="HTTP 404"):
        refresh.fetch_upstream("https://example.invalid/data.tsv.gz")
    with pytest.raises(refresh.GeoDBRefreshError, match="empty body"):
        refresh.fetch_upstream("https://example.invalid/data.tsv.gz")

    def fail_urlopen(request: object, timeout: float = 0.0) -> FakeResponse:
        raise refresh.urllib.error.URLError("unreachable")

    monkeypatch.setattr(refresh.urllib.request, "urlopen", fail_urlopen)
    with pytest.raises(refresh.GeoDBRefreshError, match="cannot download"):
        refresh.fetch_upstream()


def test_download_and_decompress_boundaries_do_not_swallow_programming_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class UnexpectedReadErrorResponse:
        status = 200

        def __enter__(self) -> "UnexpectedReadErrorResponse":
            return self

        def __exit__(self, *_exc: object) -> None:
            return None

        def read(self) -> bytes:
            raise TypeError("unexpected read failure")

    monkeypatch.setattr(
        refresh.urllib.request,
        "urlopen",
        lambda request, timeout=0.0: UnexpectedReadErrorResponse(),
    )
    with pytest.raises(TypeError):
        refresh.fetch_upstream()

    def fail_decompress(_payload: bytes) -> bytes:
        raise AttributeError("unexpected decoder failure")

    monkeypatch.setattr(refresh.gzip, "decompress", fail_decompress)
    with pytest.raises(AttributeError):
        refresh.decompress_upstream(CORRUPT_DEFLATE_PAYLOAD)


def test_load_overlay_requires_readable_file(tmp_path: Path) -> None:
    with pytest.raises(refresh.GeoDBRefreshError):
        refresh.load_overlay(tmp_path / "missing.tsv")


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"\x1f\x8bnot gzip",
        _payload("\n".join([_row("10.0.0.0", "10.0.0.255", 64500, "DE")]) + "\n")[:-1],
        _payload(_row("10.0.0.0", "10.0.0.255", 64500, "DE", "d") + "\textra\n"),
        _payload(_row("10.0.0.300", "10.0.0.255", 64500, "DE") + "\n"),
        _payload(_row("10.0.0.255", "10.0.0.0", 64500, "DE") + "\n"),
        _payload(
            _row("10.0.0.0", "10.0.0.255", 64500, "DE") + "\n10.0.0.200\t10.0.0.255\t64500\tDE\td\n"
        ),
        _payload(
            _row("10.0.0.255", "10.0.0.255", 64500, "DE") + "\n10.0.0.0\t10.0.0.0\t64500\tDE\td\n"
        ),
        _payload(_row("10.0.0.0", "10.0.0.255", -1, "DE") + "\n"),
        _payload(_row("10.0.0.0", "10.0.0.255", 4294967296, "DE") + "\n"),
        _payload(_row("10.0.0.0", "10.0.0.255", 64500, "de") + "\n"),
        _payload(_row("10.0.0.0", "10.0.0.255", 0, "DE") + "\n"),
        _payload(""),
    ],
)
def test_upstream_format_errors_are_refused(payload: bytes) -> None:
    with pytest.raises(refresh.GeoDBRefreshError):
        refresh.parse_upstream_tsv(payload)


def test_validate_records_rejects_invalid_tables() -> None:
    good = refresh.RangeRecord(start=0x0A000000, end=0x0A0000FF, asn=64500, country="DE")
    cases: List[Tuple[List[refresh.RangeRecord], int, str]] = [
        ([], refresh.MAX_DECOMPRESSED_BYTES, "empty"),
        ([good, good], refresh.MAX_DECOMPRESSED_BYTES, "not sorted"),
        (
            [
                refresh.RangeRecord(start=0x0A000100, end=0x0A0001FF, asn=1, country="DE"),
                good,
            ],
            refresh.MAX_DECOMPRESSED_BYTES,
            "not sorted",
        ),
        (
            [refresh.RangeRecord(start=1, end=0, asn=1, country="DE")],
            refresh.MAX_DECOMPRESSED_BYTES,
            "invalid address range",
        ),
        (
            [refresh.RangeRecord(start=1, end=1, asn=0, country="DE")],
            refresh.MAX_DECOMPRESSED_BYTES,
            "invalid ASN",
        ),
        (
            [refresh.RangeRecord(start=1, end=1, asn=1, country="de")],
            refresh.MAX_DECOMPRESSED_BYTES,
            "invalid country",
        ),
        ([good], refresh.RECORD_SIZE - 1, "above the loader bound"),
    ]
    for records, limit, reason in cases:
        with pytest.raises(refresh.GeoDBRefreshError) as excinfo:
            refresh.validate_records(records, limit)
        assert reason in str(excinfo.value)
    with pytest.raises(refresh.GeoDBRefreshError):
        refresh.decode_records(b"\x00" * 13)


def test_loader_bound_matches_go_loader() -> None:
    source = GEODB_SOURCE.read_text(encoding="utf-8")
    match = re.search(r"const maxGeoDBDecompressedBytes = (\d+) << (\d+)", source)
    assert match is not None, "maxGeoDBDecompressedBytes declaration not found"
    assert int(match.group(1)) << int(match.group(2)) == refresh.MAX_DECOMPRESSED_BYTES


def test_shipped_overlay_entries() -> None:
    entries = refresh.parse_overlay(GEODB_OVERLAY.read_text(encoding="utf-8"))
    assert [(e.prefix, e.country) for e in entries] == [
        ("45.157.116.0/23", "DE"),
        ("45.157.118.0/23", "NL"),
    ]
    assert all("geoloc.vsys.network/geofeed.csv" in e.source for e in entries)
    tsv = (
        "\n".join(
            [
                _row("45.157.112.0", "45.157.115.255", 39855, "US"),
                _row("45.157.116.0", "45.157.119.255", 35661, "FR"),
                _row("45.157.120.0", "45.157.123.255", 60781, "NL"),
            ]
        )
        + "\n"
    )
    result = refresh.build_refresh(
        _payload(tsv), GEODB_OVERLAY.read_text(encoding="utf-8"), fetched_at=FETCHED_AT
    )
    table = Table(result.records)
    assert table.lookup("45.157.115.255") == (39855, "US")
    assert table.lookup("45.157.116.0") == (35661, "DE")
    assert table.lookup("45.157.118.150") == (35661, "NL")
    assert table.lookup("45.157.119.255") == (35661, "NL")
    assert table.lookup("45.157.120.0") == (60781, "NL")


def test_sample_differences_covers_extra_ranges_and_split_boundaries() -> None:
    def record(start: str, end: str, asn: int, country: str) -> refresh.RangeRecord:
        return refresh.RangeRecord(
            start=int(ipaddress.IPv4Address(start)),
            end=int(ipaddress.IPv4Address(end)),
            asn=asn,
            country=country,
        )

    embedded = [
        record("10.0.0.0", "10.0.0.255", 1, "DE"),
        record("10.0.1.0", "10.0.1.255", 2, "DE"),
        record("10.0.2.0", "10.0.2.255", 3, "DE"),
    ]
    fresh = [
        record("10.0.0.0", "10.0.0.255", 1, "DE"),
        record("10.0.2.128", "10.0.2.255", 3, "BE"),
        record("10.0.9.0", "10.0.9.255", 4, "US"),
    ]
    samples, count = freshness.sample_differences(embedded, fresh)
    assert count == 4
    assert samples == [
        "only in embedded snapshot: 10.0.1.0-10.0.1.255 AS2 DE",
        "only in embedded snapshot: 10.0.2.0-10.0.2.127 AS3 DE",
        "10.0.2.128-10.0.2.255: embedded AS3 DE != upstream AS3 BE",
        "only in upstream snapshot: 10.0.9.0-10.0.9.255 AS4 US",
    ]

    # A record present only in the embedded snapshot (fresh ended first).
    only_embedded = freshness.sample_differences(
        [record("10.0.0.0", "10.0.0.255", 1, "DE"), record("10.0.5.0", "10.0.5.255", 5, "FR")],
        [record("10.0.0.0", "10.0.0.255", 1, "DE")],
    )
    assert only_embedded == (
        ["only in embedded snapshot: 10.0.5.0-10.0.5.255 AS5 FR"],
        1,
    )

    # An upstream record that starts before the embedded record (leading gap).
    leading = freshness.sample_differences(
        [record("10.0.5.128", "10.0.5.255", 6, "DE")],
        [record("10.0.4.0", "10.0.4.255", 7, "NL"), record("10.0.5.0", "10.0.5.255", 6, "DE")],
    )
    assert leading[1] == 2
    assert leading[0] == [
        "only in upstream snapshot: 10.0.4.0-10.0.4.255 AS7 NL",
        "only in upstream snapshot: 10.0.5.0-10.0.5.127 AS6 DE",
    ]

    # Samples are bounded while the total count keeps counting.
    bounded, total = freshness.sample_differences(embedded, fresh, limit=2)
    assert len(bounded) == 2 and total == 4


# ── Shipped snapshot and documentation ────────────────────────────────

_PROVENANCE_README_KEYS = (
    "source_url fetched_at upstream_sha256 asset_sha256 decompressed_sha256 "
    "overlay_sha256 record_count"
).split()


def _assert_shipped_provenance(
    meta: dict[str, object], readme: str, evaluation_time: datetime
) -> None:
    fetched_at_text = str(meta["fetched_at"])
    fetched_at = refresh.parse_utc_timestamp(fetched_at_text)
    assert fetched_at.strftime("%Y-%m-%dT%H:%M:%SZ") == fetched_at_text
    assert fetched_at <= evaluation_time, f"fetched_at {fetched_at_text} is in the future"
    for key in _PROVENANCE_README_KEYS:
        assert str(meta[key]) in readme, f"README is missing recorded provenance {key}"
    for expected in ("PDDL v1.0", "DE-VIRTUASYS-FRA01", "NL-VIRTUASYS-AMS01"):
        assert expected in readme, f"README is missing recorded provenance {expected!r}"


def test_shipped_snapshot_matches_metadata_and_pinned_lookups() -> None:
    meta = freshness.load_meta(GEODB_META)
    overlay_text = refresh.load_overlay(GEODB_OVERLAY)
    assert meta["source_url"] == refresh.SOURCE_URL
    assert "PDDL v1.0" in str(meta["license"])
    assert meta["overlay_sha256"] == hashlib.sha256(overlay_text.encode("utf-8")).hexdigest()
    readme = GEODB_README.read_text(encoding="utf-8")
    _assert_shipped_provenance(meta, readme, datetime.now(timezone.utc))

    compressed = GEODB_ASSET.read_bytes()
    assert hashlib.sha256(compressed).hexdigest() == meta["asset_sha256"]
    assert len(compressed) == meta["asset_bytes"]
    raw = gzip.decompress(compressed)
    assert hashlib.sha256(raw).hexdigest() == meta["decompressed_sha256"]
    assert len(raw) == meta["decompressed_bytes"]
    records = refresh.decode_records(raw)
    assert len(records) == meta["record_count"]
    assert len(raw) <= refresh.MAX_DECOMPRESSED_BYTES

    table = Table(records)
    assert table.lookup("45.88.201.238") == (56655, "NO")
    assert table.lookup("45.88.200.0") == (56655, "NO")
    assert table.lookup("45.88.202.255") == (56655, "NO")
    assert table.lookup("45.157.116.240") == (35661, "DE")
    assert table.lookup("45.157.118.150") == (35661, "NL")
    assert table.lookup("45.157.115.255") == (39855, "US")
    assert table.lookup("45.157.120.0") == (60781, "NL")
    assert table.lookup("45.88.196.0") == (47583, "LT")
    assert table.lookup("45.88.208.0") == (212667, "RU")
    assert table.lookup("2.26.176.0") == (4593, "--")
    assert table.lookup("1.1.1.1") == (13335, "US")
    assert table.lookup("1.0.1.0") is None
    assert table.lookup("45.88.203.0") is None


def test_shipped_provenance_oracle_accepts_later_stamp_and_rejects_future_or_inconsistent() -> None:
    meta = freshness.load_meta(GEODB_META)
    readme = GEODB_README.read_text(encoding="utf-8")
    later = "2027-02-01T06:00:00Z"
    later_meta = {**meta, "fetched_at": later}
    later_readme = readme.replace(str(meta["fetched_at"]), later)
    assert later in later_readme
    after_later = datetime(2027, 2, 1, 6, 0, 1, tzinfo=timezone.utc)
    _assert_shipped_provenance(later_meta, later_readme, after_later)
    with pytest.raises(AssertionError):
        _assert_shipped_provenance(
            later_meta, later_readme, datetime(2027, 2, 1, 5, 59, 59, tzinfo=timezone.utc)
        )
    with pytest.raises(AssertionError):
        _assert_shipped_provenance(later_meta, readme, after_later)
    with pytest.raises(refresh.GeoDBRefreshError):
        _assert_shipped_provenance(
            {**meta, "fetched_at": "2027-02-01 06:00:00"}, readme, after_later
        )


# ── Freshness check ──────────────────────────────────────────────────


def test_freshness_is_fresh_when_upstream_matches(tmp_path: Path) -> None:
    asset, meta, overlay = _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    report = _evaluate(asset, meta, overlay, _payload())
    assert report.status == freshness.STATUS_FRESH
    assert report.action_needed is False and report.stale is False and report.differs is False
    assert report.age_days == 1 and report.difference_count == 0
    assert report.embedded_record_count == report.recomputed_record_count == 5
    assert report.upstream_digest_matches is True


def test_freshness_detects_staleness_without_upstream_change(tmp_path: Path) -> None:
    asset, meta, overlay = _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    boundary = _evaluate(
        asset, meta, overlay, _payload(), now=datetime(2027, 4, 1, 0, 0, tzinfo=timezone.utc)
    )
    assert boundary.age_days == 90 and boundary.status == freshness.STATUS_FRESH
    just_over = _evaluate(
        asset, meta, overlay, _payload(), now=datetime(2027, 4, 1, 6, 0, tzinfo=timezone.utc)
    )
    assert just_over.age_days == 90 and just_over.status == freshness.STATUS_STALE
    stale_now = datetime(2027, 4, 2, 0, 0, 0, tzinfo=timezone.utc)
    report = _evaluate(asset, meta, overlay, _payload(), now=stale_now)
    assert report.age_days == 91
    assert report.status == freshness.STATUS_STALE
    assert report.stale is True and report.action_needed is True and report.differs is False
    assert freshness.alert_title(report) == ("[GeoDB Freshness] Embedded GeoDB snapshot is stale")


def test_freshness_detects_upstream_difference_and_samples(tmp_path: Path) -> None:
    asset, meta, overlay = _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    changed = SMALL_TSV.replace(
        "10.0.7.0\t10.0.7.255\t64503\tUS", "10.0.7.0\t10.0.7.255\t64503\tCA"
    )
    assert changed != SMALL_TSV
    report = _evaluate(asset, meta, overlay, _payload(changed))
    assert report.status == freshness.STATUS_DIFFERS
    assert report.differs is True and report.action_needed is True and report.stale is False
    assert report.difference_count >= 1
    assert any(
        "10.0.7.0" in sample and "US" in sample and "CA" in sample for sample in report.differences
    )
    assert "10.0.7.0" in freshness.alert_title(
        report
    ) or "[GeoDB Freshness]" in freshness.alert_title(report)

    # A change that leaves the effective labelled IPv4 mapping identical
    # (description text only) is not an upstream difference; the raw digest is
    # still recorded as provenance.
    described = SMALL_TSV.replace(
        "10.0.0.0\t10.0.0.255\t64500\tDE\tfixture", "10.0.0.0\t10.0.0.255\t64500\tDE\trenamed"
    )
    described_report = _evaluate(asset, meta, overlay, _payload(described))
    assert described_report.status == freshness.STATUS_FRESH
    assert described_report.differs is False and described_report.action_needed is False
    assert described_report.difference_count == 0 and described_report.differences == ()
    assert described_report.observed_upstream_sha256 != described_report.recorded_upstream_sha256
    assert described_report.upstream_digest_matches is False


def test_freshness_detects_combined_stale_and_upstream_difference(tmp_path: Path) -> None:
    asset, meta, overlay = _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    stale_now = datetime(2027, 1, 2, tzinfo=timezone.utc) + timedelta(days=91)
    changed = SMALL_TSV.replace("64503\tUS", "64503\tCA")
    report = _evaluate(asset, meta, overlay, _payload(changed), now=stale_now)
    assert report.status == freshness.STATUS_STALE_AND_DIFFERS
    assert report.stale is True and report.differs is True and report.action_needed is True
    title = freshness.alert_title(report)
    assert title.startswith("[GeoDB Freshness]")
    assert report.observed_upstream_sha256 is not None
    assert report.observed_upstream_sha256[:12] in title


def test_freshness_reports_invalid_snapshot_against_metadata(tmp_path: Path) -> None:
    asset, meta, overlay = _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    meta_data = json.loads(meta.read_text(encoding="utf-8"))
    meta_data["asset_sha256"] = "0" * 64
    meta.write_text(json.dumps(meta_data), encoding="utf-8")
    report = _evaluate(asset, meta, overlay, _payload())
    assert report.status == freshness.STATUS_INVALID and report.action_needed is True
    assert any("does not match recorded" in problem for problem in report.problems)

    asset.write_bytes(b"not gzip")
    broken = _evaluate(asset, meta, overlay, _payload())
    assert broken.status == freshness.STATUS_INVALID
    assert any("gzip" in problem for problem in broken.problems)

    asset.write_bytes(CORRUPT_DEFLATE_PAYLOAD)
    corrupt = _evaluate(asset, meta, overlay, _payload())
    assert corrupt.status == freshness.STATUS_INVALID
    assert any("not readable gzip" in problem for problem in corrupt.problems)


def test_freshness_treats_future_timestamp_as_invalid(tmp_path: Path) -> None:
    asset, meta, overlay = _write_snapshot(
        tmp_path, _payload(), SPLIT_OVERLAY, fetched_at="2099-01-01T00:00:00Z"
    )
    report = _evaluate(
        asset, meta, overlay, _payload(), now=datetime(2027, 1, 2, tzinfo=timezone.utc)
    )
    assert report.status == freshness.STATUS_INVALID
    assert report.age_days is None and report.action_needed is True
    assert any("future" in problem for problem in report.problems)


def test_stale_snapshot_still_alerts_when_upstream_unreachable(tmp_path: Path) -> None:
    asset, meta, overlay = _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    report = freshness.evaluate_freshness(
        asset_path=asset,
        meta_path=meta,
        overlay_path=overlay,
        input_path=tmp_path / "missing.tsv",
        now=NOW + timedelta(days=120),
    )
    assert report.status == freshness.STATUS_STALE
    assert report.action_needed is True and report.stale is True and report.differs is False
    assert any("cannot read upstream input" in problem for problem in report.problems)


def test_issue_body_includes_problems_and_difference_samples(tmp_path: Path) -> None:
    asset, meta, overlay = _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    changed = SMALL_TSV.replace("64503\tUS", "64503\tCA")
    report = _evaluate(asset, meta, overlay, _payload(changed), now=NOW + timedelta(days=120))
    body = freshness.render_issue_body(report)
    assert "### Sample differences" in body
    assert "10.0.7.0-10.0.7.255" in body
    assert "embedded AS64503 US != upstream AS64503 CA" in body

    meta_data = json.loads(meta.read_text(encoding="utf-8"))
    meta_data["asset_sha256"] = "0" * 64
    meta.write_text(json.dumps(meta_data), encoding="utf-8")
    invalid = _evaluate(asset, meta, overlay, _payload())
    assert "### Problems" in freshness.render_issue_body(invalid)


def test_freshness_meta_requires_all_recorded_fields(tmp_path: Path) -> None:
    meta = tmp_path / "meta.json"
    meta.write_text(json.dumps({"source_url": refresh.SOURCE_URL}), encoding="utf-8")
    with pytest.raises(refresh.GeoDBRefreshError) as excinfo:
        freshness.load_meta(meta)
    assert "missing" in str(excinfo.value)
    with pytest.raises(refresh.GeoDBRefreshError):
        freshness.load_meta(tmp_path / "absent.json")


def test_freshness_unavailable_and_format_error_are_operational_failures(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    asset, meta, overlay = _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    report = freshness.evaluate_freshness(
        asset_path=asset,
        meta_path=meta,
        overlay_path=overlay,
        input_path=tmp_path / "missing.tsv",
        now=NOW,
    )
    assert report.status == freshness.STATUS_UPSTREAM_UNAVAILABLE
    assert report.action_needed is False
    split = _evaluate(asset, meta, overlay, b"not a TSV payload\n")
    assert split.status == freshness.STATUS_UPSTREAM_INVALID
    assert any("upstream snapshot format error" in problem for problem in split.problems)

    code = freshness.main(
        [
            "--asset",
            str(asset),
            "--meta",
            str(meta),
            "--overlay",
            str(overlay),
            "--input",
            str(tmp_path / "missing.tsv"),
            "--now",
            NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
        ]
    )
    assert code == freshness.EXIT_ERROR
    assert "upstream_unavailable" in capsys.readouterr().out


def test_freshness_cli_text_json_and_exit_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    asset, meta, overlay = _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    input_path = tmp_path / "upstream.tsv.gz"
    input_path.write_bytes(_payload())
    base = [
        "--asset",
        str(asset),
        "--meta",
        str(meta),
        "--overlay",
        str(overlay),
        "--input",
        str(input_path),
        "--now",
        NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
    ]
    assert freshness.main(base) == 0
    out = capsys.readouterr().out
    assert "GeoDB freshness status: fresh" in out
    assert "differing address segments: 0" in out

    assert freshness.main([*base, "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "fresh" and payload["action_needed"] is False
    assert payload["differences"] == [] and payload["problems"] == []

    stale_args = [*base, "--now", "2027-04-02T00:00:00Z"]
    assert freshness.main(stale_args) == freshness.EXIT_ACTION_NEEDED
    assert "GeoDB freshness status: stale" in capsys.readouterr().out


# ── Alert issue creation (stub gh on PATH) ───────────────────────────


def _stale_report(tmp_path: Path, payload: bytes | None = None) -> freshness.FreshnessReport:
    asset, meta, overlay = _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    return _evaluate(asset, meta, overlay, payload or _payload(), now=NOW + timedelta(days=120))


def test_alert_issue_creation_includes_refresh_steps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    log_path = _gh_stub(tmp_path, monkeypatch)
    monkeypatch.setenv("GH_STUB_LIST", "[]")
    monkeypatch.setenv("GH_STUB_CREATE", "https://github.com/example/repo/issues/7\n")
    report = _stale_report(tmp_path)
    code = freshness.main(
        [
            "--asset",
            str(tmp_path / "ip2asn.bin.gz"),
            "--meta",
            str(tmp_path / "ip2asn.meta.json"),
            "--overlay",
            str(tmp_path / "overlay.tsv"),
            "--input",
            str(_write_input(tmp_path, _payload())),
            "--now",
            (NOW + timedelta(days=120)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "--create-issue",
        ]
    )
    assert code == freshness.EXIT_FRESH
    out = capsys.readouterr().out
    assert "Created alert issue: https://github.com/example/repo/issues/7" in out
    calls = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert calls[0][:2] == ["issue", "list"]
    create = calls[1]
    assert create[:2] == ["issue", "create"]
    assert create[create.index("--title") + 1] == freshness.alert_title(report)
    body = create[create.index("--body") + 1]
    for expected in (
        "python3 scripts/refresh_geodb.py",
        "internal/geodb/geofeed_overlay.tsv",
        "go test ./internal/geodb/...",
        "tests/test_geodb_refresh.py",
        "never commits, pushes",
        "auto-merges",
        str(report.embedded_asset_sha256),
    ):
        assert expected in body, f"issue body is missing {expected!r}"


def _write_input(tmp_path: Path, payload: bytes) -> Path:
    path = tmp_path / "input.tsv.gz"
    path.write_bytes(payload)
    return path


def test_alert_deduplicates_an_existing_open_issue(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    log_path = _gh_stub(tmp_path, monkeypatch)
    report = _stale_report(tmp_path)
    existing = [
        {"number": 99, "title": "[GeoDB Freshness] Embedded GeoDB snapshot is stale (older)"},
        {"number": 12, "title": freshness.alert_title(report)},
    ]
    monkeypatch.setenv("GH_STUB_LIST", json.dumps(existing))

    outcome = freshness.ensure_alert(report)
    assert outcome == (f"Open alert issue #12 already exists: {freshness.alert_title(report)}")
    calls = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    assert [call[:2] for call in calls] == [["issue", "list"]]


def test_alert_creation_falls_back_without_label_and_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    log_path = _gh_stub(tmp_path, monkeypatch)
    monkeypatch.setenv("GH_STUB_LIST", "[]")
    report = _stale_report(tmp_path)

    monkeypatch.setenv("GH_STUB_CREATE_RC", "1")
    with pytest.raises(refresh.GeoDBRefreshError) as excinfo:
        freshness.ensure_alert(report)
    assert "gh issue create failed" in str(excinfo.value)
    calls = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    creates = [call for call in calls if call[:2] == ["issue", "create"]]
    assert len(creates) == 2
    assert "--label" in creates[0] and "--label" not in creates[1]


def test_parse_open_alerts_rejects_malformed_output_and_filters_rows() -> None:
    assert freshness._parse_open_alerts("") == []
    payload = [
        {"number": 3, "title": "keep"},
        {"number": "bad", "title": "no integer"},
        {"title": "missing number"},
        {"number": 4, "title": 7},
        "junk",
    ]
    assert freshness._parse_open_alerts(json.dumps(payload)) == [(3, "keep")]
    for bad in ("not-json", '{"not": "a list"}', "42"):
        with pytest.raises(refresh.GeoDBRefreshError):
            freshness._parse_open_alerts(bad)


def test_parse_upstream_overlay_private_helpers_validate_canonical_rows() -> None:
    row = refresh._parse_overlay_row("10.0.4.0/24\tNL\tRIPE test", 2)
    assert row.prefix == "10.0.4.0/24" and row.country == "NL" and row.start < row.end
    with pytest.raises(refresh.GeoDBRefreshError, match="canonical IPv4 CIDR prefix"):
        refresh._parse_overlay_row("10.0.4.1/24\tNL\tsrc", 2)


def test_alert_list_failure_is_operational_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _gh_stub(tmp_path, monkeypatch)
    monkeypatch.setenv("GH_STUB_LIST_RC", "5")
    report = _stale_report(tmp_path)
    with pytest.raises(refresh.GeoDBRefreshError) as excinfo:
        freshness.ensure_alert(report)
    assert "gh issue list failed" in str(excinfo.value)


# ── Refresh CLI and workflow wiring ───────────────────────────────────


def test_refresh_cli_dry_run_writes_nothing_and_real_run_is_deterministic(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    input_path = _write_input(tmp_path, _payload())
    overlay_path = tmp_path / "overlay.tsv"
    overlay_path.write_text(SPLIT_OVERLAY, encoding="utf-8")
    asset_path = tmp_path / "asset.gz"
    meta_path = tmp_path / "meta.json"
    common = [
        "--input",
        str(input_path),
        "--overlay",
        str(overlay_path),
        "--fetched-at",
        FETCHED_AT,
    ]
    assert (
        refresh.main([*common, "--asset", str(asset_path), "--meta", str(meta_path), "--dry-run"])
        == 0
    )
    assert not asset_path.exists() and not meta_path.exists()
    assert "dry run, nothing written" in capsys.readouterr().out

    assert (
        refresh.main(
            [*common, "--asset", str(asset_path), "--meta", str(meta_path), "--print-provenance"]
        )
        == 0
    )
    first_asset = asset_path.read_bytes()
    first_meta = json.loads(meta_path.read_text(encoding="utf-8"))
    out = capsys.readouterr().out
    assert "## Snapshot provenance" in out and first_meta["asset_sha256"] in out

    second_asset = tmp_path / "asset2.gz"
    second_meta_path = tmp_path / "meta2.json"
    assert (
        refresh.main(
            [
                *common,
                "--fetched-at",
                "2027-01-03T00:00:00Z",
                "--asset",
                str(second_asset),
                "--meta",
                str(second_meta_path),
            ]
        )
        == 0
    )
    assert second_asset.read_bytes() == first_asset
    second_meta = json.loads(second_meta_path.read_text(encoding="utf-8"))
    assert second_meta["asset_sha256"] == first_meta["asset_sha256"]
    assert second_meta["fetched_at"] == "2027-01-03T00:00:00Z"

    missing = tmp_path / "absent.tsv.gz"
    assert refresh.main(["--input", str(missing), "--dry-run"]) == 1
    assert "cannot read input" in capsys.readouterr().err


def test_workflow_wires_tests_and_monthly_freshness_check() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "cron: '0 6 1 * *'" in text
    assert "workflow_dispatch:" in text
    assert "contents: read" in text and "issues: write" in text
    assert "contents: write" not in text
    assert "python3 scripts/check_geodb_freshness.py --create-issue" in text
    selection = selections_from_text(text)
    assert "tests/test_geodb_refresh.py" in selection
    assert "tests/test_geodb_freshness_cli.py" in selection
    active = "\n".join(
        line for line in text.splitlines() if not line.lstrip().startswith("#")
    ).lower()
    for forbidden in ("git push", "git commit", "gh pr merge", "gh pr create", "auto-merge"):
        assert forbidden not in active, forbidden
    # The alert monitor must not run on pull requests; only the unit tests do.
    assert "if: github.event_name != 'pull_request'" in text
    for path_trigger in (
        "internal/geodb/**",
        "scripts/refresh_geodb.py",
        "scripts/check_geodb_freshness.py",
        "tests/test_geodb_refresh.py",
        "tests/test_geodb_freshness_cli.py",
    ):
        assert path_trigger in text
