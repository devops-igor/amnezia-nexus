#!/usr/bin/env python3
"""Refresh the embedded GeoDB table from the iptoasn IPv4 TSV snapshot.

Source data
-----------
``https://iptoasn.com/data/ip2asn-v4.tsv.gz`` is a gzip-compressed,
tab-separated table of IPv4 ranges with the origin ASN, ISO country code and a
description. It is published as Public Domain (PDDL v1.0,
https://opendatacommons.org/licenses/pddl/1.0/).

Conversion
----------
The TSV is converted into the 14-byte big-endian record format decoded by
``internal/geodb`` (start, end, origin ASN, two-byte country code):

* Unrouted ranges (ASN 0, country ``None``) are skipped, matching the existing
  table: an address no source classifies stays absent from the table rather
  than being given a guessed country.
* Ranges with an origin ASN but an unknown country (``None`` or ``Unknown``
  upstream) keep the record with the country field ``--``, which ``Lookup``
  reports as an empty (explicit unknown) country.
* Verified geofeed corrections are applied from the checked-in overlay
  (``internal/geodb/geofeed_overlay.tsv``). Each overlay prefix keeps the
  origin ASN of the upstream record(s) covering it and replaces only the
  country field for exactly that prefix.
* The result must be sorted, non-overlapping, carry a non-zero ASN per record
  and fit inside the loader's decompressed bound.

The gzip asset is written deterministically (level 9, mtime=0) and the
provenance metadata (source, licence, fetch date, counts, hashes) is recorded
next to it in ``internal/geodb/ip2asn.meta.json``.

Usage
-----
    python3 scripts/refresh_geodb.py
    python3 scripts/refresh_geodb.py --input /path/to/ip2asn-v4.tsv.gz
    python3 scripts/refresh_geodb.py --dry-run --print-provenance

Without ``--input`` the tool downloads the source URL. ``--dry-run`` validates
and prints without writing the asset or metadata. On any download, format,
gzip decoding, overlay or validation error the tool exits non-zero and writes
nothing; a truncated HTTP response body or corrupt gzip stream is never
accepted as partial input.
"""

from __future__ import annotations

import argparse
import bisect
import gzip
import hashlib
import http.client
import ipaddress
import json
import re
import struct
import sys
import urllib.error
import urllib.request
import zlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent

SOURCE_URL = "https://iptoasn.com/data/ip2asn-v4.tsv.gz"
SOURCE_LICENSE = "Public Domain (PDDL v1.0) - https://opendatacommons.org/licenses/pddl/1.0/"

DEFAULT_OVERLAY = REPO_ROOT / "internal" / "geodb" / "geofeed_overlay.tsv"
DEFAULT_ASSET = REPO_ROOT / "internal" / "geodb" / "ip2asn.bin.gz"
DEFAULT_META = REPO_ROOT / "internal" / "geodb" / "ip2asn.meta.json"

RECORD_SIZE = 14
# Must match maxGeoDBDecompressedBytes in internal/geodb/geodb.go.
MAX_DECOMPRESSED_BYTES = 32 << 20
UNKNOWN_COUNTRY = "--"
_FETCH_TIMEOUT_SECONDS = 120
_USER_AGENT = "amnezia-nexus-geodb-refresh/1"
_COUNTRY_RE = re.compile(r"^[A-Z]{2}$")
_UNKNOWN_LABELS = frozenset({"None", "Unknown"})
_FETCHED_AT_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


class GeoDBRefreshError(ValueError):
    """The upstream snapshot, overlay or generated table is unusable."""


@dataclass(frozen=True)
class RangeRecord:
    start: int
    end: int
    asn: int
    country: str


@dataclass(frozen=True)
class OverlayEntry:
    prefix: str
    start: int
    end: int
    country: str
    source: str


@dataclass(frozen=True)
class UpstreamSnapshot:
    records: tuple[RangeRecord, ...]
    total_rows: int
    unrouted_rows: int


@dataclass(frozen=True)
class RefreshResult:
    records: tuple[RangeRecord, ...]
    raw: bytes
    compressed: bytes
    meta: dict[str, Any]
    provenance_markdown: str


def parse_utc_timestamp(value: str, field: str = "fetched_at") -> datetime:
    """Parse a UTC timestamp in the exact ``YYYY-MM-DDTHH:MM:SSZ`` form."""
    try:
        return datetime.strptime(value, _FETCHED_AT_FORMAT).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError) as exc:
        raise GeoDBRefreshError(
            f"{field} must be a UTC timestamp formatted as YYYY-MM-DDTHH:MM:SSZ: {value!r}"
        ) from exc


def fetch_upstream(url: str = SOURCE_URL, timeout: float = _FETCH_TIMEOUT_SECONDS) -> bytes:
    """Download the upstream snapshot; any transport or HTTP failure is an error.

    A response body shorter than the advertised ``Content-Length`` raises
    ``http.client.IncompleteRead``, which is not an ``OSError``. The HTTP
    protocol exception family is normalized here as well, and a partial body
    is never returned to the caller.
    """
    request = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = getattr(response, "status", 200)
            if status != 200:
                raise GeoDBRefreshError(f"upstream {url} returned HTTP {status}")
            payload = response.read()
    except (
        urllib.error.URLError,
        TimeoutError,
        OSError,
        http.client.HTTPException,
    ) as exc:
        raise GeoDBRefreshError(f"cannot download {url}: {exc}") from exc
    if not payload:
        raise GeoDBRefreshError(f"upstream {url} returned an empty body")
    return payload


def decompress_upstream(payload: bytes) -> bytes:
    """Return the TSV bytes, accepting gzip or plain text upstream payloads.

    Corrupt deflate data raises ``zlib.error``, which is not an ``OSError``;
    it is normalized here and no partial decompressed bytes are returned.
    """
    if not payload:
        raise GeoDBRefreshError("upstream payload is empty")
    if payload[:2] == b"\x1f\x8b":
        try:
            return gzip.decompress(payload)
        except (OSError, EOFError, zlib.error) as exc:
            raise GeoDBRefreshError(f"upstream gzip payload is unreadable: {exc}") from exc
    return payload


def _parse_ipv4(text: str, field: str, line_no: int) -> int:
    try:
        return int(ipaddress.IPv4Address(text))
    except ValueError as exc:
        raise GeoDBRefreshError(
            f"upstream line {line_no}: {field} is not an IPv4 address: {text!r}"
        ) from exc


def _normalise_country(raw: str, line_no: int) -> str:
    if raw in _UNKNOWN_LABELS:
        return UNKNOWN_COUNTRY
    if not _COUNTRY_RE.fullmatch(raw):
        raise GeoDBRefreshError(
            f"upstream line {line_no}: unsupported country field {raw!r}; "
            "expected an ISO alpha-2 code, None or Unknown"
        )
    return raw


@dataclass(frozen=True)
class _ParsedRow:
    start: int
    end: int
    record: RangeRecord | None


def _parse_upstream_row(line: str, line_no: int) -> _ParsedRow:
    """Validate one upstream TSV row; unrouted rows yield no record."""
    fields = line.split("\t")
    if len(fields) != 5:
        raise GeoDBRefreshError(
            f"upstream line {line_no}: expected 5 tab-separated fields, got {len(fields)}"
        )
    start_text, end_text, asn_text, country_text, _description = fields
    start = _parse_ipv4(start_text, "start", line_no)
    end = _parse_ipv4(end_text, "end", line_no)
    if start > end:
        raise GeoDBRefreshError(
            f"upstream line {line_no}: start {start_text} is after end {end_text}"
        )
    if not asn_text.isdigit():
        raise GeoDBRefreshError(
            f"upstream line {line_no}: ASN is not a non-negative integer: {asn_text!r}"
        )
    asn = int(asn_text)
    if asn > 0xFFFFFFFF:
        raise GeoDBRefreshError(f"upstream line {line_no}: ASN {asn} does not fit in uint32")
    if asn == 0:
        if country_text not in _UNKNOWN_LABELS:
            raise GeoDBRefreshError(
                f"upstream line {line_no}: unrouted range carries country {country_text!r}"
            )
        return _ParsedRow(start=start, end=end, record=None)
    return _ParsedRow(
        start=start,
        end=end,
        record=RangeRecord(
            start=start, end=end, asn=asn, country=_normalise_country(country_text, line_no)
        ),
    )


def parse_upstream_tsv(payload: bytes) -> UpstreamSnapshot:
    """Parse and validate the upstream 5-column TSV snapshot."""
    try:
        text = decompress_upstream(payload).decode("utf-8")
    except UnicodeDecodeError as exc:
        raise GeoDBRefreshError(f"upstream payload is not UTF-8 text: {exc}") from exc

    records: list[RangeRecord] = []
    total_rows = 0
    unrouted_rows = 0
    previous_end = -1
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        total_rows += 1
        row = _parse_upstream_row(line, line_no)
        if row.start <= previous_end:
            raise GeoDBRefreshError(
                f"upstream line {line_no}: range is unsorted or overlaps the previous range"
            )
        previous_end = row.end
        if row.record is None:
            unrouted_rows += 1
            continue
        records.append(row.record)
    if not records:
        raise GeoDBRefreshError("upstream snapshot holds no routed IPv4 ranges")
    return UpstreamSnapshot(
        records=tuple(records), total_rows=total_rows, unrouted_rows=unrouted_rows
    )


def _parse_overlay_row(line: str, line_no: int) -> OverlayEntry:
    """Parse one non-comment overlay row into a validated prefix entry."""
    fields = line.split("\t")
    if len(fields) != 3:
        raise GeoDBRefreshError(
            f"overlay line {line_no}: expected 3 tab-separated fields "
            f"(prefix, country, source), got {len(fields)}"
        )
    prefix, country, source = fields
    try:
        # strict=True rejects host bits and non-canonical spellings, so the
        # canonical prefix text is guaranteed to round-trip to the input.
        network = ipaddress.IPv4Network(prefix, strict=True)
    except ValueError as exc:
        raise GeoDBRefreshError(
            f"overlay line {line_no}: {prefix!r} is not a canonical IPv4 CIDR prefix"
        ) from exc
    canonical = str(network)
    if not _COUNTRY_RE.fullmatch(country):
        raise GeoDBRefreshError(
            f"overlay line {line_no}: country must be two uppercase ASCII letters: {country!r}"
        )
    source = source.strip()
    if not source:
        raise GeoDBRefreshError(f"overlay line {line_no}: a source reference is required")
    return OverlayEntry(
        prefix=canonical,
        start=int(network.network_address),
        end=int(network.broadcast_address),
        country=country,
        source=source,
    )


def parse_overlay(text: str) -> tuple[OverlayEntry, ...]:
    """Parse the checked-in corrections overlay (prefix, country, source)."""
    entries: list[OverlayEntry] = []
    seen: set[str] = set()
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        entry = _parse_overlay_row(line, line_no)
        if entry.prefix in seen:
            raise GeoDBRefreshError(f"overlay line {line_no}: duplicate prefix {entry.prefix}")
        seen.add(entry.prefix)
        entries.append(entry)
    ordered = sorted(entries, key=lambda entry: entry.start)
    for previous, current in zip(ordered, ordered[1:]):
        if current.start <= previous.end:
            raise GeoDBRefreshError(
                f"overlay prefixes {previous.prefix} and {current.prefix} overlap"
            )
    return tuple(ordered)


def load_overlay(path: Path) -> str:
    """Read the overlay text; an unreadable file is an error, not an empty set."""
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise GeoDBRefreshError(f"cannot read overlay {path}: {exc}") from exc


def _resolve_overlay_replacement(
    entry: OverlayEntry, records: Sequence[RangeRecord], starts: Sequence[int]
) -> RangeRecord:
    """Resolve the single origin ASN covering an overlay prefix."""
    index = bisect.bisect_right(starts, entry.start) - 1
    if index < 0 or records[index].end < entry.start:
        raise GeoDBRefreshError(
            f"overlay prefix {entry.prefix} is not covered by the upstream snapshot"
        )
    covered_until = entry.start - 1
    asn: int | None = None
    cursor = index
    while covered_until < entry.end:
        if cursor >= len(records) or records[cursor].start > covered_until + 1:
            raise GeoDBRefreshError(
                f"overlay prefix {entry.prefix} leaves upstream coverage at "
                f"{_format_ipv4(covered_until + 1)}"
            )
        record = records[cursor]
        if asn is None:
            asn = record.asn
        elif record.asn != asn:
            raise GeoDBRefreshError(
                f"overlay prefix {entry.prefix} spans multiple origin ASNs "
                f"(AS{asn} and AS{record.asn})"
            )
        covered_until = min(record.end, entry.end)
        cursor += 1
    if asn is None:  # pragma: no cover - the loop above always runs once
        raise GeoDBRefreshError(f"overlay prefix {entry.prefix} resolved no origin ASN")
    return RangeRecord(start=entry.start, end=entry.end, asn=asn, country=entry.country)


def _clip_records(
    records: Sequence[RangeRecord], overlay: Sequence[OverlayEntry]
) -> list[RangeRecord]:
    """Remove the overlay ranges from the upstream records."""
    clipped: list[RangeRecord] = []
    overlay_index = 0
    for record in records:
        cursor = record.start
        while overlay_index < len(overlay) and overlay[overlay_index].end < cursor:
            overlay_index += 1
        index = overlay_index
        while index < len(overlay) and overlay[index].start <= record.end:
            entry = overlay[index]
            if entry.start > cursor:
                clipped.append(
                    RangeRecord(
                        start=cursor,
                        end=entry.start - 1,
                        asn=record.asn,
                        country=record.country,
                    )
                )
            cursor = max(cursor, entry.end + 1)
            if entry.end >= record.end:
                break
            index += 1
        if cursor <= record.end:
            clipped.append(
                RangeRecord(start=cursor, end=record.end, asn=record.asn, country=record.country)
            )
    return clipped


def apply_overlay(
    records: Sequence[RangeRecord], overlay: Sequence[OverlayEntry]
) -> tuple[RangeRecord, ...]:
    """Replace the country of each overlay prefix while keeping its origin ASN.

    The overlay prefix must be completely covered by routed upstream ranges of a
    single origin ASN, and overlay prefixes must not overlap. Every address the
    upstream snapshot covered stays covered exactly once.
    """
    if not overlay:
        return tuple(records)

    starts = [record.start for record in records]
    replacements = [_resolve_overlay_replacement(entry, records, starts) for entry in overlay]
    clipped = _clip_records(records, overlay)
    combined = sorted(clipped + replacements, key=lambda record: record.start)
    return tuple(combined)


def _validate_record(index: int, record: RangeRecord, previous_end: int) -> None:
    """Validate one record against the format and its predecessor's end."""
    if not (0 <= record.start <= record.end <= 0xFFFFFFFF):
        raise GeoDBRefreshError(
            f"record {index}: invalid address range {record.start:#010x}-{record.end:#010x}"
        )
    if record.start <= previous_end:
        raise GeoDBRefreshError(
            f"record {index}: table is not sorted/non-overlapping at {_format_ipv4(record.start)}"
        )
    if record.asn <= 0 or record.asn > 0xFFFFFFFF:
        raise GeoDBRefreshError(f"record {index}: invalid ASN {record.asn}")
    if record.country != UNKNOWN_COUNTRY and not _COUNTRY_RE.fullmatch(record.country):
        raise GeoDBRefreshError(f"record {index}: invalid country {record.country!r}")


def validate_records(
    records: Sequence[RangeRecord], max_decompressed_bytes: int = MAX_DECOMPRESSED_BYTES
) -> None:
    """Validate the generated table against the loader's expectations."""
    if not records:
        raise GeoDBRefreshError("generated table is empty")
    total_bytes = len(records) * RECORD_SIZE
    if total_bytes > max_decompressed_bytes:
        raise GeoDBRefreshError(
            f"generated table is {total_bytes} bytes, above the loader bound of "
            f"{max_decompressed_bytes} bytes"
        )
    previous_end = -1
    for index, record in enumerate(records):
        _validate_record(index, record, previous_end)
        previous_end = record.end


def encode_records(records: Sequence[RangeRecord]) -> bytes:
    """Encode validated records into the 14-byte big-endian table."""
    validate_records(records)
    out = bytearray()
    for record in records:
        out += struct.pack(">III", record.start, record.end, record.asn)
        out += record.country.encode("ascii")
    return bytes(out)


def decode_records(raw: bytes) -> tuple[RangeRecord, ...]:
    """Decode and validate 14-byte records as ``LoadGeoDBGz`` reads them."""
    if len(raw) == 0:
        raise GeoDBRefreshError("GeoDB payload is empty")
    if len(raw) % RECORD_SIZE != 0:
        raise GeoDBRefreshError(
            f"GeoDB payload size {len(raw)} is not divisible by record size {RECORD_SIZE}"
        )
    records: list[RangeRecord] = []
    for offset in range(0, len(raw), RECORD_SIZE):
        start, end, asn = struct.unpack(">III", raw[offset : offset + 12])
        try:
            country = raw[offset + 12 : offset + 14].decode("ascii")
        except UnicodeDecodeError as exc:
            raise GeoDBRefreshError(
                f"record {offset // RECORD_SIZE}: country bytes are not ASCII"
            ) from exc
        records.append(RangeRecord(start=start, end=end, asn=asn, country=country))
    validate_records(records)
    return tuple(records)


def encode_gzip(raw: bytes) -> bytes:
    """Encode deterministically: gzip level 9 with mtime=0 and a fixed OS byte.

    The gzip OS byte differs between Python releases' gzip writers, so pin it
    to 255; the header is not checksummed and readers ignore it.
    """
    compressed = gzip.compress(raw, compresslevel=9, mtime=0)
    return compressed[:9] + b"\xff" + compressed[10:]


def _format_ipv4(value: int) -> str:
    return str(ipaddress.IPv4Address(value))


def render_provenance(meta: dict[str, Any], overlay: Sequence[OverlayEntry]) -> str:
    """Render the README provenance section for a refreshed snapshot."""
    lines = [
        "## Snapshot provenance",
        "",
        f"- Source: {meta['source_url']}",
        f"- Licence: {meta['license']}",
        f"- Fetched at (UTC): {meta['fetched_at']}",
        f"- Upstream snapshot SHA-256: `{meta['upstream_sha256']}`",
        (
            "- Upstream rows: "
            f"{meta['upstream_rows']} "
            f"({meta['upstream_routed_rows']} routed, "
            f"{meta['upstream_unrouted_rows']} unrouted skipped)"
        ),
        f"- Overlay: `internal/geodb/geofeed_overlay.tsv` (SHA-256 `{meta['overlay_sha256']}`)",
        f"- Records: {meta['record_count']}",
        f"- Decompressed: {meta['decompressed_bytes']} bytes "
        f"(SHA-256 `{meta['decompressed_sha256']}`)",
        f"- Asset: {meta['asset_bytes']} bytes (SHA-256 `{meta['asset_sha256']}`)",
        "",
        "Overlay entries applied:",
        "",
        "| Prefix | Country | Source |",
        "|--------|---------|--------|",
    ]
    for entry in overlay:
        lines.append(f"| `{entry.prefix}` | `{entry.country}` | {entry.source} |")
    if not overlay:
        lines.append("| (none) | | |")
    return "\n".join(lines) + "\n"


def build_refresh(
    payload: bytes,
    overlay_text: str,
    *,
    source_url: str = SOURCE_URL,
    fetched_at: str | None = None,
) -> RefreshResult:
    """Convert an upstream payload plus overlay into the asset and metadata."""
    snapshot = parse_upstream_tsv(payload)
    overlay = parse_overlay(overlay_text)
    records = apply_overlay(snapshot.records, overlay)
    validate_records(records)
    raw = encode_records(records)
    compressed = encode_gzip(raw)
    stamp = fetched_at or datetime.now(timezone.utc).strftime(_FETCHED_AT_FORMAT)
    parse_utc_timestamp(stamp)
    meta: dict[str, Any] = {
        "source_url": source_url,
        "license": SOURCE_LICENSE,
        "fetched_at": stamp,
        "upstream_sha256": hashlib.sha256(payload).hexdigest(),
        "upstream_rows": snapshot.total_rows,
        "upstream_routed_rows": len(snapshot.records),
        "upstream_unrouted_rows": snapshot.unrouted_rows,
        "overlay_file": "internal/geodb/geofeed_overlay.tsv",
        "overlay_sha256": hashlib.sha256(overlay_text.encode("utf-8")).hexdigest(),
        "record_count": len(records),
        "asset_sha256": hashlib.sha256(compressed).hexdigest(),
        "asset_bytes": len(compressed),
        "decompressed_sha256": hashlib.sha256(raw).hexdigest(),
        "decompressed_bytes": len(raw),
    }
    return RefreshResult(
        records=records,
        raw=raw,
        compressed=compressed,
        meta=meta,
        provenance_markdown=render_provenance(meta, overlay),
    )


def write_refresh(result: RefreshResult, asset_path: Path, meta_path: Path) -> None:
    """Write the gzip asset and metadata file for a validated refresh."""
    asset_path.write_bytes(result.compressed)
    meta_path.write_text(json.dumps(result.meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--source-url", default=SOURCE_URL, help="upstream snapshot URL")
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="read the upstream payload from a local file instead of downloading it",
    )
    parser.add_argument("--overlay", type=Path, default=DEFAULT_OVERLAY, help="overlay TSV path")
    parser.add_argument("--asset", type=Path, default=DEFAULT_ASSET, help="gzip asset output path")
    parser.add_argument("--meta", type=Path, default=DEFAULT_META, help="metadata output path")
    parser.add_argument(
        "--fetched-at",
        default=None,
        help="UTC fetch timestamp (YYYY-MM-DDTHH:MM:SSZ); defaults to now",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="validate and print results without writing the asset or metadata",
    )
    parser.add_argument(
        "--print-provenance",
        action="store_true",
        help="print the README provenance markdown section",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.input is not None:
            try:
                payload = args.input.read_bytes()
            except OSError as exc:
                raise GeoDBRefreshError(f"cannot read input {args.input}: {exc}") from exc
        else:
            payload = fetch_upstream(args.source_url)
        overlay_text = load_overlay(args.overlay)
        result = build_refresh(
            payload,
            overlay_text,
            source_url=args.source_url,
            fetched_at=args.fetched_at,
        )
        if not args.dry_run:
            write_refresh(result, args.asset, args.meta)
            print(
                f"Wrote {args.asset} ({result.meta['record_count']} records, "
                f"{result.meta['asset_bytes']} bytes, SHA-256 {result.meta['asset_sha256']})"
            )
            print(f"Wrote {args.meta} (fetched_at {result.meta['fetched_at']})")
        else:
            print(
                f"Validated {result.meta['record_count']} records, "
                f"{result.meta['decompressed_bytes']} decompressed bytes, "
                f"SHA-256 {result.meta['asset_sha256']} (dry run, nothing written)"
            )
        if args.print_provenance:
            sys.stdout.write(result.provenance_markdown)
    except GeoDBRefreshError as exc:
        print(f"refresh_geodb: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
