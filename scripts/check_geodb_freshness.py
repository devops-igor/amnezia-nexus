#!/usr/bin/env python3
"""Detect when the embedded GeoDB snapshot is stale or differs from upstream.

The check compares the checked-in snapshot metadata
(``internal/geodb/ip2asn.meta.json``) and embedded asset
(``internal/geodb/ip2asn.bin.gz``) against the current iptoasn IPv4 TSV
snapshot and the checked-in geofeed overlay, using the same conversion code as
``scripts/refresh_geodb.py``. It never writes repository files, production
state or runtime dependencies.

Exit codes
----------
0   The embedded snapshot is fresh and its effective labelled IPv4 mapping
    (``(asn, country)`` per address) matches upstream. Upstream range splits,
    merges, description-only edits or re-encoded bytes that leave that mapping
    unchanged are not differences; the observed upstream digest is still
    recorded in the report for provenance.
2   Action is needed (stale, effective mapping differs, or embedded state
    inconsistent); printed for review. With ``--create-issue`` the alert issue
    is opened or deduplicated first and the command exits 0.
1   Operational failure: upstream unreachable or unusable (including an
    interrupted response body or unreadable gzip stream) while the snapshot is
    not stale, unreadable metadata or a failed GitHub CLI call. A confirmed
    stale snapshot still opens its alert issue when the upstream comparison
    fails; the failure is preserved in the report problems.

Usage
-----
    python3 scripts/check_geodb_freshness.py
    python3 scripts/check_geodb_freshness.py --json
    python3 scripts/check_geodb_freshness.py --create-issue
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import subprocess
import sys
import zlib
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts import refresh_geodb  # noqa: E402

DEFAULT_MAX_AGE_DAYS = 90
ALERT_TITLE_PREFIX = "[GeoDB Freshness]"
MAX_DIFFERENCE_SAMPLES = 10

STATUS_FRESH = "fresh"
STATUS_STALE = "stale"
STATUS_DIFFERS = "upstream_differs"
STATUS_STALE_AND_DIFFERS = "stale_and_upstream_differs"
STATUS_INVALID = "invalid_snapshot"
STATUS_UPSTREAM_UNAVAILABLE = "upstream_unavailable"
STATUS_UPSTREAM_INVALID = "upstream_invalid"

EXIT_FRESH = 0
EXIT_ERROR = 1
EXIT_ACTION_NEEDED = 2

_META_REQUIRED_FIELDS = (
    "source_url",
    "license",
    "fetched_at",
    "upstream_sha256",
    "record_count",
    "asset_sha256",
    "asset_bytes",
    "decompressed_sha256",
    "decompressed_bytes",
    "overlay_sha256",
)


@dataclass(frozen=True)
class FreshnessReport:
    status: str
    action_needed: bool
    stale: bool
    differs: bool
    age_days: int | None
    max_age_days: int
    fetched_at: str | None
    embedded_asset_sha256: str | None
    recorded_asset_sha256: str | None
    recorded_upstream_sha256: str | None
    observed_upstream_sha256: str | None
    upstream_digest_matches: bool | None
    embedded_record_count: int | None
    recomputed_record_count: int | None
    difference_count: int
    differences: tuple[str, ...]
    problems: tuple[str, ...]

    def to_json(self) -> dict[str, Any]:
        return asdict(self)


def load_meta(path: Path) -> dict[str, Any]:
    """Read the snapshot metadata strictly; a missing field is an error."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise refresh_geodb.GeoDBRefreshError(f"cannot read GeoDB metadata {path}: {exc}") from exc
    try:
        raw = json.loads(text)
    except ValueError as exc:
        raise refresh_geodb.GeoDBRefreshError(
            f"GeoDB metadata {path} is not valid JSON: {exc}"
        ) from exc
    if not isinstance(raw, dict):
        raise refresh_geodb.GeoDBRefreshError(f"GeoDB metadata {path} is not a JSON object")
    missing = [field for field in _META_REQUIRED_FIELDS if field not in raw]
    if missing:
        raise refresh_geodb.GeoDBRefreshError(
            f"GeoDB metadata {path} is missing {', '.join(missing)}"
        )
    return raw


def inspect_embedded(
    asset_path: Path, meta: dict[str, Any]
) -> tuple[tuple[refresh_geodb.RangeRecord, ...] | None, str | None, list[str]]:
    """Check the embedded asset against the recorded metadata."""
    problems: list[str] = []
    try:
        compressed = asset_path.read_bytes()
    except OSError as exc:
        return None, None, [f"cannot read embedded GeoDB asset {asset_path}: {exc}"]
    observed_sha = hashlib.sha256(compressed).hexdigest()
    if observed_sha != meta["asset_sha256"]:
        problems.append(
            f"embedded asset SHA-256 {observed_sha} does not match recorded "
            f"{meta['asset_sha256']}"
        )
    try:
        raw = gzip.decompress(compressed)
    except (OSError, EOFError, zlib.error) as exc:
        problems.append(f"embedded GeoDB asset is not readable gzip: {exc}")
        return None, observed_sha, problems
    observed_decompressed_sha = hashlib.sha256(raw).hexdigest()
    if observed_decompressed_sha != meta["decompressed_sha256"]:
        problems.append(
            f"embedded decompressed SHA-256 {observed_decompressed_sha} does not match "
            f"recorded {meta['decompressed_sha256']}"
        )
    try:
        records = refresh_geodb.decode_records(raw)
    except refresh_geodb.GeoDBRefreshError as exc:
        problems.append(f"embedded GeoDB asset is invalid: {exc}")
        return None, observed_sha, problems
    if len(records) != meta["record_count"]:
        problems.append(
            f"embedded asset holds {len(records)} records, metadata records "
            f"{meta['record_count']}"
        )
    return records, observed_sha, problems


_INF_ADDRESS = 1 << 32
_MAX_CONFLICT_LABELS = 4

_RangeRecord = refresh_geodb.RangeRecord
_LabelSet = frozenset[tuple[int, str]]


def _format_address(value: int) -> str:
    return refresh_geodb._format_ipv4(value)


def _format_range(start: int, end: int) -> str:
    return f"{_format_address(start)}-{_format_address(end)}"


def _label_text(label: tuple[int, str]) -> str:
    return f"AS{label[0]} {label[1]}"


def _record_key(record: _RangeRecord) -> tuple[int, int, int, str]:
    return (record.start, record.end, record.asn, record.country)


def _valid_ranges(
    records: Sequence[_RangeRecord], side: str
) -> tuple[list[_RangeRecord], list[str]]:
    """Split out malformed records and describe them as validation issues."""
    valid: list[_RangeRecord] = []
    invalid: list[_RangeRecord] = []
    for record in records:
        if record.start > record.end:
            invalid.append(record)
        else:
            valid.append(record)
    invalid.sort(key=_record_key)
    messages = [
        f"invalid {side} snapshot range: {_format_range(record.start, record.end)} "
        f"{_label_text((record.asn, record.country))}"
        for record in invalid
    ]
    return valid, messages


def _merge_labelled_ranges(records: Sequence[_RangeRecord]) -> list[_RangeRecord]:
    """Sort one label's ranges and merge adjacent or overlapping ones."""
    merged: list[_RangeRecord] = []
    for record in sorted(records, key=_record_key):
        if merged and record.start <= merged[-1].end + 1:
            previous = merged[-1]
            merged[-1] = _RangeRecord(
                start=previous.start,
                end=max(previous.end, record.end),
                asn=record.asn,
                country=record.country,
            )
        else:
            merged.append(record)
    return merged


def _coalesce_records(records: Sequence[_RangeRecord]) -> list[_RangeRecord]:
    """Sort ranges and merge adjacent or overlapping ranges with one label."""
    groups: dict[tuple[int, str], list[_RangeRecord]] = {}
    for record in records:
        groups.setdefault((record.asn, record.country), []).append(record)
    merged: list[_RangeRecord] = []
    for group in groups.values():
        merged.extend(_merge_labelled_ranges(group))
    return sorted(merged, key=_record_key)


def _has_internal_overlap(segments: Sequence[_RangeRecord]) -> bool:
    furthest_end = -1
    for segment in segments:
        if segment.start <= furthest_end:
            return True
        furthest_end = segment.end
    return False


def _trim_common_ranges(
    embedded: Sequence[_RangeRecord], fresh: Sequence[_RangeRecord]
) -> tuple[Sequence[_RangeRecord], Sequence[_RangeRecord]]:
    """Drop equal leading and trailing ranges when both sides are well formed."""
    if _has_internal_overlap(embedded) or _has_internal_overlap(fresh):
        return embedded, fresh
    head = 0
    shortest = min(len(embedded), len(fresh))
    while head < shortest and embedded[head] == fresh[head]:
        head += 1
    tail = 0
    while tail < shortest - head and embedded[-1 - tail] == fresh[-1 - tail]:
        tail += 1
    return (
        embedded[head : len(embedded) - tail],
        fresh[head : len(fresh) - tail],
    )


def _next_start(segments: Sequence[_RangeRecord], index: int) -> int:
    return segments[index].start if index < len(segments) else _INF_ADDRESS


def _next_end(active: Sequence[_RangeRecord]) -> int:
    return min((segment.end + 1 for segment in active), default=_INF_ADDRESS)


def _collect_active(
    segments: Sequence[_RangeRecord],
    index: int,
    position: int,
    active: list[_RangeRecord],
) -> int:
    while index < len(segments) and segments[index].start <= position:
        active.append(segments[index])
        index += 1
    return index


def _drop_finished(active: list[_RangeRecord], position: int) -> None:
    active[:] = [segment for segment in active if segment.end >= position]


def _active_labels(active: Sequence[_RangeRecord]) -> _LabelSet:
    return frozenset((segment.asn, segment.country) for segment in active)


def _conflict_message(side: str, start: int, end: int, labels: Sequence[tuple[int, str]]) -> str:
    shown = ", ".join(_label_text(label) for label in labels[:_MAX_CONFLICT_LABELS])
    hidden = len(labels) - _MAX_CONFLICT_LABELS
    suffix = f", +{hidden} more" if hidden > 0 else ""
    return f"conflicting {side} snapshot labels: {_format_range(start, end)} {shown}{suffix}"


def _side_label(
    side: str, start: int, end: int, labels: _LabelSet
) -> tuple[str | None, str | None]:
    """Return one side's single interval label, or its conflict message."""
    if not labels:
        return None, None
    if len(labels) == 1:
        return _label_text(next(iter(labels))), None
    return None, _conflict_message(side, start, end, sorted(labels))


def _interval_differences(
    start: int, end: int, embedded_labels: _LabelSet, fresh_labels: _LabelSet
) -> list[str]:
    """Describe one atomic address interval where the labelled mapping differs."""
    embedded_text, embedded_conflict = _side_label("embedded", start, end, embedded_labels)
    fresh_text, fresh_conflict = _side_label("upstream", start, end, fresh_labels)
    conflicts = [message for message in (embedded_conflict, fresh_conflict) if message is not None]
    if conflicts:
        return conflicts
    if embedded_text == fresh_text:
        return []
    span = _format_range(start, end)
    if embedded_text is None:
        return [f"only in upstream snapshot: {span} {fresh_text}"]
    if fresh_text is None:
        return [f"only in embedded snapshot: {span} {embedded_text}"]
    return [f"{span}: embedded {embedded_text} != upstream {fresh_text}"]


def _sweep_differences(
    embedded: Sequence[_RangeRecord], fresh: Sequence[_RangeRecord]
) -> list[str]:
    """Compare coalesced ranges by sweeping every start and end boundary."""
    messages: list[str] = []
    embedded_index = fresh_index = 0
    active_embedded: list[_RangeRecord] = []
    active_fresh: list[_RangeRecord] = []
    position = min(_next_start(embedded, 0), _next_start(fresh, 0))
    while position < _INF_ADDRESS:
        embedded_index = _collect_active(embedded, embedded_index, position, active_embedded)
        fresh_index = _collect_active(fresh, fresh_index, position, active_fresh)
        _drop_finished(active_embedded, position)
        _drop_finished(active_fresh, position)
        next_position = min(
            _next_start(embedded, embedded_index),
            _next_start(fresh, fresh_index),
            _next_end(active_embedded),
            _next_end(active_fresh),
        )
        if active_embedded or active_fresh:
            messages += _interval_differences(
                position,
                next_position - 1,
                _active_labels(active_embedded),
                _active_labels(active_fresh),
            )
        position = next_position
    return messages


def sample_differences(
    embedded: Sequence[_RangeRecord],
    fresh: Sequence[_RangeRecord],
    limit: int = MAX_DIFFERENCE_SAMPLES,
) -> tuple[list[str], int]:
    """Return bounded samples and the total count of differing segments.

    Both sides are normalized to the effective labelled IPv4 mapping: adjacent
    or overlapping ranges that carry the same ``(asn, country)`` label are
    coalesced before the address boundaries of both sides are swept. Splitting
    or merging ranges without changing that mapping therefore yields no
    difference. Overlapping ranges with conflicting labels on one side are
    reported as conflicts instead of silently choosing one label.
    """
    embedded_valid, embedded_invalid = _valid_ranges(embedded, "embedded")
    fresh_valid, fresh_invalid = _valid_ranges(fresh, "upstream")
    messages = [*embedded_invalid, *fresh_invalid]
    embedded_segments = _coalesce_records(embedded_valid)
    fresh_segments = _coalesce_records(fresh_valid)
    embedded_middle, fresh_middle = _trim_common_ranges(embedded_segments, fresh_segments)
    messages += _sweep_differences(embedded_middle, fresh_middle)
    return messages[:limit], len(messages)


def _read_payload(
    *, payload: bytes | None, input_path: Path | None, source_url: str
) -> tuple[bytes | None, str | None]:
    if payload is not None:
        return payload, None
    if input_path is not None:
        try:
            return input_path.read_bytes(), None
        except OSError as exc:
            return None, f"cannot read upstream input {input_path}: {exc}"
    try:
        return refresh_geodb.fetch_upstream(source_url), None
    except refresh_geodb.GeoDBRefreshError as exc:
        return None, str(exc)


@dataclass(frozen=True)
class _UpstreamComparison:
    observed_sha256: str | None = None
    digest_matches: bool | None = None
    recomputed_record_count: int | None = None
    differences: tuple[str, ...] = ()
    difference_count: int = 0
    differs: bool = False
    problem: str | None = None
    failure_status: str | None = None


def _evaluate_age(
    fetched_at_text: str, current_time: datetime, max_age_days: int
) -> tuple[int | None, bool, list[str]]:
    """Compute snapshot age and staleness from the recorded fetch timestamp."""
    try:
        fetched_at = refresh_geodb.parse_utc_timestamp(fetched_at_text)
    except refresh_geodb.GeoDBRefreshError as exc:
        return None, False, [str(exc)]
    if fetched_at > current_time:
        return None, False, [f"recorded fetched_at {fetched_at_text} is in the future"]
    elapsed = current_time - fetched_at
    age_days = int(elapsed.total_seconds() // 86400)
    # "Older than max_age_days" is exact elapsed time: exactly the threshold is
    # still fresh, any fraction beyond it is stale.
    return age_days, elapsed > timedelta(days=max_age_days), []


def _compare_upstream(
    *,
    payload: bytes | None,
    input_path: Path | None,
    source_url: str,
    overlay_text: str,
    recorded_upstream_sha256: str,
    embedded_records: tuple[refresh_geodb.RangeRecord, ...] | None,
    fetched_at: str | None,
) -> _UpstreamComparison:
    """Rebuild from current upstream plus overlay and compare with the snapshot."""
    payload_bytes, read_error = _read_payload(
        payload=payload, input_path=input_path, source_url=source_url
    )
    if payload_bytes is None:
        return _UpstreamComparison(
            problem=read_error or "upstream snapshot is unavailable",
            failure_status=STATUS_UPSTREAM_UNAVAILABLE,
        )
    try:
        fresh = refresh_geodb.build_refresh(
            payload_bytes, overlay_text, source_url=source_url, fetched_at=fetched_at
        )
    except refresh_geodb.GeoDBRefreshError as exc:
        return _UpstreamComparison(
            problem=f"upstream snapshot format error: {exc}",
            failure_status=STATUS_UPSTREAM_INVALID,
        )
    observed_sha = str(fresh.meta["upstream_sha256"])
    digest_matches = observed_sha == recorded_upstream_sha256
    differences: list[str] = []
    difference_count = 0
    if embedded_records is None:
        # Without readable embedded records the semantic comparison cannot
        # run; keep the previous raw digest fallback for that case only.
        differs = not digest_matches
    else:
        differences, difference_count = sample_differences(embedded_records, fresh.records)
        # The effective labelled IPv4 mapping is authoritative: upstream
        # range splits/merges, description-only edits or re-encoded bytes that
        # leave it identical are not upstream differences.
        differs = difference_count > 0
    return _UpstreamComparison(
        observed_sha256=observed_sha,
        digest_matches=digest_matches,
        recomputed_record_count=len(fresh.records),
        differences=tuple(differences),
        difference_count=difference_count,
        differs=differs,
    )


def _resolve_status(
    *,
    snapshot_problems: Sequence[str],
    stale: bool,
    differs: bool,
    failure_status: str | None,
) -> tuple[str, bool]:
    """Combine snapshot problems, staleness, upstream difference and failure."""
    if snapshot_problems:
        return STATUS_INVALID, True
    if failure_status == STATUS_UPSTREAM_INVALID:
        # An unusable upstream payload is never accepted as data, but a
        # confirmed stale local snapshot still needs its alert issue.
        return (STATUS_STALE, True) if stale else (STATUS_UPSTREAM_INVALID, False)
    if failure_status == STATUS_UPSTREAM_UNAVAILABLE:
        return (STATUS_STALE, True) if stale else (STATUS_UPSTREAM_UNAVAILABLE, False)
    if stale and differs:
        return STATUS_STALE_AND_DIFFERS, True
    if stale:
        return STATUS_STALE, True
    if differs:
        return STATUS_DIFFERS, True
    return STATUS_FRESH, False


def evaluate_freshness(
    *,
    asset_path: Path = refresh_geodb.DEFAULT_ASSET,
    meta_path: Path = refresh_geodb.DEFAULT_META,
    overlay_path: Path = refresh_geodb.DEFAULT_OVERLAY,
    payload: bytes | None = None,
    input_path: Path | None = None,
    source_url: str = refresh_geodb.SOURCE_URL,
    now: datetime | None = None,
    max_age_days: int = DEFAULT_MAX_AGE_DAYS,
) -> FreshnessReport:
    """Evaluate the embedded snapshot against metadata, overlay and upstream."""
    meta = load_meta(meta_path)
    overlay_text = refresh_geodb.load_overlay(overlay_path)
    embedded_records, embedded_sha, embedded_problems = inspect_embedded(asset_path, meta)

    current_time = now or datetime.now(timezone.utc)
    if current_time.tzinfo is None:
        raise refresh_geodb.GeoDBRefreshError("--now must include a timezone")
    fetched_at_text = str(meta["fetched_at"])
    age_days, stale, age_problems = _evaluate_age(fetched_at_text, current_time, max_age_days)
    recorded_upstream_sha = str(meta["upstream_sha256"])
    comparison = _compare_upstream(
        payload=payload,
        input_path=input_path,
        source_url=source_url,
        overlay_text=overlay_text,
        recorded_upstream_sha256=recorded_upstream_sha,
        embedded_records=embedded_records,
        fetched_at=fetched_at_text if age_days is not None else None,
    )
    snapshot_problems = [*embedded_problems, *age_problems]
    problems = list(snapshot_problems)
    if comparison.problem is not None:
        problems.append(comparison.problem)
    status, action_needed = _resolve_status(
        snapshot_problems=snapshot_problems,
        stale=stale,
        differs=comparison.differs,
        failure_status=comparison.failure_status,
    )
    return FreshnessReport(
        status=status,
        action_needed=action_needed,
        stale=stale,
        differs=comparison.differs,
        age_days=age_days,
        max_age_days=max_age_days,
        fetched_at=fetched_at_text,
        embedded_asset_sha256=embedded_sha,
        recorded_asset_sha256=str(meta["asset_sha256"]),
        recorded_upstream_sha256=recorded_upstream_sha,
        observed_upstream_sha256=comparison.observed_sha256,
        upstream_digest_matches=comparison.digest_matches,
        embedded_record_count=len(embedded_records) if embedded_records is not None else None,
        recomputed_record_count=comparison.recomputed_record_count,
        difference_count=comparison.difference_count,
        differences=comparison.differences,
        problems=tuple(problems),
    )


def alert_title(report: FreshnessReport) -> str:
    """Build the deduplication-stable alert issue title for a report."""
    if report.status == STATUS_DIFFERS or report.status == STATUS_STALE_AND_DIFFERS:
        digest = (report.observed_upstream_sha256 or "unknown")[:12]
        return f"{ALERT_TITLE_PREFIX} Embedded GeoDB snapshot upstream differs [{digest}]"
    if report.status == STATUS_STALE:
        return f"{ALERT_TITLE_PREFIX} Embedded GeoDB snapshot is stale"
    return f"{ALERT_TITLE_PREFIX} Embedded GeoDB snapshot inconsistent with recorded metadata"


def render_issue_body(report: FreshnessReport) -> str:
    """Render the alert issue body with the refresh steps."""
    age = "unknown" if report.age_days is None else str(report.age_days)
    lines = [
        "## Embedded GeoDB freshness alert",
        "",
        "The scheduled GeoDB freshness monitor found that the embedded IPv4 country table "
        "(`internal/geodb/ip2asn.bin.gz`) needs attention.",
        "",
        f"- **Status**: `{report.status}`",
        f"- **Snapshot fetched at (UTC)**: `{report.fetched_at}` "
        f"(age {age} days, staleness threshold {report.max_age_days} days)",
        f"- **Embedded asset SHA-256**: `{report.embedded_asset_sha256}`",
        f"- **Embedded records**: {report.embedded_record_count}",
        f"- **Recorded upstream SHA-256**: `{report.recorded_upstream_sha256}`",
        f"- **Observed upstream SHA-256**: `{report.observed_upstream_sha256}`",
        f"- **Recomputed records from upstream + overlay**: {report.recomputed_record_count}",
        f"- **Differing address segments**: {report.difference_count}",
        "",
    ]
    if report.problems:
        lines += ["### Problems", ""]
        lines += [f"- {problem}" for problem in report.problems]
        lines.append("")
    if report.differences:
        lines += [
            f"### Sample differences (first {len(report.differences)})",
            "",
            "```text",
            *report.differences,
            "```",
            "",
        ]
    lines += [
        "### Refresh steps",
        "",
        "1. Download the current snapshot and regenerate the embedded table and metadata:",
        "",
        "   ```bash",
        "   python3 scripts/refresh_geodb.py",
        "   ```",
        "",
        "2. Review the changed files and confirm each entry in "
        "`internal/geodb/geofeed_overlay.tsv` still matches the verified public geofeed "
        "source recorded beside it.",
        "3. Record the provenance section in `internal/geodb/README.md` "
        "(`python3 scripts/refresh_geodb.py --print-provenance`) and update the "
        "pinned lookups in the GeoDB tests.",
        "4. Run the affected checks:",
        "",
        "   ```bash",
        "   go test ./internal/geodb/...",
        "   python3 -m pytest tests/test_geodb_refresh.py",
        "   ```",
        "",
        "5. Open a pull request for review. This monitor never commits, pushes, "
        "auto-merges or modifies production state.",
    ]
    return "\n".join(lines) + "\n"


def render_report_text(report: FreshnessReport) -> str:
    """Human-readable dry-run report for local or workflow summary use."""
    age = "unknown" if report.age_days is None else f"{report.age_days} days"
    lines = [
        f"GeoDB freshness status: {report.status}",
        f"action_needed: {report.action_needed}",
        f"snapshot fetched_at: {report.fetched_at} (age {age}, max {report.max_age_days} days)",
        f"embedded asset sha256: {report.embedded_asset_sha256} "
        f"(records {report.embedded_record_count})",
        f"recorded upstream sha256: {report.recorded_upstream_sha256}",
        f"observed upstream sha256: {report.observed_upstream_sha256} "
        f"(recomputed records {report.recomputed_record_count})",
        f"raw upstream digest matches recorded: {report.upstream_digest_matches}",
        f"differing address segments: {report.difference_count}",
    ]
    for problem in report.problems:
        lines.append(f"problem: {problem}")
    for sample in report.differences:
        lines.append(f"difference: {sample}")
    return "\n".join(lines)


def _run_command(command: Sequence[str]) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(list(command), capture_output=True, text=True, check=False)
    except OSError as exc:
        raise refresh_geodb.GeoDBRefreshError(f"cannot run {command[0]}: {exc}") from exc


def _parse_open_alerts(stdout: str) -> list[tuple[int, str]]:
    """Parse the ``gh issue list --json number,title`` output strictly."""
    try:
        issues = json.loads(stdout or "[]")
    except ValueError as exc:
        raise refresh_geodb.GeoDBRefreshError(f"cannot parse gh issue list output: {exc}") from exc
    if not isinstance(issues, list):
        raise refresh_geodb.GeoDBRefreshError("gh issue list output is not a list")
    alerts: list[tuple[int, str]] = []
    for issue in issues:
        if isinstance(issue, dict) and isinstance(issue.get("title"), str):
            number = issue.get("number")
            if isinstance(number, int):
                alerts.append((number, str(issue["title"])))
    return alerts


def find_open_alert(title: str) -> int | None:
    """Return the open alert issue number with this exact title, if any."""
    result = _run_command(
        [
            "gh",
            "issue",
            "list",
            "--state",
            "open",
            "--limit",
            "100",
            "--search",
            f"in:title {ALERT_TITLE_PREFIX}",
            "--json",
            "number,title",
        ]
    )
    if result.returncode != 0:
        raise refresh_geodb.GeoDBRefreshError(
            f"gh issue list failed: {result.stderr.strip() or result.stdout.strip()}"
        )
    for number, issue_title in _parse_open_alerts(result.stdout):
        if issue_title == title:
            return number
    return None


def create_alert_issue(title: str, body: str) -> str:
    """Open the alert issue, falling back to no label when the label is absent."""
    result = _run_command(
        ["gh", "issue", "create", "--title", title, "--body", body, "--label", "enhancement"]
    )
    if result.returncode == 0:
        return result.stdout.strip()
    fallback = _run_command(["gh", "issue", "create", "--title", title, "--body", body])
    if fallback.returncode == 0:
        return fallback.stdout.strip()
    raise refresh_geodb.GeoDBRefreshError(
        f"gh issue create failed: {result.stderr.strip() or 'no stderr'}; "
        f"without label: {fallback.stderr.strip() or 'no stderr'}"
    )


def ensure_alert(report: FreshnessReport) -> str:
    """Open a new alert issue, or report the existing open alert."""
    title = alert_title(report)
    existing = find_open_alert(title)
    if existing is not None:
        return f"Open alert issue #{existing} already exists: {title}"
    url = create_alert_issue(title, render_issue_body(report))
    return f"Created alert issue: {url}"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--asset", type=Path, default=refresh_geodb.DEFAULT_ASSET)
    parser.add_argument("--meta", type=Path, default=refresh_geodb.DEFAULT_META)
    parser.add_argument("--overlay", type=Path, default=refresh_geodb.DEFAULT_OVERLAY)
    parser.add_argument(
        "--input",
        type=Path,
        default=None,
        help="compare against a local upstream payload instead of downloading it",
    )
    parser.add_argument("--source-url", default=refresh_geodb.SOURCE_URL)
    parser.add_argument("--max-age-days", type=int, default=DEFAULT_MAX_AGE_DAYS)
    parser.add_argument(
        "--now",
        default=None,
        help="UTC timestamp (YYYY-MM-DDTHH:MM:SSZ) used as the current time",
    )
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    parser.add_argument(
        "--create-issue",
        action="store_true",
        help="open or deduplicate a GitHub alert issue when action is needed",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        now = refresh_geodb.parse_utc_timestamp(args.now, "--now") if args.now else None
        report = evaluate_freshness(
            asset_path=args.asset,
            meta_path=args.meta,
            overlay_path=args.overlay,
            input_path=args.input,
            source_url=args.source_url,
            now=now,
            max_age_days=args.max_age_days,
        )
    except refresh_geodb.GeoDBRefreshError as exc:
        print(f"check_geodb_freshness: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.json:
        print(json.dumps(report.to_json(), indent=2, sort_keys=True))
    else:
        print(render_report_text(report))

    if report.status in (STATUS_UPSTREAM_UNAVAILABLE, STATUS_UPSTREAM_INVALID):
        return EXIT_ERROR
    if not report.action_needed:
        return EXIT_FRESH
    if not args.create_issue:
        return EXIT_ACTION_NEEDED
    try:
        outcome = ensure_alert(report)
    except refresh_geodb.GeoDBRefreshError as exc:
        print(f"check_geodb_freshness: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(outcome)
    return EXIT_FRESH


if __name__ == "__main__":
    sys.exit(main())
