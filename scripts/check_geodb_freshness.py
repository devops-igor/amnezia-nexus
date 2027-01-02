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
0   The embedded snapshot is fresh and matches upstream.
2   Action is needed (stale, upstream differs, or embedded state inconsistent);
    printed for review. With ``--create-issue`` the alert issue is opened or
    deduplicated first and the command exits 0.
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


def _format_address(value: int) -> str:
    return refresh_geodb._format_ipv4(value)


def _gap_message(side: str, record: refresh_geodb.RangeRecord) -> str:
    label = "only in embedded snapshot" if side == "embedded" else "only in upstream snapshot"
    return f"{label}: {_describe(record)}"


def _pair_differences(
    left: refresh_geodb.RangeRecord, right: refresh_geodb.RangeRecord
) -> tuple[list[str], int, int]:
    """Differences for one overlapping pair plus which records are exhausted."""
    messages: list[str] = []
    if left.start < right.start:
        messages.append(
            f"only in embedded snapshot: {_format_address(left.start)}-"
            f"{_format_address(right.start - 1)} AS{left.asn} {left.country}"
        )
    elif right.start < left.start:
        messages.append(
            f"only in upstream snapshot: {_format_address(right.start)}-"
            f"{_format_address(left.start - 1)} AS{right.asn} {right.country}"
        )
    start = max(left.start, right.start)
    end = min(left.end, right.end)
    if (left.asn, left.country) != (right.asn, right.country):
        messages.append(
            f"{_format_address(start)}-{_format_address(end)}: embedded "
            f"AS{left.asn} {left.country} != upstream AS{right.asn} {right.country}"
        )
    advance_left = 1 if left.end <= end else 0
    advance_right = 1 if right.end <= end else 0
    return messages, advance_left, advance_right


def sample_differences(
    embedded: Sequence[refresh_geodb.RangeRecord],
    fresh: Sequence[refresh_geodb.RangeRecord],
    limit: int = MAX_DIFFERENCE_SAMPLES,
) -> tuple[list[str], int]:
    """Return bounded samples and the total count of differing segments."""
    samples: list[str] = []
    count = 0
    index = 0
    fresh_index = 0
    while index < len(embedded) or fresh_index < len(fresh):
        if index >= len(embedded):
            messages = [_gap_message("upstream", fresh[fresh_index])]
            advance_left, advance_right = 0, 1
        elif fresh_index >= len(fresh):
            messages = [_gap_message("embedded", embedded[index])]
            advance_left, advance_right = 1, 0
        else:
            left = embedded[index]
            right = fresh[fresh_index]
            if left.end < right.start:
                messages = [_gap_message("embedded", left)]
                advance_left, advance_right = 1, 0
            elif right.end < left.start:
                messages = [_gap_message("upstream", right)]
                advance_left, advance_right = 0, 1
            else:
                messages, advance_left, advance_right = _pair_differences(left, right)
        for message in messages:
            count += 1
            if len(samples) < limit:
                samples.append(message)
        index += advance_left
        fresh_index += advance_right
    return samples, count


def _describe(record: refresh_geodb.RangeRecord) -> str:
    return (
        f"{_format_address(record.start)}-{_format_address(record.end)} "
        f"AS{record.asn} {record.country}"
    )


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
    differences: list[str] = []
    difference_count = 0
    if embedded_records is not None:
        differences, difference_count = sample_differences(embedded_records, fresh.records)
    return _UpstreamComparison(
        observed_sha256=observed_sha,
        recomputed_record_count=len(fresh.records),
        differences=tuple(differences),
        difference_count=difference_count,
        differs=observed_sha != recorded_upstream_sha256 or difference_count > 0,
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
