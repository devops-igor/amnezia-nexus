"""Semantic GeoDB freshness comparison contracts (issue #1194).

These tests exercise the real conversion and freshness comparison code against
synthetic IPv4 snapshots. They cover range splitting, merging, partial overlaps,
conflicting labels and the semantic freshness decision. No network is used.
"""

from __future__ import annotations

import gzip
import ipaddress
from pathlib import Path

from scripts import check_geodb_freshness as freshness
from scripts import refresh_geodb as refresh
from tests.test_ci_offline_discovery import selections_from_text
from tests.test_geodb_refresh import (
    SMALL_TSV,
    SPLIT_OVERLAY,
    WORKFLOW,
    _evaluate,
    _payload,
    _row,
    _write_snapshot,
)


def _record(start: str, end: str, asn: int, country: str) -> refresh.RangeRecord:
    return refresh.RangeRecord(
        start=int(ipaddress.IPv4Address(start)),
        end=int(ipaddress.IPv4Address(end)),
        asn=asn,
        country=country,
    )


def test_semantic_comparison_ignores_split_and_merged_same_label_ranges() -> None:
    # Upstream splits one range into two adjacent same-ASN/country halves.
    merged_range = [_record("10.0.7.0", "10.0.7.255", 64503, "US")]
    split_range = [
        _record("10.0.7.0", "10.0.7.127", 64503, "US"),
        _record("10.0.7.128", "10.0.7.255", 64503, "US"),
    ]
    assert freshness.sample_differences(merged_range, split_range) == ([], 0)
    assert freshness.sample_differences(split_range, merged_range) == ([], 0)

    # Upstream merges two adjacent same-label ranges into one.
    split_embedded = [
        _record("10.0.1.0", "10.0.1.127", 64501, "FR"),
        _record("10.0.1.128", "10.0.1.255", 64501, "FR"),
    ]
    merged_fresh = [_record("10.0.1.0", "10.0.1.255", 64501, "FR")]
    assert freshness.sample_differences(split_embedded, merged_fresh) == ([], 0)

    # Split and merge combined, with unchanged neighbours as controls.
    combined_embedded = [
        _record("10.0.0.0", "10.0.0.255", 64500, "DE"),
        _record("10.0.1.0", "10.0.1.127", 64501, "FR"),
        _record("10.0.1.128", "10.0.1.255", 64501, "FR"),
        _record("10.0.2.0", "10.0.2.255", 64502, "NL"),
    ]
    combined_fresh = [
        _record("10.0.0.0", "10.0.0.127", 64500, "DE"),
        _record("10.0.0.128", "10.0.0.255", 64500, "DE"),
        _record("10.0.1.0", "10.0.1.255", 64501, "FR"),
        _record("10.0.2.0", "10.0.2.255", 64502, "NL"),
    ]
    assert freshness.sample_differences(combined_embedded, combined_fresh) == ([], 0)

    # Identical leading and trailing ranges surround a changed middle range.
    around_embedded = [
        _record("10.0.0.0", "10.0.0.255", 1, "DE"),
        _record("10.0.1.0", "10.0.1.255", 2, "FR"),
        _record("10.0.2.0", "10.0.2.255", 3, "NL"),
    ]
    around_fresh = [
        _record("10.0.0.0", "10.0.0.255", 1, "DE"),
        _record("10.0.1.0", "10.0.1.127", 2, "FR"),
        _record("10.0.1.128", "10.0.1.255", 2, "BE"),
        _record("10.0.2.0", "10.0.2.255", 3, "NL"),
    ]
    samples, count = freshness.sample_differences(around_embedded, around_fresh)
    assert count == 1
    assert samples == ["10.0.1.128-10.0.1.255: embedded AS2 FR != upstream AS2 BE"]


def test_semantic_comparison_handles_partially_overlapping_ranges() -> None:
    # Same label and coverage with different internal split points on each side.
    embedded = [
        _record("10.0.0.0", "10.0.0.150", 1, "DE"),
        _record("10.0.0.151", "10.0.0.255", 1, "DE"),
    ]
    fresh = [
        _record("10.0.0.0", "10.0.0.50", 1, "DE"),
        _record("10.0.0.51", "10.0.0.200", 1, "DE"),
        _record("10.0.0.201", "10.0.0.255", 1, "DE"),
    ]
    assert freshness.sample_differences(embedded, fresh) == ([], 0)

    # The same partial overlap shape with a real label change inside the overlap
    # reports only the changed segment, bounded by the actual changes.
    changed = [
        _record("10.0.0.0", "10.0.0.50", 1, "DE"),
        _record("10.0.0.51", "10.0.0.200", 2, "FR"),
        _record("10.0.0.201", "10.0.0.255", 1, "DE"),
    ]
    samples, count = freshness.sample_differences(embedded, changed)
    assert count == 1
    assert samples == ["10.0.0.51-10.0.0.200: embedded AS1 DE != upstream AS2 FR"]

    # Partially overlapping coverage changes on both sides keep exact segments.
    partial_embedded = [
        _record("10.0.0.0", "10.0.0.150", 1, "DE"),
        _record("10.0.0.200", "10.0.0.255", 3, "US"),
    ]
    partial_fresh = [
        _record("10.0.0.100", "10.0.0.200", 1, "DE"),
        _record("10.0.0.201", "10.0.0.255", 3, "US"),
    ]
    samples, count = freshness.sample_differences(partial_embedded, partial_fresh)
    assert count == 3
    assert samples == [
        "only in embedded snapshot: 10.0.0.0-10.0.0.99 AS1 DE",
        "only in upstream snapshot: 10.0.0.151-10.0.0.199 AS1 DE",
        "10.0.0.200-10.0.0.200: embedded AS3 US != upstream AS1 DE",
    ]


def test_semantic_comparison_detects_changed_label_inside_split_range() -> None:
    embedded = [_record("10.0.7.0", "10.0.7.255", 64503, "US")]
    country_changed = [
        _record("10.0.7.0", "10.0.7.127", 64503, "US"),
        _record("10.0.7.128", "10.0.7.255", 64503, "CA"),
    ]
    samples, count = freshness.sample_differences(embedded, country_changed)
    assert count == 1
    assert samples == ["10.0.7.128-10.0.7.255: embedded AS64503 US != upstream AS64503 CA"]

    asn_changed = [
        _record("10.0.7.0", "10.0.7.127", 64503, "US"),
        _record("10.0.7.128", "10.0.7.255", 64599, "CA"),
    ]
    samples, count = freshness.sample_differences(embedded, asn_changed)
    assert count == 1
    assert samples == ["10.0.7.128-10.0.7.255: embedded AS64503 US != upstream AS64599 CA"]


def test_semantic_comparison_normalizes_equal_overlaps_and_reports_conflicts() -> None:
    # Overlapping and duplicate records with one label normalize cleanly.
    embedded = [
        _record("10.0.0.0", "10.0.0.100", 1, "DE"),
        _record("10.0.0.50", "10.0.0.150", 1, "DE"),
        _record("10.0.0.50", "10.0.0.150", 1, "DE"),
    ]
    assert freshness.sample_differences(embedded, [_record("10.0.0.0", "10.0.0.150", 1, "DE")]) == (
        [],
        0,
    )

    # Overlapping records with conflicting labels are reported, never resolved
    # by silently picking one label.
    conflicting = [
        _record("10.0.0.0", "10.0.0.100", 1, "DE"),
        _record("10.0.0.50", "10.0.0.150", 2, "FR"),
    ]
    baseline = [_record("10.0.0.0", "10.0.0.150", 1, "DE")]
    samples, count = freshness.sample_differences(conflicting, baseline)
    assert count == 2
    assert samples == [
        "conflicting embedded snapshot labels: 10.0.0.50-10.0.0.100 AS1 DE, AS2 FR",
        "10.0.0.101-10.0.0.150: embedded AS2 FR != upstream AS1 DE",
    ]
    assert freshness.sample_differences(conflicting, baseline) == (samples, count)

    # The conflict report is symmetric when the upstream side overlaps itself.
    symmetric, symmetric_count = freshness.sample_differences(baseline, conflicting)
    assert symmetric_count == 2
    assert symmetric == [
        "conflicting upstream snapshot labels: 10.0.0.50-10.0.0.100 AS1 DE, AS2 FR",
        "10.0.0.101-10.0.0.150: embedded AS1 DE != upstream AS2 FR",
    ]

    # The conflict label list is bounded in the sample text.
    many = [_record("10.0.0.0", "10.0.0.100", asn, "DE") for asn in range(1, 7)]
    many_samples, many_count = freshness.sample_differences(many, [])
    assert many_count == 1
    assert many_samples == [
        "conflicting embedded snapshot labels: 10.0.0.0-10.0.0.100 "
        "AS1 DE, AS2 DE, AS3 DE, AS4 DE, +2 more"
    ]

    # Same-label ranges coalesce even when another label's range sorts between
    # them; the conflicting overlap is still reported on its own interval.
    interleaved = [
        _record("10.0.0.0", "10.0.0.100", 1, "DE"),
        _record("10.0.0.50", "10.0.0.60", 2, "FR"),
        _record("10.0.0.101", "10.0.0.200", 1, "DE"),
    ]
    interleaved_samples, interleaved_count = freshness.sample_differences(interleaved, [])
    assert interleaved_count == 3
    assert interleaved_samples == [
        "only in embedded snapshot: 10.0.0.0-10.0.0.49 AS1 DE",
        "conflicting embedded snapshot labels: 10.0.0.50-10.0.0.60 AS1 DE, AS2 FR",
        "only in embedded snapshot: 10.0.0.61-10.0.0.200 AS1 DE",
    ]

    # Malformed ranges are reported deterministically instead of crashing.
    malformed = freshness.sample_differences([_record("10.0.0.10", "10.0.0.1", 7, "NL")], [])
    assert malformed == (
        ["invalid embedded snapshot range: 10.0.0.10-10.0.0.1 AS7 NL"],
        1,
    )


def test_freshness_accepts_upstream_split_merge_and_recompressed_changes(tmp_path: Path) -> None:
    structural_tsv = (
        "\n".join(
            [
                _row("10.0.0.0", "10.0.0.255", 64500, "DE"),
                _row("10.0.1.0", "10.0.1.127", 64501, "FR"),
                _row("10.0.1.128", "10.0.1.255", 64501, "FR"),
                _row("10.0.4.0", "10.0.5.255", 64501, "FR"),
                _row("10.0.7.0", "10.0.7.255", 64503, "US"),
            ]
        )
        + "\n"
    )
    asset, meta, overlay = _write_snapshot(tmp_path, _payload(structural_tsv), SPLIT_OVERLAY)
    split_merged_tsv = (
        "\n".join(
            [
                _row("10.0.0.0", "10.0.0.127", 64500, "DE", "renamed"),
                _row("10.0.0.128", "10.0.0.255", 64500, "DE", "renamed"),
                _row("10.0.1.0", "10.0.1.255", 64501, "FR", "renamed"),
                _row("10.0.4.0", "10.0.5.255", 64501, "FR"),
                _row("10.0.7.0", "10.0.7.255", 64503, "US"),
            ]
        )
        + "\n"
    )
    report = _evaluate(asset, meta, overlay, _payload(split_merged_tsv))
    assert report.status == freshness.STATUS_FRESH
    assert report.differs is False and report.action_needed is False
    assert report.difference_count == 0 and report.differences == ()
    assert report.observed_upstream_sha256 != report.recorded_upstream_sha256
    assert report.upstream_digest_matches is False
    assert report.embedded_record_count == report.recomputed_record_count == 6

    # Re-encoding the same upstream rows changes only the raw upstream digest.
    recompressed = gzip.compress(split_merged_tsv.encode("utf-8"), compresslevel=1, mtime=123)
    digest_report = _evaluate(asset, meta, overlay, recompressed)
    assert digest_report.status == freshness.STATUS_FRESH
    assert digest_report.differs is False and digest_report.difference_count == 0
    assert digest_report.observed_upstream_sha256 != digest_report.recorded_upstream_sha256
    assert digest_report.upstream_digest_matches is False


def test_freshness_detects_label_change_inside_upstream_split_range(tmp_path: Path) -> None:
    asset, meta, overlay = _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    changed = SMALL_TSV.replace(
        "10.0.7.0\t10.0.7.255\t64503\tUS\tfixture",
        "10.0.7.0\t10.0.7.127\t64503\tUS\tfixture\n" "10.0.7.128\t10.0.7.255\t64503\tCA\tfixture",
    )
    assert changed != SMALL_TSV
    report = _evaluate(asset, meta, overlay, _payload(changed))
    assert report.status == freshness.STATUS_DIFFERS
    assert report.differs is True and report.action_needed is True
    assert report.difference_count == 1
    assert report.differences == (
        "10.0.7.128-10.0.7.255: embedded AS64503 US != upstream AS64503 CA",
    )
    assert report.observed_upstream_sha256 != report.recorded_upstream_sha256
    assert report.upstream_digest_matches is False


def test_unreadable_embedded_snapshot_falls_back_to_raw_upstream_digest(tmp_path: Path) -> None:
    asset, meta, overlay = _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    asset.write_bytes(b"not gzip")
    described = SMALL_TSV.replace("fixture", "renamed", 1)
    assert described != SMALL_TSV
    report = _evaluate(asset, meta, overlay, _payload(described))
    assert report.status == freshness.STATUS_INVALID
    assert report.embedded_record_count is None
    assert report.differences == () and report.difference_count == 0
    assert report.observed_upstream_sha256 != report.recorded_upstream_sha256
    assert report.upstream_digest_matches is False
    assert report.differs is True

    matching = _evaluate(asset, meta, overlay, _payload())
    assert matching.status == freshness.STATUS_INVALID
    assert matching.upstream_digest_matches is True
    assert matching.differs is False


def test_workflow_runs_and_watches_semantic_diff_tests() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    assert "tests/test_geodb_semantic_diff.py" in text
    assert "tests/test_geodb_semantic_diff.py" in selections_from_text(text)
