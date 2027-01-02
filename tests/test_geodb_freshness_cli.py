"""CLI-level freshness monitor regressions for issue #1194.

Exercises the real ``main`` entry point against the real conversion code and a
stub ``gh`` issue recorder on ``PATH``. No network or GitHub API is used.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import List

import pytest

from scripts import check_geodb_freshness as freshness
from tests.test_geodb_refresh import (
    NOW,
    SMALL_TSV,
    SPLIT_OVERLAY,
    _gh_stub,
    _payload,
    _write_input,
    _write_snapshot,
)


def _gh_calls(log_path: Path) -> List[List[str]]:
    if not log_path.exists():
        return []
    lines = log_path.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines]


def _cli_args(root: Path, input_path: Path, now: str, *extra: str) -> List[str]:
    return [
        "--asset",
        str(root / "ip2asn.bin.gz"),
        "--meta",
        str(root / "ip2asn.meta.json"),
        "--overlay",
        str(root / "overlay.tsv"),
        "--input",
        str(input_path),
        "--now",
        now,
        *extra,
    ]


def test_freshness_cli_age_threshold_opens_stale_alert_only_past_exactly_90_days(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    log_path = _gh_stub(tmp_path, monkeypatch)
    monkeypatch.setenv("GH_STUB_LIST", "[]")
    monkeypatch.setenv("GH_STUB_CREATE", "https://github.com/example/repo/issues/12\n")
    _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    good = _write_input(tmp_path, _payload())

    # Exactly 90 days is fresh: no alert attempt.
    boundary = _cli_args(tmp_path, good, "2027-04-01T00:00:00Z", "--create-issue")
    assert freshness.main(boundary) == freshness.EXIT_FRESH
    assert "GeoDB freshness status: fresh" in capsys.readouterr().out
    assert _gh_calls(log_path) == []

    # 90 days + 6h is stale and opens the stale alert.
    just_over = _cli_args(tmp_path, good, "2027-04-01T06:00:00Z", "--create-issue")
    assert freshness.main(just_over) == freshness.EXIT_FRESH
    assert "GeoDB freshness status: stale" in capsys.readouterr().out
    calls = _gh_calls(log_path)
    assert [c[:2] for c in calls] == [["issue", "list"], ["issue", "create"]]
    assert calls[1][calls[1].index("--title") + 1].endswith("snapshot is stale")


def test_freshness_cli_stale_snapshot_alerts_when_upstream_unusable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    log_path = _gh_stub(tmp_path, monkeypatch)
    monkeypatch.setenv("GH_STUB_LIST", "[]")
    monkeypatch.setenv("GH_STUB_CREATE", "https://github.com/example/repo/issues/12\n")
    _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    bad = tmp_path / "bad.tsv"
    bad.write_bytes(b"not a TSV payload\n")

    # Stale plus an unusable upstream keeps the explicit error, rejects it as
    # data, and still attempts the stale alert issue.
    stale_bad = _cli_args(tmp_path, bad, "2027-05-01T00:00:00Z")
    assert freshness.main([*stale_bad, "--json"]) == freshness.EXIT_ACTION_NEEDED
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "stale" and payload["action_needed"] is True
    assert payload["stale"] is True and payload["differs"] is False
    assert payload["observed_upstream_sha256"] is None
    assert any("upstream snapshot format error" in p for p in payload["problems"])
    assert _gh_calls(log_path) == []

    assert freshness.main([*stale_bad, "--create-issue"]) == freshness.EXIT_FRESH
    out = capsys.readouterr().out
    assert "problem: upstream snapshot format error" in out
    assert "Created alert issue: https://github.com/example/repo/issues/12" in out
    calls = _gh_calls(log_path)
    assert [c[:2] for c in calls] == [["issue", "list"], ["issue", "create"]]
    assert calls[1][calls[1].index("--title") + 1].endswith("snapshot is stale")
    assert "upstream snapshot format error" in calls[1][calls[1].index("--body") + 1]


def test_freshness_cli_non_stale_unusable_upstream_is_operational_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    log_path = _gh_stub(tmp_path, monkeypatch)
    _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    bad = tmp_path / "bad.tsv"
    bad.write_bytes(b"not a TSV payload\n")
    args = _cli_args(tmp_path, bad, NOW.strftime("%Y-%m-%dT%H:%M:%SZ"), "--create-issue")
    assert freshness.main(args) == freshness.EXIT_ERROR
    out = capsys.readouterr().out
    assert "GeoDB freshness status: upstream_invalid" in out
    assert "upstream snapshot format error" in out
    assert _gh_calls(log_path) == []


def test_freshness_cli_stale_unavailable_and_upstream_mismatch_controls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    log_path = _gh_stub(tmp_path, monkeypatch)
    monkeypatch.setenv("GH_STUB_LIST", "[]")
    monkeypatch.setenv("GH_STUB_CREATE", "https://github.com/example/repo/issues/13\n")
    _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)

    missing = tmp_path / "missing.tsv"
    stale = _cli_args(tmp_path, missing, "2027-05-01T00:00:00Z", "--create-issue")
    assert freshness.main(stale) == freshness.EXIT_FRESH
    out = capsys.readouterr().out
    assert "GeoDB freshness status: stale" in out and "Created alert issue" in out
    calls = _gh_calls(log_path)
    assert [c[:2] for c in calls] == [["issue", "list"], ["issue", "create"]]
    assert calls[1][calls[1].index("--title") + 1].endswith("snapshot is stale")

    log_path.unlink()
    changed = SMALL_TSV.replace("64503\tUS", "64503\tCA")
    input_path = _write_input(tmp_path, _payload(changed))
    mismatch = _cli_args(tmp_path, input_path, NOW.strftime("%Y-%m-%dT%H:%M:%SZ"), "--create-issue")
    assert freshness.main(mismatch) == freshness.EXIT_FRESH
    assert "GeoDB freshness status: upstream_differs" in capsys.readouterr().out
    calls = _gh_calls(log_path)
    assert [c[:2] for c in calls] == [["issue", "list"], ["issue", "create"]]
    assert "upstream differs" in calls[1][calls[1].index("--title") + 1]
