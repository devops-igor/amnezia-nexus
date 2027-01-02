"""CLI-level freshness monitor regressions for issue #1194.

Exercises the real ``main`` entry point against the real conversion code and a
stub ``gh`` issue recorder on ``PATH``. No network or GitHub API is used.
"""

from __future__ import annotations

import gzip
import http.client
import io
import json
import socket
import zlib
from pathlib import Path
from typing import List, cast

import pytest

from scripts import check_geodb_freshness as freshness
from scripts import refresh_geodb as refresh
from tests.test_geodb_refresh import (
    CORRUPT_DEFLATE_PAYLOAD,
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


def _cli_args(root: Path, input_path: Path | None, now: str, *extra: str) -> List[str]:
    args = [
        "--asset",
        str(root / "ip2asn.bin.gz"),
        "--meta",
        str(root / "ip2asn.meta.json"),
        "--overlay",
        str(root / "overlay.tsv"),
    ]
    if input_path is not None:
        args += ["--input", str(input_path)]
    return [*args, "--now", now, *extra]


class _StaticSocket:
    """Socket stand-in serving one fixed HTTP response from memory."""

    def __init__(self, raw: bytes) -> None:
        self._raw = raw

    def makefile(self, mode: str, buffering: int = -1) -> io.BytesIO:
        del mode, buffering
        return io.BytesIO(self._raw)

    def close(self) -> None:
        return None


def _short_body_response(delivered: bytes, advertised: int) -> http.client.HTTPResponse:
    head = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/octet-stream\r\n"
        + f"Content-Length: {advertised}\r\n".encode("ascii")
        + b"\r\n"
    )
    # HTTPResponse only needs the socket's makefile() stream.
    source = cast(socket.socket, _StaticSocket(head + delivered))
    response = http.client.HTTPResponse(source)
    response.begin()
    return response


def _serve_short_http_body(
    monkeypatch: pytest.MonkeyPatch, delivered: bytes, advertised: int
) -> None:
    def fake_urlopen(request: object, timeout: float = 0.0) -> http.client.HTTPResponse:
        del request, timeout
        return _short_body_response(delivered, advertised)

    monkeypatch.setattr(refresh.urllib.request, "urlopen", fake_urlopen)


def test_stdlib_fixtures_raise_expected_protocol_and_deflate_errors() -> None:
    response = _short_body_response(b"x" * 37, 74)
    try:
        with pytest.raises(http.client.IncompleteRead):
            response.read()
    finally:
        response.close()
    with pytest.raises(zlib.error):
        gzip.decompress(CORRUPT_DEFLATE_PAYLOAD)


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


def test_freshness_cli_stale_snapshot_alerts_on_short_http_body(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    log_path = _gh_stub(tmp_path, monkeypatch)
    monkeypatch.setenv("GH_STUB_LIST", "[]")
    monkeypatch.setenv("GH_STUB_CREATE", "https://github.com/example/repo/issues/14\n")
    _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    _serve_short_http_body(monkeypatch, b"x" * 37, 74)

    stale = _cli_args(tmp_path, None, "2027-05-01T00:00:00Z")
    assert freshness.main([*stale, "--json"]) == freshness.EXIT_ACTION_NEEDED
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "stale" and payload["action_needed"] is True
    assert payload["stale"] is True and payload["differs"] is False
    assert payload["observed_upstream_sha256"] is None
    assert payload["recomputed_record_count"] is None
    assert payload["differences"] == [] and payload["difference_count"] == 0
    assert any(
        "cannot download" in problem and "IncompleteRead" in problem
        for problem in payload["problems"]
    )
    assert _gh_calls(log_path) == []

    assert freshness.main([*stale, "--create-issue"]) == freshness.EXIT_FRESH
    out = capsys.readouterr().out
    assert "GeoDB freshness status: stale" in out
    assert "problem: cannot download" in out and "IncompleteRead" in out
    assert "Created alert issue: https://github.com/example/repo/issues/14" in out
    calls = _gh_calls(log_path)
    assert [c[:2] for c in calls] == [["issue", "list"], ["issue", "create"]]
    assert calls[1][calls[1].index("--title") + 1].endswith("snapshot is stale")
    body = calls[1][calls[1].index("--body") + 1]
    assert "cannot download" in body and "IncompleteRead" in body


def test_freshness_cli_short_http_body_on_fresh_snapshot_is_operational_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    log_path = _gh_stub(tmp_path, monkeypatch)
    _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    _serve_short_http_body(monkeypatch, b"x" * 37, 74)

    args = _cli_args(tmp_path, None, NOW.strftime("%Y-%m-%dT%H:%M:%SZ"), "--create-issue")
    assert freshness.main(args) == freshness.EXIT_ERROR
    out = capsys.readouterr().out
    assert "GeoDB freshness status: upstream_unavailable" in out
    assert "problem: cannot download" in out and "IncompleteRead" in out
    assert _gh_calls(log_path) == []


def test_freshness_cli_stale_snapshot_alerts_on_corrupt_gzip_deflate(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    log_path = _gh_stub(tmp_path, monkeypatch)
    monkeypatch.setenv("GH_STUB_LIST", "[]")
    monkeypatch.setenv("GH_STUB_CREATE", "https://github.com/example/repo/issues/15\n")
    _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    corrupt = _write_input(tmp_path, CORRUPT_DEFLATE_PAYLOAD)

    stale = _cli_args(tmp_path, corrupt, "2027-05-01T00:00:00Z")
    assert freshness.main([*stale, "--json"]) == freshness.EXIT_ACTION_NEEDED
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "stale" and payload["action_needed"] is True
    assert payload["stale"] is True and payload["differs"] is False
    assert payload["observed_upstream_sha256"] is None
    assert payload["recomputed_record_count"] is None
    assert payload["differences"] == [] and payload["difference_count"] == 0
    assert any(
        "upstream snapshot format error" in problem
        and "upstream gzip payload is unreadable" in problem
        for problem in payload["problems"]
    )
    assert _gh_calls(log_path) == []

    assert freshness.main([*stale, "--create-issue"]) == freshness.EXIT_FRESH
    out = capsys.readouterr().out
    assert "GeoDB freshness status: stale" in out
    assert "problem: upstream snapshot format error" in out
    assert "upstream gzip payload is unreadable" in out
    assert "Created alert issue: https://github.com/example/repo/issues/15" in out
    calls = _gh_calls(log_path)
    assert [c[:2] for c in calls] == [["issue", "list"], ["issue", "create"]]
    assert calls[1][calls[1].index("--title") + 1].endswith("snapshot is stale")
    body = calls[1][calls[1].index("--body") + 1]
    assert "upstream gzip payload is unreadable" in body


def test_freshness_cli_corrupt_gzip_deflate_on_fresh_snapshot_is_operational_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    log_path = _gh_stub(tmp_path, monkeypatch)
    _write_snapshot(tmp_path, _payload(), SPLIT_OVERLAY)
    corrupt = _write_input(tmp_path, CORRUPT_DEFLATE_PAYLOAD)

    args = _cli_args(tmp_path, corrupt, NOW.strftime("%Y-%m-%dT%H:%M:%SZ"), "--create-issue")
    assert freshness.main(args) == freshness.EXIT_ERROR
    out = capsys.readouterr().out
    assert "GeoDB freshness status: upstream_invalid" in out
    assert "problem: upstream snapshot format error" in out
    assert "upstream gzip payload is unreadable" in out
    assert _gh_calls(log_path) == []


def test_freshness_cli_split_merge_and_description_only_changes_do_not_alert(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    log_path = _gh_stub(tmp_path, monkeypatch)
    monkeypatch.setenv("GH_STUB_LIST", "[]")
    monkeypatch.setenv("GH_STUB_CREATE", "https://github.com/example/repo/issues/16\n")
    structural_tsv = (
        "\n".join(
            [
                "10.0.0.0\t10.0.0.255\t64500\tDE\tfixture",
                "10.0.1.0\t10.0.1.127\t64501\tFR\tfixture",
                "10.0.1.128\t10.0.1.255\t64501\tFR\tfixture",
                "10.0.4.0\t10.0.5.255\t64501\tFR\tfixture",
                "10.0.7.0\t10.0.7.255\t64503\tUS\tfixture",
            ]
        )
        + "\n"
    )
    split_merged_tsv = (
        "\n".join(
            [
                "10.0.0.0\t10.0.0.127\t64500\tDE\trenamed",
                "10.0.0.128\t10.0.0.255\t64500\tDE\trenamed",
                "10.0.1.0\t10.0.1.255\t64501\tFR\trenamed",
                "10.0.4.0\t10.0.5.255\t64501\tFR\tfixture",
                "10.0.7.0\t10.0.7.255\t64503\tUS\tfixture",
            ]
        )
        + "\n"
    )
    _write_snapshot(tmp_path, _payload(structural_tsv), SPLIT_OVERLAY)
    input_path = _write_input(tmp_path, _payload(split_merged_tsv))
    now = NOW.strftime("%Y-%m-%dT%H:%M:%SZ")
    args = _cli_args(tmp_path, input_path, now)

    assert freshness.main([*args, "--json"]) == freshness.EXIT_FRESH
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "fresh" and payload["action_needed"] is False
    assert payload["differs"] is False and payload["difference_count"] == 0
    assert payload["differences"] == [] and payload["problems"] == []
    assert payload["upstream_digest_matches"] is False
    assert payload["observed_upstream_sha256"] != payload["recorded_upstream_sha256"]

    assert freshness.main([*args, "--create-issue"]) == freshness.EXIT_FRESH
    assert "GeoDB freshness status: fresh" in capsys.readouterr().out
    assert _gh_calls(log_path) == []

    # A real label change inside an upstream split range still alerts.
    changed = split_merged_tsv.replace(
        "10.0.7.0\t10.0.7.255\t64503\tUS\tfixture",
        "10.0.7.0\t10.0.7.127\t64503\tUS\tfixture\n" "10.0.7.128\t10.0.7.255\t64503\tCA\tfixture",
    )
    assert changed != split_merged_tsv
    changed_path = _write_input(tmp_path, _payload(changed))
    changed_args = _cli_args(tmp_path, changed_path, now)
    assert freshness.main([*changed_args, "--json"]) == freshness.EXIT_ACTION_NEEDED
    changed_payload = json.loads(capsys.readouterr().out)
    assert changed_payload["status"] == "upstream_differs"
    assert changed_payload["difference_count"] == 1
    assert changed_payload["differences"] == [
        "10.0.7.128-10.0.7.255: embedded AS64503 US != upstream AS64503 CA"
    ]
    assert _gh_calls(log_path) == []

    assert freshness.main([*changed_args, "--create-issue"]) == freshness.EXIT_FRESH
    assert "Created alert issue" in capsys.readouterr().out
    calls = _gh_calls(log_path)
    assert [call[:2] for call in calls] == [["issue", "list"], ["issue", "create"]]
    assert "upstream differs" in calls[1][calls[1].index("--title") + 1]
