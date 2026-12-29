"""Offline tests for the panel-driven MTProxyL ensure decision."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import pytest

from tests.e2e import protocol_fixtures

TELEMT_RUNNING = {"protocol": "telemt", "container_exists": True, "container_running": True}
TELEMT_STOPPED = {"protocol": "telemt", "container_exists": True, "container_running": False}
TELEMT_ABSENT = {"protocol": "telemt", "container_exists": False, "container_running": False}
UNKNOWN_MARKER = {"status_unknown": True}


def _set_qualification(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("E2E_TESTING", "true")


def _fake_version() -> Dict[str, Any]:
    return {
        "cli_path": "x",
        "cli_referent": "y",
        "cli_sha256": "z",
        "cli_size": 1,
        "cli_version": "v",
    }


def _patch_check(monkeypatch: pytest.MonkeyPatch, check: Any) -> None:
    monkeypatch.setattr(protocol_fixtures, "_post_check", check)


def _patch_post(monkeypatch: pytest.MonkeyPatch, post: Any) -> None:
    monkeypatch.setattr(protocol_fixtures, "api_post", post)


def _recording_post(calls: List[Any]) -> Any:
    """Return a fake api_post that records each call and answers 200."""

    def post(*args: Any, **kwargs: Any) -> Dict[str, Any]:
        calls.append(args)
        return {"status": 200, "body": {}}

    return post


def test_ensure_telemt_present_reuses_running_and_skips_install(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_qualification(monkeypatch)
    calls: List[Any] = []
    _patch_check(
        monkeypatch, lambda *a: {"connection": "ok", "protocols": {"telemt": dict(TELEMT_RUNNING)}}
    )
    _patch_post(monkeypatch, _recording_post(calls))
    monkeypatch.setattr(protocol_fixtures, "telemt_version_evidence", _fake_version)
    record = protocol_fixtures.ensure_telemt_present(object(), "http://panel", "csrf", 1)
    assert (record["reused"], record["state_before"], record["state_after"]) == (
        True,
        "running",
        "running",
    )
    assert (record["install_status"], calls) == (None, [])


@pytest.mark.parametrize(
    "entry, message",
    [
        pytest.param(UNKNOWN_MARKER, "refusing to reuse a stopped installation", id="unknown"),
        pytest.param(TELEMT_STOPPED, "refusing to reuse a stopped installation", id="stopped"),
    ],
)
def test_ensure_telemt_present_refuses_unusable_states(
    monkeypatch: pytest.MonkeyPatch, entry: Dict[str, Any], message: str
) -> None:
    _set_qualification(monkeypatch)
    calls: List[Any] = []
    _patch_check(monkeypatch, lambda *a: {"connection": "ok", "protocols": {"telemt": dict(entry)}})
    _patch_post(monkeypatch, _recording_post(calls))
    monkeypatch.setattr(protocol_fixtures, "CHECK_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(protocol_fixtures, "CHECK_POLL_TIMEOUT_SECONDS", 0.01)
    with pytest.raises(pytest.fail.Exception, match=message):
        protocol_fixtures.ensure_telemt_present(object(), "http://panel", "csrf", 1)
    assert calls == []


def test_ensure_telemt_present_installs_absent_telemt_and_polls(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_qualification(monkeypatch)
    states = iter([TELEMT_ABSENT, TELEMT_ABSENT, TELEMT_RUNNING])
    posts: List[Dict[str, Any]] = []
    _patch_check(
        monkeypatch, lambda *a: {"connection": "ok", "protocols": {"telemt": dict(next(states))}}
    )

    def fake_post(
        page: Any, url: str, data: Dict[str, Any], token: str, timeout: Optional[float] = None
    ) -> Dict[str, Any]:
        posts.append({"url": url, "data": data, "token": token, "timeout": timeout})
        return {"status": 200, "body": {"status": "ok", "protocol": "telemt"}}

    _patch_post(monkeypatch, fake_post)
    monkeypatch.setattr(protocol_fixtures, "CHECK_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(protocol_fixtures, "CHECK_POLL_TIMEOUT_SECONDS", 5.0)
    monkeypatch.setattr(protocol_fixtures, "telemt_version_evidence", _fake_version)
    record = protocol_fixtures.ensure_telemt_present(object(), "http://panel/", "csrf", 1)
    assert (record["reused"], record["install_status"], record["state_after"]) == (
        False,
        200,
        "running",
    )
    assert posts == [
        {
            "url": "http://panel/api/servers/1/install",
            "data": {"protocol": "telemt", "port": "443"},
            "token": "csrf",
            "timeout": protocol_fixtures.INSTALL_TIMEOUT_MS,
        }
    ]


def test_ensure_telemt_present_fails_closed_when_telemt_never_runs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_qualification(monkeypatch)
    checks = {"n": 0}

    def fake_check(*args: Any) -> Dict[str, Any]:
        checks["n"] += 1
        entry = TELEMT_ABSENT if checks["n"] == 1 else TELEMT_STOPPED
        return {"connection": "ok", "protocols": {"telemt": dict(entry)}}

    _patch_check(monkeypatch, fake_check)
    _patch_post(monkeypatch, lambda *a, **k: {"status": 200, "body": {}})
    monkeypatch.setattr(protocol_fixtures, "CHECK_POLL_INTERVAL_SECONDS", 0.0)
    monkeypatch.setattr(protocol_fixtures, "CHECK_POLL_TIMEOUT_SECONDS", 0.01)
    with pytest.raises(pytest.fail.Exception, match="did not reach running"):
        protocol_fixtures.ensure_telemt_present(object(), "http://panel", "csrf", 1)


def test_ensure_telemt_present_fails_closed_on_install_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _set_qualification(monkeypatch)
    _patch_check(
        monkeypatch, lambda *a: {"connection": "ok", "protocols": {"telemt": dict(TELEMT_ABSENT)}}
    )
    _patch_post(monkeypatch, lambda *a, **k: {"status": 500, "body": {"error": "install_failed"}})
    with pytest.raises(pytest.fail.Exception, match="panel telemt install answered 500"):
        protocol_fixtures.ensure_telemt_present(object(), "http://panel", "csrf", 1)
