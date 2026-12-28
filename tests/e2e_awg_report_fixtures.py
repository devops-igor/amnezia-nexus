"""Synthetic external seams for the AWG real-pytest reporter regressions.

Loaded only by the reporter subprocesses. No browser, SSH or Docker runs.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import types
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

import pytest

from tests.e2e_awg_report_privacy import (
    ADDRESS,
    CANARY as UNKNOWN,
    CONFIG,
    ENDPOINT,
    FRAGMENT,
    INTERFACE,
    PEER,
    PSK,
    PUBLIC,
    URI,
)

ClickTimeout: type[Exception]
try:
    from playwright.sync_api import TimeoutError as PlaywrightTimeoutError

    ClickTimeout = PlaywrightTimeoutError
except ModuleNotFoundError:
    # The offline CI requirements need not install the Playwright package.
    # Install only its import surface, never an alternative report plugin.
    ClickTimeout = TimeoutError
    sync_api = types.ModuleType("playwright.sync_api")
    sync_api.__dict__.update(
        Page=object, Locator=object, Response=object, expect=None, TimeoutError=ClickTimeout
    )
    playwright = types.ModuleType("playwright")
    playwright.__dict__["sync_api"] = sync_api
    sys.modules["playwright"] = playwright
    sys.modules["playwright.sync_api"] = sync_api

from tests.e2e import test_awg_peer_lifecycle as suite  # noqa: E402


class Response:
    """The dependency response exposes its original wire data."""

    def __init__(
        self,
        path: str,
        payload: dict[str, Any],
        status: int = 200,
        enabled: bool = True,
        method: str = "POST",
    ) -> None:
        self.url = "https://panel.invalid" + path
        self.request = SimpleNamespace(method=method, post_data_json=payload)
        self.status = status
        self.enabled = enabled

    def json(self) -> dict[str, Any]:
        """Expose the same direction from the successful response body."""
        return {"status": "ok", "enabled": self.enabled}


def _click_diagnostic() -> str:
    # Same preview as the retained R4 pure formatter, which puts shorter
    # attributes first. No marker literal on the raising line.
    renderer = (suite.TRANSLATIONS_DIR.parent / "static/js/server_telemetry.js").read_text()
    line = next(
        line
        for line in renderer.splitlines()
        if 'onclick="toggleConnection(this.dataset.cid' in line
    )
    opening = line[line.index("<button ") : line.index(">") + 1]
    opening = (
        opening.replace("${UI.escapeHtml(client.clientId)}", PUBLIC)
        .replace("${!enabled}", "true")
        .replace("${toggleTitle}", "Enable")
    )
    attrs = re.findall(r'[\w-]+="[^"]*"', opening)
    assert f'data-cid="{PUBLIC}"' in attrs
    preview = "<button " + " ".join(sorted(attrs, key=len)) + ">…</button>"
    return "Locator.click: Timeout exceeded.\nCall log:\n  locator resolved to " + preview


class Locator:
    """Stand in for the browser locator boundary, not the journey's checks."""

    def __init__(self, page: Page, selector: str) -> None:
        self.page, self.selector = page, selector
        self.first = self

    def locator(self, selector: str) -> Locator:
        return Locator(self.page, selector)

    def filter(self, *, has_text: str) -> Locator:
        assert has_text == self.page.conn_name
        return self

    def nth(self, index: int) -> Locator:
        assert index == 2
        return self

    def count(self) -> int:
        if "vless" in self.selector:
            return 0
        if self.selector == ".toast-success":
            return int(self.page.toast == "success")
        if self.selector == ".toast-error":
            return int(self.page.toast == "error")
        return 1

    def to_have_count(self, expected: int, **kwargs: Any) -> None:
        assert self.count() == expected

    def to_be_visible(self, **kwargs: Any) -> None:
        assert self.count() == 1

    def to_have_attribute(self, name: str, expected: str, **kwargs: Any) -> None:
        assert self.get_attribute(name) == expected

    def get_attribute(self, name: str) -> str:
        labels = suite._labels(self.page.locale)
        if name == "title":
            return labels["stop" if self.page.enabled else "starting"]
        assert name == "data-status"
        return "active" if self.page.enabled else "stopped"

    def inner_text(self) -> str:
        labels = suite._labels(self.page.locale)
        if self.selector == ".badge":
            return labels["active" if self.page.enabled else "stop"]
        status = labels["enabled" if self.page.enabled else "disabled"]
        return labels["connection_enabled_disabled"].replace("{status}", status)

    def all_inner_texts(self) -> list[str]:
        return ["Failed to toggle client"] if self.page.toast == "error" else []

    def click(self) -> None:
        self.page.click_toggle()


class Page:
    """Panel/browser boundary state for the real lifecycle and command helpers."""

    def __init__(self, defect: str) -> None:
        self.defect = defect
        self.username = ""
        self.conn_name = ""
        self.locale = "en"
        self.enabled = self.saved = self.live = False
        self.hidden: set[str] = set()
        self.toast = ""
        self.response: Response | None = None
        self.toggles = self.repeats = 0
        self.deleted = False
        self.url = ""
        self.context = SimpleNamespace(
            cookies=lambda: [{"name": "csrftoken", "value": UNKNOWN + "-csrf"}]
        )
        self.request = SimpleNamespace(post=lambda url, **kwargs: Response("/api/auth/login", {}))

    def is_closed(self) -> bool:
        return False

    def screenshot(self, **kwargs: Any) -> None:
        Path(os.environ["SENTINEL"] + "-screenshot").touch()

    def goto(self, url: str, **kwargs: Any) -> None:
        self.url = url
        if "/server/" in url:
            if self.defect == "post_add":
                assert self.conn_name
                raise RuntimeError(URI)
            self.locale = url.rsplit("lang=", 1)[-1]

    def wait_for_load_state(self, state: str) -> None:
        assert state == "networkidle"

    def wait_for_selector(self, selector: str, **kwargs: Any) -> None:
        assert selector in ("#checkBtn", "#connProtoSelect option[value='awg']")

    def wait_for_function(self, expression: str, **kwargs: Any) -> None:
        assert "checkBtn" in expression

    def select_option(self, selector: str, value: str) -> None:
        assert (selector, value) == ("#connProtoSelect", "awg")

    def locator(self, selector: str) -> Locator:
        return Locator(self, selector)

    def evaluate(self, expression: str) -> str | None:
        if 'meta[name="csrf-token"]' in expression:
            return UNKNOWN + "-csrf"
        assert ".toast" in expression
        self.toast = ""
        return None

    @contextmanager
    def expect_response(
        self, predicate: Callable[[Response], bool], *, timeout: int
    ) -> Iterator[Any]:
        assert timeout == suite.TOGGLE_TIMEOUT_MS
        self.response = None
        event = SimpleNamespace()
        yield event
        if self.response is None or not predicate(self.response):
            raise ClickTimeout(UNKNOWN)
        event.value = self.response

    def click(self, selector: str) -> None:
        assert selector == "#checkBtn"
        self.response = Response("/api/servers/1/check", {})

    def click_toggle(self) -> None:
        if self.defect == "r4_click":
            raise ClickTimeout(_click_diagnostic())
        if self.defect == "compound":
            raise ClickTimeout(_click_diagnostic()) from ValueError(URI)
        direction = not self.enabled
        payload = {"protocol": "awg", "client_id": PUBLIC, "enable": direction}
        self.toggles += 1
        status = 400 if self.hidden else 200
        if "awg" not in self.hidden:
            self.saved = direction
        if not self.hidden:
            self.live = self.enabled = direction
        self.toast = "success" if status == 200 else "error"
        if self.defect == "direction":
            payload["enable"] = not direction
        elif self.defect == "lookalike":
            payload["enable"] = int(direction)
        elif self.defect == "protocol":
            payload["protocol"] = UNKNOWN
        elif self.defect == "peer_id":
            payload["client_id"] = UNKNOWN
        path = "/api/servers/1/connections/toggle"
        if self.defect == "url":
            path += "/wrong"
        self.response = Response(
            path, payload, status, direction, "GET" if self.defect == "method" else "POST"
        )

    def api_get(self, page: Page, url: str) -> Any:
        assert page is self
        if url == "/api/servers/":
            return [] if self.defect == "missing" else [{"id": 1}]
        if url == "/api/users/?size=100":
            return {"users": [{"id": "fixture-user", "username": self.username}]}
        if url == "/api/users/fixture-user/connections":
            return {"connections": [{"name": self.conn_name, "client_id": PUBLIC}]}
        assert url == "/api/servers/1/connections?protocol=awg"
        if self.deleted:
            return {"status": "ok", "clients": []}
        return {
            "status": "ok",
            "clients": [
                {"clientId": PUBLIC, "enabled": self.enabled, "userData": {"clientIp": ADDRESS}}
            ],
        }

    def api_post(
        self, page: Page, url: str, data: dict[str, Any], *args: Any, **kwargs: Any
    ) -> dict[str, Any]:
        assert page is self
        if url.endswith("/check"):
            return {
                "status": 200,
                "body": {
                    "connection": "ok",
                    "protocols": {"awg": {"container_exists": True, "container_running": True}},
                },
            }
        if url == "/api/users/add":
            self.username = data["username"]
        elif url == "/api/users/fixture-user/connections/add":
            self.conn_name = data["name"]
            self.saved = self.live = self.enabled = True
            return {"status": 200, "body": {"status": "ok", "config": CONFIG, "vpn_link": URI}}
        elif url == "/api/users/fixture-user/delete":
            Path(os.environ["SENTINEL"] + "-delete").touch()
            if self.defect in ("compound", "cleanup_only"):
                raise LookupError(UNKNOWN + "-cleanup")
            self.deleted = True
            self.saved = self.live = self.enabled = False
        else:
            assert url == "/api/servers/1/connections/toggle"
            if data == {"protocol": "vless", "client_id": "probe"}:
                return {
                    "status": 400,
                    "body": {"error": "unsupported_action", "detail": "not supported"},
                }
            assert data == {"protocol": "awg", "client_id": PUBLIC, "enable": True, "enabled": True}
            self.repeats += 1
            self.saved = self.live = self.enabled = True
            return {"status": 200, "body": {"status": "ok", "enabled": True}}
        return {"status": 200, "body": {"status": "ok"}}

    def run(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        """Return captured native command results, including rejection cases."""
        assert argv[:3] == ["sudo", "-n", "docker"] and kwargs["capture_output"] is True
        if argv[3] == "ps":
            return subprocess.CompletedProcess(argv, 0, b"amnezia-awg2\n", b"")
        assert argv[3] == "exec" and argv[4] == "amnezia-awg2"
        command = argv[5]
        if command == "sh":
            script, source = argv[7], argv[9]
            binary = Path(source).name
            if script.startswith("command -v"):
                code = int(binary in self.hidden)
                return subprocess.CompletedProcess(argv, code, f"/fixture/{binary}\n".encode(), b"")
            if script.startswith("test "):
                if source.endswith(suite.protocol_fixtures.HIDDEN_SUFFIX):
                    present = (
                        binary.removesuffix(suite.protocol_fixtures.HIDDEN_SUFFIX) in self.hidden
                    )
                else:
                    present = binary not in self.hidden
                result = "present" if present else "absent"
                return subprocess.CompletedProcess(
                    argv, 0, f"e2e-container-probe:{result}\n".encode(), b""
                )
            assert script == 'mv "$1" "$2"'
            if source.endswith(suite.protocol_fixtures.HIDDEN_SUFFIX):
                self.hidden.remove(binary.removesuffix(suite.protocol_fixtures.HIDDEN_SUFFIX))
            else:
                self.hidden.add(binary)
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        live = command == "awg"
        if live:
            assert argv[5:] == ["awg", "showconf", "awg0"]
        else:
            assert command == "cat" and argv[6] in suite.CONFIG_PATHS
        if self.defect == "live_timeout" and live:
            raise subprocess.TimeoutExpired(
                argv, kwargs["timeout"], output=CONFIG.encode(), stderr=PSK.encode()
            )
        text = INTERFACE + (PEER if (self.live if live else self.saved) else "")
        code = 0
        if not live and self.defect == "saved_nonzero":
            code = 49 if argv[6] == suite.CONFIG_PATHS[0] else 50
        if live and self.defect == "live_nonzero":
            code = 51
        if not live and self.defect == "saved_drift" and self.repeats:
            text = text.replace("ListenPort =", "ListenPort  =")
        if not live and self.defect == "peer_drift" and self.toggles >= 4:
            text = text.replace(ENDPOINT, "203.0.113.10:51820")
        if not live and self.defect == "allowed_ips":
            text = text.replace("AllowedIPs =", "AllowedIPs  =")
        if not live and self.defect == "bad_key":
            text = text.replace(PUBLIC, PUBLIC + "=")
        if live and self.defect == "bad_section":
            text += "[Unexpected] # " + FRAGMENT + "\n"
        if not live and self.defect == "duplicate":
            text += PEER
        if live and self.defect == "stale":
            text = INTERFACE
        if live and self.defect == "live_drift" and self.repeats:
            text = text.replace(ADDRESS, "192.0.2.3")
        raw = text.encode()
        if (self.defect, live) in (("saved_decode", False), ("live_decode", True)):
            raw += b"\xe9\n"
        return subprocess.CompletedProcess(argv, code, raw, PSK.encode())


@pytest.fixture(scope="session")
def browser_name(request: pytest.FixtureRequest) -> str:
    """When the dependency is installed it generates its native browser labels."""
    return getattr(request, "param", "chromium")


@pytest.fixture
def world(monkeypatch: pytest.MonkeyPatch) -> Page:
    """Wire the external seams only; retain real suite helpers and policies."""
    page = Page(os.environ["AWG_REPORT_CASE"])
    monkeypatch.setattr(suite, "api_post", page.api_post)
    monkeypatch.setattr(suite, "api_get", page.api_get)
    monkeypatch.setattr(suite.protocol_fixtures, "api_post", page.api_post)
    monkeypatch.setattr(suite.subprocess, "run", page.run)
    monkeypatch.setattr(suite, "expect", lambda locator: locator)
    return page


@pytest.fixture
def page(world: Page, browser_name: str) -> Page:
    """Keep the native browser parameter, replacing only the external page."""
    assert browser_name in ("chromium", "firefox", "webkit")
    Path(os.environ["SENTINEL"]).touch()
    return world


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Negative control: remove the shipped item's enrollment after collection."""
    if os.environ.get("AWG_REPORT_CASE") == "marker_removed":
        for item in items:
            item.own_markers[:] = [
                mark for mark in item.own_markers if mark.name != "awg_report_private"
            ]
