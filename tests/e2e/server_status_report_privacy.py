"""Refuse pytest reporting modes that render the server-status suite locals.

The Card C server-status suite observes check responses and AWG connection
payloads that carry credentials while failing with closed messages. Stock
pytest still renders local variables when ``--showlocals`` or another
interactive/capture reporting mode is enabled, which would publish those
credential-bearing locals into the terminal and JUnit reports.

This plugin refuses those reporting modes for the enrolled suite during
collection, before any fixture or test body loads a credential-bearing value.
Ordinary reporting keeps the closed failure identities unchanged.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

import pytest

MARKER = "card_c_report_private"
SUITE_PATH = Path(__file__).with_name("test_server_status_process.py").resolve()
_REFUSAL = "Card C report privacy policy: unsupported test configuration"


def pytest_configure(config: pytest.Config) -> None:
    """Register the item-scoped guard marker."""
    config.addinivalue_line(
        "markers", f"{MARKER}: refuse pytest reporting modes that render locals"
    )


def _unsafe_option(config: pytest.Config) -> Optional[str]:
    """Return the first reporting option that renders locals or raw capture."""
    if config.getoption("showlocals", False):
        return "showlocals"
    if config.getoption("capture", None) != "fd":
        return "capture"
    for name in (
        "usepdb",
        "trace",
        "debug",
        "fulltrace",
        "setuponly",
        "setupshow",
        "setupplan",
        "runxfail",
        "log_cli_level",
        "log_file",
        "playwright_debug",
        "numprocesses",
    ):
        if config.getoption(name, False):
            return name
    if config.pluginmanager.hasplugin("logging") and any(
        config.getini(name) for name in ("log_cli", "log_file")
    ):
        return "logging"
    for name in ("tracing", "screenshot", "video"):
        if config.getoption(name, "off") != "off":
            return name
    for name in ("PYTEST_DEBUG", "PWDEBUG", "DEBUG"):
        if os.environ.get(name):
            return name
    return None


@pytest.hookimpl(tryfirst=True)
def pytest_collection_finish(session: pytest.Session) -> None:
    """Refuse unsafe reporting for the bound suite and every enrolled item."""
    for item in session.items:
        marked = item.get_closest_marker(MARKER) is not None
        bound = item.path.name == SUITE_PATH.name and item.path.resolve() == SUITE_PATH
        if bound and not marked:
            raise pytest.UsageError(_REFUSAL)
        if marked and _unsafe_option(item.config) is not None:
            raise pytest.UsageError(_REFUSAL)
