"""Server-status process suite on the real lifecycle deployment (#1072).

Drives the real panel container, SSH pool, Docker host and shipped server page
through the protocol cards: running, stopped with Start, genuinely absent and a
probe the panel cannot answer. Faults are planted on the disposable host (a
stopped container, a non-executable MTProxyL CLI) and the panel's own request
path answers; no SSH or Docker mock and no Playwright route interception run.

Cases run P2-A, P2-C, P2-B, P2-E, P2-D: absence must be observed before the
unknown-probe case installs MTProxyL, and freshness follows the Start it checks.
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import pytest
from playwright.sync_api import Locator, Page, Response, expect

from tests.e2e import protocol_fixtures, provisioning
from tests.e2e.api import api_post
from tests.e2e.prerequisites import require
from tests.e2e.protocol_state import ABSENT, RUNNING, STOPPED, UNKNOWN, protocol_state
from tests.e2e.status_labels import normalize_status_label

REPO_ROOT = Path(__file__).resolve().parents[2]
TRANSLATIONS_DIR = REPO_ROOT / "web" / "translations"
TELEMETRY_JS = REPO_ROOT / "web" / "static" / "js" / "server_telemetry.js"

# Container protocols whose deployed container name matches
# models.ContainerNameForProtocol; telemt is a host CLI, not a container.
CONTAINER_NAMES = {"naive": "amnezia-caddy", "vless": "amnezia-xray"}
CONTAINER_PROTOCOLS = ("naive", "vless")
# Absence is looked for container protocols first: their witness is one container.
ABSENT_SEARCH_ORDER = ("vless", "naive", "telemt", "awg")
TELEMT_CLI = protocol_fixtures.TELEMT_CLI_PATH

CHECK_TIMEOUT_MS = 120_000
TOGGLE_TIMEOUT_MS = 120_000
INSTALL_TIMEOUT_MS = 300_000
TOAST_TIMEOUT_MS = 5_000
POLL_TIMEOUT_SECONDS = 120.0
POLL_INTERVAL_SECONDS = 3.0

_SELECTOR_LIST = re.compile(r"const SELECTOR_PROTOCOLS = \[([^\]]*)\]")


def _labels(locale: str) -> Dict[str, str]:
    """Return one shipped locale bundle."""
    return json.loads((TRANSLATIONS_DIR / f"{locale}.json").read_text(encoding="utf-8"))


def _selector_protocols() -> List[str]:
    """Return the protocols the shipped page offers, read from its own asset."""
    match = _SELECTOR_LIST.search(TELEMETRY_JS.read_text(encoding="utf-8"))
    assert match, "server_telemetry.js no longer declares SELECTOR_PROTOCOLS"
    return re.findall(r"'([a-z]+)'", match.group(1))


def _running_count(protocols: Any) -> int:
    """Count the selector protocols a check response reports running."""
    found = protocols if isinstance(protocols, dict) else {}
    return sum(
        1
        for proto in _selector_protocols()
        if isinstance(found.get(proto), dict) and found[proto].get("container_running") is True
    )


def _count_text(page: Page) -> str:
    """Return the rendered `protocols-count` readout."""
    return (page.locator("#protocols-count").inner_text() or "").strip()


def _expect_true(condition: object, message: str) -> None:
    """Fail with ``message`` unless ``condition`` holds."""
    if not condition:
        raise AssertionError(message)


# ── Host commands ────────────────────────────────────────────────────


def _sudo(argv: List[str]) -> subprocess.CompletedProcess:
    """Run one host command through passwordless sudo, keeping its bytes."""
    return subprocess.run(["sudo", "-n", *argv], capture_output=True, timeout=60)


def _docker_names() -> Set[str]:
    """Return every container name Docker reports on the host."""
    proc = _sudo(["docker", "ps", "-a", "--format", "{{.Names}}"])
    assert proc.returncode == 0, f"docker ps -a exited {proc.returncode}"
    lines = proc.stdout.decode("utf-8", "replace").splitlines()
    return {line.strip() for line in lines if line.strip()}


def _container_facts(name: str) -> Dict[str, Any]:
    """Return the running flag, start timestamp and restart count of one container."""
    fmt = "{{.State.Running}}|{{.State.StartedAt}}|{{.RestartCount}}"
    proc = _sudo(["docker", "inspect", "--format", fmt, name])
    assert proc.returncode == 0, f"docker inspect {name} exited {proc.returncode}"
    running, started_at, restarts = proc.stdout.decode("utf-8", "replace").strip().split("|")
    return {"running": running == "true", "started_at": started_at, "restart_count": int(restarts)}


def _require_absent_on_host(proto: str) -> str:
    """Prove on the host that the protocol the check called absent really is."""
    names = _docker_names()
    if proto == "telemt":
        assert "telemt" not in names, "a telemt container exists although /check said absent"
        assert (
            _sudo(["test", "-e", TELEMT_CLI]).returncode != 0
        ), f"{TELEMT_CLI} exists although /check reported telemt absent"
        return "no telemt container and no CLI binary"
    name = CONTAINER_NAMES[proto]
    assert name not in names, f"container {name} exists although /check said {proto} absent"
    return f"no {name} container"


# ── API and page helpers ─────────────────────────────────────────────


def _api_check(page: Page, base_url: str, csrf_token: str, server_id: int) -> Dict[str, Any]:
    """Run one fresh server check through the API and return its body."""
    url = base_url.rstrip("/") + f"/api/servers/{server_id}/check"
    result = api_post(page, url, {}, csrf_token, timeout=CHECK_TIMEOUT_MS)
    require(
        result.get("status") == 200 and isinstance(result.get("body"), dict),
        f"POST /api/servers/{server_id}/check answered {result.get('status')}",
    )
    return result["body"]


def _check_match(server_id: int) -> Callable[[Response], bool]:
    """Match the server check POST."""
    end = f"/api/servers/{server_id}/check"
    return lambda r: r.request.method == "POST" and r.url.endswith(end)


def _toggle_match(server_id: int) -> Callable[[Response], bool]:
    """Match the container toggle POST."""
    end = f"/api/servers/{server_id}/container/toggle"
    return lambda r: r.request.method == "POST" and r.url.endswith(end)


def _wait_check_idle(page: Page) -> None:
    """Wait until the page's check button is clickable again."""
    page.wait_for_function(
        "() => { const b = document.getElementById('checkBtn'); return b && !b.disabled; }",
        timeout=CHECK_TIMEOUT_MS,
    )


def _clear_toasts(page: Page) -> None:
    """Remove visible toasts so the next assertion observes only its own."""
    page.evaluate("() => document.querySelectorAll('.toast').forEach(el => el.remove())")


def _open_server(page: Page, base_url: str, server_id: int) -> None:
    """Load the server page in English and wait for its automatic check."""
    url = f"{base_url.rstrip('/')}/server/{server_id}?lang=en"
    with page.expect_response(_check_match(server_id), timeout=CHECK_TIMEOUT_MS):
        page.goto(url, wait_until="domcontentloaded")
    _wait_check_idle(page)


def _click_check(page: Page, server_id: int) -> Dict[str, Any]:
    """Click Check, wait for the response and return its body."""
    _clear_toasts(page)
    with page.expect_response(_check_match(server_id), timeout=CHECK_TIMEOUT_MS) as info:
        page.click("#checkBtn")
    response = info.value
    assert response.status == 200, f"check answered {response.status}"
    body = response.json()
    _wait_check_idle(page)
    return body


def _assert_check_toast(page: Page, labels: Dict[str, str], partial: bool) -> None:
    """Assert the aggregate toast the check emitted, and that its twin is absent."""
    kind = "error" if partial else "success"
    message = labels["check_partial_unknown"] if partial else labels["check_done"]
    other = labels["check_done"] if partial else labels["check_partial_unknown"]
    toast = page.locator(f".toast-{kind}").filter(has_text=message).first
    expect(toast).to_be_visible(timeout=TOAST_TIMEOUT_MS)
    assert normalize_status_label(toast.inner_text()) == normalize_status_label(message)
    assert page.locator(".toast").filter(has_text=other).count() == 0


def _badge(page: Page, proto: str) -> Tuple[Set[str], str]:
    """Return the class set and normalized text of one card's status badge."""
    badge = page.locator(f"#{proto}-status .badge")
    expect(badge).to_have_count(1)
    classes = set((badge.first.get_attribute("class") or "").split())
    return classes, normalize_status_label(badge.first.inner_text())


def _button(page: Page, proto: str, region: str, onclick: str) -> Locator:
    """Select one card control or action by the handler its onclick names."""
    return page.locator(f'#{proto}-{region} button[onclick*="{onclick}"]')


def _assert_selector_offers(page: Page, proto: str) -> None:
    """Assert the connection selector offers a protocol the check measured running."""
    expect(page.locator(f"#connProtoSelect option[value='{proto}']")).to_have_count(1)


def _assert_running_card(page: Page, proto: str, labels: Dict[str, str]) -> None:
    """Assert the Running presentation: badge, controls, actions and no Start."""
    classes, text = _badge(page, proto)
    assert "badge-success" in classes, f"{proto} running badge classes: {sorted(classes)}"
    assert text == normalize_status_label(labels["run"]), f"{proto} running label: {text!r}"
    ctrl = page.locator(f"#{proto}-ctrl")
    expect(ctrl).to_be_visible()
    html = ctrl.inner_html()
    assert f"showServerConfig('{proto}')" in html, f"{proto} running card lost Config"
    assert f"toggleContainer('{proto}', true)" in html, f"{proto} running card lost Stop"
    assert (
        _button(page, proto, "ctrl", f"toggleContainer('{proto}', false)").count() == 0
    ), f"{proto} running card still offers Start"
    for onclick, label in (
        (f"selectProtocolForConns('{proto}')", labels["connections"]),
        (f"uninstallProtocol('{proto}')", labels["uninstall"]),
    ):
        button = _button(page, proto, "actions", onclick)
        expect(button).to_have_count(1)
        assert normalize_status_label(button.inner_text()) == normalize_status_label(label)
    assert page.locator(f"#{proto}-actions button").count() == 2


def _assert_stopped_card(page: Page, proto: str, labels: Dict[str, str]) -> None:
    """Assert the Stopped presentation offers Start and never a fresh Install."""
    classes, text = _badge(page, proto)
    assert "badge-danger" in classes, f"{proto} stopped badge classes: {sorted(classes)}"
    assert text == normalize_status_label(labels["stop"]), f"{proto} stopped label: {text!r}"
    ctrl = page.locator(f"#{proto}-ctrl")
    expect(ctrl).to_be_visible()
    assert f"showServerConfig('{proto}')" in ctrl.inner_html()
    start = _button(page, proto, "ctrl", f"toggleContainer('{proto}', false)")
    expect(start).to_have_count(1)
    assert normalize_status_label(start.inner_text()) == normalize_status_label(labels["start_btn"])
    assert start.get_attribute("title") == labels["start_container_confirm"].replace("{}", "")
    assert _button(page, proto, "ctrl", f"toggleContainer('{proto}', true)").count() == 0
    action_texts = page.locator(f"#{proto}-actions button").all_inner_texts()
    texts = [normalize_status_label(t) for t in action_texts]
    assert (
        normalize_status_label(labels["install"]) not in texts
    ), f"{proto} stopped card is offered a fresh Install: {texts!r}"
    assert normalize_status_label(labels["reinstall"]) in texts
    assert normalize_status_label(labels["uninstall"]) in texts


def _assert_absent_card(page: Page, proto: str, labels: Dict[str, str]) -> None:
    """Assert the Not installed presentation offers Install only."""
    classes, text = _badge(page, proto)
    assert "badge-warn" in classes, f"{proto} absent badge classes: {sorted(classes)}"
    assert text == normalize_status_label(labels["not_installed"]), f"{proto} absent: {text!r}"
    ctrl = page.locator(f"#{proto}-ctrl")
    expect(ctrl).to_be_hidden()
    assert ctrl.inner_html().strip() == "", f"{proto} absent card still renders a control"
    button = _button(page, proto, "actions", f"openInstallModal('{proto}')")
    expect(button).to_have_count(1)
    assert normalize_status_label(button.inner_text()) == normalize_status_label(labels["install"])
    assert page.locator(f"#{proto}-actions button").count() == 1
    assert page.locator(f"#proto-{proto} button[onclick*='toggleContainer']").count() == 0


def _assert_unknown_card(page: Page, proto: str, labels: Dict[str, str]) -> None:
    """Assert the Unknown presentation withholds every action and control."""
    classes, text = _badge(page, proto)
    assert "badge-warn" in classes, f"{proto} unknown badge classes: {sorted(classes)}"
    assert text == normalize_status_label(
        labels["container_status_unknown"]
    ), f"{proto} unknown label: {text!r}"
    assert (
        page.locator(f"#{proto}-actions").inner_html().strip() == ""
    ), f"{proto} unknown card still offers actions"
    ctrl = page.locator(f"#{proto}-ctrl")
    expect(ctrl).to_be_hidden()
    assert ctrl.inner_html().strip() == "", f"{proto} unknown card still renders controls"
    assert page.locator(f"#proto-{proto} button[onclick*='toggleContainer']").count() == 0
    assert page.locator(f"#proto-{proto} button[onclick*='InstallModal']").count() == 0


def _assert_running_state(protocols: Any, proto: str) -> None:
    """Assert one check response reports the protocol running."""
    entry = protocols.get(proto) if isinstance(protocols, dict) else None
    assert protocol_state(protocols, proto) == RUNNING, f"{proto} reports {entry!r}"
    assert (
        isinstance(entry, dict) and entry.get("container_running") is True
    ), f"{proto} reports {entry!r}"


def _assert_stopped_state(protocols: Any, proto: str) -> None:
    """Assert one check response reports a stopped container, not an absent one."""
    entry = protocols.get(proto) if isinstance(protocols, dict) else None
    entry = entry if isinstance(entry, dict) else {}
    assert protocol_state(protocols, proto) == STOPPED, f"after Stop {proto} reports {entry!r}"
    assert entry.get("container_state") == "stopped", f"after Stop: {entry!r}"
    assert entry.get("container_running") is False, f"after Stop: {entry!r}"


def _assert_unknown_state(protocols: Any, proto: str) -> None:
    """Assert one check response marks the protocol unmeasured and carries no value."""
    entry = protocols.get(proto) if isinstance(protocols, dict) else None
    assert isinstance(entry, dict), f"{proto} entry after the fault: {entry!r}"
    assert entry.get("status_unknown") is True, f"the unanswerable {proto} probe: {entry!r}"
    assert (
        "container_running" not in entry
    ), f"the unanswerable {proto} probe still claims a running value: {entry!r}"
    assert protocol_state(protocols, proto) == UNKNOWN


# ── Protocol and container steps ──────────────────────────────────────


def _install_protocol(
    page: Page, base_url: str, csrf_token: str, server_id: int, proto: str
) -> None:
    """Install one protocol through the panel's own install endpoint."""
    url = base_url.rstrip("/") + f"/api/servers/{server_id}/install"
    payload = provisioning.install_payload(proto)
    result = api_post(page, url, payload, csrf_token, timeout=INSTALL_TIMEOUT_MS)
    require(
        result.get("status") == 200,
        f"panel {proto} install answered {result.get('status')}: {result.get('body')!r}",
    )
    deadline = time.monotonic() + POLL_TIMEOUT_SECONDS
    state = UNKNOWN
    while True:
        state = protocol_state(
            _api_check(page, base_url, csrf_token, server_id).get("protocols"), proto
        )
        if state == RUNNING or time.monotonic() >= deadline:
            break
        time.sleep(POLL_INTERVAL_SECONDS)
    require(state == RUNNING, f"{proto} did not reach running after install (state {state!r})")


def _resolve_container_protocol(
    page: Page, base_url: str, csrf_token: str, server_id: int
) -> Tuple[str, bool]:
    """Return the live container protocol and whether this suite installed it.

    The protocol must be one whose mapped container name is the container the
    host really has, proved by Docker rather than assumed.
    """
    protocols = _api_check(page, base_url, csrf_token, server_id).get("protocols")
    names = _docker_names()
    for proto in CONTAINER_PROTOCOLS:
        name = CONTAINER_NAMES[proto]
        if protocol_state(protocols, proto) == RUNNING and name in names:
            require(
                _container_facts(name)["running"],
                f"container {name} is not running although /check says {proto} running",
            )
            return proto, False
    proto = CONTAINER_PROTOCOLS[0]
    name = CONTAINER_NAMES[proto]
    installed = False
    if name not in names:
        _install_protocol(page, base_url, csrf_token, server_id, proto)
        installed = True
    require(name in _docker_names(), f"no container named {name} after the {proto} install")
    if not _container_facts(name)["running"]:
        # An existing stopped container is recovered through the panel's own
        # Start path, so the Stop step below always begins from a running host.
        result = api_post(
            page,
            f"/api/servers/{server_id}/container/toggle",
            {"protocol": proto, "action": "start"},
            csrf_token,
            timeout=TOGGLE_TIMEOUT_MS,
        )
        require(result.get("status") == 200, f"the panel could not start {name}: {result!r}")
    require(_container_facts(name)["running"], f"container {name} is not running")
    return proto, installed


def _click_container_control(
    page: Page, proto: str, action: str, server_id: int
) -> Tuple[Response, Dict[str, Any], Dict[str, Any]]:
    """Click one card control, confirm it, and return the toggle response and re-check."""
    flag = "true" if action == "stop" else "false"
    button = _button(page, proto, "ctrl", f"toggleContainer('{proto}', {flag})")
    expect(button).to_have_count(1)
    _clear_toasts(page)
    with page.expect_response(_toggle_match(server_id), timeout=TOGGLE_TIMEOUT_MS) as info:
        button.click()
        page.locator("#nexusConfirmModal.active").wait_for(
            state="visible", timeout=TOAST_TIMEOUT_MS
        )
        page.locator("#nexusConfirmOkBtn").click()
    response = info.value
    payload = response.request.post_data_json or {}
    # The control schedules its own fresh check, so the render asserted next is
    # the one the panel's own action produced.
    with page.expect_response(_check_match(server_id), timeout=CHECK_TIMEOUT_MS) as check_info:
        pass
    check_body = check_info.value.json()
    _wait_check_idle(page)
    return response, payload, check_body


def _load_awg_connections(page: Page, server_id: int) -> List[Dict[str, Any]]:
    """Click the answering protocol's Connections action and assert it loads rows."""
    _clear_toasts(page)
    button = _button(page, "awg", "actions", "selectProtocolForConns('awg')")
    expect(button).to_have_count(1)
    target = f"/api/servers/{server_id}/connections?protocol=awg"

    def matcher(response: Response) -> bool:
        return response.request.method == "GET" and target in response.url

    with page.expect_response(matcher, timeout=CHECK_TIMEOUT_MS) as info:
        button.click()
    response = info.value
    assert response.status == 200, f"AWG connections answered {response.status}"
    clients = response.json().get("clients")
    assert isinstance(clients, list), f"AWG connections payload: {response.json()!r}"
    assert page.eval_on_selector("#connProtoSelect", "el => el.value") == "awg"
    expect(page.locator("#connectionsSection")).to_be_visible()
    expect(page.locator("#connectionsLoading")).to_be_hidden(timeout=CHECK_TIMEOUT_MS)
    expect(page.locator("#connectionsTableBody tr[data-status]")).to_have_count(
        len(clients), timeout=CHECK_TIMEOUT_MS
    )
    if clients:
        expect(page.locator("#connectionsTableContainer")).to_be_visible()
    else:
        expect(page.locator("#connectionsEmpty")).to_be_visible()
    assert page.locator(".toast-error").count() == 0
    return clients


def _leave_container_running(
    page: Page, csrf_token: str, server_id: int, container_proto: str
) -> None:
    """Start a container this suite stopped, through the panel, then directly if needed."""
    name = CONTAINER_NAMES[container_proto]
    if name not in _docker_names() or _container_facts(name)["running"]:
        return
    result = api_post(
        page,
        f"/api/servers/{server_id}/container/toggle",
        {"protocol": container_proto, "action": "start"},
        csrf_token,
        timeout=TOGGLE_TIMEOUT_MS,
    )
    if result.get("status") != 200 or not _container_facts(name)["running"]:
        _sudo(["docker", "start", name])
    _expect_true(_container_facts(name)["running"], f"{name} is still stopped after teardown")


def _assert_host_quiet(
    page: Page, base_url: str, csrf_token: str, server_id: int, telemt_ensured: bool
) -> None:
    """Assert the host reports no unmeasured protocol and MTProxyL is back up."""
    protocols = _api_check(page, base_url, csrf_token, server_id).get("protocols") or {}
    unknown = [
        proto
        for proto, entry in protocols.items()
        if isinstance(entry, dict) and entry.get("status_unknown") is True
    ]
    _expect_true(not unknown, f"a protocol still reports unknown after teardown: {unknown}")
    if telemt_ensured:
        state = protocol_state(protocols, "telemt")
        _expect_true(state == RUNNING, f"telemt is {state!r} after teardown")


def _teardown(
    page: Page,
    base_url: str,
    csrf_token: str,
    server_id: int,
    container_proto: Optional[str],
    telemt_cli_disabled: bool,
    telemt_ensured: bool,
) -> List[str]:
    """Restore the CLI mode and leave no stopped container behind."""
    errors: List[str] = []

    def step(what: str, action: Callable[[], Any]) -> None:
        try:
            action()
        except Exception as exc:  # collected, then raised by the caller
            errors.append(f"{what}: {exc}")

    if telemt_cli_disabled:
        step("restore telemt CLI", protocol_fixtures.restore_telemt_cli)
    if telemt_ensured:
        step(
            "telemt CLI executable",
            lambda: _expect_true(
                _sudo(["test", "-x", TELEMT_CLI]).returncode == 0,
                f"{TELEMT_CLI} is not executable after teardown",
            ),
        )
    if container_proto is not None:
        proto = container_proto
        step(
            "restart container",
            lambda: _leave_container_running(page, csrf_token, server_id, proto),
        )
    if telemt_ensured or container_proto is not None:
        step(
            "final check",
            lambda: _assert_host_quiet(page, base_url, csrf_token, server_id, telemt_ensured),
        )
    return errors


@pytest.mark.e2e
def test_server_status_process(authenticated_page: Page, base_url: str, csrf_token: str) -> None:
    """Exercise the running, stopped, absent and unanswerable cards on the real host."""
    page = authenticated_page
    server_id = 1
    labels = _labels("en")
    container_proto: Optional[str] = None
    telemt_disabled = False
    telemt_ensured = False
    evidence: Dict[str, Any] = {}

    _open_server(page, base_url, server_id)
    baseline = _click_check(page, server_id)
    require(
        baseline.get("connection") == "ok" and baseline.get("docker_installed") is True,
        f"server {server_id} check is not a measured host: {baseline!r}",
    )
    protocols = baseline.get("protocols") or {}

    try:
        # P2-A — a running protocol renders its card, controls and actions.
        require(
            protocol_state(protocols, "awg") == RUNNING,
            f"AWG must be running on the lifecycle host; /check says "
            f"{protocol_state(protocols, 'awg')!r}",
        )
        _assert_check_toast(page, labels, partial=False)
        _assert_running_card(page, "awg", labels)
        _assert_selector_offers(page, "awg")
        assert _count_text(page) == f"{_running_count(protocols)}/{len(_selector_protocols())}"

        # P2-C — a genuinely absent protocol offers Install only.
        absent_proto = next(
            (p for p in ABSENT_SEARCH_ORDER if protocol_state(protocols, p) == ABSENT), None
        )
        require(
            absent_proto is not None,
            "no protocol is genuinely absent on the lifecycle host, so the Not installed "
            f"card cannot be observed from {protocols!r}",
        )
        assert absent_proto is not None, "the absent protocol disappeared after the require"
        _assert_absent_card(page, absent_proto, labels)
        evidence["absent_protocol"] = absent_proto
        evidence["absent_host_witness"] = _require_absent_on_host(absent_proto)

        # P2-B — stop the real container, then Start it through the card.
        container_proto, installed_by_suite = _resolve_container_protocol(
            page, base_url, csrf_token, server_id
        )
        container_name = CONTAINER_NAMES[container_proto]
        evidence["container_protocol"] = container_proto
        evidence["container_name"] = container_name
        evidence["container_installed_by_suite"] = installed_by_suite
        facts_before = _container_facts(container_name)
        require(facts_before["running"], f"container {container_name} is not running")

        _open_server(page, base_url, server_id)
        body = _click_check(page, server_id)
        _assert_check_toast(page, labels, partial=False)
        require(
            protocol_state(body.get("protocols"), container_proto) == RUNNING,
            f"{container_proto} is not running before the Stop step",
        )
        _assert_running_card(page, container_proto, labels)

        stop_response, stop_payload, stop_body = _click_container_control(
            page, container_proto, "stop", server_id
        )
        assert stop_payload.get("protocol") == container_proto, f"stop payload {stop_payload!r}"
        assert stop_payload.get("action") == "stop", f"stop payload {stop_payload!r}"
        assert stop_response.status == 200
        assert stop_response.json().get("state") == "stop"
        _assert_stopped_state(stop_body.get("protocols"), container_proto)
        _assert_stopped_card(page, container_proto, labels)
        assert (
            _container_facts(container_name)["running"] is False
        ), f"{container_name} still runs after Stop"

        start_response, start_payload, start_body = _click_container_control(
            page, container_proto, "start", server_id
        )
        assert start_payload.get("protocol") == container_proto, f"start payload {start_payload!r}"
        # The handler defaults an omitted action to restart, so Start must name itself.
        assert "action" in start_payload, f"start request carries no action: {start_payload!r}"
        assert start_payload["action"] == "start", f"start request sent {start_payload!r}"
        assert start_response.status == 200
        assert start_response.json().get("state") == "start", start_response.json()
        _assert_running_state(start_body.get("protocols"), container_proto)
        _assert_running_card(page, container_proto, labels)
        _assert_selector_offers(page, container_proto)
        facts_after = _container_facts(container_name)
        assert facts_after["running"] is True, f"{container_name} is not running after Start"
        assert facts_after["restart_count"] == facts_before["restart_count"], (
            f"RestartCount moved {facts_before['restart_count']} -> "
            f"{facts_after['restart_count']}: the container was restarted, not started"
        )
        # Docker reports UTC timestamps in one fixed-width ISO-8601 format.
        assert facts_after["started_at"] > facts_before["started_at"], (
            f"StartedAt did not advance: {facts_before['started_at']!r} -> "
            f"{facts_after['started_at']!r}"
        )
        evidence["start_request_action"] = start_payload["action"]
        evidence["restart_count_unchanged"] = facts_after["restart_count"]

        # P2-E — an immediate re-check is a fresh measurement, not the cached stop.
        fresh = _click_check(page, server_id)
        _assert_check_toast(page, labels, partial=False)
        _assert_running_state(fresh.get("protocols"), container_proto)
        _assert_running_card(page, container_proto, labels)
        again = _click_check(page, server_id)
        _assert_running_state(again.get("protocols"), container_proto)
        _assert_running_card(page, container_proto, labels)

        # P2-D — an unanswerable probe shows Unknown and withholds every action.
        telemt_record = protocol_fixtures.ensure_telemt_present(
            page, base_url, csrf_token, server_id
        )
        telemt_ensured = True
        evidence["telemt_reused"] = telemt_record.get("reused")
        evidence["telemt_install_status"] = telemt_record.get("install_status")
        evidence["telemt_cli_sha256"] = str(telemt_record.get("cli_sha256") or "")[:16]

        _open_server(page, base_url, server_id)
        body = _click_check(page, server_id)
        _assert_check_toast(page, labels, partial=False)
        measured = body.get("protocols") or {}
        require(
            protocol_state(measured, "telemt") == RUNNING,
            f"telemt is not running before the unknown-probe step: {measured.get('telemt')!r}",
        )
        require(
            protocol_state(measured, "awg") == RUNNING,
            "AWG must be running as the answering sibling for the unknown-probe step",
        )
        total = len(_selector_protocols())
        count_before = _running_count(measured)
        assert _count_text(page) == f"{count_before}/{total}"

        page.select_option("#connProtoSelect", "telemt")
        expect(page.locator("#connectionsSection")).to_be_visible()

        protocol_fixtures.disable_telemt_cli()
        telemt_disabled = True
        probe = _click_check(page, server_id)
        _assert_check_toast(page, labels, partial=True)
        probed = probe.get("protocols") or {}
        _assert_unknown_state(probed, "telemt")
        _assert_unknown_card(page, "telemt", labels)
        assert (
            page.eval_on_selector("#connProtoSelect", "el => el.value") == ""
        ), "the selector kept a protocol whose measurement failed"
        assert page.locator("#connProtoSelect option[value='telemt']").count() == 0
        expect(page.locator("#connectionsSection")).to_be_hidden()
        count_after = _running_count(probed)
        assert (
            count_after == count_before - 1
        ), f"the unanswerable protocol was still counted: {count_before} -> {count_after}"
        assert _count_text(page) == f"{count_after}/{total}"

        _assert_selector_offers(page, "awg")
        evidence["awg_connections_loaded"] = len(_load_awg_connections(page, server_id))

        protocol_fixtures.restore_telemt_cli()
        telemt_disabled = False
        restored = _click_check(page, server_id)
        _assert_check_toast(page, labels, partial=False)
        assert protocol_state(restored.get("protocols"), "telemt") == RUNNING, (
            f"telemt did not return to its measured state: "
            f"{(restored.get('protocols') or {}).get('telemt')!r}"
        )
        _assert_running_card(page, "telemt", labels)
        _assert_selector_offers(page, "telemt")
        assert _running_count(restored.get("protocols")) == count_before

        print("server-status-process evidence: " + json.dumps(evidence, sort_keys=True))

    except BaseException as exc:
        errors = _teardown(
            page, base_url, csrf_token, server_id, container_proto, telemt_disabled, telemt_ensured
        )
        if errors:
            raise AssertionError(f"{exc}; teardown failed: {'; '.join(errors)}") from exc
        raise
    else:
        errors = _teardown(
            page, base_url, csrf_token, server_id, container_proto, telemt_disabled, telemt_ensured
        )
        if errors:
            raise AssertionError("teardown failed: " + "; ".join(errors))
