"""E2E tests for the admin notification settings and history (epic #785 phase 1).

The panel-only hosted runner owns this file: the whole feature is served by the
panel binary and its temporary SQLite database. No Gotify server is contacted;
the test proves the card loads, the token is masked, mutations are blocked until
the read settles, and unsafe destinations are refused by the real API.

History records real events: an upstream update discovered during a run is a
correct state, not a failure. The card tests therefore pin each history state at
the browser boundary with a controlled response, so they assert what the card
must show instead of relying on a pristine history they cannot control.
"""

import json

import pytest
from playwright.sync_api import Page, expect

from tests.e2e import contrast
from tests.e2e.conftest import api_get, api_post
from tests.e2e.rendered_pixels import dominant_colour

HISTORY_ROUTE = "**/api/notifications/history*"


def _stub_history(page: Page, events: list) -> None:
    """Serve the notification history this test pins.

    The card renders whatever the panel recorded, and a real recorded event is a
    correct state. Fixing the response keeps the asserted state under the test's
    control instead of depending on nothing happening to be recorded.
    """
    page.route(
        HISTORY_ROUTE,
        lambda route: route.fulfill(
            status=200, content_type="application/json", body=json.dumps({"events": events})
        ),
    )


@pytest.mark.e2e
def test_notification_card_loads_for_admin(authenticated_page: Page, base_url: str) -> None:
    page = authenticated_page
    # This test is about the card's controls; the empty history is the controlled
    # precondition for its history assertion.
    _stub_history(page, [])
    page.goto(f"{base_url}/settings")
    page.wait_for_load_state("networkidle")

    card = page.locator("#notificationsCard")
    expect(card).to_be_visible()
    expect(page.locator("#notifications_enabled")).not_to_be_checked()
    # The stored record has loaded, so the test action is available. Save is not:
    # a card with nothing staged has nothing to commit.
    expect(page.locator("#notificationTestBtn")).to_be_enabled()
    expect(page.locator("#notificationSaveBtn")).to_be_disabled()
    # The switch is the visible control while delivery is off; the destination
    # fields appear once it is on.
    page.locator("label.switch-container:has(#notifications_enabled)").click()
    expect(page.locator("#notificationsCard [data-dirty]")).to_have_text("Unsaved changes")
    expect(page.locator("#notificationSaveBtn")).to_be_enabled()
    # History is rendered by the shipped module after its read settles.
    expect(page.locator("#notificationHistory")).to_contain_text("No notifications yet")
    # The hint is the whole state: a phantom row beside it is not an empty card.
    expect(page.locator("#notificationHistory > div")).to_have_count(0)


# Events in the shape the durable outbox serves, newest first as the endpoint
# returns them: the real update notification that broke a run when a newer
# upstream image tag existed, and a different event with its own summary,
# severity/category, delivery outcome and no failure reason. Two distinct events
# are what make the oracle below row-aware; the earlier singleton fixture could
# not tell a truncating renderer from a correct one.
RECORDED_EVENT = {
    "event": {
        "id": "e2e-recorded-update",
        "event_key": "updates:docker-base-image:2026-12-11T09:00:00Z",
        "incident_id": "",
        "category": "updates",
        "severity": "warning",
        "type": "update_available",
        "entity_type": "image",
        "entity_id": "docker-base-image",
        "transition": "available",
        "summary": "Update available for docker-base-image",
        "detail": "A newer upstream image tag exists.",
        "evidence": "",
        "recovery": False,
        "occurred_at": "2026-12-11T09:00:00Z",
    },
    "delivery": {
        "id": 1,
        "event_id": "e2e-recorded-update",
        "status": "suppressed",
        "attempts": 0,
        "max_attempts": 6,
        "next_attempt_at": "2026-12-11T09:00:00Z",
        "last_error": "updates category is disabled",
        "created_at": "2026-12-11T09:00:00Z",
        "updated_at": "2026-12-11T09:00:00Z",
    },
}


RECORDED_RECOVERY_EVENT = {
    "event": {
        "id": "e2e-recorded-recovery",
        "event_key": "server_health:edge-2:2026-12-11T08:30:00Z",
        "incident_id": "",
        "category": "server_health",
        "severity": "info",
        "type": "backend_recovered",
        "entity_type": "server",
        "entity_id": "edge-2",
        "transition": "recovered",
        "summary": "VPN backend health recovered on edge-2",
        "detail": "Health checks pass again.",
        "evidence": "",
        "recovery": True,
        "occurred_at": "2026-12-11T08:30:00Z",
    },
    "delivery": {
        "id": 2,
        "event_id": "e2e-recorded-recovery",
        "status": "sent",
        "attempts": 1,
        "max_attempts": 6,
        "next_attempt_at": "",
        "last_error": "",
        "created_at": "2026-12-11T08:30:00Z",
        "updated_at": "2026-12-11T08:30:01Z",
    },
}

RECORDED_HISTORY = [RECORDED_EVENT, RECORDED_RECOVERY_EVENT]

# The word the card shows for each delivery state (web/translations/en.json).
DELIVERY_LABELS = {
    "pending": "Pending",
    "sent": "Sent",
    "failed": "Failed",
    "suppressed": "Suppressed",
}


def _assert_history_rows(page: Page, items: list) -> None:
    """Assert one rendered row per event, each carrying that event's own fields.

    The row count and the row-to-event association are part of the oracle, not
    just the presence of text somewhere in the card: a renderer that keeps only
    the first event leaves fewer rows than events, a row appended without a status
    has no `.badge` of its own, and a status moved out of its event's row leaves
    that row without one.
    """
    rows = page.locator("#notificationHistory > div")
    expect(rows).to_have_count(len(items))
    for index, item in enumerate(items):
        event = item["event"]
        delivery = item["delivery"]
        row = rows.nth(index)
        expect(row.locator("strong")).to_have_text(event["summary"])
        expect(row.locator(".badge")).to_have_count(1)
        expect(row.locator(".badge")).to_have_text(DELIVERY_LABELS[delivery["status"]])
        expect(row).to_contain_text(f"{event['severity']} · {event['category']}")
        if delivery["last_error"]:
            expect(row).to_contain_text(delivery["last_error"])
        for other in items:
            if other is item:
                continue
            # Another event's text inside this row is a misassociated row.
            expect(row).not_to_contain_text(other["event"]["summary"])
            if other["delivery"]["last_error"]:
                expect(row).not_to_contain_text(other["delivery"]["last_error"])


@pytest.mark.e2e
def test_notification_history_renders_recorded_event(
    authenticated_page: Page, base_url: str
) -> None:
    page = authenticated_page
    # The state a real run produces when events were recorded: the card must show
    # every event once, with its own summary, delivery outcome and reason.
    _stub_history(page, RECORDED_HISTORY)
    page.goto(f"{base_url}/settings")
    page.wait_for_load_state("networkidle")

    history = page.locator("#notificationHistory")
    expect(history).to_be_visible()
    expect(history).to_contain_text("Update available for docker-base-image")
    expect(history).to_contain_text("warning · updates")
    expect(history).to_contain_text("updates category is disabled")
    expect(history).not_to_contain_text("No notifications yet")
    _assert_history_rows(page, RECORDED_HISTORY)


@pytest.mark.e2e
def test_notification_settings_masks_token_and_refuses_unsafe_url(
    authenticated_page: Page, base_url: str, csrf_token: str
) -> None:
    page = authenticated_page

    saved = api_post(
        page,
        "/api/notifications/settings",
        {
            "enabled": False,
            "url": "http://127.0.0.1:65535",
            "app_token": "e2e-secret-token",
            "min_severity": "info",
            "categories": {
                "server_health": True,
                "backend_health": True,
                "provisioning": True,
                "updates": True,
                "failover": True,
            },
            "cooldown_seconds": 60,
            "max_attempts": 3,
        },
        csrf_token,
    )
    assert saved["status"] == 200
    assert "e2e-secret-token" not in str(saved["body"])
    assert saved["body"].get("app_token_set") is True

    read = api_get(page, "/api/notifications/settings")
    assert "e2e-secret-token" not in str(read)
    assert read.get("app_token_set") is True
    assert read.get("enabled") is False

    unsafe = api_post(
        page,
        "/api/notifications/settings",
        {
            "enabled": True,
            "url": "http://169.254.169.254",
            "app_token": "e2e-secret-token",
            "min_severity": "info",
            "cooldown_seconds": 60,
            "max_attempts": 3,
        },
        csrf_token,
    )
    assert unsafe["status"] == 400

    history = api_get(page, "/api/notifications/history")
    assert isinstance(history, dict)
    assert isinstance(history.get("events"), list)


# ===== Feedback ink =====
# #notificationTestResult is a `.form-hint` whose ink the controller assigns inline,
# so the stylesheet rule cannot govern it. This drives the real controller -- the
# failed read of load() and both outcomes of testConnection() with controlled
# responses -- then measures the colour the browser resolved for the populated
# message against the pixels of the card behind it, in both themes.
FEEDBACK_SELECTOR = "#notificationTestResult"
CONTROL_SELECTOR = "#notificationsCard .form-hint:not(#notificationTestResult)"

FEEDBACK_PROBE = """(sel) => {
  const el = document.querySelector(sel);
  if (!el) return null;
  const box = el.getBoundingClientRect();
  const card = el.closest('.card');
  return {
    text: (el.textContent || '').trim(),
    colour: getComputedStyle(el).color,
    x: box.left + window.scrollX,
    y: box.top + window.scrollY,
    w: box.width,
    h: box.height,
    card: card ? (card.id || 'card') : '',
    theme: document.documentElement.getAttribute('data-theme'),
  };
}"""

# (case, route glob, status, payload, controller call, expected message, expected ink)
FEEDBACK_CASES = [
    (
        "load-failure",
        "**/api/notifications/settings",
        500,
        {"error": "unavailable", "detail": "stub"},
        "() => window.NotificationSettingsUI.load()",
        "Could not load notification settings",
        "text-danger",
    ),
    (
        "test-sent",
        "**/api/notifications/test",
        200,
        {"status": "sent"},
        "() => window.NotificationSettingsUI.testConnection()",
        "accepted by Gotify",
        "text-success",
    ),
    (
        "test-not-delivered",
        "**/api/notifications/test",
        200,
        {"status": "failed", "reason": "upstream refused"},
        "() => window.NotificationSettingsUI.testConnection()",
        "was not delivered",
        "text-danger",
    ),
]
CASE_IDS = [case[0] for case in FEEDBACK_CASES]


def _hex(rgb_text: str) -> str:
    red, green, blue, _ = contrast.parse_color(rgb_text)
    return "#%02x%02x%02x" % (int(red), int(green), int(blue))


def _measure(page: Page, theme: str, selector: str) -> dict:
    page.evaluate("t => document.documentElement.setAttribute('data-theme', t)", theme)
    page.wait_for_timeout(120)
    info = page.evaluate(FEEDBACK_PROBE, selector)
    assert info is not None, f"{selector} is not on the page"
    assert info["w"] > 0 and info["h"] > 0, f"{selector} is not rendered in the {theme} theme"
    shot = page.screenshot(full_page=True)
    backdrop, share = dominant_colour(shot, (info["x"], info["y"], info["w"], info["h"]))
    ink = _hex(info["colour"])
    return {
        **info,
        "ink": ink,
        "backdrop": backdrop,
        "share": share,
        "ratio": contrast.ratio(ink, backdrop),
    }


@pytest.mark.e2e
@pytest.mark.parametrize(
    "case,route_glob,status,payload,call,expected,token", FEEDBACK_CASES, ids=CASE_IDS
)
def test_notification_feedback_ink_clears_aa_in_both_themes(
    authenticated_page: Page,
    base_url: str,
    case: str,
    route_glob: str,
    status: int,
    payload: dict,
    call: str,
    expected: str,
    token: str,
) -> None:
    page = authenticated_page
    page.goto(f"{base_url}/settings")
    page.wait_for_load_state("networkidle")
    # The stored record has loaded, so the controller will run its test branch.
    expect(page.locator("#notificationTestBtn")).to_be_enabled()

    def fulfil(route) -> None:
        route.fulfill(status=status, content_type="application/json", body=json.dumps(payload))

    page.route(route_glob, fulfil)
    try:
        page.evaluate(call)
        # Wait for the branch's own message, not for "Sending test…" on its way past.
        expect(page.locator(FEEDBACK_SELECTOR)).to_contain_text(expected, ignore_case=True)
    finally:
        page.unroute(route_glob)

    # Read both themes before judging either, so a failure names every measurement
    # instead of stopping at the first: the ink has to work in both, and the message
    # has to be the branch's own text in both.
    readings = {theme: _measure(page, theme, FEEDBACK_SELECTOR) for theme in ("light", "dark")}
    controls = {theme: _measure(page, theme, CONTROL_SELECTOR) for theme in ("light", "dark")}

    problems = []
    for theme, got in readings.items():
        if not got["text"]:
            problems.append(f"{case}/{theme}: the feedback line is empty")
            continue
        if expected.lower() not in got["text"].lower():
            problems.append(f"{case}/{theme}: expected {expected!r} in {got['text']!r}")
        # The property the issue promises: the message an operator has to read
        # clears 4.5:1 against the surface it is painted on.
        if got["ratio"] < contrast.AA_TEXT:
            problems.append(
                f"{case}/{theme}: {got['ink']} on {got['backdrop']} = "
                f"{got['ratio']:.2f}:1, below {contrast.AA_TEXT}:1"
            )
        # And the reason it now does: the ink is the theme's role, not a literal
        # that happens to be readable today.
        if got["ink"] != contrast.resolve(token, contrast.theme_tokens(theme)):
            problems.append(f"{case}/{theme}: effective ink {got['ink']} is not --{token}")
        # Positive control: the static hint in the same card is governed by the
        # stylesheet alone, so it keeps passing while the feedback ink is measured.
        control = controls[theme]
        if control["ratio"] < contrast.AA_TEXT:
            problems.append(
                f"{case}/{theme}: control hint {control['ink']} on {control['backdrop']} "
                f"= {control['ratio']:.2f}:1, below {contrast.AA_TEXT}:1"
            )

    assert not problems, f"{case}: the feedback ink is not readable as promised:\n" + "\n".join(
        problems
    )
