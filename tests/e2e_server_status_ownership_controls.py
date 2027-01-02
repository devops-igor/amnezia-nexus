"""Owned disposable-account reconciliation controls for the Card C suite (#1072).

Drives the suite's own attempt record, create, confirm and teardown slice from
the AST against a controlled HTTP transport implementing the supported users
routes, so the ownership decision exercised is the shipped fixture's. Mirrors
the audit's exact sequence: a committed create whose reply is lost reconciles
through one bounded inventory lookup and one owned delete, while a refusal or
an unanswerable lookup reports unresolved ownership and destroys nothing.
"""

from __future__ import annotations

import ast
import copy
import json
import re
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import parse_qs, urlsplit

import pytest

from tests.e2e import protocol_fixtures, server_status_support as support

ROOT = Path(__file__).resolve().parents[1]

# Synthetic transport failure text; closed diagnostics must never echo it.
MARKER_TRANSPORT = "SYNTHETIC_OWNERSHIP_TRANSPORT_MARKER_R5_6E3B"


def _expect_true(condition: object, message: str) -> None:
    """Fail with ``message`` unless ``condition`` holds."""
    if not condition:
        raise AssertionError(message)


# ── PR1195-R3-F04: owned create attempt and inventory reconciliation ──

_PANEL_URL = "http://test.invalid"
_SYNTHETIC_ATTEMPT = "server-status-e2e-0123456789abcdef"
_DISPOSABLE_NAME_PATTERN = re.compile(r"^server-status-e2e-[0-9a-f]{16}$")


class _PanelReply:
    """One controlled panel HTTP reply in the shape tests/e2e/api.py reads."""

    def __init__(self, status: int, body: Any) -> None:
        self.status = status
        self.headers = {"content-type": "application/json"}
        self._body = body

    def text(self) -> str:
        return json.dumps(self._body)

    def json(self) -> Any:
        return self._body


class _PanelPage:
    """Playwright-like page exposing only the request transport the slice uses."""

    def __init__(self, transport: "_PanelUsersTransport") -> None:
        self.url = _PANEL_URL + "/users"
        self.request = transport


def _panel_route(url: str) -> str:
    """Return one panel path from a controlled absolute URL."""
    split = urlsplit(url)
    if f"{split.scheme}://{split.netloc}" != _PANEL_URL:
        raise AssertionError("controlled transport received a different host")
    return split.path


def _panel_int(query: Dict[str, List[str]], name: str, default: int) -> int:
    values = query.get(name)
    if not values:
        return default
    try:
        return int(values[0])
    except ValueError:
        return default


class _PanelUsersTransport:
    """Controlled panel user API for the owned-account path (#1072).

    Mirrors the supported users routes the fixture drives: POST add, the
    paginated GET listing with the handler's substring search, and POST delete.
    Every route is recorded so a control asserts the exact reads and writes,
    while the ownership decision itself stays in the shipped helpers.
    """

    def __init__(self) -> None:
        self.users: Dict[str, Dict[str, Any]] = {}
        self.calls: List[str] = []
        self.create_outcome = "ack"
        self.listing_outcome = "ok"
        self.delete_outcome = "ok"
        self.inserted: List[str] = []
        self._order: Dict[str, int] = {}
        self._created_username: Optional[str] = None

    def seed(self, user_id: str, username: str, *, enabled: bool = False) -> None:
        self._order[user_id] = len(self._order) + 1
        self.users[user_id] = {
            "id": user_id,
            "username": username,
            "role": "user",
            "enabled": enabled,
            "email": None,
            "telegramId": None,
        }

    def enabled_ids(self) -> List[str]:
        return sorted(user_id for user_id, user in self.users.items() if user["enabled"])

    def post(self, url: str, **options: Any) -> _PanelReply:
        route = _panel_route(url)
        self.calls.append(f"POST {route}")
        if route == "/api/users/add":
            return self._create(options.get("data") or {})
        match = re.fullmatch(r"/api/users/([^/]+)/delete", route)
        if match is None:
            raise AssertionError("controlled transport received an unexpected POST route")
        return self._delete(match.group(1))

    def get(self, url: str, **options: Any) -> _PanelReply:
        split = urlsplit(url)
        route = _panel_route(url)
        self.calls.append(f"GET {route}?{split.query}")
        if route != "/api/users/":
            raise AssertionError("controlled transport received an unexpected GET route")
        return self._listing(parse_qs(split.query, keep_blank_values=True))

    def _create(self, data: Dict[str, Any]) -> _PanelReply:
        if self.create_outcome == "drop-before-insert":
            raise TimeoutError(MARKER_TRANSPORT)
        if self.create_outcome == "refuse-500":
            return _PanelReply(500, {"status": "error", "code": "internal_error"})
        if data.get("role") != "user" or data.get("enabled") is not True:
            raise AssertionError("the create payload lost the disposable user contract")
        username = str(data.get("username", ""))
        if any(user["username"] == username for user in self.users.values()):
            return _PanelReply(400, {"status": "error", "code": "user_exists"})
        user_id = "server-owned-id"
        self.seed(user_id, username, enabled=True)
        self.inserted.append(username)
        self._created_username = username
        if self.create_outcome == "drop-after-insert":
            raise TimeoutError(MARKER_TRANSPORT)
        if self.create_outcome == "ack-no-id":
            return _PanelReply(200, {"status": "ok"})
        if self.create_outcome == "ack":
            return _PanelReply(200, {"status": "ok", "user_id": user_id})
        raise AssertionError("controlled transport received an unknown create outcome")

    def _delete(self, user_id: str) -> _PanelReply:
        if self.delete_outcome == "error-500":
            return _PanelReply(500, {"status": "error", "code": "internal_error"})
        if user_id not in self.users:
            return _PanelReply(404, {"status": "error", "code": "not_found"})
        del self.users[user_id]
        return _PanelReply(200, {"status": "ok"})

    def _searchable(self, user: Dict[str, Any]) -> str:
        fields = (user.get("username"), user.get("email"), user.get("telegramId"), user.get("role"))
        return " ".join(str(value or "") for value in fields).lower()

    def _listing(self, query: Dict[str, List[str]]) -> _PanelReply:
        if self.listing_outcome == "raise":
            raise TimeoutError(MARKER_TRANSPORT)
        if self.listing_outcome == "error-500":
            return _PanelReply(500, {"status": "error", "code": "internal_error"})
        search = (query.get("search") or [""])[0].lower()
        role = (query.get("role") or [""])[0].lower()
        size = max(1, _panel_int(query, "size", 12))
        page = max(1, _panel_int(query, "page", 1))
        matched = [
            user
            for user in sorted(self.users.values(), key=lambda u: -self._order[u["id"]])
            if (not search or search in self._searchable(user))
            and (not role or role == "all" or role == user["role"])
        ]
        total: Any = len(matched)
        start = (page - 1) * size
        rows: List[Any] = [dict(user) for user in matched[start : start + size]]
        if self.listing_outcome == "zero":
            rows, total = [], 0
        elif self.listing_outcome == "truncated":
            total = len(matched) + 1
        elif self.listing_outcome == "ambiguous":
            rows = rows + [
                dict(row, id=row["id"] + "-duplicate")
                for row in rows
                if row["username"] == self._created_username
            ]
            total = len(rows)
        elif self.listing_outcome == "malformed-entries":
            rows = rows + ["not-a-user-record"]
            total = len(rows)
        elif self.listing_outcome == "string-total":
            total = str(total)
        elif self.listing_outcome == "unreadable-id":
            rows = [
                dict(row, id=None) if row["username"] == self._created_username else row
                for row in rows
            ]
        else:
            assert self.listing_outcome == "ok", "unknown listing outcome"
        pages = (total + size - 1) // size if isinstance(total, int) and size else 0
        return _PanelReply(
            200, {"users": rows, "total": total, "page": page, "size": size, "pages": pages}
        )


def _owned_user_transport() -> _PanelUsersTransport:
    """Return a controlled transport seeded with near-name and unrelated users."""
    transport = _PanelUsersTransport()
    transport.seed("near-name-id", _SYNTHETIC_ATTEMPT + "-peer", enabled=False)
    transport.seed("prefixed-id", "old-" + _SYNTHETIC_ATTEMPT, enabled=False)
    transport.seed("unrelated-id", "someone-else", enabled=False)
    transport.seed("enabled-unrelated-id", "another-user", enabled=True)
    return transport


def _load_suite_owned_user_boundary() -> Callable[[Any], None]:
    """Compile the suite's owned-user attempt/create/confirm/teardown slice.

    Mirrors the audit's exact sequence: the statements that record the attempt,
    create the user and confirm the listing, the suite's own failure handler
    and the exact suite ``_teardown``, run against the controlled transport so
    the ownership decision exercised is the shipped fixture's.
    """
    path = ROOT / "tests/e2e/test_server_status_process.py"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    function = next(
        node
        for node in tree.body
        if isinstance(node, ast.FunctionDef) and node.name == "test_server_status_process"
    )
    handler_try = next(node for node in function.body if isinstance(node, ast.Try))
    body = handler_try.body
    attempt_index = next(
        index
        for index, node in enumerate(body)
        if isinstance(node, ast.Assign)
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id == "owned_user"
    )
    confirm_index = next(
        index
        for index, node in enumerate(body)
        if isinstance(node, ast.Expr)
        and isinstance(node.value, ast.Call)
        and ast.unparse(node.value.func) == "support.confirm_disposable_user_listed"
    )
    steps = body[attempt_index : confirm_index + 1]
    record = steps[0]
    assert (
        isinstance(record, ast.Assign)
        and isinstance(record.value, ast.Call)
        and ast.unparse(record.value.func) == "support.DisposableUserAttempt"
    ), "the suite must record an owned user attempt before the create request"
    created = [
        node
        for node in steps
        if isinstance(node, ast.Assign)
        and isinstance(node.targets[0], ast.Name)
        and node.targets[0].id == "owned_user_id"
    ]
    assert len(created) == 1, "expected one owned user id assignment in the slice"
    create_call = created[0].value
    assert (
        isinstance(create_call, ast.Call)
        and ast.unparse(create_call.func) == "support.create_disposable_user"
        and any(ast.unparse(argument) == "owned_user" for argument in create_call.args)
    ), "the create call must receive the attempt recorded before dispatch"
    teardown_calls = [
        node
        for node in ast.walk(handler_try.handlers[0])
        if isinstance(node, ast.Call) and ast.unparse(node.func) == "_teardown"
    ]
    assert len(teardown_calls) == 1
    assert (
        ast.unparse(teardown_calls[0].args[7]) == "owned_user"
    ), "the failure handler must hand the owned attempt to teardown"
    wrapper_tree = ast.parse(
        "def owned_user_boundary(page):\n"
        "    base_url = page.url\n"
        '    csrf_token = "synthetic-csrf"\n'
        "    server_id = 1\n"
        "    owned_user = owned_user_id = owned_client_id = container_proto = None\n"
        "    telemt_disabled = telemt_ensured = False\n"
    )
    wrapper = wrapper_tree.body[0]
    assert isinstance(wrapper, ast.FunctionDef)
    wrapper.body.append(ast.Try(body=steps, handlers=handler_try.handlers, orelse=[], finalbody=[]))
    teardown = next(
        node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "_teardown"
    )
    module = ast.parse("from __future__ import annotations\n")
    module.body.extend([wrapper, teardown])
    namespace: Dict[str, Any] = {
        "support": support,
        "protocol_fixtures": protocol_fixtures,
        "_expect_true": _expect_true,
    }
    exec(compile(ast.fix_missing_locations(module), str(path), "exec"), namespace)
    return namespace["owned_user_boundary"]


def test_card_c_disposable_attempt_identity_is_unique_per_attempt() -> None:
    names = {support.disposable_awg_name() for _ in range(128)}
    assert len(names) == 128, "generated disposable identities collided"
    assert all(_DISPOSABLE_NAME_PATTERN.match(name) for name in names)
    attempt = support.DisposableUserAttempt(_SYNTHETIC_ATTEMPT)
    assert attempt.username == _SYNTHETIC_ATTEMPT
    assert attempt.user_id is None


@pytest.mark.parametrize(
    "create_outcome,expected_error",
    (
        pytest.param("drop-after-insert", "got no acknowledgement", id="lost-reply"),
        pytest.param("ack-no-id", "returned no user_id", id="missing-acknowledged-id"),
    ),
)
def test_card_c_unacknowledged_create_reconciles_to_one_owned_delete(
    monkeypatch: pytest.MonkeyPatch, create_outcome: str, expected_error: str
) -> None:
    transport = _owned_user_transport()
    transport.create_outcome = create_outcome
    baseline_users = copy.deepcopy(transport.users)
    baseline_enabled = transport.enabled_ids()
    monkeypatch.setattr(support, "disposable_awg_name", lambda: _SYNTHETIC_ATTEMPT)
    boundary = _load_suite_owned_user_boundary()

    with pytest.raises(AssertionError) as excinfo:
        boundary(_PanelPage(transport))

    message = str(excinfo.value)
    assert expected_error in message
    assert "teardown failed" not in message
    assert MARKER_TRANSPORT not in message
    assert transport.inserted == [_SYNTHETIC_ATTEMPT]
    assert transport.calls == [
        "POST /api/users/add",
        f"GET /api/users/?search={_SYNTHETIC_ATTEMPT}&role=all&size=100",
        "POST /api/users/server-owned-id/delete",
    ]
    assert "server-owned-id" not in transport.users
    assert "server-owned-id" not in transport.enabled_ids()
    assert transport.enabled_ids() == baseline_enabled
    assert transport.users == baseline_users


@pytest.mark.parametrize("create_failure", ("drop-before-insert", "refuse-500"))
def test_card_c_uninserted_create_reports_unresolved_and_keeps_unrelated_users(
    monkeypatch: pytest.MonkeyPatch, create_failure: str
) -> None:
    transport = _owned_user_transport()
    transport.create_outcome = create_failure
    baseline_users = copy.deepcopy(transport.users)
    baseline_enabled = transport.enabled_ids()
    monkeypatch.setattr(support, "disposable_awg_name", lambda: _SYNTHETIC_ATTEMPT)
    boundary = _load_suite_owned_user_boundary()

    with pytest.raises(AssertionError) as excinfo:
        boundary(_PanelPage(transport))

    message = str(excinfo.value)
    assert "teardown failed" in message
    assert "unresolved disposable AWG user ownership" in message
    assert "candidates=0" in message
    assert MARKER_TRANSPORT not in message
    assert transport.inserted == []
    assert not [call for call in transport.calls if call.endswith("/delete")]
    assert [call for call in transport.calls if call.startswith("POST /api/users/add")] == [
        "POST /api/users/add"
    ]
    assert [call for call in transport.calls if call.startswith("GET /api/users/?")] == [
        f"GET /api/users/?search={_SYNTHETIC_ATTEMPT}&role=all&size=100"
    ]
    assert transport.users == baseline_users
    assert transport.enabled_ids() == baseline_enabled


@pytest.mark.parametrize(
    "listing_failure,expected_error",
    (
        pytest.param("error-500", "not listed exactly once", id="listing-http-error"),
        pytest.param("raise", "listing query failed", id="listing-transport-error"),
    ),
)
def test_card_c_acknowledged_create_deletes_after_failed_followup_listing(
    monkeypatch: pytest.MonkeyPatch, listing_failure: str, expected_error: str
) -> None:
    transport = _owned_user_transport()
    transport.listing_outcome = listing_failure
    baseline_users = copy.deepcopy(transport.users)
    baseline_enabled = transport.enabled_ids()
    monkeypatch.setattr(support, "disposable_awg_name", lambda: _SYNTHETIC_ATTEMPT)
    boundary = _load_suite_owned_user_boundary()

    with pytest.raises(AssertionError) as excinfo:
        boundary(_PanelPage(transport))

    message = str(excinfo.value)
    assert expected_error in message
    assert "teardown failed" not in message
    assert MARKER_TRANSPORT not in message
    assert transport.calls == [
        "POST /api/users/add",
        "GET /api/users/?size=100",
        "POST /api/users/server-owned-id/delete",
    ]
    assert "server-owned-id" not in transport.users
    assert transport.users == baseline_users
    assert transport.enabled_ids() == baseline_enabled


@pytest.mark.parametrize(
    "listing_outcome,expected_reason",
    (
        pytest.param("raise", "inventory=unavailable", id="listing-transport-failure"),
        pytest.param("error-500", "inventory=unavailable", id="listing-http-failure"),
        pytest.param("truncated", "inventory=incomplete", id="incomplete-inventory-page"),
        pytest.param("string-total", "inventory=unavailable", id="non-integer-total"),
        pytest.param("malformed-entries", "inventory=unavailable", id="non-object-entries"),
        pytest.param("unreadable-id", "candidates=1 id=unreadable", id="unreadable-candidate-id"),
        pytest.param("ambiguous", "candidates=2", id="ambiguous-candidates"),
        pytest.param("zero", "candidates=0", id="zero-candidates"),
    ),
)
def test_card_c_unresolved_reconciliation_reports_and_destroys_nothing(
    monkeypatch: pytest.MonkeyPatch, listing_outcome: str, expected_reason: str
) -> None:
    transport = _owned_user_transport()
    transport.create_outcome = "drop-after-insert"
    transport.listing_outcome = listing_outcome
    baseline_users = copy.deepcopy(transport.users)
    baseline_enabled = transport.enabled_ids()
    monkeypatch.setattr(support, "disposable_awg_name", lambda: _SYNTHETIC_ATTEMPT)
    boundary = _load_suite_owned_user_boundary()

    with pytest.raises(AssertionError) as excinfo:
        boundary(_PanelPage(transport))

    message = str(excinfo.value)
    assert "teardown failed" in message
    assert "unresolved disposable AWG user ownership" in message
    assert expected_reason in message
    assert MARKER_TRANSPORT not in message
    assert transport.inserted == [_SYNTHETIC_ATTEMPT]
    assert not [call for call in transport.calls if call.endswith("/delete")]
    assert [call for call in transport.calls if call.startswith("GET /api/users/?")] == [
        f"GET /api/users/?search={_SYNTHETIC_ATTEMPT}&role=all&size=100"
    ]
    for user_id, user in baseline_users.items():
        assert transport.users.get(user_id) == user
    # The unresolved owned row stays visible instead of being reported clean.
    assert set(transport.enabled_ids()) == set(baseline_enabled) | {"server-owned-id"}
