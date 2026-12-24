"""AWG connections payload oracle for the lifecycle suite (#1072).

The panel answers ``/api/servers/<id>/connections?protocol=awg`` with
``{"status": "ok", "clients": clients, "connections": clients}``. When the
server holds no AWG clients the Go handler marshals its nil slice as JSON
``null``, so ``{"status":"ok","clients":null,"connections":null}`` is a valid
empty listing, not a malformed payload. This module keeps that validation
free of Playwright imports so it can be tested offline.
"""

from __future__ import annotations

from typing import Any, Dict, List


def awg_clients_from_payload(body: Any) -> List[Dict[str, Any]]:
    """Return the AWG client list from a panel connections response.

    A ``status`` of ``"ok"`` with ``clients`` set to ``null`` (and
    ``connections`` null, absent or empty) is the panel's empty listing and
    yields ``[]``. Every other shape is rejected with ``ValueError``.
    """
    if not isinstance(body, dict):
        raise ValueError("payload is not a JSON object")
    if body.get("status") != "ok":
        raise ValueError("payload status is not ok")
    if "clients" not in body:
        raise ValueError("payload has no clients field")
    clients = body["clients"]
    connections = body.get("connections")
    if clients is None:
        if connections not in (None, []):
            raise ValueError("null clients conflicts with a non-empty connections field")
        return []
    if not isinstance(clients, list):
        raise ValueError("clients field is not a list or null")
    if not all(isinstance(client, dict) for client in clients):
        raise ValueError("clients list holds a non-object entry")
    if "connections" in body and connections is not None:
        if not isinstance(connections, list):
            raise ValueError("connections field is not a list or null")
        if not all(isinstance(client, dict) for client in connections):
            raise ValueError("connections list holds a non-object entry")
    return list(clients)
