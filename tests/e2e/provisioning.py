"""Protocol provisioning helpers for the multi-protocol E2E module.

Kept free of Playwright imports so the decision logic can be unit-tested
offline. The fixture that uses these lives in
``tests/e2e/test_multiprotocol_clients.py``; only the parts that encode a
*decision* live here, because those are the parts that can silently weaken a
qualification gate.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import pytest

# The protocols the multi-protocol client tests need, in install order.
PROTOCOLS = ("vless", "naive")

# The install endpoint is synchronous: it returns only after the container is
# running. This window covers the inventory read that follows, not a retry.
POLL_SECONDS = 30

# The camouflage target the VLESS fixture installs.
#
# The install path re-resolves the selected target on the deployment host
# through the scanner and probes every resolved address; one unreachable
# address refuses the whole target, so the fixture target has to resolve to
# addresses the deployment host can dial. A dual-stack name fails that check
# on a host without IPv6 egress: the name resolves an AAAA record it cannot
# reach, and the install returns 409 target_revalidation_failed.
#
# github.com publishes no AAAA record (the family answers NOERROR with an SOA
# in the authority section and no answers) and its A address negotiates TLS
# 1.3 over X25519 with ALPN h2, the profile REALITY requires. That is the
# whole contract: changing this constant needs the A/AAAA answers and that
# TLS profile re-verified from the deployment host, not just a new hostname.
#
# The UI prefill (web/templates/server.html) stays gateway.icloud.com; only
# the target this fixture provisions has to satisfy the preflight.
VLESS_SNI_TARGET = "github.com"


def install_payload(proto: str) -> Dict[str, Any]:
    """Return the standard install body for a provisioned protocol.

    VLESS: port 443, server_name VLESS_SNI_TARGET, flow xtls-rprx-vision.
    NaiveProxy: port 9443, domain proxy.example.com, decoy default.
    """
    if proto == "vless":
        return {
            "protocol": "vless",
            "port": "443",
            "vless_options": {
                "server_name": VLESS_SNI_TARGET,
                "port": "443",
                "flow": "xtls-rprx-vision",
            },
        }
    if proto == "naive":
        return {
            "protocol": "naive",
            "port": "9443",
            "naive_options": {
                "domain": "proxy.example.com",
                "port": "9443",
                "decoy": "default",
            },
        }
    raise ValueError(f"Unsupported protocol for auto-provisioning: {proto}")


def json_or_none(response: Any) -> Any:
    """Return the parsed body, or None when it is not JSON."""
    try:
        return response.json()
    except Exception:
        return None


def server_by_id(payload: Any, server_id: int) -> Optional[Dict[str, Any]]:
    """Return one server from a list response, or None.

    The API only exposes the collection (GET /api/servers); there is no
    single-server route, so callers must select from the list.
    """
    servers = payload if isinstance(payload, list) else (payload or {}).get("servers", [])
    if not isinstance(servers, list):
        return None
    for server in servers:
        if server.get("id") == server_id:
            return server
    return None


def servers_from_inventory(
    ok: bool, status: int, payload: Any, qualification: bool
) -> List[Dict[str, Any]]:
    """Return the server inventory, or raise the correct pytest outcome.

    A failed inventory read is not an empty inventory: the first is a defect and
    must fail. An empty inventory may only skip outside qualification mode --
    in strict qualification a missing DEV server has to fail the gate rather
    than quietly skip the tests that depend on it.
    """
    if not ok:
        pytest.fail(f"GET /api/servers returned {status} while provisioning protocols")

    if payload is None:
        pytest.fail("GET /api/servers returned an unusable body while provisioning protocols")

    servers = payload if isinstance(payload, list) else payload.get("servers", [])
    if not isinstance(servers, list):
        pytest.fail(
            "GET /api/servers returned an unusable server list while provisioning protocols"
        )

    if not servers:
        if qualification:
            pytest.fail("no server available to provision protocols in qualification mode")
        pytest.skip("no server available to provision")

    return servers
