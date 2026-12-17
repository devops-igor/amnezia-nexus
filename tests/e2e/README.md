# E2E Playwright Tests: Running Guide

## Prerequisites

```bash
# From repository root
cd .

# Install dependencies
pip install -r tests/e2e/requirements.txt

# Install Chromium browser (one-time, ~100MB)
python3 -m playwright install chromium
```

---

## Running Tests

### Run all E2E tests against dev server

```bash
E2E_BASE_URL=http://127.0.0.1:8443 \
E2E_ADMIN_USER=admin \
E2E_ADMIN_PASS="$ADMIN_PASSWORD" \
python3 -m pytest tests/e2e/ -m e2e -v
```

> **Note:** Set `ADMIN_PASSWORD` in your shell environment before running. Never hardcode credentials in commands or scripts.

### Run the panel-only slice exactly as the hosted job does

```bash
E2E_PATHS="tests/e2e/test_auth.py tests/e2e/test_settings.py" \
E2E_ALLOWED_SKIPS=test_login_rate_limiting \
./scripts/run_e2e.sh
```

This builds the panel, seeds a temporary SQLite database, starts it on `127.0.0.1:8000`, runs the selected files, then reruns the rate-limit case against a server started without `E2E_TESTING`. No DEV server, SSH or dataplane is involved.

### Run a single test file

```bash
E2E_BASE_URL=http://127.0.0.1:8443 \
python3 -m pytest tests/e2e/test_auth.py -m e2e -v
```

### Run a single test by name

```bash
E2E_BASE_URL=http://127.0.0.1:8443 \
python3 -m pytest tests/e2e/test_auth.py::test_login_page_loads -m e2e -v
```

### Run with visible browser (not headless)

```bash
E2E_HEADLESS=0 \
python3 -m pytest tests/e2e/test_auth.py -m e2e -v
```

> Note: `E2E_HEADLESS=0` opens a real Chromium window. Only works on machines with a display (not headless servers).

### Run against localhost (for local development)

```bash
# Default: targets http://localhost:8000
python3 -m pytest tests/e2e/ -m e2e -v
```

### Deterministic 3-Stage Clean-Slate Lifecycle Verification

To run the complete lifecycle suite (Initial Setup -> Server 1 Onboard & AWG 3.1 -> Full Functional Tests) against a clean database:

```bash
E2E_BASE_URL=http://localhost:8000 \
E2E_ADMIN_USER=admin \
E2E_ADMIN_PASS="$ADMIN_PASSWORD" \
E2E_SERVER_HOST=172.17.0.1 \
E2E_SERVER_SSH_KEY=~/.ssh/id_ed25519 \
./scripts/run_e2e_lifecycle.sh
```

---

## Diagnostics proof limits

The diagnostics module uses the existing lifecycle fixture for read-only dashboard, status and metrics checks. Its local oracle suite verifies the published schema2, redacted route inventories and queue keys, history bounds, directional arithmetic and histogram contracts. Local doubles do not establish live traffic or restart durability; platform mutations and qualification infrastructure belong to #430.

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `E2E_BASE_URL` | `http://localhost:8000` | Target server URL |
| `E2E_HEADLESS` | `1` | Set to `0` for visible browser |
| `E2E_ADMIN_USER` | `admin` | Admin username for login |
| `E2E_ADMIN_PASS` | (empty) | Admin password (**set via env var, never hardcode**) |
| `E2E_SERVER_HOST` | `172.17.0.1` | Remote server hostname or bridge IP for onboarding |
| `E2E_SERVER_SSH_PORT` | `22` | SSH port for server onboarding |
| `E2E_SERVER_SSH_USER` | `ubuntu` | SSH username for server onboarding |
| `E2E_SERVER_SSH_KEY` | (empty) | Path to private SSH key for onboarding |
| `E2E_SERVER_SSH_PASS` | (empty) | SSH password for onboarding (optional fallback) |
| `E2E_REQUIRE_DATAPLANE` | `true` (CI) / `false` | Fail closed on data plane requirements (`true`/`false`) |

---

## Protocol fixture targets

The multi-protocol fixture installs VLESS with the SNI target named by
`VLESS_SNI_TARGET` in `tests/e2e/provisioning.py`. That name has to pass the
fail-closed install preflight on the deployment host: the panel re-resolves the
target there and probes every resolved address, and one unreachable address
refuses the whole target (`409 target_revalidation_failed`). `gateway.icloud.com`
stays the UI prefill, but it is dual-stack, so a host without IPv6 egress can
never provision it.

The provisioned target therefore resolves to reachable addresses only:
`github.com` publishes no AAAA record and serves TLS 1.3 over X25519 with ALPN
h2, the REALITY profile the preflight requires. Moving the constant needs the
same evidence from the deployment host (`dig A`, `dig AAAA` and an
`openssl s_client` check for TLS 1.3/h2), not just a new hostname. There is no
environment override: every runner provisions the same target.

---

## Test Files & Suite Overview

| File | Tests | What it covers |
|------|-------|---------------|
| `test_setup.py` | 4 | Initial setup wizard, validation, admin creation, lock |
| `test_onboard.py` | 4 | Server 1 SSH onboarding, fingerprint confirm, AWG 3.1 deploy, health |
| `test_auth.py` | 7 | Login page, success, failure, slide captcha, rate limiting, CSRF, logout |
| `test_servers.py` | 10 | Server list, detail, check, install, stats, add form, reboot, edit host validation & lifecycle |
| `test_connections.py` | 5 | Connection list, add, config/QR, toggle, delete |
| `test_users.py` | 7 | User list, add, edit, toggle, add connection, delete, XSS |
| `test_my_connections.py` | 4 | User login+list, create, view config, role access denied |
| `test_settings.py` | 6 | Page load, change title, captcha toggle, backup download, upstream status API & UI |
| `test_share.py` | 3 | Enable sharing, access share link, download config |
| `test_vpn_diagnostics.py` | 11 | Read-only forwarder lifecycle, schema2 status/privacy/history, charts and metrics histogram/authentication; block cases run on `/vpn/diagnostics` or `/vpn/backends` and the layout case asserts per-page order and exclusivity |
| `test_vpn_health_surface.py` | 3 | Problem-first health summary and the Advanced Diagnostics disclosure on `/vpn/diagnostics`, and the four overview signals on `/vpn` |
| `test_traffic.py` | 2 | Pre-flight docker check, live data plane verification (handshake, ping, egress NAT, revocation toggle) |

**Total: 73 test functions across 12 lifecycle suites (4 in Stage 1, 4 in Stage 2, 65 in Stage 3). Parameterized cases increase the collected count; skips depend on fixture availability.**

---

## Which runner owns which suite

The DEV runner is a single self-hosted machine. A suite belongs on it only when it needs the real deployment: clean-slate provisioning, SSH, protocol installation, client creation, packet traversal or failover. Everything else runs on a GitHub-hosted runner, where it gates pull requests instead of consuming that machine.

| Runner | Check | Suites |
| --- | --- | --- |
| Hosted, panel-only | `Hosted Browser E2E (panel-only, no DEV)` in `ci.yml` | `test_auth.py`, `test_settings.py` |
| Hosted, static fixture | `CSS Differential` in `css-differential.yml` | `test_css_differential.py` |
| Hosted lifecycle (ephemeral) | `Lifecycle E2E Verification` in `e2e-dev.yml` | `test_setup.py`, `test_onboard.py`, `test_users.py`, `test_connections.py`, `test_my_connections.py`, `test_multiprotocol_clients.py`, `test_share.py`, `test_servers.py`, `test_vpn_diagnostics.py`, `test_vpn_health_surface.py`, `test_traffic.py`, `test_multiprotocol_server.py` |

The machine-readable version is [`runner_map.toml`](runner_map.toml), and [`tests/test_e2e_runner_map.py`](../../tests/test_e2e_runner_map.py) enforces it: every suite must be assigned exactly once, each runner must actually select the paths it claims, the DEV script may not also run a hosted suite, and a hosted suite may not acquire a live-only dependency (`E2E_SERVER_HOST`, `E2E_REQUIRE_DATAPLANE`, the provisioning or install-failure helpers).

To move a suite, change `runner_map.toml` and the runner it names — in that order, or the guard fails. Do not list a suite in two runners.

The hosted panel job reuses [`scripts/run_e2e.sh`](../../scripts/run_e2e.sh) with `E2E_PATHS` naming the files it is responsible for. Skips are declared by identity, not counted: `E2E_ALLOWED_SKIPS` lists the tests that may skip, and anything else fails the job. A run that collects no tests also fails, because a job that selects nothing is green without proving anything.

---

## E2E Test Suite & Exact API Coverage Matrix

The existing platform coverage matrix is retained below, with eight read-only diagnostics tests added.

| Test File | Test Name | Target UI / Page Visited | Exact APIs Called | HTTP Method |
|-----------|-----------|--------------------------|-------------------|-------------|
| `test_setup.py` | `test_setup_page_redirect_and_form` | `/` (redirects to `/setup`) | None (initial unconfigured redirect) | GET (UI) |
| `test_setup.py` | `test_setup_client_validation_password_mismatch` | `/setup` | None (client-side form validation) | N/A |
| `test_setup.py` | `test_setup_success` | `/setup` | `/api/auth/setup` | POST |
| `test_setup.py` | `test_setup_locked_after_completion` | `/setup` (redirects to `/login`) | `/api/auth/setup` | POST |
| `test_onboard.py` | `test_onboard_server_add` | Server Onboarding Modal | `/api/servers/add`<br>`/api/servers/confirm-fingerprint` | POST<br>POST |
| `test_onboard.py` | `test_onboard_server_reachability` | Server Detail / Server Actions | `/api/servers/1/check` | POST |
| `test_onboard.py` | `test_onboard_install_amneziawg` | Server Detail / Protocol Install | `/api/servers/1/install` | POST |
| `test_onboard.py` | `test_onboard_verify_awg_container_healthy` | Server Detail / Status Polling | `/api/servers/1/check` | POST |
| `test_auth.py` | `test_login_page_loads` | `/login` | None (login page load) | GET (UI) |
| `test_auth.py` | `test_login_success` | `/login` (redirects to `/`) | `/api/auth/login` | POST |
| `test_auth.py` | `test_login_failure` | `/login` | `/api/auth/login` | POST |
| `test_auth.py` | `test_login_rate_limiting` | `/login` | `/api/auth/login` | POST |
| `test_auth.py` | `test_csrf_protection` | `/login` | `/api/auth/login` | POST |
| `test_auth.py` | `test_logout` | `/logout` (redirects to `/login`) | None (session termination) | GET (UI) |
| `test_servers.py` | `test_server_list_loads` | `/` | None (server dashboard view) | GET (UI) |
| `test_servers.py` | `test_server_detail_page` | `/server/{server_id}` | `/api/servers` | GET |
| `test_servers.py` | `test_server_check` | Server Detail / Server Actions | `/api/servers`<br>`/api/servers/{server_id}/check` | GET<br>POST |
| `test_servers.py` | `test_server_install` | Server Detail / Protocol Install | `/api/servers`<br>`/api/servers/{server_id}/install` | GET<br>POST |
| `test_servers.py` | `test_server_stats` | Server Detail / Real-time Metrics | `/api/servers`<br>`/api/servers/{server_id}/stats` | GET<br>POST |
| `test_servers.py` | `test_server_add_form` | `/` (Add Server Modal) | None (form modal rendering) | GET (UI) |
| `test_servers.py` | `test_server_reboot` | Server Detail / Server Actions | `/api/servers`<br>`/api/servers/{server_id}/reboot` | GET<br>POST |
| `test_users.py` | `test_user_list_loads` | `/users` | `/api/users/` | GET |
| `test_users.py` | `test_add_user` | `/users` (Add User Modal) | `/api/users/add`<br>`/api/users/{user_id}/delete` | POST<br>POST |
| `test_users.py` | `test_edit_user` | `/users` (Edit User Modal) | `/api/users/add`<br>`/api/users/?size=100`<br>`/api/users/{user_id}/update`<br>`/api/users/{user_id}/delete` | POST<br>GET<br>POST<br>POST |
| `test_users.py` | `test_toggle_user` | `/users` (User Table Actions) | `/api/users/add`<br>`/api/users/?size=100`<br>`/api/users/{user_id}/toggle`<br>`/api/users/{user_id}/delete` | POST<br>GET<br>POST<br>POST |
| `test_users.py` | `test_add_user_connection` | `/users` (Add Connection Modal) | `/api/servers/`<br>`/api/users/add`<br>`/api/users/?size=100`<br>`/api/users/{user_id}/connections/add`<br>`/api/users/{user_id}/delete` | GET<br>POST<br>GET<br>POST<br>POST |
| `test_users.py` | `test_delete_user` | `/users` (User Table Actions) | `/api/users/add`<br>`/api/users/?size=100`<br>`/api/users/{user_id}/delete` | POST<br>GET<br>POST |
| `test_users.py` | `test_xss_prevention` | `/users` (Sanitized Output) | `/api/users/add`<br>`/api/users/?size=100`<br>`/api/users/{user_id}/delete` | POST<br>GET<br>POST |
| `test_connections.py` | `test_connection_list` | `/server/{server_id}` (Connections Tab) | `/api/servers/` | GET |
| `test_connections.py` | `test_add_connection` | Server Detail / Add Connection Modal | `/api/servers/`<br>`/api/users/add`<br>`/api/users/?size=100`<br>`/api/users/{user_id}/connections/add`<br>`/api/users/{user_id}/delete` | GET<br>POST<br>GET<br>POST<br>POST |
| `test_connections.py` | `test_connection_config_and_qr` | Server Detail / Config Modal & QR View | `/api/servers/`<br>`/api/users/add`<br>`/api/users/?size=100`<br>`/api/users/{user_id}/connections/add`<br>`/api/users/{user_id}/connections`<br>`/api/servers/{server_id}/connections/config`<br>`/api/users/{user_id}/delete` | GET<br>POST<br>GET<br>POST<br>GET<br>POST<br>POST |
| `test_connections.py` | `test_toggle_connection` | Server Detail / Connection Actions | `/api/servers/`<br>`/api/users/add`<br>`/api/users/?size=100`<br>`/api/users/{user_id}/connections/add`<br>`/api/users/{user_id}/connections`<br>`/api/servers/{server_id}/connections/toggle`<br>`/api/users/{user_id}/delete` | GET<br>POST<br>GET<br>POST<br>GET<br>POST<br>POST |
| `test_connections.py` | `test_delete_connection` | Server Detail / Connection Actions | `/api/users/add`<br>`/api/users/?size=100`<br>`/api/servers/`<br>`/api/users/{user_id}/connections/add`<br>`/api/users/{user_id}/connections`<br>`/api/servers/{server_id}/connections/remove`<br>`/api/users/{user_id}/delete` | POST<br>GET<br>GET<br>POST<br>GET<br>POST<br>POST |
| `test_my_connections.py` | `test_user_login_and_list` | `/login`, `/logout`, `/my` | `/api/auth/login`<br>`/api/users/add`<br>`/api/users/?size=100`<br>`/api/connections` | POST<br>POST<br>GET<br>GET |
| `test_my_connections.py` | `test_create_connection` | `/my` (Self-Service Add Connection) | `/api/servers/`<br>`/api/users/add`<br>`/api/users/?size=100`<br>`/api/users/{user_id}/connections/add`<br>`/api/users/{user_id}/delete` | GET<br>POST<br>GET<br>POST<br>POST |
| `test_my_connections.py` | `test_view_connection_config` | `/my` (View Config Modal) | `/api/auth/login`<br>`/api/users/add`<br>`/api/users/?size=100`<br>`/api/servers/`<br>`/api/users/{user_id}/connections/add`<br>`/api/users/{user_id}/connections`<br>`/api/servers/{server_id}/connections/config`<br>`/api/users/{user_id}/delete` | POST<br>POST<br>GET<br>GET<br>POST<br>GET<br>POST<br>POST |
| `test_my_connections.py` | `test_role_access_denied` | `/login`, `/logout`, `/settings` (Admin Guard) | `/api/auth/login`<br>`/api/users/add`<br>`/api/users/?size=100`<br>`/api/settings` | POST<br>POST<br>GET<br>GET |
| `test_settings.py` | `test_settings_page_loads` | `/settings` | None (settings page load) | GET (UI) |
| `test_settings.py` | `test_change_title` | `/settings` (Appearance Settings), `/` | `/api/settings`<br>`/api/settings/save` | GET<br>POST |
| `test_settings.py` | `test_captcha_toggle` | `/settings` (Security / Captcha Settings) | `/api/settings`<br>`/api/settings/save` | GET<br>POST |
| `test_settings.py` | `test_backup_download` | `/settings` (Backup & Restore) | `/api/settings/backup/download` | GET |
| `test_settings.py` | `test_upstream_status_api` | None (Direct REST API) | `/api/system/upstream-status`<br>`/api/system/upstream-status?refresh=true` | GET<br>GET |
| `test_settings.py` | `test_upstream_status_ui` | `/settings` (Upstream Components Card) | `/api/system/upstream-status`<br>`/api/system/upstream-status?refresh=true` | GET<br>GET |
| `test_share.py` | `test_enable_sharing` | `/users` (Share Setup Modal) | `/api/users/?size=100`<br>`/api/users/add`<br>`/api/users/{user_id}/share/setup` | GET<br>POST<br>POST |
| `test_share.py` | `test_access_share_link` | `/share/{share_token}` | `/api/users/?size=100`<br>`/api/users/add`<br>`/api/users/{user_id}/share/setup`<br>`/api/users/{user_id}/delete` | GET<br>POST<br>POST<br>POST |
| `test_share.py` | `test_download_config_from_share` | `/share/{share_token}` (Config Download) | `/api/servers/`<br>`/api/users/?size=100`<br>`/api/users/add`<br>`/api/users/{user_id}/share/setup`<br>`/api/share/{token}/auth`<br>`/api/users/{user_id}/delete` | GET<br>GET<br>POST<br>POST<br>POST<br>POST |
| `test_traffic.py` | `test_docker_preflight` | None (Local Docker Daemon) | None | Local Exec |
| `test_traffic.py` | `test_dataplane_traffic_verification` | None (Data Plane Tunnel) | `/api/servers/`<br>`/api/servers/{server_id}/check`<br>`/api/users/add`<br>`/api/users/{user_id}/connections/add`<br>`/api/servers/{server_id}/connections/toggle`<br>`/api/users/{user_id}/delete` | GET<br>POST<br>POST<br>POST<br>POST<br>POST |

| `test_vpn_health_surface.py` | `test_vpn_dashboard_navigation_and_banner` | `/vpn/diagnostics` (Forwarder Health Dashboard) | None (health banner and retired-tile absence) | GET (UI) |
| `test_vpn_health_surface.py` | `test_vpn_overview_signals` | `/vpn` (Forwarder Health Dashboard) | `/api/vpn/status` | GET (UI) |
| `test_vpn_health_surface.py` | `test_vpn_diagnostic_panels` | `/vpn/diagnostics` (Advanced Diagnostics) | `/api/vpn/status` | GET (UI) |
| `test_vpn_health_surface.py` | `test_vpn_route_disclosure_badge_names_its_population` | `/vpn/diagnostics` (Problem-First Routes fold) | `/api/vpn/status` | GET (UI) |
| `test_vpn_diagnostics.py` | `test_vpn_sparklines_window_toggle` | `/vpn/diagnostics` (Interactive Trends) | None (15m/1h/24h toggle interaction) | GET (UI) |
| `test_vpn_diagnostics.py` | `test_vpn_problem_routes_toggle` | `/vpn/diagnostics` (Problem Routes Section) | None (Problem / all routes toggle) | GET (UI) |
| `test_vpn_diagnostics.py` | `test_vpn_status_api` | None (Direct REST API) | `/api/vpn/status` | GET |
| `test_vpn_diagnostics.py` | `test_vpn_metrics_api` | VPN API | `/api/vpn/metrics` | GET |
| `test_vpn_diagnostics.py` | `test_vpn_metrics_requires_authentication` | Anonymous API | `/api/vpn/metrics` | GET |

---

## Categorized Summary of Tested REST API Endpoints

The E2E test suite exercises 26 distinct REST API routes across the platform, including 24 core functional endpoints and 2 automated server onboarding endpoints:

### 1. Authentication & Initial Setup (2 endpoints)
- `POST /api/auth/setup` - Initial administrator account setup (locked after initialization)
- `POST /api/auth/login` - User and administrator authentication session initialization

### 2. Server Management & Diagnostics (7 endpoints)
- `GET /api/servers` (or `/api/servers/`) - Lists registered servers and protocol statuses
- `POST /api/servers/add` - Initiates SSH handshake and captures host key fingerprint
- `POST /api/servers/confirm-fingerprint` - Confirms SSH fingerprint and persists server record
- `POST /api/servers/{server_id}/check` - Probes remote host SSH connectivity and Docker daemon status
- `POST /api/servers/{server_id}/install` - Deploys protocol container (AmneziaWG 3.1) on target server
- `POST /api/servers/{server_id}/stats` - Queries real-time host CPU and RAM telemetry
- `POST /api/servers/{server_id}/reboot` - Dispatches system reboot command to target server host

### 3. Server Connection Peer Management (3 endpoints)
- `POST /api/servers/{server_id}/connections/config` - Fetches WireGuard / AmneziaWG configuration profile and QR text
- `POST /api/servers/{server_id}/connections/toggle` - Enables or disables client peer connection state on server
- `POST /api/servers/{server_id}/connections/remove` - Disconnects client peer and deletes allocated IP routing

### 4. User Directory Management (5 endpoints)
- `GET /api/users/` (with pagination `?size=100`) - Retrieves paginated list of user accounts and roles
- `POST /api/users/add` - Creates a new user account with specified username, password, and role
- `POST /api/users/{user_id}/update` - Updates existing user account metadata and credentials
- `POST /api/users/{user_id}/toggle` - Enables or disables user account login access
- `POST /api/users/{user_id}/delete` - Permanently deletes user account and revokes active sessions

### 5. User Connection Allocation & Sharing (3 endpoints)
- `GET /api/users/{user_id}/connections` - Retrieves all VPN connection profiles allocated to a specific user
- `POST /api/users/{user_id}/connections/add` - Provisions and allocates a new protocol connection for the user
- `POST /api/users/{user_id}/share/setup` - Enables or disables web share links and configures share password protection

### 6. User Self-Service Portal (1 endpoint)
- `GET /api/connections` - Fetches authenticated user's self-service connections and quota limits

### 7. System Settings & Maintenance (3 endpoints)
- `GET /api/settings` - Retrieves global panel configuration (appearance, security, limits)
- `POST /api/settings/save` - Persists updated panel appearance, branding, and security parameters
- `GET /api/system/upstream-status` - Retrieves upstream component release status and update availability (supports `?refresh=true`)

### Additional Utility & Public Endpoints (2 endpoints)
- `GET /api/settings/backup/download` - Downloads complete JSON database backup archive
- `POST /api/share/{token}/auth` - Verifies passphrase and authenticates access to shared client configuration

---

## Data Plane Traffic Verification Suite (`test_traffic.py`)

The `test_traffic.py` suite validates the actual network data plane of the AmneziaWG VPN tunnel end-to-end:

### Purpose & Architecture
While control-plane E2E suites exercise web interfaces, REST APIs, database state, and remote SSH orchestration, `test_traffic.py` verifies that provisioned VPN tunnels successfully transmit encrypted packets across the network.

### Required Capabilities & Docker Isolation
To ensure test hermeticity without polluting host routing tables or requiring root privileges on the test runner:
- The test suite launches an ephemeral client container using the pinned multiarch image `devopsigor/amneziawg:v3.1.20261116-2` (matching `internal/manager/awg/awg.go`, with fallback to `devopsigor/amneziawg:ci-test`).
- Requires local Docker daemon access (`docker info`).
- The client container runs without `--privileged`, using minimal capabilities: `--cap-add NET_ADMIN --sysctl net.ipv4.conf.all.src_valid_mark=1 --device /dev/net/tun:/dev/net/tun` to provide a dedicated, isolated network namespace (`ip netns`).
- A dummy `/usr/local/bin/sysctl` script is installed inside the container so `awg-quick`'s check passes against the container's read-only `/proc` without requiring host privileges.
- Client configuration is written into the container with mode `600`, and `awg-quick up` brings up the `awg0` tunnel interface (with `resolvconf` handling DNS directives) purely inside the container's isolated network namespace.

### Verified Behaviors
1. **Docker & Image Pre-Flight**: Validates Docker daemon connectivity, multiarch client image presence, and host architecture binary execution (`awg --version`). Fails closed when `E2E_REQUIRE_DATAPLANE=true`.
2. **Server Discovery**: Dynamically resolves Server 1 and strictly requires live `/check` API to confirm `protocols.awg.container_running is True` (no static metadata fallback).
3. **Client Provisioning**: Creates an ephemeral user and AmneziaWG connection profile via the panel REST API.
4. **Cryptographic Handshake**: Validates completion of the obfuscated AmneziaWG handshake on both client (`latest handshake > 0`) and server (`GET /api/servers/{id}/connections/?protocol=awg` reports populated `userData.latestHandshake`).
5. **Bi-Directional ICMP Gateway Connectivity**: Verifies 0% packet loss ping to gateway `10.8.1.1` and asserts positive RX/TX byte counters.
6. **MTU-Boundary / Fragmentation Probe**: Executes near-MTU 1200-byte ICMP probe (`-s 1200`) to confirm packets pass through without fragmentation rejection.
7. **Egress NAT & Forwarding**: Verifies policy routing (`ip route get 1.1.1.1` resolving via `awg0`) and transmits external network probes (`1.1.1.1` ICMP/HTTP probe), validating positive `awg0` TX/RX counter deltas to guarantee packets traverse the VPN tunnel rather than leaking.
8. **Connection Toggle & Revocation**: Tests disabling the connection via `/api/servers/{server_id}/connections/toggle`, asserts traffic to `10.8.1.1` is immediately terminated (100% loss), verifies server handshake does not advance while disabled, and confirms traffic resumption upon re-enabling.
9. **Hardened Hermetic Teardown**: Inspects container existence with `docker container inspect` before teardown, cleanly removing client container, route rules, and test user in separate guarded blocks without masking early setup errors.

---

## Seeing What's Happening (Progress & Debugging)

### 1. Verbose output (`-v` flag)

The `-v` flag shows each test name and PASS/FAIL status in real-time:

```
tests/e2e/test_auth.py::test_login_page_loads PASSED
tests/e2e/test_auth.py::test_login_success FAILED
...
```

### 2. Extra verbose (`-vv` flag)

Shows full assertion details:

```bash
python3 -m pytest tests/e2e/test_auth.py -m e2e -vv
```

### 3. Print statements (`-s` flag)

Disables output capture so `print()` statements in tests show in real-time:

```bash
python3 -m pytest tests/e2e/test_auth.py -m e2e -v -s
```

### 4. Detailed traceback (`--tb=long`)

Shows full traceback on failures:

```bash
python3 -m pytest tests/e2e/test_auth.py -m e2e -v --tb=long
```

### 5. Short traceback (`--tb=short`)

More compact, shows just the assertion line:

```bash
python3 -m pytest tests/e2e/test_auth.py -m e2e -v --tb=short
```

### 6. Screenshots on failure

Automatically saved to `tests/e2e/screenshots/` when a test fails. This directory is gitignored: screenshots are runtime artifacts, not committed to the repo.

```bash
ls tests/e2e/screenshots/
# e.g., test_login_success[chromium].png
```

### 7. Slow motion for debugging

Add a delay between Playwright actions to watch what happens:

```python
# In your test (temporary debug):
page.wait_for_timeout(2000)  # 2 second pause
```

### 8. Run with visible browser + slow motion

Best for debugging: you can watch the browser in real time:

```bash
E2E_HEADLESS=0 python3 -m pytest tests/e2e/test_auth.py::test_login_success -m e2e -v -s
```

### 9. Playwright trace viewer

Record a trace and inspect it afterward:

```bash
E2E_BASE_URL=http://127.0.0.1:8443 \
python3 -m pytest tests/e2e/test_auth.py -m e2e --tracing on -v
# Then view:
python3 -m playwright show-trace trace.zip
```

---

## Common Issues

### "ModuleNotFoundError: No module named 'playwright'"

```bash
pip install -r tests/e2e/requirements.txt
python3 -m playwright install chromium
```

### "BrowserType.launch: Executable doesn't exist"

```bash
python3 -m playwright install chromium
```

### Tests timeout / hang

- The dev server may be slow to respond
- Increase wait timeouts in test files or conftest.py (e.g., `timeout=10000` -> `timeout=60000`)
- Or add `--timeout=120` to pytest: `python3 -m pytest tests/e2e/ -m e2e -v --timeout=120`

### Login tests fail with 400/422

- Check `E2E_ADMIN_PASS` is set correctly for the target server
- Check the server is up: `curl -sk http://127.0.0.1:8443/login`
- Check if captcha is enabled (test fixtures try to handle it but may fail)

### Fixture errors / test hangs

Tests use pytest-playwright's built-in sync fixtures. If you see hangs or async errors, make sure conftest.py does NOT define custom async `browser` or `page` fixtures (those conflict with pytest-asyncio).

---

## Quick Reference

```bash
# Full suite, dev server, verbose
E2E_BASE_URL=http://127.0.0.1:8443 E2E_ADMIN_PASS="$ADMIN_PASSWORD" python3 -m pytest tests/e2e/ -m e2e -v

# Single test, detailed output  
E2E_BASE_URL=http://127.0.0.1:8443 E2E_ADMIN_PASS="$ADMIN_PASSWORD" python3 -m pytest tests/e2e/test_auth.py::test_login_page_loads -m e2e -vv -s

# Just collect, don't run
python3 -m pytest tests/e2e/ -m e2e --collect-only -q
```