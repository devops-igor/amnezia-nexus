#!/usr/bin/env bash
# ==============================================================================
# run_e2e_lifecycle.sh — Deterministic Clean-Slate E2E Lifecycle Verification
#
# Executes a 3-stage lifecycle verification suite against an uninitialized
# Amnezia Nexus panel instance:
#   Stage 1: Initial Setup Wizard (test_setup.py)
#   Stage 2: Server 1 Onboarding & AWG 3.1 Deployment (test_onboard.py)
#   Stage 3: Full Functional E2E Suite (auth, settings, users, connections,
#            my_connections, share, servers, traffic)
#
# Configurable via environment variables:
#   E2E_BASE_URL        Panel URL (default: http://127.0.0.1:8000)
#   E2E_ADMIN_USER      Admin username (default: admin)
#   E2E_ADMIN_PASS      Admin password (default: AdminPass123!)
#   E2E_SERVER_HOST     Target server host (default: 172.17.0.1)
#   E2E_SERVER_SSH_KEY  Path to SSH private key (optional)
#   E2E_SERVER_SSH_PORT SSH port (default: 22)
#   E2E_SERVER_SSH_USER SSH username (default: ubuntu)
#   E2E_SERVER_SSH_PASS SSH password (optional fallback)
#   E2E_SNI_CONTROLLED  Set to 1 only by the hosted lifecycle workflow to validate
#                       the SNI fixture and include the country and component SNI
#                       suites in Stage 3. Manual runs leave it unset and keep the original list.
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# Configuration defaults
export E2E_BASE_URL="${E2E_BASE_URL:-http://127.0.0.1:8000}"
export E2E_ADMIN_USER="${E2E_ADMIN_USER:-admin}"
export E2E_ADMIN_PASS="${E2E_ADMIN_PASS:-AdminPass123!}"
export E2E_SERVER_HOST="${E2E_SERVER_HOST:-172.17.0.1}"
export E2E_SERVER_SSH_KEY="${E2E_SERVER_SSH_KEY:-}"
export E2E_SERVER_SSH_PORT="${E2E_SERVER_SSH_PORT:-22}"
export E2E_SERVER_SSH_USER="${E2E_SERVER_SSH_USER:-ubuntu}"
export E2E_SERVER_SSH_PASS="${E2E_SERVER_SSH_PASS:-}"
export E2E_TESTING="${E2E_TESTING:-true}"
export E2E_REQUIRE_DATAPLANE="${E2E_REQUIRE_DATAPLANE:-false}"
# Privacy-first diagnostics: allowlisted request/navigation events only.
export E2E_DIAGNOSTICS_DIR="${E2E_DIAGNOSTICS_DIR:-$REPO_ROOT/test-artifacts/e2e-diagnostics}"

# Operator log source for failed-probe facts. Exactly one of these is normally
# set; both are optional and unset means no probe evidence is collected.
#   E2E_PANEL_LOG_PATH       read an already-captured log file
#   E2E_PANEL_LOG_CONTAINER  run `docker logs <container>` at collection time
# The container form is the default CI wiring because the probe failure happens
# *during* the run: a log captured before it would miss the evidence, and the
# post-test teardown removes the container.
export E2E_PANEL_LOG_PATH="${E2E_PANEL_LOG_PATH:-}"
export E2E_PANEL_LOG_CONTAINER="${E2E_PANEL_LOG_CONTAINER:-}"

# Stage status trackers
STAGE1_STATUS="SKIPPED"
STAGE2_STATUS="SKIPPED"
STAGE3_STATUS="SKIPPED"
OVERALL_STATUS=0

print_banner() {
    echo "=================================================================="
    echo "  Amnezia Nexus — Deterministic E2E Lifecycle Verification"
    echo "=================================================================="
    echo "Target Panel      : Panel fixture"
    echo "Admin User        : Admin fixture"
    echo "Server Host       : Server 1"
    echo "Server SSH Port   : ${E2E_SERVER_SSH_PORT}"
    echo "Server SSH User   : SSH fixture"
    echo "E2E Testing       : ${E2E_TESTING}"
    echo "Require Dataplane : ${E2E_REQUIRE_DATAPLANE}"
    if [ -n "${E2E_SERVER_SSH_KEY}" ]; then
        echo "Server SSH Key    : (configured)"
    else
        echo "Server SSH Key    : (default / ssh-agent)"
    fi
    echo "=================================================================="
}

print_summary() {
    echo ""
    echo "=================================================================="
    echo "  E2E Lifecycle Verification Summary Report"
    echo "=================================================================="
    echo "  Stage 1: Initial Setup Wizard       : ${STAGE1_STATUS}"
    echo "  Stage 2: Server Onboard & AWG 3.1   : ${STAGE2_STATUS}"
    echo "  Stage 3: Full Functional E2E Suite  : ${STAGE3_STATUS}"
    echo "------------------------------------------------------------------"
    if [ "$OVERALL_STATUS" -eq 0 ]; then
        echo "  OVERALL VERDICT: ALL STAGES PASSED [SUCCESS]"
    else
        echo "  OVERALL VERDICT: LIFECYCLE VERIFICATION FAILED [EXIT ${OVERALL_STATUS}]"
    fi
    echo "=================================================================="
}

# Privacy-first evidence gate. Runs in this lifecycle job (never a separate
# qualification job). Withholding is all-or-nothing inside the module: on any
# rejection the whole diagnostics directory is removed, so the upload step
# publishes nothing.
finalize() {
    local validate_status=0
    # Resolve the operator-log source at collection time, then reduce it to
    # closed-schema failed-probe facts before the gate runs, so the gate
    # validates the artifact this produces. Collection happens here — before the
    # caller's teardown removes the container — because the probe fails *during*
    # the run. Every failure mode (no source, missing container, docker absent,
    # unreadable file) collects nothing and never changes the verdict.
    local probe_args=()
    local probe_tmp=""
    if [ -n "${E2E_PANEL_LOG_CONTAINER:-}" ]; then
        probe_tmp="$(mktemp -t panel-operator-XXXXXX.log)"
        if ! docker logs "$E2E_PANEL_LOG_CONTAINER" > "$probe_tmp" 2>&1; then
            echo "==> Operator log from container '${E2E_PANEL_LOG_CONTAINER}' unavailable; no diagnostics collected."
        fi
        probe_args=(
            --probe-log "$probe_tmp"
            --call-timing-log "$probe_tmp"
            --install-failure-log "$probe_tmp"
            --add-client-failure-log "$probe_tmp"
        )
    elif [ -n "${E2E_PANEL_LOG_PATH:-}" ]; then
        probe_args=(
            --probe-log "$E2E_PANEL_LOG_PATH"
            --call-timing-log "$E2E_PANEL_LOG_PATH"
            --install-failure-log "$E2E_PANEL_LOG_PATH"
            --add-client-failure-log "$E2E_PANEL_LOG_PATH"
        )
    fi
    if ! (cd "$REPO_ROOT" && python3 -m tests.e2e.diagnostics \
            --validate-dir "$E2E_DIAGNOSTICS_DIR" "${probe_args[@]}"); then
        echo "ERROR: E2E diagnostics failed validation; evidence withheld." >&2
        validate_status=1
        OVERALL_STATUS=1
        # The validator withholds on rejection and on an exception inside a
        # validator. If it could not run at all (import error, crash before the
        # gate), it never got to withhold, and the workflow's `if: always()`
        # upload would still publish the directory. Withholding is the caller's
        # contract too, so enforce it here as well.
        rm -rf "$E2E_DIAGNOSTICS_DIR"
    fi
    # The raw log never leaves the host: it is deleted as soon as the bounded
    # facts are extracted, so no full operator log can be uploaded by accident.
    if [ -n "$probe_tmp" ]; then
        rm -f "$probe_tmp"
    fi
    echo "==> Diagnostics directory: ${E2E_DIAGNOSTICS_DIR} (validation exit ${validate_status})"
    print_summary
    exit "$OVERALL_STATUS"
}

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then
    print_banner
    echo "Usage: $0 [PYTEST_ARGS...]"
    echo ""
    echo "Runs the 3-stage clean-slate verification against E2E_BASE_URL."
    echo "Stages:"
    echo "  1. Initial Setup Wizard (test_setup.py)"
    echo "  2. Server 1 Onboard & AWG 3.1 Deploy (test_onboard.py)"
    echo "  3. Full Functional E2E Suite"
    echo ""
    echo "Environment Variables:"
    echo "  E2E_BASE_URL        Target panel URL (default: http://127.0.0.1:8000)"
    echo "  E2E_ADMIN_USER      Admin username (default: admin)"
    echo "  E2E_ADMIN_PASS      Admin password (default: AdminPass123!)"
    echo "  E2E_SERVER_HOST     Server host for onboarding (default: 172.17.0.1)"
    echo "  E2E_SERVER_SSH_PORT Server SSH port (default: 22)"
    echo "  E2E_SERVER_SSH_USER Server SSH user (default: ubuntu)"
    echo "  E2E_SERVER_SSH_KEY  Path to SSH private key"
    echo "  E2E_SERVER_SSH_PASS SSH password (optional fallback)"
    echo "  E2E_REQUIRE_DATAPLANE Fail closed on data plane test requirements (default: false)"
    echo "  E2E_SNI_CONTROLLED  Set to 1 on the hosted lifecycle run only to validate the controlled SNI fixture and include its suites"
    exit 0
fi

# The controlled SNI suite needs the hosted fixture that e2e-dev.yml prepares
# and serves. Only the hosted workflow sets E2E_SNI_CONTROLLED=1; a manual
# invocation keeps the original Stage 3 list and never invokes the fixture.
SNI_OPT_IN=""
if [ "${E2E_SNI_CONTROLLED:-}" = "1" ]; then
    echo "==> Validating controlled SNI fixture prerequisites..."
    if ! (cd "$REPO_ROOT" && python3 -m tests.e2e.sni_fixture validate --require-ready); then
        echo "ERROR: controlled SNI fixture prerequisite validation failed; refusing to run." >&2
        exit 1
    fi
    SNI_OPT_IN=1
fi

# ------------------------------------------------------------------------------
# Readiness Probe
# ------------------------------------------------------------------------------
print_banner
echo ""
echo "==> Probing panel readiness..."
READY=0
for i in $(seq 1 30); do
    if curl -s -f "${E2E_BASE_URL}/api/health" >/dev/null 2>&1; then
        READY=1
        break
    fi
    sleep 1
done

if [ "$READY" -ne 1 ]; then
    echo "ERROR: Panel fixture failed readiness probe within 30s." >&2
    echo "Please ensure the panel is running on a clean-slate database before running this script." >&2
    OVERALL_STATUS=1
    finalize
fi
echo "==> Panel fixture is healthy."

# ------------------------------------------------------------------------------
# Stage 1: Initial Setup Wizard
# ------------------------------------------------------------------------------
echo ""
echo "=================================================================="
echo "  Stage 1: Initial Setup Wizard (Clean-Slate Provisioning)"
echo "=================================================================="
if pytest "$REPO_ROOT/tests/e2e/test_setup.py" -v -m e2e "$@"; then
    STAGE1_STATUS="PASSED"
    echo "==> Stage 1 PASSED: Initial admin setup provisioned and locked."
else
    STAGE1_STATUS="FAILED"
    OVERALL_STATUS=1
    echo "ERROR: Stage 1 FAILED. Aborting subsequent stages." >&2
    finalize
fi

# ------------------------------------------------------------------------------
# Stage 2: Server Onboarding & AWG 3.1 Deployment
# ------------------------------------------------------------------------------
echo ""
echo "=================================================================="
echo "  Stage 2: Server Onboarding & AWG 3.1 Protocol Deployment"
echo "=================================================================="
if pytest "$REPO_ROOT/tests/e2e/test_onboard.py" -v -m e2e "$@"; then
    STAGE2_STATUS="PASSED"
    echo "==> Stage 2 PASSED: Server 1 onboarded and AWG 3.1 verified healthy."
else
    STAGE2_STATUS="FAILED"
    OVERALL_STATUS=1
    echo "ERROR: Stage 2 FAILED. Aborting subsequent stages." >&2
    finalize
fi

# ------------------------------------------------------------------------------
# Stage 3: Full Functional E2E Suite
# ------------------------------------------------------------------------------
echo ""
echo "=================================================================="
echo "  Stage 3: Full Functional E2E Test Suite"
echo "=================================================================="
# test_auth.py and test_settings.py are deliberately absent: they need only the
# panel binary and a browser, so they run on a GitHub-hosted runner on every PR
# (.github/workflows/ci.yml, job e2e-hosted) instead of consuming this single
# self-hosted DEV runner. tests/e2e/runner_map.toml records the split and
# tests/test_e2e_runner_map.py fails if the two disagree.
# The Stage 3 list is the original manual lifecycle selection. The hosted-only
# SNI suites join it only when E2E_SNI_CONTROLLED=1 validated and prepared its
# fixture, so a manual invocation never requires the fixture. The integrated
# country workflow suite runs first: its teardown restores only what it added so
# the shared fixture remains prepared and served for the component suite.
# The AWG peer lifecycle suite runs after the SNI suites: it hides AWG binaries
# inside the disposable container to plant apply/observation faults and restores
# them, plus the test peer, in teardown. The server status process suite follows
# it: it stops and starts a real protocol container and disables the MTProxyL CLI
# to plant an unanswerable probe, restoring both in teardown.
if pytest "$REPO_ROOT/tests/e2e/test_users.py" \
          "$REPO_ROOT/tests/e2e/test_connections.py" \
          "$REPO_ROOT/tests/e2e/test_my_connections.py" \
          "$REPO_ROOT/tests/e2e/test_multiprotocol_clients.py" \
          "$REPO_ROOT/tests/e2e/test_share.py" \
          "$REPO_ROOT/tests/e2e/test_servers.py" \
          "$REPO_ROOT/tests/e2e/test_vpn_diagnostics.py" \
          "$REPO_ROOT/tests/e2e/test_vpn_health_surface.py" \
          "$REPO_ROOT/tests/e2e/test_traffic.py" \
          "$REPO_ROOT/tests/e2e/test_multiprotocol_server.py" \
          ${SNI_OPT_IN:+"$REPO_ROOT/tests/e2e/test_sni_country_workflow.py" "$REPO_ROOT/tests/e2e/test_sni_controlled_verification.py"} \
          "$REPO_ROOT/tests/e2e/test_awg_peer_lifecycle.py" \
          "$REPO_ROOT/tests/e2e/test_server_status_process.py" \
          -v -m e2e "$@"; then
    STAGE3_STATUS="PASSED"
    echo "==> Stage 3 PASSED: All functional E2E tests succeeded."
else
    STAGE3_STATUS="FAILED"
    OVERALL_STATUS=1
    echo "ERROR: Stage 3 FAILED." >&2
fi

finalize

