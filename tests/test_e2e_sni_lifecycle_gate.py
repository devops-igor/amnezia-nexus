"""Deterministic guards for the hosted-only SNI lifecycle opt-in (issue #1135).

A manual ``scripts/run_e2e_lifecycle.sh`` invocation must keep the original
Stage 3 selection and never require the controlled SNI fixture. Only the
hosted ``e2e-dev.yml`` workflow sets ``E2E_SNI_CONTROLLED=1``; that run first
validates the fixture and then includes the SNI suite.

The runtime cases run the real lifecycle script against stub ``pytest``,
``curl`` and ``python3`` binaries on PATH, so they exercise the shell list
selection and validation order without a host, container or network.
"""

from __future__ import annotations

import json
import os
import shlex
import stat
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Dict, List, Optional

import pytest

from tests.e2e.connections_payload import awg_clients_from_payload
from tests.e2e.status_labels import normalize_status_label
from tests.e2e_server_status_process_controls import (  # noqa: F401 — wired by this offline gate
    test_card_c_add_disposable_awg_connection_returns_peer_identity,
    test_card_c_await_toast_debounce_refuses_unusable_page_state,
    test_card_c_await_toast_debounce_waits_for_the_recorded_boundary,
    test_card_c_awg_connections_consumer_accepts_healthy_empty_and_filled,
    test_card_c_awg_connections_consumer_hides_json_exception_marker,
    test_card_c_awg_connections_consumer_rejects_http_error_without_echo,
    test_card_c_awg_connections_consumer_rejects_malformed_without_echo,
    test_card_c_check_click_path_waits_out_the_toast_debounce,
    test_card_c_confirm_disposable_user_listed_checks_owned_id,
    test_card_c_create_disposable_user_returns_server_assigned_id,
    test_card_c_delete_oracle_uses_owned_identity_without_display_name,
    test_card_c_failure_reports_keep_markers_out_of_terminal_and_junit,
    test_card_c_failure_reports_refuse_unsafe_reporting_before_fixture_reads,
    test_card_c_final_check_requires_a_measured_host,
    test_card_c_final_check_requires_owned_container_readback,
    test_card_c_final_check_rejects_unknown_and_unrestored_protocols,
    test_card_c_followup_listing_failure_keeps_cleanup_ownership,
    test_card_c_host_absence_present_and_absent_controls,
    test_card_c_host_absence_refuses_indeterminate_sudo,
    test_card_c_host_probe_requires_an_attributable_verdict,
    test_card_c_report_privacy_policy_is_wired_to_the_suite,
    test_card_c_restore_accepts_lost_acknowledgment_after_panel_start,
    test_card_c_restore_accepts_only_measured_already_running,
    test_card_c_restore_falls_back_after_panel_transport_error,
    test_card_c_restore_falls_back_and_reports_docker_start_failure,
    test_card_c_restore_rejects_missing_and_unmeasured_container,
    test_card_c_restore_reports_closed_diagnostics_after_transport_failure,
    test_card_c_restore_starts_through_the_panel_and_reads_back,
    test_card_c_suite_teardown_verifies_owned_peer_identity,
    test_card_c_suite_uses_the_shared_awg_connection_consumer,
    test_card_c_toast_debounce_remaining_matches_the_suppression_boundary,
    test_card_c_toast_debounce_window_comes_from_the_shipped_ui_asset,
)
from tests.e2e_server_status_ownership_controls import (  # noqa: F401 — Card C ownership reconciliation
    test_card_c_acknowledged_create_deletes_after_failed_followup_listing,
    test_card_c_disposable_attempt_identity_is_unique_per_attempt,
    test_card_c_unacknowledged_create_reconciles_to_one_owned_delete,
    test_card_c_uninserted_create_reports_unresolved_and_keeps_unrelated_users,
    test_card_c_unresolved_reconciliation_reports_and_destroys_nothing,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts" / "run_e2e_lifecycle.sh"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "e2e-dev.yml"
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
SNI_SUITES = [
    "tests/e2e/test_sni_country_workflow.py",
    "tests/e2e/test_sni_controlled_verification.py",
]
AWG_PEER_LIFECYCLE_SUITE = "tests/e2e/test_awg_peer_lifecycle.py"
SERVER_STATUS_PROCESS_SUITE = "tests/e2e/test_server_status_process.py"
DEFAULT_STAGE3_PREFIX = [
    "tests/e2e/test_users.py",
    "tests/e2e/test_connections.py",
    "tests/e2e/test_my_connections.py",
    "tests/e2e/test_multiprotocol_clients.py",
    "tests/e2e/test_share.py",
    "tests/e2e/test_servers.py",
    "tests/e2e/test_vpn_diagnostics.py",
    "tests/e2e/test_vpn_health_surface.py",
    "tests/e2e/test_traffic.py",
    "tests/e2e/test_multiprotocol_server.py",
]
# The AWG peer lifecycle suite and the server status process suite are
# unconditional and run after any opt-in SNI suites, in that order.
DEFAULT_STAGE3 = DEFAULT_STAGE3_PREFIX + [
    AWG_PEER_LIFECYCLE_SUITE,
    SERVER_STATUS_PROCESS_SUITE,
]
_F04_HELPER = textwrap.dedent("""\
    import sys

    sys.path.insert(0, __REPO_ROOT__)
    from pathlib import Path

    from tests.e2e import sni_fixture as fixture
    from tests.test_e2e_sni_fixture_validation import (
        REAL_VERIFIED_RESPONDER_PID,
        ValidateHost,
    )


    class _Patcher:
        def setattr(self, obj, name, value):
            setattr(obj, name, value)


    args = sys.argv[1:]
    if args != ["-m", "tests.e2e.sni_fixture", "validate", "--require-ready"]:
        raise SystemExit(2)
    host = ValidateHost(Path(__CASE_DIR__)).apply(_Patcher())
    host.write_ownership()
    host.interface = True
    host.address_lines = [
        f"9: {fixture.INTERFACE}    inet {address}/32 scope global {fixture.INTERFACE}\\n"
        for address in fixture.LOCAL_ADDRESSES
    ]
    host.host_ca.write_text("fixture-ca\\n", encoding="utf-8")
    fixture.PID_PATH.write_text("4321\\n", encoding="utf-8")
    fixture._verified_responder_pid = REAL_VERIFIED_RESPONDER_PID
    fixture._pid_cmdline = lambda _pid: None
    raise SystemExit(fixture.main(["sni_fixture", *args[2:]]))
    """)


def _write_stub(path: Path, body: str) -> None:
    path.write_text(textwrap.dedent(body), encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def _run_lifecycle(
    tmp_path: Path, *, sni_opt_in: Optional[str] = None, validate_rc: int = 0
) -> tuple[subprocess.CompletedProcess, List[str], List[str]]:
    bindir = tmp_path / "bin"
    bindir.mkdir()
    pytest_log = tmp_path / "pytest.log"
    python_log = tmp_path / "python.log"
    order_log = tmp_path / "order.log"
    _write_stub(
        bindir / "pytest",
        f"""\
        #!/bin/sh
        printf '%s\\n' "$*" >> "{pytest_log}"
        printf 'pytest %s\\n' "$*" >> "{order_log}"
        exit 0
        """,
    )
    _write_stub(
        bindir / "curl",
        f"""\
        #!/bin/sh
        printf 'curl %s\\n' "$*" >> "{order_log}"
        exit 0
        """,
    )
    _write_stub(
        bindir / "python3",
        f"""\
        #!/bin/sh
        printf '%s\\n' "$*" >> "{python_log}"
        printf 'python %s\\n' "$*" >> "{order_log}"
        if [ "$1" = "-m" ] && [ "$2" = "tests.e2e.sni_fixture" ] && [ "$3" = "validate" ]; then
          if [ "$4" != "--require-ready" ]; then
            exit 2
          fi
          exit {validate_rc}
        fi
        exit 0
        """,
    )
    env: Dict[str, str] = {
        **os.environ,
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
        "E2E_DIAGNOSTICS_DIR": str(tmp_path / "diagnostics"),
        "TMPDIR": str(tmp_path),
    }
    for key in ("E2E_SNI_CONTROLLED", "E2E_PANEL_LOG_PATH", "E2E_PANEL_LOG_CONTAINER"):
        env.pop(key, None)
    if sni_opt_in is not None:
        env["E2E_SNI_CONTROLLED"] = sni_opt_in
    result = subprocess.run(
        [str(SCRIPT)],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        env=env,
        timeout=120,
        check=False,
    )
    calls = pytest_log.read_text(encoding="utf-8").splitlines() if pytest_log.exists() else []
    python_calls = (
        python_log.read_text(encoding="utf-8").splitlines() if python_log.exists() else []
    )
    return result, calls, python_calls


def _stage3_args(calls: List[str]) -> List[str]:
    assert len(calls) == 3, f"expected three stage invocations, got {calls}"
    return calls[2].split()


@pytest.mark.parametrize("sni_value", [None, "0", ""])
def test_manual_lifecycle_keeps_the_original_stage3_list_and_skips_the_fixture(
    tmp_path: Path, sni_value: Optional[str]
) -> None:
    result, calls, python_calls = _run_lifecycle(tmp_path, sni_opt_in=sni_value)
    assert result.returncode == 0, result.stderr
    stage3 = _stage3_args(calls)
    assert stage3 == [f"{REPO_ROOT}/{path}" for path in DEFAULT_STAGE3] + [
        "-v",
        "-m",
        "e2e",
    ]
    assert not any(SNI_SUITE in call for SNI_SUITE in SNI_SUITES for call in calls)
    assert not any("sni_fixture" in call for call in python_calls)


def test_opted_in_lifecycle_validates_first_then_includes_the_sni_suite(
    tmp_path: Path,
) -> None:
    result, calls, python_calls = _run_lifecycle(tmp_path, sni_opt_in="1")
    assert result.returncode == 0, result.stderr
    assert python_calls[0] == "-m tests.e2e.sni_fixture validate --require-ready"
    order = (tmp_path / "order.log").read_text(encoding="utf-8").splitlines()
    assert order[0] == "python -m tests.e2e.sni_fixture validate --require-ready"
    assert order[1].startswith("curl "), "fixture validation must precede the readiness probe"
    assert "test_setup.py" in order[2] and order[2].startswith("pytest ")
    stage3 = _stage3_args(calls)
    assert stage3 == (
        [f"{REPO_ROOT}/{path}" for path in DEFAULT_STAGE3_PREFIX]
        + [f"{REPO_ROOT}/{SNI_SUITE}" for SNI_SUITE in SNI_SUITES]
        + [f"{REPO_ROOT}/{AWG_PEER_LIFECYCLE_SUITE}"]
        + [f"{REPO_ROOT}/{SERVER_STATUS_PROCESS_SUITE}"]
        + ["-v", "-m", "e2e"]
    )


def test_opted_in_lifecycle_fails_closed_before_any_stage_on_validation_error(
    tmp_path: Path,
) -> None:
    result, calls, python_calls = _run_lifecycle(tmp_path, sni_opt_in="1", validate_rc=1)
    assert result.returncode == 1
    assert "controlled SNI fixture prerequisite validation failed" in result.stderr
    assert "refusing to run" in result.stderr
    assert calls == [], "no stage may run when fixture validation fails"
    assert python_calls == ["-m tests.e2e.sni_fixture validate --require-ready"]


def _run_lifecycle_with_unverifiable_responder(
    tmp_path: Path,
) -> tuple[subprocess.CompletedProcess, List[str], List[str], List[str]]:
    """Run the real launcher with strict validation over a prepared F04 fixture.

    ``python3`` on PATH executes a helper that drives the real fixture module
    against a temporary prepared state: owned metadata, retained PID whose
    process is unverifiable, and empty kernel listener tables.
    """
    bindir = tmp_path / "bin"
    bindir.mkdir()
    pytest_log = tmp_path / "pytest.log"
    curl_log = tmp_path / "curl.log"
    python_log = tmp_path / "python.log"
    case_dir = tmp_path / "fixture-state"
    case_dir.mkdir()
    helper = tmp_path / "f04_helper.py"
    helper.write_text(
        _F04_HELPER.replace("__REPO_ROOT__", repr(str(REPO_ROOT))).replace(
            "__CASE_DIR__", repr(str(case_dir))
        ),
        encoding="utf-8",
    )
    _write_stub(
        bindir / "pytest",
        f"""\
        #!/bin/sh
        printf '%s\\n' "$*" >> "{pytest_log}"
        exit 0
        """,
    )
    _write_stub(
        bindir / "curl",
        f"""\
        #!/bin/sh
        printf '%s\\n' "$*" >> "{curl_log}"
        exit 0
        """,
    )
    _write_stub(
        bindir / "python3",
        f"""\
        #!/bin/sh
        printf '%s\\n' "$*" >> "{python_log}"
        exec {shlex.quote(sys.executable)} {shlex.quote(str(helper))} "$@"
        """,
    )
    env: Dict[str, str] = {
        **os.environ,
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
        "E2E_DIAGNOSTICS_DIR": str(tmp_path / "diagnostics"),
        "TMPDIR": str(tmp_path),
        "E2E_SNI_CONTROLLED": "1",
    }
    for key in ("E2E_PANEL_LOG_PATH", "E2E_PANEL_LOG_CONTAINER"):
        env.pop(key, None)
    result = subprocess.run(
        [str(SCRIPT)],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        env=env,
        timeout=120,
        check=False,
    )

    def read_log(path: Path) -> List[str]:
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    return result, read_log(pytest_log), read_log(curl_log), read_log(python_log)


def test_opted_in_lifecycle_refuses_unverifiable_responder_before_readiness_or_stage(
    tmp_path: Path,
) -> None:
    """F04: prepared ownership and a retained PID never satisfy strict admission."""
    result, pytest_calls, curl_calls, python_calls = _run_lifecycle_with_unverifiable_responder(
        tmp_path
    )
    assert result.returncode == 1, result.stderr
    assert "controlled SNI fixture prerequisite validation failed" in result.stderr
    assert "controlled SNI fixture requires a verified owned responder" in result.stderr
    assert pytest_calls == [], "no stage may run when strict fixture admission fails"
    assert curl_calls == [], "panel readiness must not be probed before strict admission"
    assert python_calls == ["-m tests.e2e.sni_fixture validate --require-ready"]


def test_workflow_validates_before_prepare_and_clean_slate_deployment() -> None:
    text = WORKFLOW.read_text(encoding="utf-8")
    validate_step = text.index("name: Validate Controlled SNI Fixture Prerequisites")
    validate_command = text.index("python3 -m tests.e2e.sni_fixture validate")
    prepare_step = text.index("name: Prepare Controlled SNI Fixture")
    clean_slate = text.index("name: Clean-Slate Deployment")
    assert validate_step < validate_command < prepare_step < clean_slate


def test_only_the_hosted_workflow_sets_the_sni_opt_in() -> None:
    workflow = WORKFLOW.read_text(encoding="utf-8")
    assert workflow.count("E2E_SNI_CONTROLLED") == 1
    assert 'E2E_SNI_CONTROLLED="1"' in workflow
    for path in sorted(WORKFLOWS.glob("*.yml")):
        if path == WORKFLOW:
            continue
        text = path.read_text(encoding="utf-8")
        assert (
            "E2E_SNI_CONTROLLED" not in text
        ), f"{path.name} must not opt the manual lifecycle into the hosted-only SNI fixture"


def test_script_documents_the_opt_in_and_help_lists_it() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert "E2E_SNI_CONTROLLED" in text
    assert "Set to 1 only by the hosted lifecycle workflow" in text
    result = subprocess.run(
        [str(SCRIPT), "--help"],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "E2E_SNI_CONTROLLED" in result.stdout


# ── AWG peer lifecycle badge label contract (#1072) ──────────────────


def test_status_label_normalization_ignores_css_uppercase_and_whitespace() -> None:
    assert normalize_status_label("ACTIVE") == normalize_status_label("Active")
    assert normalize_status_label("  Active\n") == normalize_status_label("Active")
    assert normalize_status_label("ACTIVE") != normalize_status_label("Stopped")


def test_status_label_normalization_matches_every_shipped_locale_label() -> None:
    translations = REPO_ROOT / "web" / "translations"
    for locale in ("en", "ru", "fr", "zh", "fa"):
        labels = json.loads((translations / f"{locale}.json").read_text(encoding="utf-8"))
        for key in ("active", "stop"):
            authored = labels[key]
            assert normalize_status_label(authored) == normalize_status_label(
                authored.upper()
            ), f"{locale}/{key}: CSS uppercase changed the label comparison"


def test_awg_lifecycle_badge_assertions_use_the_normalized_helper() -> None:
    source = (REPO_ROOT / AWG_PEER_LIFECYCLE_SUITE).read_text(encoding="utf-8")
    assert "normalize_status_label" in source
    assert "_assert_badge_label(" in source
    for line in source.splitlines():
        if "_badge_text(row) ==" in line:
            raise AssertionError(f"raw CSS-cased badge comparison remains: {line!r}")


# ── AWG connections payload oracle (#1072) ───────────────────────────


def test_awg_connections_payload_accepts_null_clients_as_empty() -> None:
    assert awg_clients_from_payload({"status": "ok", "clients": None}) == []
    assert awg_clients_from_payload({"status": "ok", "clients": None, "connections": None}) == []
    assert awg_clients_from_payload({"status": "ok", "clients": None, "connections": []}) == []
    clients = [{"clientId": "peer-key", "enabled": True}]
    assert awg_clients_from_payload({"status": "ok", "clients": clients}) == clients
    assert (
        awg_clients_from_payload({"status": "ok", "clients": clients, "connections": clients})
        == clients
    )


@pytest.mark.parametrize(
    "body",
    [
        None,
        ["not", "an", "object"],
        {},
        {"status": "ok"},
        {"clients": []},
        {"status": "error", "clients": []},
        {"status": "ok", "clients": "not-a-list"},
        {"status": "ok", "clients": {"clientId": "x"}},
        {"status": "ok", "clients": [1]},
        {"status": "ok", "clients": None, "connections": [{"clientId": "x"}]},
        {"status": "ok", "clients": None, "connections": "not-a-list"},
        {"status": "ok", "clients": [], "connections": "not-a-list"},
        {"status": "ok", "clients": [], "connections": [1]},
    ],
)
def test_awg_connections_payload_rejects_malformed_payloads(body: object) -> None:
    with pytest.raises(ValueError):
        awg_clients_from_payload(body)


def test_awg_lifecycle_clients_oracle_uses_the_payload_parser() -> None:
    source = (REPO_ROOT / AWG_PEER_LIFECYCLE_SUITE).read_text(encoding="utf-8")
    assert "awg_clients_from_payload" in source
    assert 'isinstance(body.get("clients"), list)' not in source


def test_awg_connections_payload_rejections_echo_no_key_material() -> None:
    secret_key = "SYNTH_PUBLIC_KEY_MARKER_4C1D9E7A_00000000000000="
    secret_psk = "SYNTH_PRESHARED_KEY_MARKER_8B2F1C3D_0000000000="
    bad_payload = {
        "status": "ok",
        "clients": [{"clientId": secret_key, "userData": {"psk": secret_psk}}],
        "connections": "not-a-list",
    }
    with pytest.raises(ValueError) as excinfo:
        awg_clients_from_payload(bad_payload)
    message = str(excinfo.value)
    assert secret_key not in message
    assert secret_psk not in message


# ── AWG live peer comparison oracle (#1072) ──────────────────────────


def test_awg_lifecycle_live_comparisons_use_the_canonical_oracle() -> None:
    source = (REPO_ROOT / AWG_PEER_LIFECYCLE_SUITE).read_text(encoding="utf-8")
    assert "canonical_live_config" in source
    for line in source.splitlines():
        stripped = line.strip()
        if stripped.startswith("assert ") and '["live"]' in stripped:
            raise AssertionError(f"raw live byte comparison remains: {line!r}")
