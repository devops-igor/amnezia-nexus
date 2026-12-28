"""Offline tests for the AWG install-failure collector.

Every fixture is synthetic. The suite drives the real artifact seam used by the
lifecycle script (``main --validate-dir ... --install-failure-log ...``) rather
than a private helper, so a regression in flag wiring, gate routing or artifact
naming fails here.

Two properties are load-bearing and asserted throughout:

* **Causality is never guessed.** Only a prefix the producer actually emits maps
  to a named step; anything else is ``other``.
* **Nothing but the closed schema leaves.** A hostile log line — credentials,
  host names, paths, ids, stderr — can only produce an allowlisted record or
  nothing at all.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from tests.e2e import diagnostics, install_failure

# Synthetic markers that must never reach a console sink or an artifact.
SECRET_TOKEN = "ghp_" + "synthetic" * 4
PRIVATE_HOST = "panel.internal.example.invalid"
PRIVATE_KEY_PATH = "/etc/amnezia/private/client.key"
REMOTE_STDERR = "fatal: could not read from remote repository"


def failure_line(
    err: str = "failed to acquire remote server lock on resource iface_51820 (exit code 1): busy",
    *,
    server_id: str = "1",
    protocol: str = "awg",
    port: str | None = "51820",
    fields: str = "",
) -> str:
    """Build one logfmt line as the panel's text handler emits it."""
    port_field = "" if port is None else f" port={port}"
    return (
        "time=2026-11-10T04:05:55.000+00:00 level=ERROR "
        f'msg="protocol install failed" server_id={server_id} protocol={protocol}'
        f"{port_field} err={json.dumps(err)}{fields}"
    )


def operator_log(*lines: str) -> str:
    """Return a synthetic operator log with unrelated noise around the marker."""
    return "\n".join(
        [
            'time=2026-11-10T04:05:50.000+00:00 level=INFO msg="Starting Amnezia Web Panel" port=8000',
            'time=2026-11-10T04:05:54.000+00:00 level=INFO msg="ServerCheckHandler: ok" server_id=1',
            *lines,
            'time=2026-11-10T04:05:56.000+00:00 level=INFO msg="shutting down"',
            "",
        ]
    )


def run_collector(tmp_path: Path, log_text: str | None, capsys) -> tuple[int, Path]:
    """Invoke the real CLI seam; return (exit code, artifact directory)."""
    directory = tmp_path / "e2e-diagnostics"
    argv = ["--validate-dir", str(directory)]
    if log_text is not None:
        log_path = tmp_path / "panel-operator.log"
        log_path.write_text(log_text, encoding="utf-8")
        argv += ["--install-failure-log", str(log_path)]
    code = diagnostics.main(argv)
    capsys.readouterr()
    return code, directory


# ── Positive evidence: the failing lifecycle path ────────────────────


def test_install_failure_emits_bounded_artifact(tmp_path: Path, capsys) -> None:
    """A real install-failure line becomes one allowlisted record."""
    code, directory = run_collector(tmp_path, operator_log(failure_line()), capsys)
    assert code == 0

    artifact = directory / "install-failure.json"
    assert artifact.is_file(), "install-failure evidence must be published"

    payload = json.loads(artifact.read_text(encoding="utf-8"))
    assert set(payload) == {"schema_version", "source", "occurrences", "failures"}
    assert payload["schema_version"] == diagnostics.SCHEMA_VERSION
    assert payload["source"] == "protocol-install-failure-log"
    assert payload["occurrences"] == 1
    assert payload["failures"] == [
        {
            "server_id": 1,
            "protocol": "awg",
            "port": 51820,
            "step": "lock_acquire",
            "reason": "other",
            "exit_code": 1,
            "duration_ms": -1,
        }
    ]


@pytest.mark.parametrize(
    ("err", "step"),
    [
        ("failed to acquire remote server lock on resource x (exit code 1): busy", "lock_acquire"),
        ("failed to generate AWG params: bad profile", "awg_params"),
        ("failed to prepare host: dial tcp: timeout", "prepare_host"),
        (
            "UDP port 51820 is already in use on the server — choose a different port "
            "for the AWG backend",
            "udp_port_in_use",
        ),
        ("failed to upload Dockerfile: sftp: permission denied", "dockerfile_upload"),
        ("failed to pull AWG base image img:v1 (code 1): denied, exit status 1", "image_pull"),
        (
            "failed to pull caddy image 'ghcr.io/x/naive-caddy@sha256:abc' (code 1): "
            "manifest unknown",
            "image_pull",
        ),
        ("failed to build amnezia-awg2 image (code 1): apk failed, exit status 1", "image_build"),
        ("failed to run container (code 125): port is already allocated", "container_run"),
        # Xray/VLESS install path: without these the collector can only say
        # step=other, which is what made the REALITY-probe failure take a manual
        # reproduction to identify.
        ("failed to pull xray image img@sha256:x (code 1): denied", "image_pull"),
        ("failed to run xray container (code 125): port is already allocated", "container_run"),
        (
            "xray container failed REALITY handshake readiness probe: dial tcp: i/o timeout",
            "readiness_probe",
        ),
        (
            "xray container failed VLESS traffic readiness probe: EOF",
            "readiness_probe",
        ),
        (
            "xray container readiness check failed (attempt 1, state: false true, logs: )",
            "container_not_running",
        ),
        ("failed to derive public key from existing reality private key: bad key", "reality_key"),
        ("failed to parse existing xray config /opt/amnezia/xray/config.json: EOF", "config_parse"),
        (
            "failed to read existing xray config /opt/amnezia/xray/config.json (cat code 1",
            "config_read",
        ),
        ("pool failed to dial server:1:host:22:ubuntu: ssh: handshake failed", "ssh_client"),
        ("ssh pool is not configured", "ssh_client"),
        ("something else entirely", "other"),
        ("", "other"),
    ],
)
def test_step_classification_is_closed(err: str, step: str) -> None:
    """Only producer prefixes name a step; everything else is "other"."""
    assert install_failure.classify_step(err) == step
    assert step in install_failure.STEPS


@pytest.mark.parametrize(
    ("err", "exit_code"),
    [
        ("failed to run container (code 125): denied", 125),
        ("failed to build x image (exit code 2): apk failed", 2),
        ("failed to acquire remote server lock on resource x (exit code 1): busy", 1),
        ("failed to generate AWG params: bad profile", -1),
        ("failed to prepare host: (code notanumber)", -1),
    ],
)
def test_exit_code_is_bounded_and_optional(err: str, exit_code: int) -> None:
    """The stated exit status is recorded as a bounded integer, else -1."""
    payload = install_failure.parse_install_failure_log(operator_log(failure_line(err)))
    assert payload is not None
    assert payload["failures"][0]["exit_code"] == exit_code


def test_repeated_identical_failures_are_counted_not_duplicated(tmp_path: Path, capsys) -> None:
    """Identical failures collapse to one record with a distinct count."""
    log = operator_log(failure_line(), failure_line(), failure_line("failed to build x image"))
    code, directory = run_collector(tmp_path, log, capsys)
    assert code == 0

    payload = json.loads((directory / "install-failure.json").read_text(encoding="utf-8"))
    assert payload["occurrences"] == 3
    assert len(payload["failures"]) == 2
    counts = sorted(f["step"] for f in payload["failures"])
    assert counts == ["image_build", "lock_acquire"]


def test_protocol_aliases_normalise_to_the_canonical_name() -> None:
    """Legacy protocol spellings recorded in the log are reduced to one name."""
    for alias in ("awg2", "awg_legacy"):
        payload = install_failure.parse_install_failure_log(
            operator_log(failure_line(protocol=alias))
        )
        assert payload is not None
        assert payload["failures"][0]["protocol"] == "awg"


# ── Reason: the cause inside the phase, still closed ────────────────


@pytest.mark.parametrize(
    ("err", "reason"),
    [
        (
            "failed to build caddy image (code 1): Get "
            '"https://proxy.golang.org/github.com/caddyserver/forwardproxy/@v/caddy2.info": '
            "dial tcp 10.0.0.1:443: i/o timeout: exit status 1",
            "network_timeout",
        ),
        (
            "failed to build caddy image (code 1): go.mod:5: replace "
            'github.com/caddyserver/forwardproxy: version "caddy2" invalid: unknown revision '
            "caddy2: exit status 1",
            "module_resolution",
        ),
        (
            "failed to pull AWG base image amneziawg:local (code 1): toomanyrequests: "
            "You have reached your pull rate limit",
            "registry_rate_limit",
        ),
        (
            "failed to pull AWG base image img:v1 (code 1): pull access denied for img, "
            "repository does not exist",
            "registry_denied",
        ),
        (
            "failed to pull AWG base image img:v1 (code 1): manifest unknown: manifest unknown",
            "image_not_found",
        ),
        (
            "failed to build caddy image (code 1): write /var/lib/docker/tmp/x: "
            "no space left on device",
            "disk_full",
        ),
        ("failed to upload Dockerfile: sftp: permission denied", "permission_denied"),
        (
            "failed to build caddy image (code -1): : context canceled",
            "caller_cancel",
        ),
        (
            "failed to run container (code 125): cannot connect to the Docker daemon at "
            "unix:///var/run/docker.sock. Is the docker daemon running?",
            "docker_unavailable",
        ),
        (
            "failed to build caddy image (code 1): a failure nobody has seen before",
            "other",
        ),
        # The readiness probe has two very different causes: only one is a
        # verification defect, the other is the probe budget expiring.
        (
            "xray container failed REALITY handshake readiness probe: "
            "vless: reality verification failed (logs: )",
            "reality_verify",
        ),
        (
            "xray container failed REALITY handshake readiness probe: "
            "context deadline exceeded (logs: )",
            "caller_cancel",
        ),
        (
            "xray container failed REALITY handshake readiness probe: "
            "vless: dial: dial tcp 172.17.0.1:443: connect: connection refused (logs: )",
            "connection_refused",
        ),
    ],
)
def test_reason_classification_is_closed(err: str, reason: str) -> None:
    """A producer subprocess cause maps to one allowlisted reason, else "other"."""
    assert install_failure.classify_reason(err) == reason
    assert reason in install_failure.REASONS


def test_readiness_reason_ignores_appended_container_logs() -> None:
    """The probe's own error wins; a cause-shaped string in the logs must not.

    The Xray manager appends `docker logs` output after the probe error. If the
    classifier searched the whole string, a timeout whose container logs happen
    to mention a verification failure would be reported as a verification
    defect -- the wrong owner and the wrong fix.
    """
    timeout_with_misleading_logs = (
        "xray container failed REALITY handshake readiness probe: context deadline exceeded "
        "(logs: vless: reality verification failed)"
    )
    assert install_failure.classify_step(timeout_with_misleading_logs) == "readiness_probe"
    assert install_failure.classify_reason(timeout_with_misleading_logs) == "caller_cancel"

    verification_with_timeout_logs = (
        "xray container failed REALITY handshake readiness probe: "
        "vless: reality verification failed (logs: dial tcp: i/o timeout)"
    )
    assert install_failure.classify_reason(verification_with_timeout_logs) == "reality_verify"


def test_readiness_state_failure_reason_comes_from_the_container_log() -> None:
    """A container that exited before its probe reports its own startup cause.

    The state check has no producer error ahead of the container log, so the log
    is the only cause evidence: a bind conflict, a dest resolution failure and a
    config refusal must be distinguishable from a generic exit, and the state is
    the fallback when no cause marker matches.
    """
    cases = (
        (
            "xray container readiness check failed (attempt 1, state: false false, "
            "logs: Failed to start: failed to listen on 0.0.0.0:443: listen tcp 0.0.0.0:443: "
            "bind: address already in use)",
            "bind_conflict",
        ),
        (
            "xray container readiness check failed (attempt 1, state: false false, "
            "logs: Failed to start: failed to resolve dest github.com:443: "
            "lookup github.com: no such host)",
            "dns_failure",
        ),
        (
            "xray container readiness check failed (attempt 1, state: false false, "
            "logs: Failed to start: main: failed to load config files: invalid config)",
            "config_invalid",
        ),
        (
            "xray container readiness check failed (attempt 1, state: false false, logs: )",
            "container_exited",
        ),
        (
            "xray container readiness check failed (attempt 2, state: true true, logs: )",
            "container_restarting",
        ),
        (
            "xray container readiness check failed (attempt 1, state: false true, logs: )",
            "other",
        ),
    )
    for err, want in cases:
        assert install_failure.classify_step(err) == "container_not_running", err
        assert install_failure.classify_reason(err) == want, err
        assert want in install_failure.REASONS


def test_readiness_state_failure_never_publishes_container_log_text(tmp_path: Path, capsys) -> None:
    """The container log is reduced to a label; secrets and hosts never reach the artifact."""
    err = (
        _FRESH_WRAPPER
        + _READINESS_WRAPPER
        + "xray container readiness check failed (attempt 1, state: false false, "
        + f"logs: panic: bind: address already in use on {PRIVATE_HOST} token {SECRET_TOKEN})"
    )
    code, directory = run_collector(tmp_path, operator_log(failure_line(err)), capsys)
    assert code == 0
    text = (directory / "install-failure.json").read_text(encoding="utf-8")
    payload = json.loads(text)
    failure = payload["failures"][0]
    assert failure["step"] == "container_not_running"
    assert failure["reason"] == "bind_conflict"
    for marker in (SECRET_TOKEN, PRIVATE_HOST, "panic", "already in use"):
        assert marker not in text


def test_reason_is_not_guessed_outside_a_subprocess_step() -> None:
    """Text that merely looks like a cause is not labelled outside build/pull/run."""
    err = "failed to acquire remote server lock on resource x (exit code 1): i/o timeout"
    assert install_failure.classify_step(err) == "lock_acquire"
    assert install_failure.classify_reason(err) == "other"


# ── Wrapped Xray launch errors ──────────────────────────────────────

_FRESH_WRAPPER = (
    "xray fresh installation failed; the new configuration remains on disk and the "
    "failed container removal was not confirmed: "
)
_CONFIG_RESTORED_WRAPPER = (
    "xray previous configuration restored; there was no previous container and the "
    "failed container removal was not confirmed: "
)
_ROLLBACK_WRAPPER = "xray rollback failed: "
_READINESS_WRAPPER = "xray readiness check failed: "
_CONTAINER_START_WRAPPER = "xray container failed to start: "
_READINESS_PROBE = "xray container failed REALITY handshake readiness probe: "


def test_wrapped_fresh_readiness_failure_keeps_stage_and_reason() -> None:
    """The logged fresh-install error chain still classifies to the readiness stage.

    The manager wraps a launch failure with recovery and stage sentinels before
    the handler logs it; without peeling those exact prefixes the artifact
    reported step=other/reason=other for every fresh Xray readiness failure.
    """
    err = (
        _FRESH_WRAPPER
        + _READINESS_WRAPPER
        + _READINESS_PROBE
        + "vless: dial: dial tcp 192.0.2.10:443: connect: connection refused (logs: )"
    )
    assert install_failure.classify_step(err) == "readiness_probe"
    assert install_failure.classify_reason(err) == "connection_refused"

    payload = install_failure.parse_install_failure_log(
        operator_log(failure_line(err, protocol="vless", port="443"))
    )
    assert payload is not None
    assert payload["failures"][0]["step"] == "readiness_probe"
    assert payload["failures"][0]["reason"] == "connection_refused"


@pytest.mark.parametrize(
    ("err", "step", "reason"),
    [
        (
            _FRESH_WRAPPER
            + _READINESS_WRAPPER
            + _READINESS_PROBE
            + "vless: reality verification failed (logs: )",
            "readiness_probe",
            "reality_verify",
        ),
        (
            _FRESH_WRAPPER
            + _READINESS_WRAPPER
            + "xray container readiness check failed (attempt 2, state: true true, logs: )",
            "container_not_running",
            "container_restarting",
        ),
        (
            _FRESH_WRAPPER
            + _CONTAINER_START_WRAPPER
            + "failed to run xray container (code 125): cannot connect to the Docker daemon "
            "at unix:///var/run/docker.sock. Is the docker daemon running?",
            "container_run",
            "docker_unavailable",
        ),
        (
            _CONFIG_RESTORED_WRAPPER
            + _READINESS_WRAPPER
            + _READINESS_PROBE
            + "vless: dial: dial tcp 192.0.2.10:443: connect: connection refused (logs: )",
            "readiness_probe",
            "connection_refused",
        ),
        (
            _ROLLBACK_WRAPPER
            + _READINESS_WRAPPER
            + _READINESS_PROBE
            + "vless: reality verification failed (logs: ) "
            "(rollback failed to restore previous config)",
            "readiness_probe",
            "reality_verify",
        ),
        (
            _READINESS_WRAPPER
            + _READINESS_PROBE
            + "context deadline exceeded (logs: ) (rolled back to previous container)",
            "readiness_probe",
            "caller_cancel",
        ),
        (
            _FRESH_WRAPPER
            + _READINESS_WRAPPER
            + _READINESS_PROBE
            + "context deadline exceeded (logs: vless: reality verification failed)",
            "readiness_probe",
            "caller_cancel",
        ),
        # A wrapper around an unknown inner error is still not guessed.
        (_READINESS_WRAPPER + "some new launch failure", "other", "other"),
        (_FRESH_WRAPPER, "other", "other"),
    ],
)
def test_wrapped_xray_error_classification_stays_closed(err: str, step: str, reason: str) -> None:
    """Peeling known wrappers keeps the closed step/reason vocabulary intact."""
    assert install_failure.classify_step(err) == step
    assert install_failure.classify_reason(err) == reason


def test_wrapper_prefixes_match_manager_sentinels() -> None:
    """Every peeled wrapper is one of the sentinel errors the Go manager declares.

    The collector cannot call Go code, so it mirrors the sentinel strings. This
    reads the shipped declarations and fails if a wrapper text drifts from the
    producer, which is how the nested readiness failure became invisible.
    """
    root = Path(__file__).resolve().parents[1]
    source = "\n".join(
        (root / rel).read_text(encoding="utf-8")
        for rel in (
            "internal/manager/xray/xray_install.go",
            "internal/manager/xray/xray_install_outcome.go",
        )
    )
    for prefix in install_failure._WRAPPER_PREFIXES:
        assert prefix.endswith(": ")
        sentinel = prefix[: -len(": ")]
        assert (
            f'errors.New("{sentinel}")' in source
        ), f"wrapper prefix {prefix!r} has no matching Go sentinel declaration"


def test_artifact_records_the_build_reason(tmp_path: Path, capsys) -> None:
    """The retained artifact explains why the build failed, not only that it did."""
    err = (
        "failed to build caddy image (code 1): Get "
        '"https://proxy.golang.org/x/@v/caddy2.info": dial tcp 10.0.0.1:443: '
        "i/o timeout: exit status 1"
    )
    code, directory = run_collector(tmp_path, operator_log(failure_line(err)), capsys)
    assert code == 0

    payload = json.loads((directory / "install-failure.json").read_text(encoding="utf-8"))
    assert payload["failures"][0]["step"] == "image_build"
    assert payload["failures"][0]["reason"] == "network_timeout"


def test_same_step_with_different_reason_is_a_distinct_failure() -> None:
    """Two builds that failed for different causes are not merged into one record."""
    payload = install_failure.parse_install_failure_log(
        operator_log(
            failure_line("failed to build caddy image (code 1): dial tcp: i/o timeout"),
            failure_line("failed to build caddy image (code 1): unknown revision caddy2"),
        )
    )
    assert payload is not None
    assert payload["occurrences"] == 2
    assert sorted(f["reason"] for f in payload["failures"]) == [
        "module_resolution",
        "network_timeout",
    ]


# ── Duration: separate a slow attempt from a fast failure ───────────


def test_duration_is_recorded_when_the_producer_states_it() -> None:
    """A handler that states how long the install ran is recorded as given."""
    payload = install_failure.parse_install_failure_log(
        operator_log(failure_line(fields=" duration_ms=4321"))
    )
    assert payload is not None
    assert payload["failures"][0]["duration_ms"] == 4321


def test_duration_is_not_stated_by_default() -> None:
    """An older handler that logs no duration is not credited with one."""
    payload = install_failure.parse_install_failure_log(operator_log(failure_line()))
    assert payload is not None
    assert payload["failures"][0]["duration_ms"] == -1


@pytest.mark.parametrize(
    "value",
    ["fast", "-5", str(install_failure.MAX_INSTALL_DURATION_MS + 1), "1.5"],
)
def test_unusable_duration_rejects_the_whole_line(value: str) -> None:
    """A malformed duration is corruption, not evidence, and drops the line."""
    line = failure_line(fields=f" duration_ms={value}")
    assert install_failure.parse_install_failure_log(operator_log(line)) is None


def test_repeated_failures_keep_the_longest_observed_duration() -> None:
    """Deduplication keeps the slowest attempt so a timeout stays visible."""
    payload = install_failure.parse_install_failure_log(
        operator_log(
            failure_line(fields=" duration_ms=1000"),
            failure_line(fields=" duration_ms=9000"),
        )
    )
    assert payload is not None
    assert payload["occurrences"] == 2
    assert len(payload["failures"]) == 1
    assert payload["failures"][0]["duration_ms"] == 9000


# ── Absence must not read as success, and a clean run stays silent ───


def test_missing_install_failure_line_writes_no_artifact(tmp_path: Path, capsys) -> None:
    """A log without the marker yields no artifact and no failure claim."""
    code, directory = run_collector(
        tmp_path,
        operator_log('time=2026-11-10T04:05:55Z level=INFO msg="ServerCheckHandler: ok"'),
        capsys,
    )
    assert code == 0
    assert not (directory / "install-failure.json").exists()


def test_clean_install_emits_no_misleading_failure_artifact(tmp_path: Path, capsys) -> None:
    """A successful install produces no failure evidence and no stdout claim."""
    log_path = tmp_path / "panel-operator.log"
    log_path.write_text(operator_log(), encoding="utf-8")
    directory = tmp_path / "e2e-diagnostics"

    code = diagnostics.main(
        ["--validate-dir", str(directory), "--install-failure-log", str(log_path)]
    )
    assert code == 0
    assert not (directory / "install-failure.json").exists()

    emitted = capsys.readouterr()
    assert "0 failed-install line(s)" in emitted.out + emitted.err


def test_absent_log_is_tolerated(tmp_path: Path, capsys) -> None:
    """A lifecycle run with no operator log collects nothing and stays green."""
    directory = tmp_path / "e2e-diagnostics"
    missing = tmp_path / "missing.log"
    code = diagnostics.main(
        ["--validate-dir", str(directory), "--install-failure-log", str(missing)]
    )
    capsys.readouterr()
    assert code == 0
    assert not (directory / "install-failure.json").exists()


# ── Hostile logs: nothing but the closed schema leaves ──────────────


def test_error_text_and_remote_output_never_reach_the_artifact(tmp_path: Path, capsys) -> None:
    """Credentials, host names, paths and stderr in err= are never published."""
    hostile = (
        "failed to build amnezia-awg2 image (code 1): "
        f"cannot pull {SECRET_TOKEN} from {PRIVATE_HOST}, key {PRIVATE_KEY_PATH}: {REMOTE_STDERR}"
    )
    code, directory = run_collector(tmp_path, operator_log(failure_line(hostile)), capsys)
    assert code == 0

    text = (directory / "install-failure.json").read_text(encoding="utf-8")
    payload = json.loads(text)
    assert payload["failures"][0]["step"] == "image_build"
    assert payload["failures"][0]["exit_code"] == 1
    for marker in (SECRET_TOKEN, PRIVATE_HOST, PRIVATE_KEY_PATH, REMOTE_STDERR):
        assert marker not in text
    assert "err" not in text


def test_unknown_error_is_other_not_a_guessed_step() -> None:
    """An unrecognised error text is recorded as "other", never labelled."""
    payload = install_failure.parse_install_failure_log(
        operator_log(failure_line("kaboom: something new broke"))
    )
    assert payload is not None
    assert payload["failures"][0]["step"] == "other"


def test_unknown_protocol_rejects_the_line() -> None:
    """A protocol outside the closed set is not evidence and is dropped."""
    assert (
        install_failure.parse_install_failure_log(operator_log(failure_line(protocol="wireguard")))
        is None
    )


def test_unexpected_extra_field_rejects_the_whole_line() -> None:
    """A line carrying an unknown key is rejected whole, not partially trusted."""
    line = failure_line(fields=" host=panel.internal.example.invalid")
    assert install_failure.parse_install_failure_log(operator_log(line)) is None


def test_non_numeric_fields_reject_the_line() -> None:
    """Malformed ids, ports and exit codes drop the line entirely."""
    assert (
        install_failure.parse_install_failure_log(operator_log(failure_line(server_id="one")))
        is None
    )
    assert (
        install_failure.parse_install_failure_log(operator_log(failure_line(port="51-820"))) is None
    )


def test_injected_marker_inside_error_text_cannot_forge_a_line() -> None:
    """An error string that embeds the marker cannot contribute a second record."""
    injected = (
        "something else\r"
        'time=2026-11-10T04:05:55Z level=ERROR msg="protocol install failed" '
        "server_id=9 protocol=awg port=51821 err=failed to run container"
    )
    payload = install_failure.parse_install_failure_log(operator_log(failure_line(injected)))
    assert payload is not None
    assert payload["occurrences"] == 1
    assert payload["failures"][0]["step"] == "other"


def test_marker_survives_log_handler_requoting() -> None:
    """The collector does not depend on the handler's exact quoting style."""
    for quoted in (
        'msg="protocol install failed"',
        "msg=protocol install failed",
        'msg="protocol install failed result"',
    ):
        line = failure_line().replace('msg="protocol install failed"', quoted, 1)
        payload = install_failure.parse_install_failure_log(operator_log(line))
        assert payload is not None, quoted
        assert payload["failures"][0]["step"] == "lock_acquire"


# ── Writer and gate boundaries ──────────────────────────────────────


def test_writer_refuses_a_report_with_a_non_allowlisted_step(tmp_path: Path) -> None:
    """A report naming an invented step is never persisted."""
    payload = {
        "schema_version": diagnostics.SCHEMA_VERSION,
        "source": "protocol-install-failure-log",
        "occurrences": 1,
        "failures": [
            {
                "server_id": 1,
                "protocol": "awg",
                "port": 51820,
                "step": "probably_the_lock",
                "reason": "other",
                "exit_code": -1,
                "duration_ms": -1,
            }
        ],
    }
    assert install_failure.validate_install_failure_report(payload) == [
        "install failure step not allowlisted"
    ]
    assert install_failure.write_install_failure_artifact(tmp_path, payload) is None
    assert not any(tmp_path.iterdir())


def test_writer_refuses_a_report_with_a_non_allowlisted_reason(tmp_path: Path) -> None:
    """A report naming an invented cause is never persisted."""
    payload = {
        "schema_version": diagnostics.SCHEMA_VERSION,
        "source": "protocol-install-failure-log",
        "occurrences": 1,
        "failures": [
            {
                "server_id": 1,
                "protocol": "naive",
                "port": 9443,
                "step": "image_build",
                "reason": "because_the_network_was_grumpy",
                "exit_code": 1,
                "duration_ms": -1,
            }
        ],
    }
    assert install_failure.validate_install_failure_report(payload) == [
        "install failure reason not allowlisted"
    ]
    assert install_failure.write_install_failure_artifact(tmp_path, payload) is None
    assert not any(tmp_path.iterdir())


def test_writer_refuses_a_report_with_an_unbounded_duration(tmp_path: Path) -> None:
    """A duration longer than the install budget is refused, not published."""
    payload = {
        "schema_version": diagnostics.SCHEMA_VERSION,
        "source": "protocol-install-failure-log",
        "occurrences": 1,
        "failures": [
            {
                "server_id": 1,
                "protocol": "naive",
                "port": 9443,
                "step": "image_build",
                "reason": "network_timeout",
                "exit_code": 1,
                "duration_ms": install_failure.MAX_INSTALL_DURATION_MS + 1,
            }
        ],
    }
    assert install_failure.validate_install_failure_report(payload) == [
        "install failure duration_ms not bounded"
    ]
    assert install_failure.write_install_failure_artifact(tmp_path, payload) is None
    assert not any(tmp_path.iterdir())


def test_writer_refuses_report_carrying_a_raw_error_string(tmp_path: Path) -> None:
    """An artifact that somehow carries err text is refused at the writer."""
    payload = install_failure.parse_install_failure_log(operator_log(failure_line()))
    assert payload is not None
    payload["err"] = f"{SECRET_TOKEN} {PRIVATE_HOST}"
    assert install_failure.write_install_failure_artifact(tmp_path, payload) is None


def test_gate_routes_install_failure_artifacts_to_its_own_validator(tmp_path: Path) -> None:
    """A malformed install-failure artifact withholds the whole directory."""
    directory = tmp_path / "e2e-diagnostics"
    directory.mkdir()
    (directory / "install-failure.json").write_text(
        json.dumps({"schema_version": 1, "source": "protocol-install-failure-log", "failures": []}),
        encoding="utf-8",
    )
    assert diagnostics.main(["--validate-dir", str(directory)]) == 1
    assert not directory.exists()


def test_gate_keeps_a_valid_install_failure_artifact(tmp_path: Path, capsys) -> None:
    """A validated install-failure artifact survives the pre-upload gate."""
    code, directory = run_collector(tmp_path, operator_log(failure_line()), capsys)
    assert code == 0
    assert (directory / "install-failure.json").is_file()
    assert diagnostics.main(["--validate-dir", str(directory)]) == 0
    assert (directory / "install-failure.json").is_file()


@pytest.mark.parametrize("field", ["protocol", "step", "reason"])
def test_unhashable_field_withholds_instead_of_raising(tmp_path: Path, field: str) -> None:
    """An unhashable closed-set field is rejected, not allowed to abort validation.

    The same defect as the client-creation collector: ``value not in FROZENSET``
    hashes untrusted JSON, and a list raised TypeError before the gate could
    withhold the directory. Both validators must decide, never raise.
    """
    directory = tmp_path / "e2e-diagnostics"
    directory.mkdir()
    payload: dict[str, Any] = {
        "schema_version": diagnostics.SCHEMA_VERSION,
        "source": "protocol-install-failure-log",
        "occurrences": 1,
        "failures": [
            {
                "server_id": 1,
                "protocol": "awg",
                "port": 51820,
                "step": "lock_acquire",
                "reason": "other",
                "exit_code": -1,
                "duration_ms": -1,
            }
        ],
    }
    payload["failures"][0][field] = ["not", "a", "string"]
    (directory / "install-failure.json").write_text(json.dumps(payload), encoding="utf-8")

    assert diagnostics.main(["--validate-dir", str(directory)]) == 1
    assert not directory.exists(), "an unusable artifact must never survive the gate"

    # The outcome above is produced by the gate's exception path too, so assert
    # the validator's own verdict: this fails precisely if the type guard goes.
    assert install_failure.validate_install_failure_report(payload) == [
        f"install failure {field} not allowlisted"
    ]


# ── Wiring: the lifecycle finalizer must actually collect this ───────


def test_lifecycle_finalizer_passes_the_install_failure_flag() -> None:
    """Both operator-log sources must hand the collector the same log."""
    repo_root = Path(__file__).resolve().parents[1]
    script = (repo_root / "scripts" / "run_e2e_lifecycle.sh").read_text(encoding="utf-8")
    assert "--install-failure-log" in script
    assert (
        script.count("--install-failure-log") == 2
    ), "both E2E_PANEL_LOG_CONTAINER and E2E_PANEL_LOG_PATH must wire the collector"
