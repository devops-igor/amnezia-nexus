package handlers

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// dockerProbeCmd is the unprivileged command used to detect a Docker CLI on the
// managed host. It deliberately mirrors the probe used by
// awg.ensureDockerInstalled so both call sites answer the same question.
const dockerProbeCmd = "docker --version"

// dockerProbeToken is the (lowercased) substring a successful probe must emit.
const dockerProbeToken = "docker"

// Bounded categories for the transport error of a failed probe. Raw error text
// is never recorded: it can embed hostnames, paths or the SSH user.
const (
	probeErrNone         = ""
	probeErrNotConnected = "not_connected"
	probeErrTimeout      = "timeout"
	probeErrCanceled     = "canceled"
	probeErrOther        = "other"
)

// Bounded categories for the stdout of a probe. Only the shape is recorded,
// never the bytes: a managed host can emit arbitrary text.
const (
	probeOutEmpty       = "empty"
	probeOutDockerToken = "docker_token"
	probeOutOther       = "other_text"
)

// dockerPresenceProbe is the outcome of the unprivileged Docker CLI probe plus
// the bounded diagnostic facts needed to explain a negative verdict.
//
// Installed carries the unchanged production decision; every other field is
// diagnostic-only and is consulted solely when that decision was negative.
type dockerPresenceProbe struct {
	Installed      bool
	ExitCode       int
	TransportError string
	StdoutLen      int
	StdoutState    string
	StderrLen      int
}

// probeDockerPresence runs the unprivileged Docker CLI probe and classifies the
// result. The Installed decision is unchanged from the previous inline
// expression: exit code zero AND stdout containing the docker token.
//
// Reporting a documented defect: when the CLI is resolvable only through the
// privileged path used elsewhere in ServerCheckHandler (the protocol status
// queries run under sudo), this unprivileged probe answers false while the same
// response reports healthy protocol data. The probe records enough shape to
// tell those cases apart without capturing host output.
func probeDockerPresence(ctx context.Context, client ssh.SSHClient) dockerPresenceProbe {
	stdout, stderr, code, err := client.RunCommand(ctx, dockerProbeCmd)
	return dockerPresenceProbe{
		Installed:      code == 0 && strings.Contains(strings.ToLower(stdout), dockerProbeToken),
		ExitCode:       code,
		TransportError: classifyProbeError(err),
		StdoutLen:      len(stdout),
		StdoutState:    classifyProbeStdout(stdout),
		StderrLen:      len(stderr),
	}
}

// dockerRuntimeProofCmd is the fixed, read-only privileged proof used by a
// server check whose unprivileged login-shell Docker version probe did not show
// a CLI. It emits the marker only after its own completed missing-runtime
// branch and stays silent on every veto:
//
//   - a nonempty DOCKER_HOST or DOCKER_CONTEXT endpoint override;
//   - any standard Docker executable path, even when not executable or outside
//     the current PATH;
//   - an existing /var/run/docker.sock entry;
//   - a docker or dockerd command resolvable in the management context.
//
// An empty PATH or a lookup/inspection that reports an error exits non-zero
// without the marker. A silent command -v miss is 1 in Bash and 127 in ash/dash;
// those are internal lookup statuses, not accepted remote witness exits.
// The command never queries or starts a daemon.
const dockerRuntimeProofCmd = `if [ -z "${PATH:-}" ]; then exit 2; fi; ` +
	`if [ -n "${DOCKER_HOST:-}" ] || [ -n "${DOCKER_CONTEXT:-}" ]; then exit 0; fi; ` +
	`for p in /usr/bin/docker /usr/local/bin/docker /usr/bin/dockerd /usr/sbin/dockerd /usr/local/bin/dockerd /usr/local/sbin/dockerd; do ` +
	`[ -e "$p" ]; rc=$?; if [ "$rc" -eq 0 ]; then exit 0; fi; if [ "$rc" -ne 1 ]; then exit 2; fi; ` +
	`[ -L "$p" ]; rc=$?; if [ "$rc" -eq 0 ]; then exit 0; fi; if [ "$rc" -ne 1 ]; then exit 2; fi; done; ` +
	`[ -e /var/run/docker.sock ]; rc=$?; if [ "$rc" -eq 0 ]; then exit 0; fi; if [ "$rc" -ne 1 ]; then exit 2; fi; ` +
	`[ -L /var/run/docker.sock ]; rc=$?; if [ "$rc" -eq 0 ]; then exit 0; fi; if [ "$rc" -ne 1 ]; then exit 2; fi; ` +
	`for c in docker dockerd; do lookup=$(command -v "$c" 2>&1); ` +
	`case $? in 0) exit 0 ;; 1|127) [ -z "$lookup" ] || exit 2 ;; *) exit 2 ;; esac; done; ` +
	`printf '%s\n' "nexus-docker-runtime-missing-v1"`

// dockerRuntimeProofMarker is the entire trimmed stdout admitted as the
// privileged missing-runtime witness.
const dockerRuntimeProofMarker = "nexus-docker-runtime-missing-v1"

// dockerRuntimeProofTimeout caps the single privileged witness command.
const dockerRuntimeProofTimeout = 5 * time.Second

// dockerRuntimeOutcome is the internal result of the privileged witness: either
// the marker was admitted or the runtime question stays unproven. Zero value is
// unproven so an unrun or failed proof can never authorize absence.
type dockerRuntimeOutcome int

const (
	dockerRuntimeUnproven dockerRuntimeOutcome = iota
	dockerRuntimeMissing
)

// proveDockerRuntimeMissing runs one fixed, read-only privileged witness
// command on the acquired client. Only a settled command (nil error, exit 0)
// printing exactly the marker with whitespace-only stderr is admitted; any
// other answer, including a failed command that printed the marker, timeout,
// refusal or malformed output, stays unproven.
func proveDockerRuntimeMissing(ctx context.Context, client ssh.SSHClient) dockerRuntimeOutcome {
	proofCtx, cancel := context.WithTimeout(ctx, dockerRuntimeProofTimeout)
	defer cancel()
	stdout, stderr, code, err := client.RunSudoCommand(proofCtx, dockerRuntimeProofCmd)
	if err != nil || code != 0 {
		return dockerRuntimeUnproven
	}
	if strings.TrimSpace(stdout) != dockerRuntimeProofMarker {
		return dockerRuntimeUnproven
	}
	if strings.TrimSpace(stderr) != "" {
		return dockerRuntimeUnproven
	}
	return dockerRuntimeMissing
}

// dockerRuntimeMissingFor applies the login-shell veto before running the
// privileged proof: a successful version probe keeps the shortcut off, while a
// negative version answer only permits the proof and never authorizes absence.
func dockerRuntimeMissingFor(ctx context.Context, client ssh.SSHClient, probe dockerPresenceProbe) bool {
	if probe.Installed {
		return false
	}
	return proveDockerRuntimeMissing(ctx, client) == dockerRuntimeMissing
}

// classifyProbeError maps a probe transport error onto a bounded category.
// Unknown errors collapse to probeErrOther so no arbitrary error text escapes.
func classifyProbeError(err error) string {
	switch {
	case err == nil:
		return probeErrNone
	case errors.Is(err, ssh.ErrCommandTimeout), errors.Is(err, context.DeadlineExceeded):
		return probeErrTimeout
	case errors.Is(err, context.Canceled):
		return probeErrCanceled
	case errors.Is(err, ssh.ErrNotConnected):
		return probeErrNotConnected
	default:
		return probeErrOther
	}
}

// classifyProbeStdout reduces probe stdout to a bounded shape category.
func classifyProbeStdout(stdout string) string {
	switch {
	case stdout == "":
		return probeOutEmpty
	case strings.Contains(strings.ToLower(stdout), dockerProbeToken):
		return probeOutDockerToken
	default:
		return probeOutOther
	}
}

// logFailure emits the bounded diagnostic facts for a negative probe verdict.
// Success is silent: ServerCheckHandler is polled every few seconds by the E2E
// lifecycle suite, so logging healthy probes would bury the failure signal.
func (p dockerPresenceProbe) logFailure(serverID int64) {
	if p.Installed {
		return
	}
	slog.Warn("ServerCheckHandler: docker CLI probe failed",
		"server_id", serverID,
		"exit_code", p.ExitCode,
		"transport_error", p.TransportError,
		"stdout_len", p.StdoutLen,
		"stdout_state", p.StdoutState,
		"stderr_len", p.StderrLen,
	)
}
