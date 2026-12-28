package handlers

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// The runtime witness is admitted only from one fixed privileged command with
// a settled zero exit, the exact marker on stdout and whitespace-only stderr.
// Every other shape stays unproven; no exit code or login-lane answer can
// authorizes absence.
func TestProveDockerRuntimeMissing_AdmissionBoundary(t *testing.T) {
	cases := []struct {
		name   string
		stdout string
		stderr string
		code   int
		err    error
		want   dockerRuntimeOutcome
	}{
		{"settled_marker_newline", dockerRuntimeProofMarker + "\n", "", 0, nil, dockerRuntimeMissing},
		{"settled_marker_exact", dockerRuntimeProofMarker, "", 0, nil, dockerRuntimeMissing},
		{"whitespace_stderr_admitted", dockerRuntimeProofMarker + "\n", " \t\n", 0, nil, dockerRuntimeMissing},
		{"empty_stdout", "", "", 0, nil, dockerRuntimeUnproven},
		{"unrelated_stdout", "Docker version 24.0.5\n", "", 0, nil, dockerRuntimeUnproven},
		{"marker_with_extra_text", dockerRuntimeProofMarker + " extra\n", "", 0, nil, dockerRuntimeUnproven},
		{"marker_prefixed", "prefix " + dockerRuntimeProofMarker + "\n", "", 0, nil, dockerRuntimeUnproven},
		{"non_whitespace_stderr", dockerRuntimeProofMarker + "\n", "warning: something\n", 0, nil, dockerRuntimeUnproven},
		{"nonzero_exit_with_marker", dockerRuntimeProofMarker + "\n", "", 1, nil, dockerRuntimeUnproven},
		{"bare_remote_exit_127", "", "", 127, nil, dockerRuntimeUnproven},
		{"exit_127_with_marker", dockerRuntimeProofMarker + "\n", "", 127, nil, dockerRuntimeUnproven},
		{"transport_error_with_marker", dockerRuntimeProofMarker + "\n", "", 0, errors.New("ssh: connection reset"), dockerRuntimeUnproven},
		{"session_unavailable", "", "", -1, ssh.ErrSessionUnavailable, dockerRuntimeUnproven},
		{"timeout_error", "", "", -1, ssh.ErrCommandTimeout, dockerRuntimeUnproven},
		{"context_canceled", "", "", -1, context.Canceled, dockerRuntimeUnproven},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mock := &testMockSSHClient{}
			mock.cmdFunc = func(_ context.Context, _ string) (string, string, int, error) {
				return dockerRuntimeProofMarker + "\n", "", 0, nil
			}
			mock.sudoCmdFunc = func(_ context.Context, _ string) (string, string, int, error) {
				return tc.stdout, tc.stderr, tc.code, tc.err
			}

			got := proveDockerRuntimeMissing(context.Background(), mock)
			if got != tc.want {
				t.Errorf("outcome = %v, want %v (stdout=%q stderr=%q code=%d err=%v)", got, tc.want, tc.stdout, tc.stderr, tc.code, tc.err)
			}
			run, sudo := mock.recordedCommands()
			if len(sudo) != 1 || sudo[0] != dockerRuntimeProofCmd {
				t.Errorf("privileged lane = %q, want one fixed proof command", sudo)
			}
			if len(run) != 0 {
				t.Errorf("login lane = %q, want no command: the witness must use RunSudoCommand", run)
			}
			if mock.uploadedFiles != nil {
				t.Errorf("proof uploaded files: %v", mock.uploadedFiles)
			}
		})
	}
}

// The proof runs only on the privileged lane, with one bounded child context
// and no retry. A marker available only on the login lane is not a witness.
func TestProveDockerRuntimeMissing_LaneAndContextCap(t *testing.T) {
	t.Run("marker_on_login_lane_only_is_not_a_witness", func(t *testing.T) {
		mock := &testMockSSHClient{}
		mock.cmdFunc = func(_ context.Context, _ string) (string, string, int, error) {
			return dockerRuntimeProofMarker + "\n", "", 0, nil
		}
		mock.sudoCmdFunc = func(_ context.Context, _ string) (string, string, int, error) {
			return "", "", 0, nil
		}
		if got := proveDockerRuntimeMissing(context.Background(), mock); got != dockerRuntimeUnproven {
			t.Errorf("outcome = %v, want unproven: a login-lane marker cannot authorize absence", got)
		}
		run, sudo := mock.recordedCommands()
		if len(run) != 0 || len(sudo) != 1 || sudo[0] != dockerRuntimeProofCmd {
			t.Errorf("lanes: run=%q sudo=%q, want only the fixed privileged proof", run, sudo)
		}
	})

	t.Run("single_attempt_with_five_second_cap", func(t *testing.T) {
		var deadline time.Time
		var hasDeadline bool
		mock := &testMockSSHClient{}
		mock.sudoCmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
			deadline, hasDeadline = ctx.Deadline()
			if cmd != dockerRuntimeProofCmd {
				t.Errorf("command = %q, want the fixed proof", cmd)
			}
			return dockerRuntimeProofMarker + "\n", "", 0, nil
		}
		start := time.Now()
		if got := proveDockerRuntimeMissing(context.Background(), mock); got != dockerRuntimeMissing {
			t.Fatalf("outcome = %v, want missing", got)
		}
		if !hasDeadline {
			t.Fatal("proof ran without a deadline on the child context")
		}
		if cap := deadline.Sub(start); cap <= 4*time.Second || cap > dockerRuntimeProofTimeout+time.Second {
			t.Errorf("child deadline cap = %v, want the fixed 5s bound", cap)
		}
		run, sudo := mock.recordedCommands()
		if len(run) != 0 || len(sudo) != 1 {
			t.Errorf("proof attempts: run=%d sudo=%d, want exactly one privileged attempt and no retry", len(run), len(sudo))
		}
	})

	t.Run("parent_cancellation_propagates", func(t *testing.T) {
		mock := &testMockSSHClient{}
		mock.sudoCmdFunc = func(ctx context.Context, _ string) (string, string, int, error) {
			return "", "", -1, ctx.Err()
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if got := proveDockerRuntimeMissing(ctx, mock); got != dockerRuntimeUnproven {
			t.Errorf("outcome = %v, want unproven for a canceled parent", got)
		}
	})
}

// TestDockerRuntimeProofCommand_ActualShellBranches runs the exact production
// command text under bash with a controlled PATH and a file-inspection shim.
// The real shell branch must emit the marker only on a fresh host; every veto
// and an unusable/failed inspection remain silent.
func TestDockerRuntimeProofCommand_ActualShellBranches(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("bash is required to exercise the witness shell branch: %v", err)
	}
	temp := t.TempDir()
	scriptPath := filepath.Join(temp, "proof_branch.sh")
	shim := `[() {
  case "$1" in
    -e|-L)
      case ":${NEXUS_PROOF_TEST_FAIL:-}:" in *":$2:"*) return 2 ;; esac
      case ":${NEXUS_PROOF_TEST_PRESENT:-}:" in *":$2:"*) return 0 ;; esac
      return 1 ;;
    *) builtin [ "$@" ;;
  esac
}
`
	if err := os.WriteFile(scriptPath, []byte(shim+dockerRuntimeProofCmd+"\n"), 0o600); err != nil {
		t.Fatalf("write shell branch script: %v", err)
	}
	emptyPath := filepath.Join(temp, "empty-path")
	if err := os.Mkdir(emptyPath, 0o700); err != nil {
		t.Fatalf("create empty PATH dir: %v", err)
	}
	dockerPathDir := filepath.Join(temp, "docker-bin")
	dockerdPathDir := filepath.Join(temp, "dockerd-bin")
	for dir, name := range map[string]string{dockerPathDir: "docker", dockerdPathDir: "dockerd"} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatalf("create PATH dir: %v", err)
		}
		exe := filepath.Join(dir, name)
		if err := os.WriteFile(exe, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
			t.Fatalf("write resolvable %s: %v", name, err)
		}
	}

	cases := []struct {
		name       string
		path       string
		present    string
		fail       string
		dockerHost string
		context    string
		wantMarker bool
		wantExit   int
	}{
		{name: "fresh_host_emits_marker", path: emptyPath, wantMarker: true, wantExit: 0},
		{name: "empty_endpoint_values_do_not_veto", path: emptyPath, dockerHost: "", context: "", wantMarker: true, wantExit: 0},
		{name: "docker_host_override_vetoes", path: emptyPath, dockerHost: "tcp://127.0.0.1:2375", wantExit: 0},
		{name: "docker_context_override_vetoes", path: emptyPath, context: "default", wantExit: 0},
		{name: "standard_docker_path_vetoes", path: emptyPath, present: "/usr/bin/docker", wantExit: 0},
		{name: "local_docker_path_vetoes", path: emptyPath, present: "/usr/local/bin/docker", wantExit: 0},
		{name: "usr_bin_dockerd_vetoes", path: emptyPath, present: "/usr/bin/dockerd", wantExit: 0},
		{name: "usr_sbin_dockerd_vetoes", path: emptyPath, present: "/usr/sbin/dockerd", wantExit: 0},
		{name: "local_bin_dockerd_vetoes", path: emptyPath, present: "/usr/local/bin/dockerd", wantExit: 0},
		{name: "local_sbin_dockerd_vetoes", path: emptyPath, present: "/usr/local/sbin/dockerd", wantExit: 0},
		{name: "socket_entry_vetoes", path: emptyPath, present: "/var/run/docker.sock", wantExit: 0},
		{name: "resolvable_docker_command_vetoes", path: dockerPathDir, wantExit: 0},
		{name: "resolvable_dockerd_command_vetoes", path: dockerdPathDir, wantExit: 0},
		{name: "unusable_lookup_environment_fails_without_marker", path: "", wantExit: 2},
		{name: "failed_inspection_fails_without_marker", path: emptyPath, fail: "/usr/bin/docker", wantExit: 2},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(bash, scriptPath)
			env := []string{
				"PATH=" + tc.path,
				"NEXUS_PROOF_TEST_PRESENT=" + tc.present,
				"NEXUS_PROOF_TEST_FAIL=" + tc.fail,
			}
			env = append(env, "DOCKER_HOST="+tc.dockerHost, "DOCKER_CONTEXT="+tc.context)
			cmd.Env = env
			out, err := cmd.CombinedOutput()
			exitCode := 0
			if err != nil {
				var exitErr *exec.ExitError
				if !errors.As(err, &exitErr) {
					t.Fatalf("run shell branch: %v\n%s", err, out)
				}
				exitCode = exitErr.ExitCode()
			}
			if exitCode != tc.wantExit {
				t.Errorf("exit = %d, want %d; output=%q", exitCode, tc.wantExit, out)
			}
			if tc.wantMarker {
				if strings.TrimSpace(string(out)) != dockerRuntimeProofMarker {
					t.Errorf("stdout = %q, want exactly the marker", out)
				}
			} else if strings.TrimSpace(string(out)) != "" {
				t.Errorf("stdout = %q, want no marker", out)
			}
		})
	}
}
