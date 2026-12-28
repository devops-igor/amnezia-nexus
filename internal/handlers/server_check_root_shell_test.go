package handlers

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/mtproxyl"
	"github.com/devops-igor/amnezia-nexus/internal/manager/naive"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

type dockerProofShell struct {
	name, executable string
	args             []string
}

func requireDockerProofNonBashShell(t *testing.T) dockerProofShell {
	t.Helper()
	if path, err := exec.LookPath("dash"); err == nil {
		return dockerProofShell{name: "dash", executable: path}
	}
	if path, err := exec.LookPath("busybox"); err == nil {
		return dockerProofShell{name: "ash", executable: path, args: []string{"ash"}}
	}
	t.Fatal("dash or BusyBox ash on PATH is required to exercise a real non-Bash account shell")
	return dockerProofShell{}
}

func (shell dockerProofShell) run(ctx context.Context, dir, script string, env ...string) (string, string, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	args := append(append([]string(nil), shell.args...), "-c", script)
	cmd := exec.CommandContext(ctx, shell.executable, args...)
	cmd.Dir, cmd.Env = dir, env
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if err == nil {
		return stdout.String(), stderr.String(), 0, nil
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && ctx.Err() == nil && exit.ExitCode() >= 0 {
		return stdout.String(), stderr.String(), exit.ExitCode(), nil
	}
	return stdout.String(), stderr.String(), -1, err
}

// Redirect only the fixed filesystem operands. Do not stub the shell's
// command lookup or its file predicates; both operate on the fixture's cwd.
func isolateDockerProofPaths(command string) string {
	return strings.NewReplacer("/usr/", "./usr/", "/var/run/docker.sock", "./var/run/docker.sock").Replace(command)
}

func TestDockerRuntimeProofCommand_NonBashAccountShell(t *testing.T) {
	shell := requireDockerProofNonBashShell(t)
	cases := []struct {
		name, fixture, prefix, override string
		wantExit                        int
		wantMarker                      bool
	}{
		{name: "fresh_host_emits_marker", wantMarker: true},
		{name: "resolvable_docker_vetoes", fixture: "bin/docker"},
		{name: "resolvable_dockerd_vetoes", fixture: "bin/dockerd"},
		{name: "standard_path_vetoes", fixture: "usr/bin/docker"},
		{name: "socket_entry_vetoes", fixture: "var/run/docker.sock"},
		{name: "endpoint_override_vetoes", override: "DOCKER_CONTEXT=default"},
		{name: "unexpected_lookup_exit", prefix: "command() { return 2; }; ", wantExit: 2},
		{name: "diagnostic_on_lookup_miss", prefix: "command() { printf 'lookup failed\\n' >&2; return 127; }; ", wantExit: 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bin := filepath.Join(dir, "bin")
			if err := os.Mkdir(bin, 0o700); err != nil {
				t.Fatal(err)
			}
			if tc.fixture != "" {
				path := filepath.Join(dir, tc.fixture)
				if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
					t.Fatal(err)
				}
				mode := os.FileMode(0o600)
				if filepath.Dir(path) == bin {
					mode = 0o700 // Only PATH entries need to be executable to veto.
				}
				if err := os.WriteFile(path, nil, mode); err != nil {
					t.Fatal(err)
				}
			}
			env := []string{"PATH=" + bin, "LC_ALL=C"}
			if tc.override != "" {
				env = append(env, tc.override)
			}
			if tc.wantMarker {
				out, stderr, code, err := shell.run(t.Context(), dir, "command -v docker", env...)
				if err != nil || code != 127 || out != "" || stderr != "" {
					t.Fatalf("%s builtin miss = (%q, %q, %d, %v), want silent 127", shell.name, out, stderr, code, err)
				}
				t.Logf("%s builtin miss: exit=%d, stdout and stderr empty", shell.name, code)
			}
			out, stderr, code, err := shell.run(t.Context(), dir, tc.prefix+isolateDockerProofPaths(dockerRuntimeProofCmd), env...)
			t.Logf("%s witness: stdout=%q stderr=%q exit=%d err=%v", shell.name, out, stderr, code, err)
			want := ""
			if tc.wantMarker {
				want = dockerRuntimeProofMarker + "\n"
			}
			if err != nil || code != tc.wantExit || out != want || stderr != "" {
				t.Errorf("witness = (%q, %q, %d, %v), want (%q, empty stderr, %d, nil)", out, stderr, code, err, want, tc.wantExit)
			}
		})
	}
}

// Execute the witness in the root SSH exec form: the configured account shell
// receives -c directly. Only the transport and host filesystem are simulated.
func TestServerCheckHandler_FreshRootAccountShellOffersInstall(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("bash is required for the fresh-host Bash control: %v", err)
	}
	for _, shell := range []dockerProofShell{{name: "bash", executable: bash}, requireDockerProofNonBashShell(t)} {
		t.Run(shell.name, func(t *testing.T) {
			root, emptyPath := t.TempDir(), t.TempDir()
			runShell := func(ctx context.Context, cmd string) (string, string, int, error) {
				return shell.run(ctx, root, cmd, "PATH="+emptyPath, "LC_ALL=C")
			}
			mock := &testMockSSHClient{
				cmdFunc: func(ctx context.Context, cmd string) (string, string, int, error) {
					switch {
					case isVersionProbe(cmd):
						return runShell(ctx, cmd)
					case isTelemtLookup(cmd):
						return runShell(ctx, strings.ReplaceAll(cmd, mtproxyl.DefaultCLIPath, "."+mtproxyl.DefaultCLIPath))
					default:
						return unexpectedLaneCommand("login")(ctx, cmd)
					}
				},
				sudoCmdFunc: func(ctx context.Context, cmd string) (string, string, int, error) {
					switch {
					case isRuntimeProof(cmd):
						out, stderr, code, err := runShell(ctx, isolateDockerProofPaths(cmd))
						t.Logf("root %s witness: stdout=%q stderr=%q exit=%d err=%v", shell.name, out, stderr, code, err)
						return out, stderr, code, err
					case strings.HasPrefix(cmd, "docker ps "):
						return "", "docker: not found", 127, nil
					default:
						return unexpectedLaneCommand("privileged")(ctx, cmd)
					}
				},
			}
			h, db, _ := setupTestHandlersWithMockSSH(t, mock)
			h.xrayMgr = xray.NewXrayManager(h.sshPool)
			h.naiveMgr = naive.NewNaiveManager(h.sshPool)
			serverID, err := db.CreateServer(t.Context(), &models.Server{
				Name: "Fresh host", Host: "192.0.2.1", SSHPort: 22, SSHUser: "root", Protocols: map[string]any{},
			})
			if err != nil {
				t.Fatal(err)
			}
			mock.serverID = &serverID
			body := postServerCheck(t, h, serverID)
			if body["connection"] != "ok" || body["docker_installed"] != false || body["not_measured"] != nil {
				t.Fatalf("fresh reachable host returned %v", body)
			}
			requireProtocolNames(t, body)
			assertTelemtNotFoundStatus(t, body)
			for _, proto := range []string{"awg", "vless", "naive"} {
				assertRuntimeMissingStatus(t, body, proto)
			}
			run, sudo := mock.recordedCommands()
			requireProofOnPrivilegedLaneOnly(t, run, sudo)
			requireLaneMatches(t, run, "login", "Telemt's own lookup", isTelemtLookup, 1)
			requireNoDockerInventory(t, sudo, "privileged")
			view := renderServerCheckSequence(t, []pageCheckState{{State: "fresh", Body: body}})["fresh"]
			dict := englishTranslations(t)
			for _, proto := range presentationProtocols {
				t.Logf("card %s: title=%q Install=%v", proto, view.card(proto).Title, view.card(proto).Install)
				assertNotInstalledCard(t, view, proto, dict)
			}
			t.Logf("toasts=%v", view.Toasts)
			assertCompleteToast(t, view, dict)
		})
	}
}
