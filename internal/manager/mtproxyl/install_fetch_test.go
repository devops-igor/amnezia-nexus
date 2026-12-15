package mtproxyl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const (
	testInstallScriptURL = "https://raw.githubusercontent.com/Liafanx/MTProxyL/main/install.sh"
	testInstallRunCmd    = "bash /tmp/mtproxyl-install.sh"
	testInstallWgetCall  = "wget -qO /tmp/mtproxyl-install.sh " + testInstallScriptURL
	testInstallCurlCall  = "curl -fsSL -o /tmp/mtproxyl-install.sh " + testInstallScriptURL
)

// fetchShim describes one stand-in downloader (or bash) executable placed on a
// modeled PATH. Running it logs "<name> <args>" to the environment's log file,
// optionally writes stderr, and exits with code.
type fetchShim struct {
	name   string
	code   int
	stderr string
}

// installFetchSSHClient models an SSH host with two execution environments:
// RunCommand runs in the login shell, RunSudoCommand in the privileged shell
// behind sudo (which has its own PATH, e.g. secure_path). Downloader lookups
// and the fetch itself execute under real bash against the stand-in
// executables, so the tool the shell finds is the tool that actually runs and
// which one ran is observed rather than string-matched. The login shell never
// invokes a real command for its other work; any downloader probe it receives
// is recorded and resolved against the login PATH.
type installFetchSSHClient struct {
	mockMTProxyLSSHClient
	loginPath      string
	loginLog       string
	privilegedPath string
	privilegedLog  string
	loginProbes    []string
}

// shimPath creates a PATH directory containing the given shims, each logging
// its invocation to logPath. An empty shim list yields a PATH with no tools.
func shimPath(t *testing.T, logPath string, shims ...fetchShim) string {
	t.Helper()
	dir := t.TempDir()
	for _, shim := range shims {
		var script strings.Builder
		script.WriteString("#!/bin/sh\n")
		fmt.Fprintf(&script, "printf '%%s %%s\\n' %s \"$*\" >> %s\n",
			ssh.EscapeShellArg(shim.name), ssh.EscapeShellArg(logPath))
		if shim.stderr != "" {
			fmt.Fprintf(&script, "printf '%%s\\n' %s >&2\n", ssh.EscapeShellArg(shim.stderr))
		}
		fmt.Fprintf(&script, "exit %d\n", shim.code)
		if err := os.WriteFile(filepath.Join(dir, shim.name), []byte(script.String()), 0o755); err != nil {
			t.Fatalf("write %s shim: %v", shim.name, err)
		}
	}
	return dir
}

// newInstallFetchClient builds a host whose login shell and privileged shell
// expose the given tools independently. A bash stand-in is always present in
// the privileged PATH so the installer invocation is recorded instead of run.
func newInstallFetchClient(t *testing.T, login, privileged []fetchShim) *installFetchSSHClient {
	t.Helper()
	dir := t.TempDir()
	loginLog := filepath.Join(dir, "login.log")
	privilegedLog := filepath.Join(dir, "privileged.log")
	privilegedTools := append([]fetchShim{{name: "bash"}}, privileged...)
	return &installFetchSSHClient{
		loginPath:      shimPath(t, loginLog, login...),
		loginLog:       loginLog,
		privilegedPath: shimPath(t, privilegedLog, privilegedTools...),
		privilegedLog:  privilegedLog,
	}
}

// runInFetchShell runs cmd in a fresh bash whose only PATH entry is path.
func runInFetchShell(ctx context.Context, path, cmd string) (string, string, int, error) {
	shell := exec.CommandContext(ctx, "/bin/bash", "--noprofile", "--norc", "-c", cmd)
	shell.Env = []string{"PATH=" + path, "LC_ALL=C"}
	var stdout, stderr strings.Builder
	shell.Stdout, shell.Stderr = &stdout, &stderr
	err := shell.Run()
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return stdout.String(), stderr.String(), exitErr.ExitCode(), nil
	}
	if err != nil {
		return stdout.String(), stderr.String(), -1, err
	}
	return stdout.String(), stderr.String(), 0, nil
}

func (c *installFetchSSHClient) RunCommand(ctx context.Context, cmd string) (string, string, int, error) {
	c.commandsRun = append(c.commandsRun, cmd)
	if strings.HasPrefix(cmd, "command -v ") {
		c.loginProbes = append(c.loginProbes, cmd)
		return runInFetchShell(ctx, c.loginPath, cmd)
	}
	if strings.Contains(cmd, "test -f") {
		return "not_found", "", 0, nil
	}
	return "OK", "", 0, nil
}

func (c *installFetchSSHClient) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	return runInFetchShell(ctx, c.privilegedPath, cmd)
}

func readInvocationLog(t *testing.T, logPath string) []string {
	t.Helper()
	data, err := os.ReadFile(logPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatalf("read invocation log: %v", err)
	}
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "\n")
}

func installFetchManager(client *installFetchSSHClient) *MTProxyLManager {
	return NewMTProxyLManager(&installFetchSSHProvider{client: client})
}

type installFetchSSHProvider struct {
	client ssh.SSHClient
}

func (p *installFetchSSHProvider) Get(ctx context.Context, server *models.Server) (ssh.SSHClient, error) {
	return p.client, nil
}

// assertLoginShellUsedForNothing checks the downloader lookup and the download
// did not go through the unprivileged login shell.
func assertLoginShellUsedForNothing(t *testing.T, client *installFetchSSHClient) {
	t.Helper()
	if len(client.loginProbes) != 0 {
		t.Errorf("downloader lookup must not run in the login shell: %v", client.loginProbes)
	}
	if calls := readInvocationLog(t, client.loginLog); len(calls) != 0 {
		t.Errorf("no downloader may be resolved or run through the login shell, got %v", calls)
	}
}

func assertPrivilegedCalls(t *testing.T, client *installFetchSSHClient, want ...string) {
	t.Helper()
	got := readInvocationLog(t, client.privilegedLog)
	if len(got) != len(want) {
		t.Fatalf("privileged shell calls: expected %v, got %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("privileged shell call %d: expected %q, got %q", i, want[i], got[i])
		}
	}
}

func TestMTProxyL_Install_FetchesWithWget(t *testing.T) {
	ctx := context.Background()
	server := &models.Server{ID: 1, Host: "1.2.3.4"}
	present := []fetchShim{{name: "wget"}, {name: "curl"}}

	t.Run("uses wget and then runs the script", func(t *testing.T) {
		client := newInstallFetchClient(t, present, present)
		if err := installFetchManager(client).Install(ctx, server, map[string]any{"port": "443"}); err != nil {
			t.Fatalf("Install failed: %v", err)
		}
		assertLoginShellUsedForNothing(t, client)
		assertPrivilegedCalls(t, client, testInstallWgetCall, testInstallRunCmd)
	})

	t.Run("failed download does not run the script", func(t *testing.T) {
		client := newInstallFetchClient(t, present, []fetchShim{
			{name: "wget", code: 1, stderr: "wget: unable to resolve host address"},
			{name: "curl"},
		})
		err := installFetchManager(client).Install(ctx, server, map[string]any{"port": "443"})
		if err == nil {
			t.Fatal("expected error when the download fails")
		}
		if !strings.Contains(err.Error(), "failed to download MTProxyL install script") {
			t.Errorf("expected download failure message, got %v", err)
		}
		if !strings.Contains(err.Error(), "unable to resolve host address") {
			t.Errorf("expected download stderr in error, got %v", err)
		}
		assertLoginShellUsedForNothing(t, client)
		assertPrivilegedCalls(t, client, testInstallWgetCall)
	})
}

func TestMTProxyL_Install_FetchesWithCurl(t *testing.T) {
	ctx := context.Background()
	server := &models.Server{ID: 1, Host: "1.2.3.4"}
	curlOnly := []fetchShim{{name: "curl"}}

	client := newInstallFetchClient(t, curlOnly, curlOnly)
	if err := installFetchManager(client).Install(ctx, server, map[string]any{"port": "443"}); err != nil {
		t.Fatalf("Install failed: %v", err)
	}
	assertLoginShellUsedForNothing(t, client)
	assertPrivilegedCalls(t, client, testInstallCurlCall, testInstallRunCmd)
}

func TestMTProxyL_Install_NoDownloader(t *testing.T) {
	ctx := context.Background()
	server := &models.Server{ID: 1, Host: "1.2.3.4"}

	client := newInstallFetchClient(t, nil, nil)
	err := installFetchManager(client).Install(ctx, server, map[string]any{"port": "443"})
	if err == nil {
		t.Fatal("expected error when neither wget nor curl is available")
	}
	if !strings.Contains(err.Error(), "neither wget nor curl") {
		t.Errorf("expected error naming both missing tools, got %v", err)
	}
	assertLoginShellUsedForNothing(t, client)
	assertPrivilegedCalls(t, client)
	for _, cmd := range client.commandsRun {
		if strings.Contains(cmd, "mtproxyl-install.sh") {
			t.Errorf("no command mentioning the install script may run from the login shell, got %q", cmd)
		}
	}
}

func TestMTProxyL_Install_DownloaderUsesPrivilegedShell(t *testing.T) {
	ctx := context.Background()
	server := &models.Server{ID: 1, Host: "1.2.3.4", SSHUser: "ubuntu"}

	tests := []struct {
		name           string
		login          []fetchShim
		privileged     []fetchShim
		wantPrivileged []string
		wantErr        string
	}{
		{
			name:           "wget visible only under sudo is used",
			privileged:     []fetchShim{{name: "wget"}},
			wantPrivileged: []string{testInstallWgetCall, testInstallRunCmd},
		},
		{
			name:           "wget only in the login shell does not preempt privileged curl",
			login:          []fetchShim{{name: "wget"}},
			privileged:     []fetchShim{{name: "curl"}},
			wantPrivileged: []string{testInstallCurlCall, testInstallRunCmd},
		},
		{
			name:           "both visible under sudo prefer wget",
			login:          []fetchShim{{name: "wget"}, {name: "curl"}},
			privileged:     []fetchShim{{name: "wget"}, {name: "curl"}},
			wantPrivileged: []string{testInstallWgetCall, testInstallRunCmd},
		},
		{
			name:    "login shell downloaders are not used when sudo has none",
			login:   []fetchShim{{name: "wget"}, {name: "curl"}},
			wantErr: "neither wget nor curl",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			client := newInstallFetchClient(t, tc.login, tc.privileged)
			err := installFetchManager(client).Install(ctx, server, map[string]any{"port": "443"})
			assertLoginShellUsedForNothing(t, client)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q", tc.wantErr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Errorf("expected error containing %q, got %v", tc.wantErr, err)
				}
				assertPrivilegedCalls(t, client)
				return
			}
			if err != nil {
				t.Fatalf("Install failed: %v", err)
			}
			assertPrivilegedCalls(t, client, tc.wantPrivileged...)
		})
	}
}
