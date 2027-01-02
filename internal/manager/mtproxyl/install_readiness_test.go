package mtproxyl

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestMTProxyL_Install_RequiresSettledRunningOnEffectivePort(t *testing.T) {
	server := &models.Server{ID: 1, Host: "192.0.2.11"}

	newFreshClient := func(t *testing.T, installerCode int, installerStderr string) *boundaryInstallSSHClient {
		t.Helper()
		privDir := t.TempDir()
		logPath := filepath.Join(privDir, "privileged.log")
		boundaryWriteShim(t, privDir, "wget", logPath, "")
		bashBody := ""
		if installerCode != 0 || installerStderr != "" {
			bashBody = fmt.Sprintf("printf '%%s\\n' %s >&2\nexit %d\n", ssh.EscapeShellArg(installerStderr), installerCode)
		}
		boundaryWriteShim(t, privDir, "bash", logPath, bashBody)
		return &boundaryInstallSSHClient{
			probe:          boundaryProbeLines("absent", "absent", "absent", "absent"),
			privilegedPath: privDir,
			privilegedLog:  logPath,
		}
	}

	t.Run("free port positive", func(t *testing.T) {
		client := newFreshClient(t, 0, "")
		if err := boundaryStartInstall(client, server, map[string]any{"port": "8443"}); err != nil {
			t.Fatalf("Install failed on a free port: %v", err)
		}
		if client.port != "8443" {
			t.Errorf("effective port = %q, want 8443", client.port)
		}
		calls := readInvocationLog(t, client.privilegedLog)
		if len(calls) != 2 || calls[1] != installRunCmd("8443") {
			t.Errorf("privileged calls = %v, want download then %q", calls, installRunCmd("8443"))
		}
	})

	t.Run("failed start is not published as success", func(t *testing.T) {
		client := newFreshClient(t, 0, "")
		client.startCode = 1
		client.startStderr = "bind failed: address already in use"
		client.statusOutputs = []string{`{"status":"running","port":8443}`}
		err := boundaryStartInstall(client, server, map[string]any{"port": "8443"})
		if err == nil {
			t.Fatal("Install returned success after a failed start")
		}
		if !strings.Contains(err.Error(), "failed to start MTProxyL") || !strings.Contains(err.Error(), "bind failed") {
			t.Errorf("start failure message = %v", err)
		}
		if client.statusCalls != 0 {
			t.Errorf("readiness polled %d times after a failed start", client.statusCalls)
		}
	})

	t.Run("zero exit install with a not running service is not success", func(t *testing.T) {
		client := newFreshClient(t, 0, "")
		client.statusOutputs = []string{`{"status":"stopped","port":8443}`}
		err := boundaryStartInstall(client, server, map[string]any{"port": "8443"})
		if err == nil {
			t.Fatal("Install returned success when the service never reported running")
		}
		if !strings.Contains(err.Error(), "is not running on port 8443") {
			t.Errorf("readiness failure message = %v", err)
		}
		if client.statusCalls != 3 {
			t.Errorf("readiness polls = %d, want the bounded 3", client.statusCalls)
		}
		if !strings.Contains(strings.Join(client.commands, ";"), DefaultCLIPath+" port 8443") {
			t.Errorf("post-install port step did not run: %v", client.commands)
		}
	})

	t.Run("unreadable status output is not ready", func(t *testing.T) {
		client := newFreshClient(t, 0, "")
		client.statusOutputs = []string{`{"status":`}
		err := boundaryStartInstall(client, server, map[string]any{"port": "8443"})
		if err == nil {
			t.Fatal("Install returned success when the status query failed")
		}
		if !strings.Contains(err.Error(), "is not running on port 8443") {
			t.Errorf("status failure message = %v", err)
		}
		if client.statusCalls != 3 {
			t.Errorf("readiness polls = %d, want the bounded 3", client.statusCalls)
		}
	})

	t.Run("cancelled context stops the readiness wait", func(t *testing.T) {
		client := newFreshClient(t, 0, "")
		// Existing launcher: no privileged step runs, so the readiness wait is
		// the only place the cancelled context can stop the install.
		client.probe = boundaryProbeLines("present", "present", "present", "present")
		client.statusOutputs = []string{`{"status":"stopped","port":8443}`}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		err := NewMTProxyLManager(&installFetchSSHProvider{client: client}).
			Install(ctx, server, map[string]any{"port": "8443"})
		if err == nil {
			t.Fatal("Install returned success on a cancelled context")
		}
		if !strings.Contains(err.Error(), "is not running on port 8443") ||
			!strings.Contains(err.Error(), "context canceled") {
			t.Errorf("cancelled readiness message = %v", err)
		}
		if client.statusCalls != 1 {
			t.Errorf("readiness polls = %d, want the first check only", client.statusCalls)
		}
	})

	t.Run("running on another port is not ready", func(t *testing.T) {
		client := newFreshClient(t, 0, "")
		client.statusOutputs = []string{`{"status":"running","port":443}`}
		err := boundaryStartInstall(client, server, map[string]any{"port": "8443"})
		if err == nil {
			t.Fatal("Install returned success when status reported the wrong port")
		}
		if !strings.Contains(err.Error(), "reported port 443, want 8443") {
			t.Errorf("port mismatch message = %v", err)
		}
	})

	t.Run("readiness accepts a later running observation", func(t *testing.T) {
		client := newFreshClient(t, 0, "")
		client.statusOutputs = []string{
			`{"status":"stopped","port":8443}`,
			`{"status":"running","port":8443}`,
		}
		if err := boundaryStartInstall(client, server, map[string]any{"port": "8443"}); err != nil {
			t.Fatalf("Install failed although the service reached running: %v", err)
		}
		if client.statusCalls != 2 {
			t.Errorf("readiness polls = %d, want 2", client.statusCalls)
		}
	})

	t.Run("domain failure propagates", func(t *testing.T) {
		client := newFreshClient(t, 0, "")
		client.domainCode = 1
		err := boundaryStartInstall(client, server, map[string]any{"port": "8443", "tls_domain": "example.com"})
		if err == nil {
			t.Fatal("Install returned success after the domain step failed")
		}
		if !strings.Contains(err.Error(), "failed to set FakeTLS domain") {
			t.Errorf("domain failure message = %v", err)
		}
		for _, cmd := range client.commands {
			if cmd == DefaultCLIPath+" start" {
				t.Errorf("start ran after the domain step failed: %v", client.commands)
			}
		}
	})

	t.Run("port failure propagates", func(t *testing.T) {
		client := newFreshClient(t, 0, "")
		client.portCode = 1
		err := boundaryStartInstall(client, server, map[string]any{"port": "8443"})
		if err == nil {
			t.Fatal("Install returned success after the port step failed")
		}
		if !strings.Contains(err.Error(), "failed to set port 8443") {
			t.Errorf("port failure message = %v", err)
		}
		for _, cmd := range client.commands {
			if cmd == DefaultCLIPath+" start" {
				t.Errorf("start ran after the port step failed: %v", client.commands)
			}
		}
	})

	t.Run("genuine installer failure stays distinct", func(t *testing.T) {
		client := newFreshClient(t, 1, "installer: upstream download failed")
		err := boundaryStartInstall(client, server, map[string]any{"port": "8443"})
		if err == nil {
			t.Fatal("Install returned success after a nonzero installer exit")
		}
		if !strings.Contains(err.Error(), "failed to install MTProxyL") ||
			!strings.Contains(err.Error(), "installer: upstream download failed") {
			t.Errorf("installer failure message = %v", err)
		}
		if strings.Contains(err.Error(), "not running on port") {
			t.Errorf("nonzero installer failure was conflated with a readiness failure: %v", err)
		}
		for _, cmd := range client.commands {
			if strings.HasPrefix(cmd, DefaultCLIPath) {
				t.Errorf("post-install command ran after installer failure: %q", cmd)
			}
		}
	})
}
