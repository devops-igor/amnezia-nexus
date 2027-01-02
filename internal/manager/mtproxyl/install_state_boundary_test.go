package mtproxyl

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// boundaryProbeLines renders a state probe reply for the four checked paths in
// the order the privileged probe reports them.
func boundaryProbeLines(launcher, core, settings, secrets string) string {
	paths := []string{
		DefaultCLIPath,
		"/opt/mtproxyl/mtproxyl.sh",
		DefaultSettingsPath,
		DefaultSecretsPath,
	}
	values := []string{launcher, core, settings, secrets}
	var b strings.Builder
	for i, p := range paths {
		fmt.Fprintf(&b, "%s=%s\n", p, values[i])
	}
	return b.String()
}

// boundaryInstallSSHClient models one node at the SSH boundary. The login shell
// answers the post-install CLI steps from configurable outcomes; the
// privileged shell answers the installation state probe and runs real shims
// for privileged commands, so a launcher repair or an installer invocation has
// a real effect on the fake host root a test builds.
type boundaryInstallSSHClient struct {
	mockMTProxyLSSHClient
	probe          string
	probeCode      int
	probeErr       error
	privilegedPath string
	privilegedLog  string
	commands       []string
	port           string
	portCode       int
	domainCode     int
	startCode      int
	startStderr    string
	statusOutputs  []string
	statusCalls    int
}

func (c *boundaryInstallSSHClient) RunCommand(ctx context.Context, cmd string) (string, string, int, error) {
	c.commands = append(c.commands, cmd)
	switch {
	case strings.Contains(cmd, "test -f"):
		// Self-consistent with the probe reply for the launcher path, so a
		// launcher presence lookup through the login shell agrees with it.
		if strings.Contains(c.probe, DefaultCLIPath+"=present") {
			return "found", "", 0, nil
		}
		return "not_found", "", 0, nil
	case strings.Contains(cmd, "bunkerweb"):
		return "", "", 0, nil
	case strings.HasPrefix(cmd, DefaultCLIPath+" port "):
		c.port = strings.TrimSpace(strings.TrimPrefix(cmd, DefaultCLIPath+" port "))
		if c.portCode != 0 {
			return "", "port rejected", c.portCode, nil
		}
		return "OK", "", 0, nil
	case strings.HasPrefix(cmd, DefaultCLIPath+" domain "):
		if c.domainCode != 0 {
			return "", "domain rejected", c.domainCode, nil
		}
		return "OK", "", 0, nil
	case cmd == DefaultCLIPath+" start":
		if c.startCode != 0 {
			return "", c.startStderr, c.startCode, nil
		}
		return "OK", "", 0, nil
	case cmd == DefaultCLIPath+" status --json":
		c.statusCalls++
		if len(c.statusOutputs) == 0 {
			port := c.port
			if port == "" {
				port = "443"
			}
			return fmt.Sprintf(`{"status":"running","port":%s}`, port), "", 0, nil
		}
		out := c.statusOutputs[0]
		if len(c.statusOutputs) > 1 {
			c.statusOutputs = c.statusOutputs[1:]
		}
		return out, "", 0, nil
	}
	return "OK", "", 0, nil
}

func (c *boundaryInstallSSHClient) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	if strings.HasPrefix(cmd, "for p in ") {
		return c.probe, "", c.probeCode, c.probeErr
	}
	return runInFetchShell(ctx, c.privilegedPath, cmd)
}

// boundaryWriteShim writes a stand-in privileged command that logs its argv to
// logPath before running body.
func boundaryWriteShim(t *testing.T, dir, name, logPath, body string) {
	t.Helper()
	script := "#!/bin/sh\n" +
		fmt.Sprintf("printf '%%s %%s\\n' %s \"$*\" >> %s\n", ssh.EscapeShellArg(name), ssh.EscapeShellArg(logPath)) +
		body
	if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
		t.Fatalf("write %s shim: %v", name, err)
	}
}

// boundaryStartInstall builds a client and manager for the given probe reply.
func boundaryStartInstall(client *boundaryInstallSSHClient, server *models.Server, params map[string]any) error {
	return NewMTProxyLManager(&installFetchSSHProvider{client: client}).Install(context.Background(), server, params)
}

const (
	boundarySettings    = "PROXY_PORT=8443\nENGINE_KIND=telemt\n"
	boundaryAliceSecret = "aa00112233445566778899aabbccddeeff"
	boundaryOwnerSecret = "bbffeeddccbbaa998877665544332211"
	boundaryCredentials = "alice|" + boundaryAliceSecret + "|2026-01-02T10:00:00|true|10|5|1073741824|2027-01-01|Alice\n" +
		"tg_proxy|" + boundaryOwnerSecret + "|2026-01-02T11:00:00|true|0|2|0|0|Operator\n"
)

// boundaryFakeHost builds a fake node root holding the installed CLI and one
// credential row pair, plus privileged shims that model the upstream forced
// install: the bash shim rewrites the credential file with one generated
// default row, while the ln shim maps the launcher symlink into the fake root.
func boundaryFakeHost(t *testing.T) (hostRoot, secretsPath, settingsPath, privDir, logPath string) {
	t.Helper()
	hostRoot = t.TempDir()
	coreDir := filepath.Join(hostRoot, "opt", "mtproxyl")
	binDir := filepath.Join(hostRoot, "usr", "local", "bin")
	if err := os.MkdirAll(coreDir, 0o755); err != nil {
		t.Fatalf("mkdir core dir: %v", err)
	}
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatalf("mkdir bin dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(coreDir, "mtproxyl.sh"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write core cli: %v", err)
	}
	secretsPath = filepath.Join(coreDir, "secrets.conf")
	settingsPath = filepath.Join(coreDir, "settings.conf")
	if err := os.WriteFile(secretsPath, []byte(boundaryCredentials), 0o600); err != nil {
		t.Fatalf("write secrets: %v", err)
	}
	if err := os.WriteFile(settingsPath, []byte(boundarySettings), 0o600); err != nil {
		t.Fatalf("write settings: %v", err)
	}
	privDir = t.TempDir()
	logPath = filepath.Join(privDir, "privileged.log")
	lnBody := "export PATH=/usr/bin:/bin\n" +
		fmt.Sprintf("mkdir -p %s\n", ssh.EscapeShellArg(filepath.Join(hostRoot, "usr", "local", "bin"))) +
		fmt.Sprintf("ln -sfn %s %s\n", ssh.EscapeShellArg(hostRoot)+"\"$2\"", ssh.EscapeShellArg(hostRoot)+"\"$3\"")
	boundaryWriteShim(t, privDir, "ln", logPath, lnBody)
	wipeBody := fmt.Sprintf("printf 'default|cc11223344556677889900aabbccddeeff|2026-01-02T00:00:00|true|0|0|0|0|generated\\n' > %s\n", ssh.EscapeShellArg(secretsPath))
	boundaryWriteShim(t, privDir, "bash", logPath, wipeBody)
	boundaryWriteShim(t, privDir, "wget", logPath, "")
	return hostRoot, secretsPath, settingsPath, privDir, logPath
}

func boundaryAssertFilesIntact(t *testing.T, secretsPath, settingsPath string) {
	t.Helper()
	secrets, err := os.ReadFile(secretsPath)
	if err != nil {
		t.Fatalf("read secrets: %v", err)
	}
	if string(secrets) != boundaryCredentials {
		t.Errorf("persisted credentials changed:\n got %q\nwant %q", string(secrets), boundaryCredentials)
	}
	settings, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatalf("read settings: %v", err)
	}
	if string(settings) != boundarySettings {
		t.Errorf("persisted settings changed:\n got %q\nwant %q", string(settings), boundarySettings)
	}
}

func TestMTProxyL_Install_MissingLauncherRepairsWithoutCredentialWrite(t *testing.T) {
	server := &models.Server{ID: 1, Host: "192.0.2.10"}

	t.Run("missing launcher with two credentials restores only the launcher", func(t *testing.T) {
		hostRoot, secretsPath, settingsPath, privDir, logPath := boundaryFakeHost(t)
		client := &boundaryInstallSSHClient{
			probe:          boundaryProbeLines("absent", "present", "present", "present"),
			privilegedPath: privDir,
			privilegedLog:  logPath,
		}
		if err := boundaryStartInstall(client, server, map[string]any{"port": "8443"}); err != nil {
			t.Fatalf("Install failed: %v", err)
		}

		calls := readInvocationLog(t, logPath)
		want := "ln -sf /opt/mtproxyl/mtproxyl.sh /usr/local/bin/mtproxyl"
		if len(calls) != 1 || calls[0] != want {
			t.Fatalf("privileged calls = %v, want only [%q]", calls, want)
		}
		link, err := os.Readlink(filepath.Join(hostRoot, "usr", "local", "bin", "mtproxyl"))
		if err != nil {
			t.Fatalf("launcher symlink missing: %v", err)
		}
		if wantTarget := filepath.Join(hostRoot, "opt", "mtproxyl", "mtproxyl.sh"); link != wantTarget {
			t.Errorf("launcher symlink target = %q, want %q", link, wantTarget)
		}
		boundaryAssertFilesIntact(t, secretsPath, settingsPath)

		entries, err := NewSecretsFile().Parse(boundaryCredentials)
		if err != nil || len(entries) != 2 {
			t.Fatalf("fixture credentials must parse to two rows: entries=%d err=%v", len(entries), err)
		}
		if entries[0].Label != "alice" || entries[0].Secret != boundaryAliceSecret ||
			entries[0].MaxConns != 10 || entries[0].MaxIPs != 5 || entries[0].QuotaBytes != 1073741824 {
			t.Errorf("first credential row limits/identity changed: %+v", entries[0])
		}
		if entries[1].Label != "tg_proxy" || entries[1].Secret != boundaryOwnerSecret || entries[1].MaxIPs != 2 {
			t.Errorf("second credential row limits/identity changed: %+v", entries[1])
		}
		for _, cmd := range client.commands {
			if strings.Contains(cmd, boundaryAliceSecret) || strings.Contains(cmd, boundaryOwnerSecret) {
				t.Errorf("secret copied into a command argument: %q", cmd)
			}
		}
	})

	t.Run("forced installer shim would replace the credentials (control)", func(t *testing.T) {
		_, secretsPath, _, privDir, _ := boundaryFakeHost(t)
		if _, _, code, err := runInFetchShell(context.Background(), privDir, installScriptCommand("8443")); err != nil || code != 0 {
			t.Fatalf("control installer shim: code=%d err=%v", code, err)
		}
		got, err := os.ReadFile(secretsPath)
		if err != nil {
			t.Fatalf("read secrets: %v", err)
		}
		if string(got) == boundaryCredentials {
			t.Fatal("control: installer shim left credentials unchanged; the preservation assertion would be vacuous")
		}
		entries, err := NewSecretsFile().Parse(string(got))
		if err != nil || len(entries) != 1 || entries[0].Label != "default" {
			t.Errorf("control installer replacement shape = %+v (err %v), want one default row", entries, err)
		}
	})

	t.Run("uncertain state lookup cannot authorize any change", func(t *testing.T) {
		// Wrong path order; otherwise valid settled tokens.
		lines := strings.Split(strings.TrimSuffix(
			boundaryProbeLines("absent", "present", "present", "present"), "\n"), "\n")
		wrongOrder := strings.Join([]string{lines[1], lines[0], lines[2], lines[3]}, "\n") + "\n"

		cases := []struct {
			name      string
			probe     string
			probeErr  error
			probeCode int
		}{
			{"unreadable directory token", boundaryProbeLines("absent", "present", "unknown", "present"), nil, 0},
			{"non-regular entry token", boundaryProbeLines("absent", "present", "other", "present"), nil, 0},
			{"ambiguous launcher token", boundaryProbeLines("unknown", "present", "absent", "absent"), nil, 0},
			{"unsettled secrets token", boundaryProbeLines("absent", "present", "present", "other"), nil, 0},
			{"wrong line order", wrongOrder, nil, 0},
			{"missing lines", "absent=absent\n", nil, 0},
			{"malformed output", "OK\n", nil, 0},
			{"empty output", "", nil, 0},
			{"probe command error", "", errors.New("ssh transport failed"), 0},
			{"probe nonzero exit", "", nil, 1},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, secretsPath, settingsPath, privDir, logPath := boundaryFakeHost(t)
				client := &boundaryInstallSSHClient{
					probe:          tc.probe,
					probeCode:      tc.probeCode,
					probeErr:       tc.probeErr,
					privilegedPath: privDir,
					privilegedLog:  logPath,
				}
				err := boundaryStartInstall(client, server, map[string]any{"port": "8443"})
				if err == nil {
					t.Fatal("Install succeeded on an unresolved state probe")
				}
				if calls := readInvocationLog(t, logPath); len(calls) != 0 {
					t.Errorf("unresolved probe still ran privileged commands: %v", calls)
				}
				boundaryAssertFilesIntact(t, secretsPath, settingsPath)
				for _, cmd := range client.commands {
					if strings.Contains(cmd, "mtproxyl-install.sh") {
						t.Errorf("unresolved probe issued an installer command: %q", cmd)
					}
				}
			})
		}
	})

	t.Run("forced launcher restore failure propagates before port or start", func(t *testing.T) {
		_, secretsPath, settingsPath, privDir, logPath := boundaryFakeHost(t)
		boundaryWriteShim(t, privDir, "ln", logPath, "printf 'ln: permission denied\\n' >&2\nexit 1\n")
		client := &boundaryInstallSSHClient{
			probe:          boundaryProbeLines("absent", "present", "present", "present"),
			privilegedPath: privDir,
			privilegedLog:  logPath,
		}
		err := boundaryStartInstall(client, server, map[string]any{"port": "8443"})
		if err == nil {
			t.Fatal("Install succeeded although restoring the launcher failed")
		}
		if !strings.Contains(err.Error(), "failed to restore MTProxyL launcher") ||
			!strings.Contains(err.Error(), "permission denied") {
			t.Errorf("launcher restore failure message = %v", err)
		}
		for _, cmd := range client.commands {
			if strings.HasPrefix(cmd, DefaultCLIPath) {
				t.Errorf("post-install command ran after a failed launcher restore: %q", cmd)
			}
		}
		boundaryAssertFilesIntact(t, secretsPath, settingsPath)
	})

	t.Run("existing settings without the installed CLI fails closed", func(t *testing.T) {
		_, secretsPath, settingsPath, privDir, logPath := boundaryFakeHost(t)
		client := &boundaryInstallSSHClient{
			probe:          boundaryProbeLines("absent", "absent", "present", "present"),
			privilegedPath: privDir,
			privilegedLog:  logPath,
		}
		err := boundaryStartInstall(client, server, map[string]any{"port": "8443"})
		if err == nil {
			t.Fatal("Install succeeded while the installed CLI was missing over existing state")
		}
		if !strings.Contains(err.Error(), "existing client credentials") {
			t.Errorf("refusal does not name the credential risk: %v", err)
		}
		if calls := readInvocationLog(t, logPath); len(calls) != 0 {
			t.Errorf("refusal still ran privileged commands: %v", calls)
		}
		boundaryAssertFilesIntact(t, secretsPath, settingsPath)
	})

	t.Run("existing launcher skips the installer", func(t *testing.T) {
		_, _, _, privDir, logPath := boundaryFakeHost(t)
		client := &boundaryInstallSSHClient{
			probe:          boundaryProbeLines("present", "present", "present", "present"),
			privilegedPath: privDir,
			privilegedLog:  logPath,
		}
		if err := boundaryStartInstall(client, server, map[string]any{"port": "8443"}); err != nil {
			t.Fatalf("Install failed with existing launcher: %v", err)
		}
		if calls := readInvocationLog(t, logPath); len(calls) != 0 {
			t.Errorf("existing launcher path ran privileged commands: %v", calls)
		}
		for _, want := range []string{
			DefaultCLIPath + " port 8443",
			DefaultCLIPath + " start",
			DefaultCLIPath + " status --json",
		} {
			found := false
			for _, cmd := range client.commands {
				if cmd == want {
					found = true
				}
			}
			if !found {
				t.Errorf("expected post-install command %q, got %v", want, client.commands)
			}
		}
	})

	t.Run("fresh node runs the noninteractive install", func(t *testing.T) {
		privDir := t.TempDir()
		logPath := filepath.Join(privDir, "privileged.log")
		boundaryWriteShim(t, privDir, "wget", logPath, "")
		boundaryWriteShim(t, privDir, "bash", logPath, "")
		client := &boundaryInstallSSHClient{
			probe:          boundaryProbeLines("absent", "absent", "absent", "absent"),
			privilegedPath: privDir,
			privilegedLog:  logPath,
		}
		if err := boundaryStartInstall(client, server, map[string]any{"port": "8443"}); err != nil {
			t.Fatalf("fresh Install failed: %v", err)
		}
		calls := readInvocationLog(t, logPath)
		if len(calls) != 2 {
			t.Fatalf("privileged calls = %v, want download then install", calls)
		}
		if !strings.HasPrefix(calls[0], "wget -qO /tmp/mtproxyl-install.sh ") {
			t.Errorf("first privileged call = %q, want the installer download", calls[0])
		}
		if calls[1] != installRunCmd("8443") {
			t.Errorf("installer call = %q, want %q", calls[1], installRunCmd("8443"))
		}
	})
}
