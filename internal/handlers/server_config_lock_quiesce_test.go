package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/naive"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// The quiesce-refusal operator surface: the real save handler, the real NaiveProxy and Xray
// managers and the actual generated lock command, with only the lock commands executed
// locally against a private lock root. Uploads, downloads and container restarts stay fixture
// counters, so a refusal can be shown to cause no remote write and a quiesced retry can be
// shown to perform exactly one.
//
// The previous behaviour of this path - a generic apply_failed response - is the finding these
// tests close: an operator could not tell a quiescence refusal from an invalid configuration.

// localLockRunner executes the generated lock commands of one test inside its own lock root
// and counts the executions.
type localLockRunner struct {
	t        *testing.T
	root     string
	executed int
}

func newLocalLockRunner(t *testing.T) *localLockRunner {
	t.Helper()
	for _, bin := range []string{"bash", "flock"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s is not available on this environment", bin)
		}
	}
	root := filepath.Join(t.TempDir(), "locks")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatalf("create private lock root: %v", err)
	}
	return &localLockRunner{t: t, root: root}
}

// lockPath returns the canonical lock path the managers use for a server, redirected into the
// private root.
func (l *localLockRunner) lockPath(serverID int64) string {
	return filepath.Join(l.root, fmt.Sprintf("amnezia_awg_server_%d.lock", serverID))
}

// legacyGatePath returns the old-format gate directory for the same resource.
func (l *localLockRunner) legacyGatePath(serverID int64) string {
	return l.lockPath(serverID) + ".gate"
}

// seedFreshLegacyGate stages the state an interrupted older panel leaves behind: an old-format
// gate directory that still looks live because its ownership record is recent.
func (l *localLockRunner) seedFreshLegacyGate(serverID int64) string {
	l.t.Helper()
	gatePath := l.legacyGatePath(serverID)
	if err := os.MkdirAll(gatePath, 0o755); err != nil {
		l.t.Fatalf("create legacy gate directory: %v", err)
	}
	record := fmt.Sprintf("legacy-live-owner %d\n", time.Now().Unix())
	if err := os.WriteFile(filepath.Join(gatePath, "owner"), []byte(record), 0o644); err != nil {
		l.t.Fatalf("write legacy gate owner record: %v", err)
	}
	return gatePath
}

// attach routes lock commands through the local runner and leaves every other command with the
// fixture's own handler.
func (l *localLockRunner) attach(client *testMockSSHClient) {
	inner := client.cmdFunc
	client.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		if isLockCommand(cmd) {
			return l.run(ctx, cmd)
		}
		if inner == nil {
			return "", "", 0, nil
		}
		return inner(ctx, cmd)
	}
}

// isLockCommand recognises the acquisition, heartbeat and release commands of the remote lock.
func isLockCommand(cmd string) bool {
	return strings.Contains(cmd, "amnezia_awg_") &&
		(strings.Contains(cmd, "flock_path=") || strings.Contains(cmd, "cur_owner="))
}

func (l *localLockRunner) run(ctx context.Context, cmd string) (string, string, int, error) {
	l.executed++
	redirected := strings.ReplaceAll(cmd, "/tmp/amnezia_awg_", l.root+"/amnezia_awg_")
	c := exec.CommandContext(ctx, "bash", "-c", redirected)
	var out, errOut strings.Builder
	c.Stdout, c.Stderr = &out, &errOut
	err := c.Run()
	if err == nil {
		return out.String(), errOut.String(), 0, nil
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		l.t.Fatalf("local lock command did not run: %v (stderr=%s)", err, errOut.String())
	}
	return out.String(), errOut.String(), exitErr.ExitCode(), nil
}

// responseDetail decodes the operator-facing detail of an error response.
func responseDetail(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var response struct {
		Error  string `json:"error"`
		Detail string `json:"detail"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode error response: %v", err)
	}
	return response.Detail
}

// TestSaveServerConfigHandlerQuiesceRefusalIsActionable is the operator regression for both
// affected protocols: a valid configuration, a fresh old-format gate directory on the target,
// and the message the administrator actually needs.
func TestSaveServerConfigHandlerQuiesceRefusalIsActionable(t *testing.T) {
	cases := []struct {
		name       string
		protocol   string
		configPath string
		original   string
		applyMark  string
	}{
		{
			name:       "naive",
			protocol:   models.ProtocolNaive,
			configPath: naive.NaiveCaddyfilePath,
			original:   testNaiveConfig,
			applyMark:  "caddy reload",
		},
		{
			name:       "xray",
			protocol:   models.ProtocolVLESS,
			configPath: xray.XrayConfigPath,
			original:   `{"inbounds":[],"outbounds":[]}`,
			applyMark:  "docker restart",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			remote := newConfigApplyMock(tc.configPath, tc.original, tc.applyMark, false)
			locks := newLocalLockRunner(t)
			locks.attach(remote.client)
			router, serverID := setupServerConfigHandlerTest(t, remote.client)

			gatePath := locks.seedFreshLegacyGate(serverID)

			w := performServerConfigSave(t, router, serverID, tc.protocol, testRawConfigForProtocol(tc.protocol))

			assertServerConfigResponse(t, w, http.StatusConflict, "remote_lock_quiesce_required")
			detail := responseDetail(t, w)
			if detail != remoteLockQuiesceDetail {
				t.Fatalf("operator detail = %q, want the fixed instruction %q", detail, remoteLockQuiesceDetail)
			}
			if strings.Contains(detail, "/tmp/") || strings.Contains(detail, ".gate") ||
				strings.Contains(detail, "cannot be proven stale") {
				t.Fatalf("operator detail carries remote command output: %q", detail)
			}

			// A refusal must not touch the target: no upload, no download, no restart, no
			// canonical lock, and the legacy directory is preserved for the operator.
			if remote.uploads != 0 || remote.downloads != 0 || remote.applies != 0 {
				t.Fatalf("refusal performed remote work: uploads=%d downloads=%d restarts=%d",
					remote.uploads, remote.downloads, remote.applies)
			}
			if locks.executed == 0 {
				t.Fatal("the fixture never executed the generated lock command, so the refusal was not exercised")
			}
			if _, err := os.Lstat(locks.lockPath(serverID)); !os.IsNotExist(err) {
				t.Fatalf("refusal created the canonical remote lock: %v", err)
			}
			if fi, err := os.Lstat(gatePath); err != nil || !fi.IsDir() {
				t.Fatalf("refusal removed or retyped the legacy gate directory: %v", err)
			}

			// Control: once the host is quiesced the identical request succeeds and writes.
			if err := os.RemoveAll(gatePath); err != nil {
				t.Fatalf("clear legacy gate directory for the control: %v", err)
			}
			w = performServerConfigSave(t, router, serverID, tc.protocol, testRawConfigForProtocol(tc.protocol))
			assertServerConfigResponse(t, w, http.StatusOK, "")
			if remote.uploads != 1 || remote.downloads != 1 || remote.applies != 1 {
				t.Fatalf("quiesced retry did not perform exactly one apply: uploads=%d downloads=%d restarts=%d",
					remote.uploads, remote.downloads, remote.applies)
			}
			if _, err := os.Lstat(locks.lockPath(serverID)); !os.IsNotExist(err) {
				t.Fatalf("the coordinated release did not remove the canonical remote lock: %v", err)
			}
		})
	}
}

// TestSaveServerConfigHandlerUnrelatedFailureKeepsGenericResponse proves the new mapping is
// narrow: a failure that is not a quiesce refusal keeps the response it always had, so the
// operator still cannot mistake an ordinary apply failure for a quiescence condition.
func TestSaveServerConfigHandlerUnrelatedFailureKeepsGenericResponse(t *testing.T) {
	remote := newConfigApplyMock(xray.XrayConfigPath, `{"inbounds":[],"outbounds":[]}`, "docker restart", false)
	locks := newLocalLockRunner(t)
	locks.attach(remote.client)
	router, serverID := setupServerConfigHandlerTest(t, remote.client)

	remote.client.uploadFn = func(context.Context, string, []byte) error {
		return errors.New("simulated upload failure")
	}

	w := performServerConfigSave(t, router, serverID, models.ProtocolVLESS, testXrayConfig)

	assertServerConfigResponse(t, w, http.StatusInternalServerError, "apply_failed")
	if detail := responseDetail(t, w); detail != "Failed to apply config" {
		t.Fatalf("unrelated failure detail = %q, want the existing generic message", detail)
	}
}
