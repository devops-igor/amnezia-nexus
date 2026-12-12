package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	gossh "golang.org/x/crypto/ssh"
)

// dnsSaveHost models one Docker host for the DNS configuration save: the saved
// file, the copy the container serves, the container's own checker, its restarts
// and the remote lock. Commands are delegated to the shared fixture and
// intercepted only where a test needs to observe or break one step.
type dnsSaveHost struct {
	client *testMockSSHClient
	path   string

	events   []string
	restarts int
	releases int

	checkAccepts bool
	failRestarts int
	restartAfter int
	running      bool
	lockFailure  bool

	// containerText, when set, is what a read of the container file returns:
	// the fixture serves text that differs from what was uploaded.
	containerText []byte
	// containerReadErr makes the container copy unreadable, which is what a
	// stalled or failing readback looks like from the handler.
	containerReadErr error
	// restart blocks or returns a specific error, modelling a stalled or
	// interrupted restart.
	restart func(ctx context.Context) (string, string, int, error)
}

const dnsFixturePath = "/opt/amnezia/dns/unbound.conf"

func newDNSSaveHost(t *testing.T) *dnsSaveHost {
	t.Helper()
	if path, ok := models.ConfigPathForProtocol("dns"); !ok || path != dnsFixturePath {
		t.Fatalf("fixture path %q does not match the panel's DNS path %q", dnsFixturePath, path)
	}
	host := &dnsSaveHost{
		client:       &testMockSSHClient{},
		path:         dnsFixturePath,
		checkAccepts: true,
		running:      true,
	}
	host.client.uploadedFiles = map[string][]byte{}
	host.client.cmdFunc = host.run
	return host
}

func (h *dnsSaveHost) hasEvent(event string) bool {
	for _, got := range h.events {
		if got == event {
			return true
		}
	}
	return false
}

func (h *dnsSaveHost) run(ctx context.Context, cmd string) (string, string, int, error) {
	switch {
	case strings.Contains(cmd, "guard_wait="):
		h.releases++
		return "", "", 0, nil
	case strings.Contains(cmd, "flock_path="):
		h.events = append(h.events, "lock")
		if h.lockFailure {
			return "", "lock unavailable", 2, nil
		}
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "docker restart"):
		h.events = append(h.events, "restart")
		h.restarts++
		if h.restart != nil {
			return h.restart(ctx)
		}
		if h.restarts <= h.failRestarts {
			return "", "restart failed", 1, nil
		}
		h.running = h.restarts > h.restartAfter
		return "amnezia-dns", "", 0, nil
	case strings.HasPrefix(cmd, "docker inspect"):
		if h.running {
			return "true false 4242\n", "", 0, nil
		}
		return "false false 0\n", "", 0, nil
	case strings.Contains(cmd, "unbound-checkconf"):
		h.events = append(h.events, "checkconf")
		if !h.checkAccepts {
			return "", "unbound-checkconf: error", 1, nil
		}
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "docker exec") && strings.Contains(cmd, "base64"):
		if h.containerReadErr != nil {
			return "", "no such file", 1, h.containerReadErr
		}
		if h.containerText != nil {
			return base64.StdEncoding.EncodeToString(h.containerText), "", 0, nil
		}
	}
	if out, errOut, code, err, handled := h.client.handleDNSConfigCommands(cmd); handled {
		if strings.HasPrefix(cmd, "docker cp") {
			h.events = append(h.events, "cp")
		}
		if strings.HasPrefix(cmd, "rm -f") {
			h.events = append(h.events, "rm")
		}
		return out, errOut, code, err
	}
	return "", "", 0, nil
}

func (h *dnsSaveHost) seed(t *testing.T, saved, serving string) {
	t.Helper()
	h.client.uploadedFiles[h.path] = []byte(saved)
	h.client.uploadedFiles[mockDNSContainerConfigPath] = []byte(serving)
}

// recordDNSSaveApplied seeds the record a completed, verified save leaves, so a
// fixture can start from a host whose configuration is known to be applied.
func recordDNSSaveApplied(t *testing.T, host *dnsSaveHost, text string) {
	t.Helper()
	sum := sha256.Sum256([]byte(text))
	host.client.uploadedFiles[host.path+rawConfigAppliedSuffix] = []byte(hex.EncodeToString(sum[:]) + "\n")
}

func setupDNSSaveTest(t *testing.T, host *dnsSaveHost) (http.Handler, int64) {
	t.Helper()
	h, db, _ := setupTestHandlersWithMockSSH(t, host.client)
	serverID, err := db.CreateServer(context.Background(), &models.Server{
		Name:      "dns-raw-config",
		Host:      "192.0.2.81",
		SSHUser:   "root",
		Protocols: map[string]any{"dns": map[string]any{"installed": true}},
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	return setupFullServerRouter(h), serverID
}

func performDNSSave(t *testing.T, router http.Handler, serverID int64, config string) *httptest.ResponseRecorder {
	t.Helper()
	return performServerConfigSave(t, router, serverID, "dns", config)
}

// TestRawConfigSaveDNSAppliesAndVerifiesExactly is the core contract: the save
// answers 200 only after the container was restarted and the text it serves was
// read back byte-for-byte, and the remote lock is taken before the first write.
func TestRawConfigSaveDNSAppliesAndVerifiesExactly(t *testing.T) {
	host := newDNSSaveHost(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	const updated = "server:\n  interface: 0.0.0.0@53\n  do-ip6: no\n"
	host.seed(t, applied, applied)
	router, serverID := setupDNSSaveTest(t, host)

	w := performDNSSave(t, router, serverID, updated)

	assertServerConfigResponse(t, w, http.StatusOK, "")
	if got := string(host.client.uploadedFiles[host.path]); got != updated {
		t.Fatalf("saved configuration = %q, want %q", got, updated)
	}
	if got := string(host.client.uploadedFiles[mockDNSContainerConfigPath]); got != updated {
		t.Fatalf("container configuration = %q, want %q", got, updated)
	}
	if host.restarts != 1 {
		t.Fatalf("DNS restarts = %d, want 1", host.restarts)
	}
	if len(host.events) == 0 || host.events[0] != "lock" {
		t.Fatalf("first remote operation = %q, want the remote lock", host.events)
	}
	if host.releases != 1 {
		t.Fatalf("remote lock releases = %d, want 1", host.releases)
	}
	if _, recorded := host.client.uploadedFiles[host.path+rawConfigAppliedSuffix]; !recorded {
		t.Fatal("a verified save did not record the applied text")
	}
}

func TestRawConfigSaveDNSRejectsConfigTheServiceCannotParse(t *testing.T) {
	host := newDNSSaveHost(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	host.seed(t, applied, applied)
	host.checkAccepts = false
	router, serverID := setupDNSSaveTest(t, host)

	w := performDNSSave(t, router, serverID, "server:\n  interface: not-a-valid-value\n")

	assertServerConfigResponse(t, w, http.StatusBadRequest, "validation_failed")
	if got := string(host.client.uploadedFiles[host.path]); got != applied {
		t.Fatalf("saved configuration changed despite a rejected apply: %q", got)
	}
	if got := string(host.client.uploadedFiles[mockDNSContainerConfigPath]); got != applied {
		t.Fatalf("container configuration changed despite a rejected apply: %q", got)
	}
	if host.restarts != 0 {
		t.Fatalf("rejected configuration restarted the DNS container %d time(s)", host.restarts)
	}
	if !host.hasEvent("checkconf") {
		t.Fatal("the container's own unbound-checkconf was not run against the candidate")
	}
}

func TestRawConfigSaveDNSUnhealthyReloadRestoresPrevious(t *testing.T) {
	host := newDNSSaveHost(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	const updated = "server:\n  interface: 0.0.0.0@53\n  do-ip6: no\n"
	host.seed(t, applied, applied)
	// The container started with the new file is unhealthy; the rollback
	// restart is healthy, so the operator learns the apply failed and the
	// previous configuration is serving again.
	host.restartAfter = 1
	router, serverID := setupDNSSaveTest(t, host)

	w := performDNSSave(t, router, serverID, updated)

	assertServerConfigResponse(t, w, http.StatusInternalServerError, "verify_failed")
	if got := string(host.client.uploadedFiles[host.path]); got != applied {
		t.Fatalf("saved configuration after restore = %q, want %q", got, applied)
	}
	if got := string(host.client.uploadedFiles[mockDNSContainerConfigPath]); got != applied {
		t.Fatalf("container configuration after restore = %q, want %q", got, applied)
	}
	if !host.running {
		t.Fatal("the DNS container was left unhealthy after the restore")
	}
}

func TestRawConfigSaveDNSDefiniteReloadFailureRestoresPrevious(t *testing.T) {
	host := newDNSSaveHost(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	const updated = "server:\n  interface: 0.0.0.0@53\n  do-ip6: no\n"
	host.seed(t, applied, applied)
	host.failRestarts = 1
	router, serverID := setupDNSSaveTest(t, host)

	w := performDNSSave(t, router, serverID, updated)

	assertServerConfigResponse(t, w, http.StatusInternalServerError, "reload_failed")
	if got := string(host.client.uploadedFiles[host.path]); got != applied {
		t.Fatalf("saved configuration after restore = %q, want %q", got, applied)
	}
	if !host.running || host.restarts < 2 {
		t.Fatalf("DNS container was not restored and restarted (running=%v restarts=%d)", host.running, host.restarts)
	}
}

// TestRawConfigSaveDNSExactReadback proves the save compares exactly what was
// uploaded: a configuration that ends with a newline, one that ends without it
// and one with blank boundaries all round-trip through the editor and are
// acknowledged without a second restart. A trimmed readback would report every
// ordinary configuration as a mismatch.
func TestRawConfigSaveDNSExactReadback(t *testing.T) {
	for _, tc := range []struct {
		name, text string
	}{
		{"final-LF", "server:\n  verbosity: 2\n"},
		{"blank-boundaries", "\nserver:\n  verbosity: 2\n\n"},
		{"no-final-LF", "server:\n  verbosity: 2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := newDNSSaveHost(t)
			const applied = "server:\n  verbosity: 1\n"
			host.seed(t, applied, applied)
			router, serverID := setupDNSSaveTest(t, host)

			// The editor reads the file the service applies.
			bodyGet, _ := json.Marshal(models.ProtocolRequest{Protocol: "dns"})
			reqGet := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/server_config", serverID), strings.NewReader(string(bodyGet)))
			reqGet = reqGet.WithContext(middleware.WithSession(reqGet.Context(), &models.SessionData{UserID: "config-admin", Role: models.RoleAdmin}))
			wGet := httptest.NewRecorder()
			router.ServeHTTP(wGet, reqGet)
			if wGet.Code != http.StatusOK {
				t.Fatalf("read configuration: status %d", wGet.Code)
			}
			var read struct{ Config string }
			if err := json.Unmarshal(wGet.Body.Bytes(), &read); err != nil {
				t.Fatalf("decode read: %v", err)
			}
			if read.Config != applied {
				t.Fatalf("editor read = %q, want the exact stored bytes %q", read.Config, applied)
			}

			for range 2 {
				assertServerConfigResponse(t, performDNSSave(t, router, serverID, tc.text), http.StatusOK, "")
				if got := string(host.client.uploadedFiles[host.path]); got != tc.text {
					t.Fatalf("saved configuration = %q, want %q", got, tc.text)
				}
				if got := string(host.client.uploadedFiles[mockDNSContainerConfigPath]); got != tc.text {
					t.Fatalf("container configuration = %q, want %q", got, tc.text)
				}
			}
			if host.restarts != 1 {
				t.Fatalf("DNS restarts = %d, want one apply and no reload on the repeat", host.restarts)
			}
		})
	}
}

// TestRawConfigSaveDNSRejectsDifferentContainerBytes proves the verification
// compares what the container serves, not only the file that was written: a
// container holding different text is a failed apply, and the previous
// configuration is restored.
func TestRawConfigSaveDNSRejectsDifferentContainerBytes(t *testing.T) {
	host := newDNSSaveHost(t)
	const applied = "server:\n  verbosity: 1\n"
	const candidate = "server:\n  verbosity: 2\n"
	host.seed(t, applied, applied)
	host.containerText = []byte(strings.TrimSuffix(candidate, "\n"))
	router, serverID := setupDNSSaveTest(t, host)

	w := performDNSSave(t, router, serverID, candidate)

	assertServerConfigResponse(t, w, http.StatusInternalServerError, "verify_failed")
	if got := string(host.client.uploadedFiles[host.path]); got != applied {
		t.Fatalf("saved configuration after compensation = %q, want %q", got, applied)
	}
	if _, certified := host.client.uploadedFiles[host.path+rawConfigAppliedSuffix]; certified {
		t.Fatal("a byte mismatch was certified as applied")
	}
}

func TestRawConfigSaveDNSRepeatIsNoOp(t *testing.T) {
	host := newDNSSaveHost(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	host.seed(t, applied, applied)
	recordDNSSaveApplied(t, host, applied)
	router, serverID := setupDNSSaveTest(t, host)

	w := performDNSSave(t, router, serverID, applied)

	assertServerConfigResponse(t, w, http.StatusOK, "")
	if host.restarts != 0 {
		t.Fatalf("repeated save restarted the DNS container %d time(s)", host.restarts)
	}
	if host.hasEvent("cp") || host.hasEvent("checkconf") {
		t.Fatalf("repeated save ran apply steps: %v", host.events)
	}
}

// TestRawConfigSaveDNSReappliesWhenContainerLagsTheSavedFile proves a matching
// saved file is not proof for a service that must be reloaded: a container
// recreated from its image runs the image default until the file is copied in.
func TestRawConfigSaveDNSReappliesWhenContainerLagsTheSavedFile(t *testing.T) {
	host := newDNSSaveHost(t)
	const applied = "server:\n  verbosity: 1\n"
	host.seed(t, applied, "server:\n  verbosity: 7\n")
	recordDNSSaveApplied(t, host, applied)
	router, serverID := setupDNSSaveTest(t, host)

	w := performDNSSave(t, router, serverID, applied)

	assertServerConfigResponse(t, w, http.StatusOK, "")
	if got := string(host.client.uploadedFiles[mockDNSContainerConfigPath]); got != applied {
		t.Fatalf("container configuration = %q, want %q", got, applied)
	}
	if host.restarts != 1 {
		t.Fatalf("DNS restarts = %d, want 1 for a container out of sync", host.restarts)
	}
}

func TestRawConfigSaveDNSUnreadableAppliedStateIsRefused(t *testing.T) {
	host := newDNSSaveHost(t)
	const applied = "server:\n  verbosity: 1\n"
	host.seed(t, applied, applied)
	recordDNSSaveApplied(t, host, applied)
	// The record exists but the container cannot be read, so "already applied"
	// is unproven and the save must refuse rather than restart blindly.
	host.containerReadErr = errors.New("sftp unavailable")
	router, serverID := setupDNSSaveTest(t, host)

	w := performDNSSave(t, router, serverID, applied)

	assertServerConfigResponse(t, w, http.StatusInternalServerError, "read_failed")
	if host.restarts != 0 {
		t.Fatalf("unreadable applied state restarted the container %d time(s)", host.restarts)
	}
}

func TestRawConfigSaveDNSLockRefusalIsReported(t *testing.T) {
	host := newDNSSaveHost(t)
	const applied = "server:\n  verbosity: 1\n"
	host.seed(t, applied, applied)
	host.lockFailure = true
	router, serverID := setupDNSSaveTest(t, host)

	w := performDNSSave(t, router, serverID, "server:\n  verbosity: 2\n")

	assertServerConfigResponse(t, w, http.StatusInternalServerError, "save_failed")
	if host.restarts != 0 || host.hasEvent("cp") {
		t.Fatalf("a refused lock still changed the host: %v", host.events)
	}
}

// TestRawConfigSaveDNSAmbiguousUploadWithoutAPreviousFile covers the same
// ambiguity on a host that had no saved file: the restore of an absent
// predecessor is a checked removal, and the candidate must not survive it.
func TestRawConfigSaveDNSAmbiguousUploadWithoutAPreviousFile(t *testing.T) {
	host := newDNSSaveHost(t)
	const serving = "server:\n  verbosity: 0\n"
	const candidate = "server:\n  verbosity: 2\n"
	host.client.uploadedFiles[mockDNSContainerConfigPath] = []byte(serving)
	host.client.uploadFn = func(_ context.Context, path string, content []byte) error {
		if path != host.path || string(content) != candidate {
			host.client.uploadedFiles[path] = content
			return nil
		}
		host.client.uploadedFiles[path] = content
		return errors.New("fixture acknowledgement lost")
	}
	router, serverID := setupDNSSaveTest(t, host)
	// The shared fixture seeds a provisioned host; this test models one that has
	// no saved file yet.
	delete(host.client.uploadedFiles, host.path)

	w := performDNSSave(t, router, serverID, candidate)

	assertServerConfigResponse(t, w, http.StatusInternalServerError, "save_failed")
	if _, present := host.client.uploadedFiles[host.path]; present {
		t.Fatal("the failed save left a file where the host had none")
	}
	if got := string(host.client.uploadedFiles[mockDNSContainerConfigPath]); got != serving {
		t.Fatalf("the serving configuration changed: %q", got)
	}
}

func TestRawConfigSaveDNSReadFailureIsRefused(t *testing.T) {
	host := newDNSSaveHost(t)
	host.client.fileExistsFn = func(context.Context, string) (bool, error) {
		return false, errors.New("sftp unavailable")
	}
	router, serverID := setupDNSSaveTest(t, host)

	w := performDNSSave(t, router, serverID, "server:\n  verbosity: 2\n")

	assertServerConfigResponse(t, w, http.StatusInternalServerError, "read_failed")
	if host.restarts != 0 {
		t.Fatalf("a failed read still restarted the container %d time(s)", host.restarts)
	}
}

// TestTelemtRawSaveKeepsWriteOnlyBehaviour pins the scope of this change: the
// telemt settings save keeps exactly its previous behaviour, with no lock, no
// reload and no verification, because its own verification work is tracked
// separately.
func TestTelemtRawSaveKeepsWriteOnlyBehaviour(t *testing.T) {
	client := &testMockSSHClient{}
	client.uploadedFiles = map[string][]byte{}
	client.cmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
		if strings.Contains(cmd, "flock_path=") || strings.Contains(cmd, "mtproxyl") {
			return "", "telemt save must not reach this path: " + cmd, 1, nil
		}
		return "", "", 0, nil
	}
	h, db, _ := setupTestHandlersWithMockSSH(t, client)
	serverID, err := db.CreateServer(context.Background(), &models.Server{
		Name: "telemt-raw-config", Host: "192.0.2.82", SSHUser: "root",
		Protocols: map[string]any{"telemt": map[string]any{"installed": true}},
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	router := setupFullServerRouter(h)
	const settings = "PROXY_PORT='8443'\n"

	w := performServerConfigSave(t, router, serverID, "telemt", settings)

	assertServerConfigResponse(t, w, http.StatusOK, "")
	if got := string(client.uploadedFiles["/opt/mtproxyl/settings.conf"]); got != settings {
		t.Fatalf("telemt settings = %q, want %q", got, settings)
	}
}

// TestRawConfigStepResponsesAreOneDecisionPerStep pins the response vocabulary
// structurally: every declared step answers, no two steps share an answer, and a
// step with no declared entry answers the generic failure instead of a
// neighboring step's answer.
func TestRawConfigStepResponsesAreOneDecisionPerStep(t *testing.T) {
	declared := []string{rawConfigStepValidate, rawConfigStepRefuse, rawConfigStepReload, rawConfigStepVerify}
	undeclared := []string{rawConfigStepStore, rawConfigStepApply, rawConfigStepRollback}

	seen := map[string]string{}
	for _, step := range declared {
		response := rawConfigStepFailedResponse(step)
		if response.code == "" || response.status == 0 {
			t.Fatalf("step %q has no declared response: %+v", step, response)
		}
		if owner, ok := seen[response.code]; ok {
			t.Fatalf("steps %q and %q share the answer %q", owner, step, response.code)
		}
		seen[response.code] = step
	}
	for _, step := range undeclared {
		if got := rawConfigStepFailedResponse(step); got.code != "save_failed" || got.status != http.StatusInternalServerError {
			t.Fatalf("undeclared step %q answered %+v, want the generic save failure", step, got)
		}
	}
}

// TestRawConfigOutcomeUnknownClassification pins the errors that leave the
// remote state unknown apart from the ones that report a definite step failure.
func TestRawConfigOutcomeUnknownClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"step failure", &rawConfigStepError{step: rawConfigStepReload, detail: "x"}, false},
		{"observed exit", fmt.Errorf("reload: %w", &gossh.ExitError{}), false},
		{"transport unknown", fmt.Errorf("%w: %w", ssh.ErrCommandOutcomeUnknown, io.EOF), true},
		{"missing terminal status", &gossh.ExitMissingError{}, true},
		{"transport timeout", ssh.ErrCommandTimeout, true},
		{"deadline", context.DeadlineExceeded, true},
		{"canceled", context.Canceled, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := rawConfigOutcomeUnknown(tc.err); got != tc.want {
				t.Fatalf("rawConfigOutcomeUnknown(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestRawConfigSaveDNSUnknownOutcomeKeepsRecoveryCopies proves a restart whose
// end was never observed is not reported as an observed failure, is not treated
// as an uninterrupted save, and does not delete the material recovery needs.
func TestRawConfigSaveDNSUnknownOutcomeKeepsRecoveryCopies(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"missing-terminal-status", &gossh.ExitMissingError{}},
		{"lost-exec-acknowledgement", fmt.Errorf("%w: %w", ssh.ErrCommandOutcomeUnknown, io.EOF)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := newDNSSaveHost(t)
			const applied = "server:\n  interface: 0.0.0.0@53\n"
			const updated = "server:\n  interface: 0.0.0.0@53\n  do-ip6: no\n"
			host.seed(t, applied, applied)
			host.restart = func(context.Context) (string, string, int, error) {
				return "", "", -1, tc.err
			}
			router, serverID := setupDNSSaveTest(t, host)

			w := performDNSSave(t, router, serverID, updated)
			body := w.Body.String()

			assertServerConfigResponse(t, w, http.StatusGatewayTimeout, "apply_timeout")
			if !strings.Contains(body, "may or may not be in effect") {
				t.Fatalf("an unknown outcome was not reported as unknown: %s", body)
			}
			if strings.Contains(body, "reload_failed") {
				t.Fatalf("an unknown outcome was reported as a definite failure: %s", body)
			}
			if got := string(host.client.uploadedFiles[host.path]); got != updated {
				t.Fatalf("the save restored over a restart it could not confirm: %q", got)
			}
			for _, suffix := range []string{rawConfigPendingSuffix, rawConfigBackupSuffix} {
				if _, retained := host.client.uploadedFiles[host.path+suffix]; !retained {
					t.Fatalf("recovery copy %q was not retained after an unknown outcome", suffix)
				}
			}
			if host.restarts != 1 {
				t.Fatalf("restart attempts = %d, want exactly 1 beside an unconfirmed one", host.restarts)
			}
			if host.releases != 1 {
				t.Fatalf("remote lock released %d times, want exactly 1", host.releases)
			}
			if _, certified := host.client.uploadedFiles[host.path+rawConfigAppliedSuffix]; certified {
				t.Fatal("a save with no confirmed outcome published the applied record")
			}
		})
	}
}

// TestRawConfigSaveDNSKnownFailureIsDefinite is the control beside it: a restart
// that reported a non-zero exit is settled, so it keeps the step answer and the
// restore, and it leaves no recovery copy behind.
func TestRawConfigSaveDNSKnownFailureIsDefinite(t *testing.T) {
	host := newDNSSaveHost(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	const updated = "server:\n  interface: 0.0.0.0@53\n  do-ip6: no\n"
	host.seed(t, applied, applied)
	// The first restart reports a definite failure; the compensating restart
	// succeeds, so the previous configuration is known to be serving again.
	host.failRestarts = 1
	router, serverID := setupDNSSaveTest(t, host)

	w := performDNSSave(t, router, serverID, updated)
	body := w.Body.String()

	assertServerConfigResponse(t, w, http.StatusInternalServerError, "reload_failed")
	if strings.Contains(body, "unknown") || strings.Contains(body, "may or may not be in effect") {
		t.Fatalf("a settled failure was reported as unknown: %s", body)
	}
	if got := string(host.client.uploadedFiles[host.path]); got != applied {
		t.Fatalf("previous configuration was not restored after a definite failure: %q", got)
	}
	if _, retained := host.client.uploadedFiles[host.path+rawConfigBackupSuffix]; retained {
		t.Fatal("a confirmed restore left its recovery copy behind")
	}
}

// TestRawConfigSaveDNSSecondUnconfirmedSaveKeepsRecoveryMaterial covers the
// repeated interruption: the first save leaves recovery copies because its
// restart was never confirmed, so the second attempt must be refused before it
// touches anything rather than overwriting the only known-good text.
func TestRawConfigSaveDNSSecondUnconfirmedSaveKeepsRecoveryMaterial(t *testing.T) {
	host := newDNSSaveHost(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	const updated = "server:\n  interface: 0.0.0.0@53\n  do-ip6: no\n"
	host.seed(t, applied, applied)
	host.restart = func(context.Context) (string, string, int, error) {
		return "", "", -1, fmt.Errorf("%w: %w", ssh.ErrCommandOutcomeUnknown, io.EOF)
	}
	router, serverID := setupDNSSaveTest(t, host)

	first := performDNSSave(t, router, serverID, updated)
	assertServerConfigResponse(t, first, http.StatusGatewayTimeout, "apply_timeout")
	restarts, copies := host.restarts, len(host.client.uploadedFiles)

	second := performDNSSave(t, router, serverID, updated)

	assertServerConfigResponse(t, second, http.StatusConflict, "apply_refused")
	if host.restarts != restarts {
		t.Fatalf("the refused retry restarted the container (%d -> %d)", restarts, host.restarts)
	}
	if got := string(host.client.uploadedFiles[host.path+rawConfigBackupSuffix]); got != applied {
		t.Fatalf("the retained container copy is %q, want the last known-good %q", got, applied)
	}
	if got := string(host.client.uploadedFiles[host.path+rawConfigBackupSuffix+".saved"]); got != applied {
		t.Fatalf("the retained saved copy is %q, want %q", got, applied)
	}
	if len(host.client.uploadedFiles) != copies {
		t.Fatalf("the refused retry changed the recovery material: %d files -> %d", copies, len(host.client.uploadedFiles))
	}
}

// TestRawConfigSaveDNSAmbiguousUpload proves an upload that returned an error
// after it may already have replaced the destination is never reported as an
// unchanged failure: the saved file is restored to the generation the save
// started from, and when that cannot be established the recovery copies stay.
func TestRawConfigSaveDNSAmbiguousUpload(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		committed, restoreFails bool
	}{
		{"before-write", false, false},
		{"lost-ack", true, false},
		{"recovery-failed", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			host := newDNSSaveHost(t)
			const old = "server:\n  verbosity: 1\n"
			const serving = "server:\n  verbosity: 0\n"
			const candidate = "server:\n  verbosity: 2\n"
			host.seed(t, old, serving)
			liveWrites := 0
			host.client.uploadFn = func(ctx context.Context, path string, content []byte) error {
				if path != host.path || string(content) != candidate {
					host.client.uploadedFiles[path] = content
					return nil
				}
				liveWrites++
				if tc.committed {
					host.client.uploadedFiles[path] = content
				}
				return errors.New("fixture acknowledgement lost")
			}
			var recoveryDeadline bool
			inner := host.run
			host.client.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
				if strings.HasPrefix(cmd, "cp -p ") && strings.Contains(cmd, " && mv ") {
					deadline, ok := ctx.Deadline()
					recoveryDeadline = ok && time.Until(deadline) > 0 && time.Until(deadline) <= time.Minute
					if tc.restoreFails {
						return "", "fixture restore failed", 1, nil
					}
					// The host file is the one the failed upload may have
					// replaced; the restore move puts the retained copy back.
					fields := strings.Fields(cmd)
					host.client.uploadedFiles[unquoteMockShellArg(fields[7])] = host.client.uploadedFiles[unquoteMockShellArg(fields[2])]
					return "", "", 0, nil
				}
				return inner(ctx, cmd)
			}
			router, serverID := setupDNSSaveTest(t, host)

			w := performDNSSave(t, router, serverID, candidate)

			assertServerConfigResponse(t, w, http.StatusInternalServerError, "save_failed")
			if liveWrites != 1 || host.restarts != 0 {
				t.Fatalf("upload-error path restarted %d time(s) after %d live write(s)", host.restarts, liveWrites)
			}
			if got := string(host.client.uploadedFiles[mockDNSContainerConfigPath]); got != serving {
				t.Fatalf("the serving configuration changed: %q", got)
			}
			if strings.Contains(w.Body.String(), "fixture ") {
				t.Fatal("response disclosed dependency output")
			}
			if tc.restoreFails {
				if _, retained := host.client.uploadedFiles[host.path+rawConfigBackupSuffix]; !retained {
					t.Fatal("unresolved recovery did not retain the captured container copy")
				}
				if !strings.Contains(w.Body.String(), "Recovery copies were retained") {
					t.Fatalf("unresolved recovery was not reported: %s", w.Body.String())
				}
			} else if got := string(host.client.uploadedFiles[host.path]); got != old {
				t.Fatalf("previous saved text was not restored: %q", got)
			}
			if tc.committed && !recoveryDeadline {
				t.Fatal("compensation did not receive an independent deadline")
			}
		})
	}
}

// TestRawConfigSaveDeadlineBeforeMutationChangesNothing covers an outcome nobody
// read before the first write: the lock was never confirmed, or the state the
// save starts from could not be read. Both are bounded timeouts, but neither may
// send the interrupted-save sentence, because no configuration was written.
func TestRawConfigSaveDeadlineBeforeMutationChangesNothing(t *testing.T) {
	for _, boundary := range []string{"lock", "initial-read"} {
		t.Run(boundary, func(t *testing.T) {
			host := newDNSSaveHost(t)
			host.client.fileExistsFn = func(_ context.Context, path string) (bool, error) {
				if boundary == "initial-read" {
					return false, context.DeadlineExceeded
				}
				_, ok := host.client.uploadedFiles[path]
				return ok, nil
			}
			inner := host.run
			host.client.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
				if boundary == "lock" && strings.Contains(cmd, "flock_path=") {
					return "", "", -1, ssh.ErrCommandTimeout
				}
				return inner(ctx, cmd)
			}
			router, serverID := setupDNSSaveTest(t, host)

			w := performDNSSave(t, router, serverID, "server:\n  verbosity: 2\n")
			body := w.Body.String()

			assertServerConfigResponse(t, w, http.StatusGatewayTimeout, "apply_timeout")
			if !strings.Contains(body, "Nothing was written") {
				t.Fatalf("a pre-mutation timeout must not imply the configuration changed: %s", body)
			}
			if strings.Contains(body, "may or may not be in effect") {
				t.Fatalf("a save that changed nothing was reported as an unknown effect: %s", body)
			}
			if host.restarts != 0 {
				t.Fatalf("a save that timed out before its first write restarted the container")
			}
		})
	}
}

// TestRawConfigSaveBoundedInsideRoutedDeadline proves the foreground work is
// budgeted against the request's own routed deadline, not the wider socket-write
// limit: with the real operation-timeout middleware, a stalled restart gives up
// early enough that the lock release and the response still happen inside the
// budget the caller waits for.
func TestRawConfigSaveBoundedInsideRoutedDeadline(t *testing.T) {
	const routeBudget = 900 * time.Millisecond
	host := newDNSSaveHost(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	host.seed(t, applied, applied)

	var childDeadline time.Time
	host.restart = func(ctx context.Context) (string, string, int, error) {
		childDeadline, _ = ctx.Deadline()
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
		return "", "docker restart still running", -1, ssh.ErrCommandTimeout
	}
	router, serverID := setupDNSSaveTest(t, host)
	routed := middleware.OperationTimeout(routeBudget)(router)

	started := time.Now()
	w := performDNSSave(t, routed, serverID, applied+"  do-ip6: no\n")
	elapsed := time.Since(started)
	parentDeadline := started.Add(routeBudget)

	if childDeadline.IsZero() {
		t.Fatal("the reload step ran without a deadline")
	}
	if !childDeadline.Before(parentDeadline.Add(-100 * time.Millisecond)) {
		t.Fatalf("foreground deadline %v leaves no margin inside the routed deadline %v", childDeadline, parentDeadline)
	}
	assertServerConfigResponse(t, w, http.StatusGatewayTimeout, "apply_timeout")
	if elapsed > routeBudget {
		t.Fatalf("the save answered after %v, past the %v routed budget", elapsed, routeBudget)
	}
	if host.releases != 1 {
		t.Fatalf("remote lock released %d times, want 1 inside the routed budget", host.releases)
	}

	// Control: an ordinary save inside the same budget still applies, verifies
	// and releases while the request is live. It runs on its own host because the
	// stalled save above deliberately left its recovery copies in place.
	control := newDNSSaveHost(t)
	control.seed(t, applied, applied)
	controlRouter, controlID := setupDNSSaveTest(t, control)
	controlRouted := middleware.OperationTimeout(routeBudget)(controlRouter)
	w = performDNSSave(t, controlRouted, controlID, applied+"  do-ip6: yes\n")
	assertServerConfigResponse(t, w, http.StatusOK, "")
	if control.releases != 1 {
		t.Fatalf("control remote lock releases = %d, want the ordinary save to release while live", control.releases)
	}
	if control.restarts != 1 {
		t.Fatalf("control DNS restarts = %d, want 1", control.restarts)
	}
}
