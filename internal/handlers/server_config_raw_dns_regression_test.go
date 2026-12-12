package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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

// dnsRegressionHost models the DNS host these regressions drive through the real
// HTTP handler. It uses only the fixtures the package already had, so the same
// file runs against the unmodified tree and against the corrected one.
type dnsRegressionHost struct {
	client *testMockSSHClient
	path   string

	restarts int
	releases int
	events   []string

	// restart, when set, decides the outcome of the next docker restart.
	restart func(ctx context.Context) (string, string, int, error)
}

func newDNSRegressionHost(t *testing.T) *dnsRegressionHost {
	t.Helper()
	path, ok := models.ConfigPathForProtocol("dns")
	if !ok {
		t.Fatal("dns has no configuration path")
	}
	host := &dnsRegressionHost{client: &testMockSSHClient{}, path: path}
	host.client.uploadedFiles = map[string][]byte{}
	host.client.cmdFunc = host.run
	return host
}

func (h *dnsRegressionHost) seed(saved, serving string) {
	h.client.uploadedFiles[h.path] = []byte(saved)
	h.client.uploadedFiles[mockDNSContainerConfigPath] = []byte(serving)
}

func (h *dnsRegressionHost) run(ctx context.Context, cmd string) (string, string, int, error) {
	switch {
	case strings.Contains(cmd, "guard_wait="):
		h.releases++
		return "", "", 0, nil
	case strings.Contains(cmd, "flock_path="):
		h.events = append(h.events, "lock")
		return "", "", 0, nil
	case strings.HasPrefix(cmd, "docker restart"):
		h.events = append(h.events, "restart")
		h.restarts++
		if h.restart != nil {
			return h.restart(ctx)
		}
		return "amnezia-dns", "", 0, nil
	case strings.HasPrefix(cmd, "docker inspect"):
		return "true false 4242\n", "", 0, nil
	}
	if out, errOut, code, err, handled := h.client.handleDNSConfigCommands(cmd); handled {
		return out, errOut, code, err
	}
	return "", "", 0, nil
}

func (h *dnsRegressionHost) router(t *testing.T) (http.Handler, int64) {
	t.Helper()
	handlers, db, _ := setupTestHandlersWithMockSSH(t, h.client)
	serverID, err := db.CreateServer(context.Background(), &models.Server{
		Name:      "dns-regression",
		Host:      "192.0.2.83",
		SSHUser:   "root",
		Protocols: map[string]any{"dns": map[string]any{"installed": true}},
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	return setupFullServerRouter(handlers), serverID
}

// TestS3DNSEditorReadsExactBytes is the exact-readback regression: the editor
// must return the file it is about to save back, including the terminal newline
// an ordinary configuration ends with. A read through the command transport trims
// that newline, so the operator's untouched text would be saved back as a change.
func TestS3DNSEditorReadsExactBytes(t *testing.T) {
	host := newDNSRegressionHost(t)
	content := "server:\n  interface: 0.0.0.0@53\n"
	host.client.uploadedFiles[host.path] = []byte(content)
	router, serverID := host.router(t)

	body, _ := json.Marshal(models.ProtocolRequest{Protocol: "dns"})
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/server_config", serverID), strings.NewReader(string(body)))
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{UserID: "config-admin", Role: models.RoleAdmin}))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("read status = %d, want 200", w.Code)
	}
	var read struct{ Config string }
	if err := json.Unmarshal(w.Body.Bytes(), &read); err != nil {
		t.Fatalf("decode read: %v", err)
	}
	if read.Config != content {
		t.Fatalf("editor read = %q, want the exact stored bytes %q", read.Config, content)
	}
}

// TestS3DNSSaveAppliesAndVerifiesTheContainer is the apply-and-verify
// regression: answering 200 requires the container to have been restarted with
// the submitted text and that text to be what the container serves. Uploading the
// file alone leaves the running service on its previous configuration.
func TestS3DNSSaveAppliesAndVerifiesTheContainer(t *testing.T) {
	host := newDNSRegressionHost(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	const updated = "server:\n  interface: 0.0.0.0@53\n  do-ip6: no\n"
	host.seed(applied, applied)
	router, serverID := host.router(t)

	w := performServerConfigSave(t, router, serverID, "dns", updated)

	assertServerConfigResponse(t, w, http.StatusOK, "")
	if got := string(host.client.uploadedFiles[mockDNSContainerConfigPath]); got != updated {
		t.Fatalf("container configuration = %q, want the submitted %q", got, updated)
	}
	if host.restarts != 1 {
		t.Fatalf("DNS restarts = %d, want exactly 1 for an applied save", host.restarts)
	}
	if len(host.events) == 0 || host.events[0] != "lock" {
		t.Fatalf("remote operations = %v, want the lock before the first write", host.events)
	}
}

// TestS3DNSSaveRestoresTheSavedFileAfterAnAmbiguousUpload is the recovery
// regression: the upload helper moves the new bytes into place before it applies
// mode and owner, so an upload that returns an error may already have replaced the
// destination. The save must not report an unchanged failure while the saved file
// holds the candidate.
func TestS3DNSSaveRestoresTheSavedFileAfterAnAmbiguousUpload(t *testing.T) {
	host := newDNSRegressionHost(t)
	const saved = "server:\n  verbosity: 1\n"
	const serving = "server:\n  verbosity: 0\n"
	const candidate = "server:\n  verbosity: 2\n"
	host.seed(saved, serving)
	host.client.uploadFn = func(_ context.Context, path string, content []byte) error {
		if path != host.path || string(content) != candidate {
			host.client.uploadedFiles[path] = content
			return nil
		}
		// The bytes reached the destination and the acknowledgement was lost.
		host.client.uploadedFiles[path] = content
		return errors.New("fixture acknowledgement lost")
	}
	router, serverID := host.router(t)

	w := performServerConfigSave(t, router, serverID, "dns", candidate)

	if w.Code == http.StatusOK {
		t.Fatalf("an upload error was answered with success: %s", w.Body.String())
	}
	if got := string(host.client.uploadedFiles[host.path]); got != saved {
		t.Fatalf("saved configuration = %q after an upload error, want the predecessor %q", got, saved)
	}
	if got := string(host.client.uploadedFiles[mockDNSContainerConfigPath]); got != serving {
		t.Fatalf("the serving configuration changed: %q", got)
	}
	if host.restarts != 0 {
		t.Fatalf("an upload error restarted the container %d time(s)", host.restarts)
	}
}

// TestS3DNSUnconfirmedSaveReportsUnknownAndRetainsRecovery is the unknown-outcome
// regression and the repeated-interruption guard: a restart whose end was never
// observed may still be running, so it must not be reported as an observed
// failure, and the material recovery needs must survive a second attempt.
func TestS3DNSUnconfirmedSaveReportsUnknownAndRetainsRecovery(t *testing.T) {
	host := newDNSRegressionHost(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	const updated = "server:\n  interface: 0.0.0.0@53\n  do-ip6: no\n"
	host.seed(applied, applied)
	host.restart = func(context.Context) (string, string, int, error) {
		return "", "", -1, &gossh.ExitMissingError{}
	}
	router, serverID := host.router(t)

	first := performServerConfigSave(t, router, serverID, "dns", updated)
	body := first.Body.String()

	assertServerConfigResponse(t, first, http.StatusGatewayTimeout, "apply_timeout")
	if !strings.Contains(body, "may or may not be in effect") {
		t.Fatalf("an unconfirmed save was not reported as unknown: %s", body)
	}
	if got := string(host.client.uploadedFiles[host.path+".nexus-backup"]); got != applied {
		t.Fatalf("the captured container copy = %q, want the last known-good %q", got, applied)
	}
	if _, certified := host.client.uploadedFiles[host.path+".nexus-applied"]; certified {
		t.Fatal("a save with no confirmed outcome recorded itself as applied")
	}

	restarts := host.restarts
	second := performServerConfigSave(t, router, serverID, "dns", updated)

	assertServerConfigResponse(t, second, http.StatusConflict, "apply_refused")
	if host.restarts != restarts {
		t.Fatalf("the refused retry restarted the container (%d -> %d)", restarts, host.restarts)
	}
	if got := string(host.client.uploadedFiles[host.path+".nexus-backup"]); got != applied {
		t.Fatalf("the retry replaced the retained copy with %q", got)
	}
}

// TestS3DNSStalledRestartIsBoundedInsideTheRoutedDeadline is the budget
// regression: the routed request context is shorter than the socket-write limit,
// so foreground work budgeted against the socket limit spends the caller's whole
// deadline and then starts its release after it. With the real operation-timeout
// middleware a stalled restart must give up early enough that the lock is
// released and the answer still fits inside the budget the caller waits for.
func TestS3DNSStalledRestartIsBoundedInsideTheRoutedDeadline(t *testing.T) {
	const routeBudget = 900 * time.Millisecond
	host := newDNSRegressionHost(t)
	const applied = "server:\n  interface: 0.0.0.0@53\n"
	host.seed(applied, applied)
	var childDeadline time.Time
	host.restart = func(ctx context.Context) (string, string, int, error) {
		childDeadline, _ = ctx.Deadline()
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
		return "", "docker restart still running", -1, ssh.ErrCommandTimeout
	}
	router, serverID := host.router(t)
	routed := middleware.OperationTimeout(routeBudget)(router)

	started := time.Now()
	w := performServerConfigSave(t, routed, serverID, "dns", applied+"  do-ip6: no\n")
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
		t.Fatalf("remote lock releases = %d, want 1 inside the routed budget", host.releases)
	}
}
