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

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const runningListPrefix = "docker ps --filter name="

// The host applies real fixture mutations before the optional reply fault or
// barrier. A paused observation holds only the reply, not the simulated host.
type freshnessHost struct {
	*recoveryHost
	loseStart  bool
	failProbe  bool
	rebootCode int
	rebootErr  error
	captured   chan string
	release    chan struct{}
}

func (h *freshnessHost) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	out, stderr, code, err := h.recoveryHost.RunSudoCommand(ctx, cmd)
	switch {
	case strings.HasPrefix(cmd, "nohup reboot "):
		return "", "", h.rebootCode, h.rebootErr
	case strings.HasPrefix(cmd, "docker inspect '") && !strings.Contains(cmd, xray.XrayContainerName):
		return "", "No such container", 1, nil
	case strings.HasPrefix(cmd, "docker rm -f ") && strings.Contains(cmd, xray.XrayContainerName):
		h.mu.Lock()
		h.state = probeAbsent
		h.mu.Unlock()
	case h.loseStart && strings.HasPrefix(cmd, "docker start "):
		return "", "", -1, errors.New("ssh: missing command exit status")
	case h.failProbe && containerStateProbe(cmd):
		return "", "", -1, errors.New("ssh: unavailable running list")
	case h.captured != nil && containerInventoryProbe(cmd):
		select {
		case h.captured <- out:
			select {
			case <-h.release:
			case <-ctx.Done():
				return "", "", -1, ctx.Err()
			}
		default:
		}
	}
	return out, stderr, code, err
}

func newFreshnessHandlers(t *testing.T) (*Handlers, *models.Server, *freshnessHost) {
	t.Helper()
	h, server, base := newRecoveryHandlers(t)
	host := &freshnessHost{recoveryHost: base}
	pool := &capabilityBoundaryPool{client: host}
	h.sshPool = pool
	h.xrayMgr = xray.NewXrayManager(pool)
	return h, server, host
}

func assertStoredVLESS(t *testing.T, h *Handlers, id int64, installed bool) {
	t.Helper()
	server, err := h.db.GetServer(t.Context(), id)
	if err != nil || server == nil {
		t.Fatalf("reload server after operation: %v", err)
	}
	if installed && !isProtocolInstalled(server, "vless") || !installed && len(server.Protocols) != 0 {
		t.Errorf("stored protocols = %v, want VLESS installed=%t (empty if cleared)", server.Protocols, installed)
	}
}

func assertCheckRendersRunning(t *testing.T, h *Handlers, id int64, host *freshnessHost) {
	t.Helper()
	before := host.count(runningListPrefix)
	check := postServerCheck(t, h, id)
	status := protocolStatus(t, check, "vless")
	card := renderPageAndActOnContainerControl(t, check, "vless", false).View.card("vless")
	if probes := host.count(runningListPrefix) - before; probes != 1 || status["container_state"] != "running" || status["container_running"] != true || card.Title != englishTranslations(t)["run"] || !card.Healthy || card.Start || !card.Stop || !card.Connections {
		t.Errorf("fresh Running: probes=%d, response=%v, rendered=%+v", probes, status, card)
	}
}

func assertCheckRendersUnknown(t *testing.T, check map[string]any) {
	t.Helper()
	status := protocolStatus(t, check, "vless")
	card := renderPageAndActOnContainerControl(t, check, "vless", false).View.card("vless")
	if status["status_unknown"] != true || len(status) != 1 || card.Title != englishTranslations(t)["container_status_unknown"] || card.Start || card.Stop || card.Connections || card.Install || card.Uninstall {
		t.Errorf("unanswered or superseded check must render Unknown without actions: response=%v, rendered=%+v", status, card)
	}
}

// Check the ordinary manager consumer before an explicit recheck can repair
// the cache. An unavailable host may not be answered by a retired observation.
func assertNoRetiredVLESSObservation(t *testing.T, h *Handlers, server *models.Server, host *freshnessHost) {
	t.Helper()
	host.failProbe = true
	defer func() { host.failProbe = false }()
	before := host.count(runningListPrefix)
	status, err := h.xrayMgr.GetServerStatus(t.Context(), server)
	if probes := host.count(runningListPrefix) - before; probes != 1 || err == nil || status != nil {
		t.Errorf("non-explicit read must not replay a retired observation: probes=%d, response=%v, err=%v", probes, status, err)
	}
}

func warmStoppedVLESSObservation(t *testing.T, h *Handlers, server *models.Server) {
	t.Helper()
	status, err := h.xrayMgr.GetServerStatus(t.Context(), server)
	if err != nil || status["container_state"] != "stopped" {
		t.Fatalf("warmup did not observe the stopped installation: status=%v err=%v", status, err)
	}
}

func startFreshnessContainer(t *testing.T, h *Handlers, id int64, body string, wantCode int) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ToggleContainerHandler(w, capabilityBoundaryRequest(t, http.MethodPost, "/", fmt.Sprint(id), body))
	if w.Code != wantCode {
		t.Fatalf("Start HTTP %d, want %d: %s", w.Code, wantCode, w.Body.String())
	}
	if wantCode == http.StatusInternalServerError && strings.Contains(w.Body.String(), `"status":"ok"`) {
		t.Errorf("unacknowledged Start claimed success: %s", w.Body.String())
	}
}

func TestVLESSObservationFreshnessAfterLostStartReply(t *testing.T) {
	h, server, host := newFreshnessHandlers(t)
	host.loseStart = true
	warmStoppedVLESSObservation(t, h, server)
	check := postServerCheck(t, h, server.ID)
	page := renderPageAndActOnContainerControl(t, check, "vless", false)
	if protocolStatus(t, check, "vless")["container_state"] != "stopped" || !page.Found || len(page.Bodies) != 1 || page.Bodies[0].Body["action"] != "start" {
		t.Fatalf("fixture must observe Stopped and capture the shipped Start request: %+v", page)
	}
	raw, err := json.Marshal(page.Bodies[0].Body)
	if err != nil {
		t.Fatal(err)
	}
	startFreshnessContainer(t, h, server.ID, string(raw), http.StatusInternalServerError)
	if host.state != probeRunning || host.count("docker start ") != 1 || host.count("docker restart ") != 0 {
		t.Fatalf("the host must have applied exactly one explicit Start: %v", host.dockerCommands())
	}
	assertStoredVLESS(t, h, server.ID, true)
	assertNoRetiredVLESSObservation(t, h, server, host)
	assertCheckRendersRunning(t, h, server.ID, host)
	assertStoredVLESS(t, h, server.ID, true)
}

func TestVLESSObservationFreshnessAcrossAcknowledgedStart(t *testing.T) {
	h, server, host := newFreshnessHandlers(t)
	host.captured = make(chan string, 1)
	host.release = make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	done := make(chan struct{})
	router := setupFullServerRouter(h)
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("/api/servers/%d/check", server.ID), nil)
	w := httptest.NewRecorder()
	go func() {
		defer close(done)
		router.ServeHTTP(w, req)
	}()
	defer func() { cancel(); <-done }()
	select {
	case oldInventory := <-host.captured:
		if strings.TrimSpace(oldInventory) != xray.XrayContainerName {
			t.Fatalf("old inventory did not capture the stopped installation: %q", oldInventory)
		}
	case <-ctx.Done():
		t.Fatal("pre-Start inventory was not captured")
	}

	startFreshnessContainer(t, h, server.ID, `{"protocol":"vless","action":"start"}`, http.StatusOK)
	if host.state != probeRunning {
		t.Fatal("Start was acknowledged but did not run the container")
	}
	close(host.release)
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("old check did not finish after its reply was released")
	}
	var oldCheck map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &oldCheck); w.Code != http.StatusOK || err != nil {
		t.Fatalf("old check HTTP %d, decode=%v: %s", w.Code, err, w.Body.String())
	}
	assertCheckRendersUnknown(t, oldCheck)
	assertStoredVLESS(t, h, server.ID, true)
	assertNoRetiredVLESSObservation(t, h, server, host)
	assertCheckRendersRunning(t, h, server.ID, host)
	assertStoredVLESS(t, h, server.ID, true)
}

func TestVLESSObservationFreshnessAfterClear(t *testing.T) {
	h, server, host := newFreshnessHandlers(t)
	warmStoppedVLESSObservation(t, h, server)
	warm := postServerCheck(t, h, server.ID)
	if protocolStatus(t, warm, "vless")["container_state"] != "stopped" || !renderPageAndActOnContainerControl(t, warm, "vless", false).View.card("vless").Start {
		t.Fatal("before Clear the observed stopped installation must offer Start")
	}
	assertStoredVLESS(t, h, server.ID, true)
	w := httptest.NewRecorder()
	h.ClearServerHandler(w, capabilityBoundaryRequest(t, http.MethodPost, "/", fmt.Sprint(server.ID), ""))
	if w.Code != http.StatusOK || host.state != probeAbsent || host.count("docker rm -f ") == 0 {
		t.Fatalf("Clear did not remove the fixture container: HTTP %d, state=%s, body=%s, Docker commands=%v", w.Code, host.state, w.Body.String(), host.dockerCommands())
	}
	assertStoredVLESS(t, h, server.ID, false)
	assertNoRetiredVLESSObservation(t, h, server, host)
	before := host.count(runningListPrefix)
	check := postServerCheck(t, h, server.ID)
	status := protocolStatus(t, check, "vless")
	card := renderPageAndActOnContainerControl(t, check, "vless", false).View.card("vless")
	dict := englishTranslations(t)
	if probes := host.count(runningListPrefix) - before; probes != 1 || status["container_state"] != "absent" || status["container_running"] != false || card.Title != dict["not_installed"] || !card.Install || card.InstallLabel != dict["install"] || card.Start || card.Stop || card.Connections || card.Uninstall {
		t.Errorf("fresh absence after Clear: probes=%d, response=%v, rendered=%+v", probes, status, card)
	}
	assertStoredVLESS(t, h, server.ID, false)
}

func TestVLESSObservationFreshnessExplicitCheckBypassesWarmNegative(t *testing.T) {
	h, server, host := newFreshnessHandlers(t)
	warmStoppedVLESSObservation(t, h, server)
	// No panel mutation can invalidate this entry. The explicit check itself
	// must ask the host and expose the failure, not replay the stopped result.
	host.failProbe = true
	before := host.count(runningListPrefix)
	assertCheckRendersUnknown(t, postServerCheck(t, h, server.ID))
	if probes := host.count(runningListPrefix) - before; probes != 1 {
		t.Errorf("explicit check with a retained negative issued %d running-list probes, want 1", probes)
	}
	assertStoredVLESS(t, h, server.ID, true)
}

func TestVLESSObservationFreshnessAfterRebootDispatch(t *testing.T) {
	for _, tt := range []struct {
		name     string
		sshCode  int
		sshErr   error
		wantCode int
	}{
		{name: "acknowledged_dispatch", wantCode: http.StatusOK},
		// A lost reply is no longer a definite failure: the transport reports it
		// as an unread outcome, and this arm keeps its purpose (a dispatched
		// reboot must not leave a retired observation usable) on that answer.
		{name: "unread_reply", sshCode: -1, sshErr: fmt.Errorf("%w: %w", ssh.ErrCommandOutcomeUnknown, errors.New("ssh: missing command exit status")), wantCode: http.StatusAccepted},
		{name: "nonzero_exit", sshCode: 1, wantCode: http.StatusInternalServerError},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h, server, host := newFreshnessHandlers(t)
			host.rebootCode, host.rebootErr = tt.sshCode, tt.sshErr
			warmStoppedVLESSObservation(t, h, server)
			w := httptest.NewRecorder()
			h.RebootServerHandler(w, capabilityBoundaryRequest(t, http.MethodPost, "/", fmt.Sprint(server.ID), ""))
			if w.Code != tt.wantCode || host.count("nohup reboot ") != 1 {
				t.Errorf("reboot dispatch HTTP %d, want %d and a single request: %s", w.Code, tt.wantCode, w.Body.String())
			}
			assertNoRetiredVLESSObservation(t, h, server, host)
			assertStoredVLESS(t, h, server.ID, true)
		})
	}
}

type awgBootstrapStatusHost struct {
	*freshnessHost
	dockerAvailable bool
	bootstraps      int
	inspectAttempts int
}

func (h *awgBootstrapStatusHost) RunCommand(ctx context.Context, cmd string) (string, string, int, error) {
	if cmd == "docker --version" {
		if h.dockerAvailable {
			return "Docker version 27.0", "", 0, nil
		}
		return "", "docker not available", 127, nil
	}
	return h.freshnessHost.RunCommand(ctx, cmd)
}

func (h *awgBootstrapStatusHost) RunSudoScript(ctx context.Context, script string) (string, string, int, error) {
	if strings.Contains(script, "systemctl start docker; docker --version") {
		h.bootstraps++
		h.dockerAvailable = true
		h.mu.Lock()
		h.state = probeRunning // Daemon startup restores the VLESS container.
		h.mu.Unlock()
		return "", "", -1, errors.New("ssh: missing Docker bootstrap exit status")
	}
	return h.freshnessHost.RunSudoScript(ctx, script)
}

func (h *awgBootstrapStatusHost) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	if strings.HasPrefix(cmd, "docker ps -a --filter name=amnezia-awg ") {
		h.inspectAttempts++
		return "", "", -1, errors.New("ssh: AWG inspection unavailable")
	}
	return h.freshnessHost.RunSudoCommand(ctx, cmd)
}

func TestVLESSObservationFreshnessAfterAWGDockerBootstrap(t *testing.T) {
	for _, tt := range []struct {
		name            string
		dockerAvailable bool
	}{
		{name: "lost_reply_after_daemon_start"},
		{name: "version_preflight_only", dockerAvailable: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fixture, server, vlessHost := newFreshnessHandlers(t)
			host := &awgBootstrapStatusHost{freshnessHost: vlessHost, dockerAvailable: tt.dockerAvailable}
			pool := &capabilityBoundaryPool{client: host}
			h := NewHandlers(Dependencies{
				DB:          fixture.db,
				SSHPool:     pool,
				AWGManager:  awg.NewAWGManager(pool),
				XrayManager: xray.NewXrayManager(pool),
			})
			warmStoppedVLESSObservation(t, h, server)
			w := httptest.NewRecorder()
			req := capabilityBoundaryRequest(t, http.MethodPost, "/", fmt.Sprint(server.ID), `{"protocol":"awg","port":"51820"}`)
			h.InstallProtocolHandler(w, req)
			if w.Code != http.StatusInternalServerError {
				t.Fatalf("AWG install HTTP %d, want failure: %s", w.Code, w.Body.String())
			}
			assertStoredVLESS(t, h, server.ID, true)
			stored, err := h.db.GetServer(t.Context(), server.ID)
			if err != nil || stored == nil {
				t.Fatalf("reload server after AWG install failure: %v", err)
			}
			if _, exists := stored.Protocols[models.ProtocolAWG]; exists {
				t.Fatal("unacknowledged AWG install persisted metadata")
			}
			if !tt.dockerAvailable {
				if host.bootstraps != 1 || host.inspectAttempts != 0 || host.state != probeRunning {
					t.Fatalf("daemon startup must take effect once before the reply fails: bootstraps=%d inspections=%d state=%s", host.bootstraps, host.inspectAttempts, host.state)
				}
				assertNoRetiredVLESSObservation(t, h, server, vlessHost)
				assertCheckRendersRunning(t, h, server.ID, vlessHost)
				return
			}
			if host.bootstraps != 0 || host.inspectAttempts == 0 {
				t.Fatalf("a successful preflight must reach AWG inspection without bootstrap: bootstraps=%d inspections=%d", host.bootstraps, host.inspectAttempts)
			}
			before := host.count(runningListPrefix)
			status, err := h.xrayMgr.GetServerStatus(t.Context(), server)
			if err != nil || status["container_state"] != "stopped" || host.count(runningListPrefix) != before {
				t.Errorf("preflight-only AWG install retired unrelated VLESS evidence: status=%v, err=%v", status, err)
			}
		})
	}
}
