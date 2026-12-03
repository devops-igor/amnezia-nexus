package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// The install handler's success and validation paths were covered inside
// TestServerHandlers, whose shared server record declares AWG installed while
// the fake host holds no container. An install no longer replaces a recorded
// installation, so that control now runs here, against a server with no
// recorded installation, with its assertions unchanged.
func TestInstallProtocolHandlerSuccessAndInvalidProtocol(t *testing.T) {
	h, db, _ := setupTestHandlersWithMockSSH(t, &testMockSSHClient{})
	ctx := context.Background()

	fresh := &models.Server{
		Name:      "Install-Success-Server",
		Host:      "1.1.1.4",
		SSHUser:   "root",
		Protocols: make(map[string]any),
	}
	serverID, err := db.CreateServer(ctx, fresh)
	if err != nil {
		t.Fatalf("failed to create install server: %v", err)
	}
	r := setupFullServerRouter(h)

	body, _ := json.Marshal(models.InstallProtocolRequest{
		Protocol: "awg",
		Port:     "55424",
	})
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/install", serverID), bytes.NewReader(body))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d (body: %s)", w.Code, w.Body.String())
	}

	// Invalid protocol
	badProto, _ := json.Marshal(models.InstallProtocolRequest{Protocol: "unknown"})
	reqBad := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/install", serverID), bytes.NewReader(badProto))
	wBad := httptest.NewRecorder()
	r.ServeHTTP(wBad, reqBad)
	if wBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", wBad.Code)
	}
}

// An install request against a server the panel already records as installed is
// refused by the manager: the handler reports an error and persists no metadata,
// so the record the operator sees is exactly the one that was there. The refusal
// itself (typed, naming the supported paths) is proven in the manager package.
func TestInstallProtocolHandlerDoesNotReplaceARecordedInstallation(t *testing.T) {
	h, db, _ := setupTestHandlersWithMockSSH(t, &testMockSSHClient{})
	ctx := context.Background()

	recorded := map[string]any{"awg": map[string]any{"port": "55424", "installed": true}}
	srv := &models.Server{
		Name:      "Recorded-Install-Server",
		Host:      "1.1.1.5",
		SSHUser:   "root",
		Protocols: recorded,
	}
	serverID, err := db.CreateServer(ctx, srv)
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}
	r := setupFullServerRouter(h)

	body, _ := json.Marshal(models.InstallProtocolRequest{Protocol: "awg", Port: "51820"})
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/install", serverID), bytes.NewReader(body))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if w.Code == http.StatusOK {
		t.Fatalf("install over a recorded installation reported success: %s", w.Body.String())
	}
	saved, err := db.GetServer(ctx, serverID)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	awgMeta, ok := saved.Protocols["awg"].(map[string]any)
	if !ok {
		t.Fatal("refused install removed the recorded AWG installation")
	}
	if awgMeta["port"] != "55424" || awgMeta["installed"] != true {
		t.Fatalf("refused install rewrote the recorded AWG installation: %v", awgMeta)
	}
}

// awgInstalledHostConfig is the configuration an installed AWG container holds,
// in the shape docker cp | tar -xOf returns it: a real private key, the published
// listen port and the profile values that installation was created with.
func awgInstalledHostConfig(t *testing.T, port string) string {
	t.Helper()
	key, _ := deriveTestKey(t, 131)
	return "[Interface]\nPrivateKey = " + key + "\nAddress = 10.8.1.1/24\nMTU = 1280\nListenPort = " + port +
		"\nJc = 6\nJmin = 50\nS1 = 50\nS3 = 20\nS4 = 15\n"
}

// awgInstallErrorBody is the error payload the handler returns.
type awgInstallErrorBody struct {
	Error  string `json:"error"`
	Detail string `json:"detail"`
}

// postInstallThroughRouter drives one install request through the real handler
// and manager and returns the response.
func postInstallThroughRouter(t *testing.T, h *Handlers, serverID int64, port string) (int, awgInstallErrorBody, string) {
	t.Helper()
	return postInstallRequestThroughRouter(t, h, serverID, models.InstallProtocolRequest{Protocol: "awg", Port: port})
}

// postInstallRequestThroughRouter drives an arbitrary install request through the
// real handler and manager and returns the response.
func postInstallRequestThroughRouter(t *testing.T, h *Handlers, serverID int64, install models.InstallProtocolRequest) (int, awgInstallErrorBody, string) {
	t.Helper()
	r := setupFullServerRouter(h)
	body, _ := json.Marshal(install)
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/install", serverID), bytes.NewReader(body))
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	var resp awgInstallErrorBody
	if w.Body.Len() > 0 {
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
	}
	return w.Code, resp, w.Body.String()
}

// A request that would change the settings of an installed server is refused by
// the manager. The operator must be able to act on that refusal, so the handler
// reports it as a conflict with its own code and returns the manager's message
// instead of the generic install failure whose detail stayed in the log.
func TestInstallProtocolHandlerReturnsIntentConflictAs409(t *testing.T) {
	saved := awgInstalledHostConfig(t, "55424")
	mock := &testMockSSHClient{}
	mock.cmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
		switch {
		case strings.Contains(cmd, "docker ps -a --filter name=amnezia-awg"):
			return "amnezia-awg\n", "", 0, nil
		case strings.Contains(cmd, "docker inspect -f '{{.State.Status}}'"):
			return "running\n", "", 0, nil
		case strings.Contains(cmd, "tar -xOf"):
			return saved, "", 0, nil
		case strings.Contains(cmd, "docker --version"):
			return "Docker version 24.0.5, build cedb786", "", 0, nil
		}
		return "ok", "", 0, nil
	}
	h, db, _ := setupTestHandlersWithMockSSH(t, mock)

	recorded := map[string]any{"awg": map[string]any{"port": "55424", "installed": true}}
	serverID, err := db.CreateServer(context.Background(), &models.Server{
		Name:      "Conflict-Install-Server",
		Host:      "1.1.1.6",
		SSHUser:   "root",
		Protocols: recorded,
	})
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	// The requested port differs from the published one, which a running
	// installation cannot absorb.
	status, resp, body := postInstallThroughRouter(t, h, serverID, "51820")
	if status != http.StatusConflict {
		t.Fatalf("expected %d for a conflicting install, got %d (body: %s)", http.StatusConflict, status, body)
	}
	if resp.Error != "install_intent_conflict" {
		t.Fatalf("expected error code install_intent_conflict, got %q (body: %s)", resp.Error, body)
	}
	// The response carries the manager's observations and names the uninstall
	// route. The shared error sanitiser redacts any "/a/b" text as a filesystem
	// path, so the route's leading segments arrive as "***"; this asserts the
	// part the operator can still recognise.
	for _, want := range []string{"55424", "51820", "uninstall"} {
		if !strings.Contains(resp.Detail, want) {
			t.Fatalf("conflict detail does not mention %q: %q", want, resp.Detail)
		}
	}
	if !strings.Contains(resp.Detail, "/{server_id}/uninstall") {
		t.Fatalf("conflict detail does not name the uninstall route: %q", resp.Detail)
	}
	// The refusal must not disclose installation material.
	key, _ := deriveTestKey(t, 131)
	if strings.Contains(resp.Detail, key) {
		t.Fatalf("conflict detail leaked the saved private key: %q", resp.Detail)
	}
	if strings.Contains(resp.Detail, "1.1.1.6") {
		t.Fatalf("conflict detail leaked the server address: %q", resp.Detail)
	}
}

// A failure that is not an intent conflict keeps the response it had: the
// conflict mapping must not absorb unrelated install failures.
func TestInstallProtocolHandlerKeepsOtherInstallFailuresGeneric(t *testing.T) {
	mock := &testMockSSHClient{}
	mock.cmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
		switch {
		case strings.Contains(cmd, "docker ps -a --filter name=amnezia-awg"):
			return "", "daemon unavailable", 1, errors.New("dockerd unreachable")
		case strings.Contains(cmd, "docker --version"):
			return "Docker version 24.0.5, build cedb786", "", 0, nil
		}
		return "ok", "", 0, nil
	}
	h, db, _ := setupTestHandlersWithMockSSH(t, mock)

	serverID, err := db.CreateServer(context.Background(), &models.Server{
		Name:      "Generic-Failure-Server",
		Host:      "1.1.1.7",
		SSHUser:   "root",
		Protocols: make(map[string]any),
	})
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	status, resp, body := postInstallThroughRouter(t, h, serverID, "51820")
	if status != http.StatusInternalServerError {
		t.Fatalf("expected %d for an unrelated install failure, got %d (body: %s)", http.StatusInternalServerError, status, body)
	}
	if resp.Error != "install_failed" {
		t.Fatalf("expected error code install_failed, got %q (body: %s)", resp.Error, body)
	}
	if resp.Detail != "Failed to install protocol" {
		t.Fatalf("expected the generic install detail, got %q", resp.Detail)
	}
}

// awgConvergedHostMock serves the observations a converged AWG installation
// produces: the single container, its running state, its saved configuration as
// both the disk read and the running interface, and the UDP mapping Docker
// publishes for it.
func awgConvergedHostMock(saved, publishedPorts string) *testMockSSHClient {
	mock := &testMockSSHClient{}
	mock.cmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
		switch {
		case strings.Contains(cmd, "docker ps -a --filter name=amnezia-awg"):
			return "amnezia-awg\n", "", 0, nil
		case strings.Contains(cmd, "NetworkSettings.Ports"):
			return publishedPorts, "", 0, nil
		case strings.Contains(cmd, "docker inspect -f '{{.State.Status}}'"):
			return "running\n", "", 0, nil
		case strings.Contains(cmd, "tar -xOf"):
			return saved, "", 0, nil
		case strings.Contains(cmd, "showconf awg0"):
			return saved, "", 0, nil
		case strings.Contains(cmd, "docker --version"):
			return "Docker version 24.0.5, build cedb786", "", 0, nil
		}
		return "ok", "", 0, nil
	}
	return mock
}

// The conflict detail reaches the operator's panel, so it must never carry a
// value the managed node supplied verbatim: a malformed observation is
// described, and the dimension name is kept so the operator knows which setting
// is wrong.
func TestInstallProtocolHandlerConflictNeverRepeatsNodeText(t *testing.T) {
	const marker = `<img src=x onerror="window.__injected=1">`
	saved := strings.Replace(awgInstalledHostConfig(t, "55424"), "MTU = 1280", "MTU = "+marker, 1)
	if !strings.Contains(saved, marker) {
		t.Fatal("fixture: the malformed MTU was not written into the saved configuration")
	}
	mock := awgConvergedHostMock(saved, `{"55424/udp":[{"HostIp":"0.0.0.0","HostPort":"55424"}]}`)
	h, db, _ := setupTestHandlersWithMockSSH(t, mock)

	serverID, err := db.CreateServer(context.Background(), &models.Server{
		Name:      "Node-Text-Conflict-Server",
		Host:      "198.51.100.18",
		SSHUser:   "root",
		Protocols: map[string]any{"awg": map[string]any{"port": "55424", "installed": true}},
	})
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	// The saved configuration carries no header-protection key, so the request
	// must describe the same 2.x semantics to reach the MTU comparison.
	headerProtection := false
	status, resp, body := postInstallRequestThroughRouter(t, h, serverID, models.InstallProtocolRequest{
		Protocol:            "awg",
		Port:                "55424",
		AWGHeaderProtection: &headerProtection,
	})
	if status != http.StatusConflict {
		t.Fatalf("expected %d for an unreadable installed setting, got %d (body: %s)", http.StatusConflict, status, body)
	}
	if resp.Error != "install_intent_conflict" {
		t.Fatalf("expected error code install_intent_conflict, got %q (body: %s)", resp.Error, body)
	}
	for _, leaked := range []string{marker, "onerror", "<"} {
		if strings.Contains(resp.Detail, leaked) {
			t.Errorf("conflict detail repeats node-supplied text (%q): %q", leaked, resp.Detail)
		}
	}
	for _, want := range []string{"MTU", "cannot read", "uninstall"} {
		if !strings.Contains(resp.Detail, want) {
			t.Errorf("conflict detail does not name %q: %q", want, resp.Detail)
		}
	}
}

// A container that does not publish the port its configuration serves has not
// converged, and the operator needs the one path that can change the mapping:
// uninstall and install again. The configuration-save route cannot change a
// published port, so the refusal must not offer it.
func TestInstallProtocolHandlerReportsUnpublishedPortAs409(t *testing.T) {
	saved := awgInstalledHostConfig(t, "55424")
	// The container still publishes the port it was created with.
	mock := awgConvergedHostMock(saved, `{"55425/udp":[{"HostIp":"0.0.0.0","HostPort":"55425"}]}`)
	h, db, _ := setupTestHandlersWithMockSSH(t, mock)

	serverID, err := db.CreateServer(context.Background(), &models.Server{
		Name:      "Unpublished-Port-Server",
		Host:      "198.51.100.19",
		SSHUser:   "root",
		Protocols: map[string]any{"awg": map[string]any{"port": "55424", "installed": true}},
	})
	if err != nil {
		t.Fatalf("failed to create server: %v", err)
	}

	headerProtection := false
	status, resp, body := postInstallRequestThroughRouter(t, h, serverID, models.InstallProtocolRequest{
		Protocol:            "awg",
		Port:                "55424",
		AWGHeaderProtection: &headerProtection,
	})
	if status != http.StatusConflict {
		t.Fatalf("expected %d for an installation that does not publish its port, got %d (body: %s)", http.StatusConflict, status, body)
	}
	if resp.Error != "install_port_not_published" {
		t.Fatalf("expected error code install_port_not_published, got %q (body: %s)", resp.Error, body)
	}
	for _, want := range []string{"55424", "/{server_id}/uninstall"} {
		if !strings.Contains(resp.Detail, want) {
			t.Errorf("port conflict detail does not name %q: %q", want, resp.Detail)
		}
	}
	if strings.Contains(resp.Detail, "server_config/save") {
		t.Errorf("port conflict detail offers the configuration-save route, which cannot change a published port: %q", resp.Detail)
	}

	saved4, err := db.GetServer(context.Background(), serverID)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	awgMeta, ok := saved4.Protocols["awg"].(map[string]any)
	if !ok {
		t.Fatal("refused install removed the recorded AWG installation")
	}
	if awgMeta["port"] != "55424" || awgMeta["installed"] != true {
		t.Fatalf("refused install promoted the new port: %v", awgMeta)
	}
}
