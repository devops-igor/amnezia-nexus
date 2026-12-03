package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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
