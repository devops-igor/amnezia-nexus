package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/go-chi/chi/v5"
)

// A required AWG provisioning step that fails must reach the caller as an
// error and must not persist installed metadata: the handler only writes after
// the manager reports success.
func TestInstallProtocolHandlerAWGRequiredStepFailureDoesNotPublishMetadata(t *testing.T) {
	mockSSH := &testMockSSHClient{cmdFunc: func(ctx context.Context, cmd string) (string, string, int, error) {
		// The configuration copy is a required provisioning step. Its failure
		// leaves the installation unproven even though the container exists.
		if strings.Contains(cmd, "docker cp") && strings.Contains(cmd, "_amnz_awg0.conf") {
			return "", "copy failed", 1, nil
		}
		return "", "", 0, nil
	}}
	h, db, _ := setupTestHandlersWithMockSSH(t, mockSSH)

	ctx := context.Background()
	serverID, err := db.CreateServer(ctx, &models.Server{
		Name:      "awg-provisioning-failure",
		Host:      "192.0.2.40",
		SSHPort:   22,
		SSHUser:   "root",
		Protocols: map[string]any{},
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	body, err := json.Marshal(models.InstallProtocolRequest{Protocol: "awg", Port: "51820"})
	if err != nil {
		t.Fatalf("Marshal request: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/install", serverID), bytes.NewReader(body))
	routeCtx := chi.NewRouteContext()
	routeCtx.URLParams.Add("server_id", fmt.Sprint(serverID))
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, routeCtx))
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
		UserID: "admin-user",
		Role:   models.RoleAdmin,
	}))
	w := httptest.NewRecorder()

	h.InstallProtocolHandler(w, req)

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500 (body: %s)", w.Code, w.Body.String())
	}
	saved, err := db.GetServer(ctx, serverID)
	if err != nil {
		t.Fatalf("GetServer: %v", err)
	}
	if meta, ok := saved.Protocols["awg"]; ok {
		t.Fatalf("install failure persisted AWG metadata: %v", meta)
	}
}
