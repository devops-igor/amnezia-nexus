package router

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
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// TestRetiredDNSProtocolIsRefusedAtTheRouter proves acceptance 1 and 2 through
// the real router with an injected SSH pool that refuses every checkout: an
// administrator's DNS install, config read, config save, container toggle and
// uninstall are all refused before any handler reaches the host, while the same
// routes still drive a surviving protocol into its manager and its transport.
//
// The pool counts checkouts, so "no remote work happened" is an observed number
// rather than the absence of a string in the response.
func TestRetiredDNSProtocolIsRefusedAtTheRouter(t *testing.T) {
	db, cfg := setupTestRouterDB(t)
	ctx := context.Background()

	pool := &countingSSHPool{err: errors.New("the test pool refuses every checkout")}
	r := newTestRouterWithPool(t, cfg, db, nil, pool)

	serverID, err := db.CreateServer(ctx, &models.Server{
		Name:      "dns-removal-control",
		Host:      "192.0.2.71",
		SSHPort:   22,
		SSHUser:   "root",
		Protocols: map[string]any{"awg": map[string]any{"installed": true, "port": 51820}},
		CreatedAt: time.Now(),
	})
	if err != nil {
		t.Fatalf("failed to seed server: %v", err)
	}

	post := func(t *testing.T, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		payload, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal request: %v", err)
		}
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(payload))
		req.Header.Set("Content-Type", "application/json")
		const csrfToken = "dns-removal-csrf"
		req.AddCookie(&http.Cookie{Name: middleware.CSRFCookieName, Value: csrfToken})
		req.Header.Set(middleware.CSRFHeaderName, csrfToken)
		req = req.WithContext(middleware.WithCSRFToken(req.Context(), csrfToken))
		req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
			UserID:   "admin-id",
			Username: "admin",
			Role:     models.RoleAdmin,
		}))
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	t.Run("retired protocol is refused before any remote work", func(t *testing.T) {
		cases := []struct {
			name     string
			path     string
			body     any
			wantCode string
		}{
			{"install", fmt.Sprintf("/api/servers/%d/install", serverID), models.InstallProtocolRequest{Protocol: "dns", Port: "53"}, "validation_failed"},
			{"uninstall", fmt.Sprintf("/api/servers/%d/uninstall", serverID), models.ProtocolRequest{Protocol: "dns"}, "validation_failed"},
			{"container toggle", fmt.Sprintf("/api/servers/%d/container/toggle", serverID), map[string]any{"protocol": "dns", "action": "stop"}, "invalid_protocol"},
			{"config read", fmt.Sprintf("/api/servers/%d/server_config", serverID), models.ProtocolRequest{Protocol: "dns"}, "invalid_protocol"},
			{"config save", fmt.Sprintf("/api/servers/%d/server_config/save", serverID), models.ServerConfigSaveRequest{Protocol: "dns", Config: "server:\n  port: 53\n"}, "validation_failed"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				before := pool.checkouts()
				w := post(t, tc.path, tc.body)
				if w.Code != http.StatusBadRequest {
					t.Fatalf("status = %d, want 400; body: %s", w.Code, w.Body.String())
				}
				if !strings.Contains(w.Body.String(), tc.wantCode) {
					t.Fatalf("expected refusal code %q in body, got: %s", tc.wantCode, w.Body.String())
				}
				if got := pool.checkouts(); got != before {
					t.Fatalf("refused DNS request reached the SSH transport: checkouts %d -> %d", before, got)
				}
			})
		}

		// The refusals must not have recorded anything either: a stored row is
		// history, not a license to write a protocol back.
		server, err := db.GetServer(ctx, serverID)
		if err != nil || server == nil {
			t.Fatalf("re-read server: server=%v err=%v", server, err)
		}
		if _, ok := server.Protocols["dns"]; ok {
			t.Fatalf("a refused DNS request persisted a dns protocol entry: %+v", server.Protocols)
		}
	})

	t.Run("surviving protocols still drive the same routes", func(t *testing.T) {
		before := pool.checkouts()

		wInstall := post(t, fmt.Sprintf("/api/servers/%d/install", serverID), models.InstallProtocolRequest{Protocol: "awg", Port: "51820"})
		if strings.Contains(wInstall.Body.String(), "invalid protocol") {
			t.Fatalf("awg install was refused as an invalid protocol: %s", wInstall.Body.String())
		}
		if pool.checkouts() <= before {
			t.Fatalf("awg install never reached the SSH transport: checkouts stayed at %d", before)
		}
		if wInstall.Code != http.StatusInternalServerError || !strings.Contains(wInstall.Body.String(), "install_failed") {
			t.Fatalf("awg install through the shared route = %d %s, want the manager's own failure (500 install_failed)", wInstall.Code, wInstall.Body.String())
		}

		afterInstall := pool.checkouts()
		wConfig := post(t, fmt.Sprintf("/api/servers/%d/server_config", serverID), models.ProtocolRequest{Protocol: "telemt"})
		if strings.Contains(wConfig.Body.String(), "invalid protocol") {
			t.Fatalf("telemt config read was refused as an invalid protocol: %s", wConfig.Body.String())
		}
		if pool.checkouts() <= afterInstall {
			t.Fatalf("telemt config read never reached the SSH transport: checkouts stayed at %d", afterInstall)
		}
		if wConfig.Code != http.StatusBadRequest || !strings.Contains(wConfig.Body.String(), "connection_failed") {
			t.Fatalf("telemt config read = %d %s, want the transport's own failure (400 connection_failed)", wConfig.Code, wConfig.Body.String())
		}
	})
}
