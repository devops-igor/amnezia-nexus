package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/devops-igor/amnezia-nexus/internal/config"
	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/handlers"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

func TestPanelTogglePortalActivationPolicy(t *testing.T) {
	for _, tc := range []struct {
		name       string
		vpnEnabled bool
		failStart  bool
		wantEnable bool
		wantStatus int
	}{
		{name: "opted_out_disable", wantStatus: http.StatusOK},
		{name: "opted_out_enable", wantEnable: true, wantStatus: http.StatusOK},
		{name: "configured_worker_stopped", vpnEnabled: true, wantStatus: http.StatusInternalServerError},
		{name: "configured_start_failed", vpnEnabled: true, failStart: true, wantEnable: true, wantStatus: http.StatusInternalServerError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			db, svc := newPanelTogglePortal(t)
			cfg := &config.Config{VPNEnabled: tc.vpnEnabled}
			userID, connID := seedPanelTogglePeer(t, db, !tc.wantEnable)
			bootPanelTogglePortal(t, svc, cfg, tc.failStart)
			w := sendPanelToggle(t, handlers.NewHandlers(handlers.Dependencies{Config: cfg, DB: db, VPNService: svc}), userID, tc.wantEnable)
			user, err := db.GetUser(ctx, userID)
			if err != nil || user == nil || user.Enabled != tc.wantEnable {
				t.Fatalf("toggle did not save enabled=%t: user=%+v, err=%v", tc.wantEnable, user, err)
			}
			conn, err := db.GetConnection(ctx, connID)
			if err != nil || conn == nil || conn.UserID != userID || conn.ServerID != 0 {
				t.Fatalf("owned portal row did not survive toggle: err=%v", err)
			}
			if w.Code != tc.wantStatus {
				t.Fatalf("saved toggle answered HTTP %d, want %d: %s", w.Code, tc.wantStatus, w.Body.String())
			}
			var payload map[string]any
			if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
				t.Fatal(err)
			}
			if tc.wantStatus == http.StatusOK {
				if len(payload) != 2 || payload["status"] != "ok" || payload["enabled"] != tc.wantEnable {
					t.Fatalf("management-only success response changed: %s", w.Body.String())
				}
			} else if payload["error"] != "runtime_sync_failed" || payload["status"] == "ok" {
				t.Fatalf("configured-but-unavailable response changed: %s", w.Body.String())
			}
		})
	}
}

func newPanelTogglePortal(t *testing.T) (*database.DB, *vpn.Service) {
	t.Helper()
	db, err := database.New(filepath.Join(t.TempDir(), "test.db"), strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := db.Close(); err != nil {
			t.Error(err)
		}
	})
	svc, err := vpn.NewVPNService(db, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := svc.Stop(); err != nil {
			t.Error(err)
		}
	})
	vpnCfg, err := svc.GetConfig(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	vpnCfg.SubnetCIDR = "192.0.2.0/24"
	if err := svc.UpdateConfig(t.Context(), vpnCfg); err != nil {
		t.Fatal(err)
	}
	return db, svc
}

func bootPanelTogglePortal(t *testing.T, svc *vpn.Service, cfg *config.Config, failStart bool) {
	t.Helper()
	t.Setenv("VPN_LISTEN_PORT", "")
	if cfg.VPNEnabled && !failStart {
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("VPN_LISTEN_PORT", strconv.Itoa(socket.LocalAddr().(*net.UDPAddr).Port))
		if err := socket.Close(); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if failStart {
		cancel() // Fail the first startup store read before any worker attaches.
	}
	started, poolSynced, err := startVPNDataPlane(ctx, svc, cfg)
	if failStart {
		if !errors.Is(err, context.Canceled) || started || poolSynced || svc.IsRunning() {
			t.Fatalf("expected canceled startup before worker attach, got started=%t synced=%t running=%t err=%v", started, poolSynced, svc.IsRunning(), err)
		}
		// Production won't serve after a boot error. Probe the receipt contract
		// directly with the same DB to check it did not revert to legacy mode.
		return
	}
	if err != nil || started != cfg.VPNEnabled || poolSynced != started || svc.IsRunning() != started {
		t.Fatalf("unexpected boot: enabled=%t started=%t synced=%t running=%t err=%v", cfg.VPNEnabled, started, poolSynced, svc.IsRunning(), err)
	}
	if started {
		if err := svc.Stop(); err != nil {
			t.Fatal(err)
		}
	}
}

func seedPanelTogglePeer(t *testing.T, db *database.DB, enabled bool) (string, string) {
	t.Helper()
	ctx := t.Context()
	userID, err := db.CreateUser(ctx, &models.User{Username: "portal-toggle", Role: models.RoleUser, Enabled: enabled})
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientID := base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	connID, err := db.CreateConnection(ctx, &models.UserConnection{
		UserID:       userID,
		ServerID:     0,
		Protocol:     models.ProtocolAWG,
		ClientID:     clientID,
		ClientParams: map[string]any{"assigned_ip": "192.0.2.10"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.RecordPeerCredentialPrincipals(ctx, map[string]string{clientID: userID}); err != nil {
		t.Fatal(err)
	}
	return userID, connID
}

func sendPanelToggle(t *testing.T, h *handlers.Handlers, userID string, enabled bool) *httptest.ResponseRecorder {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	r := chi.NewRouter()
	r.Post("/api/users/{user_id}/toggle", h.ToggleUserHandler)
	body := fmt.Sprintf(`{"enabled":%t}`, enabled)
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/users/"+userID+"/toggle", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	res := httptest.NewRecorder()
	r.ServeHTTP(res, req.WithContext(middleware.WithSession(ctx, &models.SessionData{UserID: "toggle-admin", Role: models.RoleAdmin})))
	return res
}
