package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/go-chi/chi/v5"
)

// TestInstallProtocolHandler_ReportsXrayTargetAndReadinessFailuresSafely proves
// the operator sees why an Xray install was refused (changed target evidence,
// failed readiness, failed apply or failed rollback) while raw remote output
// never reaches the API response and the stored protocols stay unchanged.
func TestInstallProtocolHandler_ReportsXrayTargetAndReadinessFailuresSafely(t *testing.T) {
	h, db, _ := setupTestHandlers(t)

	cases := []struct {
		name        string
		installErr  error
		wantStatus  int
		wantCode    string
		wantDetails []string
		wantAbsent  []string
		forbidInMsg string
	}{
		{
			name: "changed resolved address set",
			installErr: fmt.Errorf("%w: target %q resolved address set changed since the scan (scanned [192.0.2.9], deployment host resolves [192.0.2.10])",
				xray.ErrTargetRevalidation, "target.example.net"),
			wantStatus: http.StatusConflict,
			wantCode:   "target_revalidation_failed",
			wantDetails: []string{
				"resolved address set changed since the scan",
			},
			// The sanitizer scrubs raw IPv4 values from API details.
			forbidInMsg: "192.0.2.9",
		},
		{
			name: "failed replacement reports the established rollback",
			installErr: fmt.Errorf("%w: xray container failed REALITY handshake readiness probe: dial refused (logs: SYNTHETIC_REMOTE_MARKER_1043)",
				xray.ErrXrayReadiness),
			wantStatus: http.StatusConflict,
			wantCode:   "install_readiness_failed",
			wantDetails: []string{
				"failed its readiness check",
				"rolled back and the previous configuration left in place",
			},
			forbidInMsg: "SYNTHETIC_REMOTE_MARKER_1043",
		},
		{
			name: "failed replacement start reports the established rollback",
			installErr: fmt.Errorf("%w: failed to run xray container (code 125): SYNTHETIC_REMOTE_MARKER_1043",
				xray.ErrXrayContainerStart),
			wantStatus: http.StatusConflict,
			wantCode:   "install_apply_failed",
			wantDetails: []string{
				"failed to start",
				"rolled back and the previous configuration left in place",
			},
			forbidInMsg: "SYNTHETIC_REMOTE_MARKER_1043",
		},
		{
			name: "failed rollback is reported as the more severe outcome",
			installErr: fmt.Errorf("%w: %w (rollback failed to restore previous config: SYNTHETIC_REMOTE_MARKER_1043)",
				xray.ErrXrayRollback, xray.ErrXrayReadiness),
			wantStatus: http.StatusInternalServerError,
			wantCode:   "install_rollback_failed",
			wantDetails: []string{
				"could not be restored",
				"check the server",
			},
			wantAbsent:  []string{"rolled back"},
			forbidInMsg: "SYNTHETIC_REMOTE_MARKER_1043",
		},
		{
			name: "failed fresh install reports the leftover configuration",
			installErr: fmt.Errorf("%w: %w",
				xray.ErrXrayFreshInstallLeftover,
				fmt.Errorf("%w: failed to run xray container (code 125): SYNTHETIC_REMOTE_MARKER_1043", xray.ErrXrayContainerStart)),
			wantStatus: http.StatusInternalServerError,
			wantCode:   "install_fresh_failed",
			wantDetails: []string{
				"fresh Xray installation failed",
				"the new container could not be started",
				"no previous configuration to restore",
				"new configuration remains on disk",
				"failed container's removal was not confirmed",
				"Check the server",
			},
			wantAbsent:  []string{"rolled back"},
			forbidInMsg: "SYNTHETIC_REMOTE_MARKER_1043",
		},
		{
			name: "failed fresh install readiness reports the leftover configuration",
			installErr: fmt.Errorf("%w: %w",
				xray.ErrXrayFreshInstallLeftover, xray.ErrXrayReadiness),
			wantStatus: http.StatusInternalServerError,
			wantCode:   "install_fresh_failed",
			wantDetails: []string{
				"failed its readiness check",
				"new configuration remains on disk",
				"failed container's removal was not confirmed",
			},
			wantAbsent: []string{"rolled back"},
		},
		{
			name: "replacement without a previous container reports unconfirmed cleanup",
			installErr: fmt.Errorf("%w: %w",
				xray.ErrXrayConfigRestoredCleanupUnconfirmed,
				fmt.Errorf("%w: failed readiness probe", xray.ErrXrayReadiness)),
			wantStatus: http.StatusInternalServerError,
			wantCode:   "install_cleanup_unconfirmed",
			wantDetails: []string{
				"failed its readiness check",
				"previous configuration was restored",
				"no previous container to restart",
				"failed container's removal was not confirmed",
				"Check the server",
			},
			wantAbsent: []string{"rolled back"},
		},
		{
			name:        "unrelated failure stays generic",
			installErr:  fmt.Errorf("unexpected setup failure SYNTHETIC_REMOTE_MARKER_1043"),
			wantStatus:  http.StatusInternalServerError,
			wantCode:    "install_failed",
			wantDetails: []string{"Failed to install protocol"},
			forbidInMsg: "SYNTHETIC_REMOTE_MARKER_1043",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h.registry = manager.NewRegistry()
			h.registry.Register(&mockProtocolManager{
				protocol: "vless",
				installFn: func(context.Context, *models.Server, map[string]any) error {
					return tc.installErr
				},
			})

			serverID, err := db.CreateServer(context.Background(), &models.Server{
				Name:      "xray-install-failure",
				Host:      "192.0.2.90",
				SSHPort:   22,
				SSHUser:   "root",
				Protocols: map[string]any{"awg": map[string]any{"installed": true, "port": "51820"}},
			})
			if err != nil {
				t.Fatalf("CreateServer: %v", err)
			}
			before, err := db.GetServer(context.Background(), serverID)
			if err != nil {
				t.Fatalf("GetServer before: %v", err)
			}
			beforeProtocols, _ := json.Marshal(before.Protocols)

			body := `{"protocol":"vless","port":"443","vless_options":{"port":"443","server_name":"target.example.net","flow":"xtls-rprx-vision"}}`
			req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/install", serverID), strings.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("server_id", fmt.Sprintf("%d", serverID))
			ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
			ctx = middleware.WithSession(ctx, &models.SessionData{UserID: "admin", Role: models.RoleAdmin})
			req = req.WithContext(ctx)

			rec := httptest.NewRecorder()
			h.InstallProtocolHandler(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body: %s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			var payload struct {
				Error  string `json:"error"`
				Detail string `json:"detail"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
				t.Fatalf("decode response: %v (body: %s)", err, rec.Body.String())
			}
			if payload.Error != tc.wantCode {
				t.Fatalf("error code = %q, want %q", payload.Error, tc.wantCode)
			}
			for _, want := range tc.wantDetails {
				if !strings.Contains(payload.Detail, want) {
					t.Errorf("detail = %q, want %q", payload.Detail, want)
				}
			}
			for _, absent := range tc.wantAbsent {
				if strings.Contains(payload.Detail, absent) {
					t.Errorf("detail = %q, must not contain %q", payload.Detail, absent)
				}
			}
			if tc.forbidInMsg != "" && strings.Contains(rec.Body.String(), tc.forbidInMsg) {
				t.Fatalf("response leaked %q: %s", tc.forbidInMsg, rec.Body.String())
			}

			after, err := db.GetServer(context.Background(), serverID)
			if err != nil {
				t.Fatalf("GetServer after: %v", err)
			}
			afterProtocols, _ := json.Marshal(after.Protocols)
			if string(afterProtocols) != string(beforeProtocols) {
				t.Fatalf("stored protocols changed by a refused install: before=%s after=%s", beforeProtocols, afterProtocols)
			}
			if _, hasVLESS := after.Protocols["vless"]; hasVLESS {
				t.Fatalf("refused install recorded vless: %v", after.Protocols)
			}
		})
	}
}

// TestInstallProtocolHandler_ForwardsVLESSScanEvidence proves the request body
// the dialog builds decodes into the manager parameter shape the revalidation
// reads, including every evidence field the client sends.
func TestInstallProtocolHandler_ForwardsVLESSScanEvidence(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	capture := &captureMockProtocolManager{proto: "vless"}
	h.registry = manager.NewRegistry()
	h.registry.Register(capture)

	serverID, err := db.CreateServer(context.Background(), &models.Server{
		Name:    "xray-evidence-forwarding",
		Host:    "192.0.2.91",
		SSHPort: 22,
		SSHUser: "root",
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	body := `{
		"protocol": "vless",
		"port": "443",
		"vless_options": {
			"port": "443",
			"server_name": "chosen.example.net",
			"flow": "xtls-rprx-vision",
			"scan_evidence": {
				"domain": "chosen.example.net",
				"resolved_ips": ["198.51.100.10", "198.51.100.11"],
				"scanned_at": "2026-12-15T12:00:00Z",
				"scope": "ssh_tunneled_proximity",
				"status": "ok",
				"tls13": true,
				"x25519": true,
				"alpn_h2": true,
				"negotiation_measured": true
			}
		}
	}`
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/install", serverID), strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("server_id", fmt.Sprintf("%d", serverID))
	ctx := context.WithValue(req.Context(), chi.RouteCtxKey, rctx)
	ctx = middleware.WithSession(ctx, &models.SessionData{UserID: "admin", Role: models.RoleAdmin})
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	h.InstallProtocolHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}

	vo, ok := capture.capturedParams["vless_options"].(*models.VLESSInstallOptions)
	if !ok || vo == nil {
		t.Fatalf("vless_options not forwarded: %#v", capture.capturedParams["vless_options"])
	}
	evidence := vo.ScanEvidence
	if evidence == nil {
		t.Fatal("scan_evidence was not decoded into the forwarded VLESS options")
	}
	if evidence.Domain != "chosen.example.net" || evidence.Scope != "ssh_tunneled_proximity" ||
		evidence.Status != "ok" || evidence.ScannedAt != "2026-12-15T12:00:00Z" {
		t.Fatalf("decoded evidence = %+v, want the submitted domain/scope/status/time", evidence)
	}
	if strings.Join(evidence.ResolvedIPs, ",") != "198.51.100.10,198.51.100.11" {
		t.Fatalf("decoded resolved_ips = %v, want both scanned addresses", evidence.ResolvedIPs)
	}
	if !evidence.TLS13 || !evidence.X25519 || !evidence.ALPNH2 || !evidence.NegotiationMeasured {
		t.Fatalf("decoded profile flags = %+v, want all compatible flags true", evidence)
	}
}
