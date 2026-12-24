package router

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

func vpnAdminRequest(path string, sess *models.SessionData) *http.Request {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	ctx := middleware.WithSession(req.Context(), sess)
	ctx = middleware.WithCSRFToken(ctx, "token123")
	req = req.WithContext(ctx)
	req.AddCookie(&http.Cookie{Name: middleware.CSRFCookieName, Value: "token123"})
	req.Header.Set(middleware.CSRFHeaderName, "token123")
	return req
}

func TestVPNViewerRoutesRecheckAuthorizationAndRevocationPerRequest(t *testing.T) {
	t.Setenv("VPN_PUBLIC_ENDPOINT", "203.0.113.9:51820")
	db, cfg := setupTestRouterDB(t)
	ctx := context.Background()
	svc, err := vpn.NewVPNService(db, nil)
	if err != nil {
		t.Fatalf("NewVPNService: %v", err)
	}
	t.Cleanup(func() { _ = svc.Stop() })
	r := newTestRouter(t, cfg, db, svc)

	if _, err := db.CreateUser(ctx, &models.User{
		ID:       "admin2-id",
		Username: "admin2",
		Role:     models.RoleAdmin,
		Enabled:  true,
	}); err != nil {
		t.Fatalf("create second admin: %v", err)
	}

	admin1 := &models.SessionData{UserID: "admin-id", Username: "admin", Role: models.RoleAdmin}
	admin2 := &models.SessionData{UserID: "admin2-id", Username: "admin2", Role: models.RoleAdmin}

	// First authorized viewer publishes the shared sample.
	w := httptest.NewRecorder()
	r.ServeHTTP(w, vpnAdminRequest("/api/vpn/status", admin1))
	if w.Code != http.StatusOK {
		t.Fatalf("initial admin status = %d: %s", w.Code, w.Body.String())
	}
	version := w.Header().Get("X-VPN-Sample-Version")
	if version == "" || version == "0" {
		t.Fatalf("initial status missing sample version: %q", version)
	}
	if builds, _ := svc.ViewerSampleBuildCountsForTest(); builds != 1 {
		t.Fatalf("initial status builds = %d, want 1", builds)
	}

	// Revoke admin1 by downgrading the durable role. The very next request must
	// be refused by the per-request middleware even though the sample is cached
	// and unexpired, and the refused request must not touch the shared sample.
	if ok, err := db.UpdateUser(ctx, "admin-id", map[string]any{"role": string(models.RoleUser)}); err != nil || !ok {
		t.Fatalf("downgrade admin1: ok=%v err=%v", ok, err)
	}
	for _, path := range []string{"/api/vpn/status", "/api/vpn/sessions?view=test"} {
		w = httptest.NewRecorder()
		r.ServeHTTP(w, vpnAdminRequest(path, admin1))
		if w.Code != http.StatusForbidden {
			t.Fatalf("revoked admin1 %s = %d, want 403 (body: %s)", path, w.Code, w.Body.String())
		}
		if got := w.Header().Get("X-VPN-Sample-Version"); got != "" {
			t.Fatalf("revoked request %s exposed sample version %q", path, got)
		}
	}

	// A still-authorized viewer reuses the cached unexpired sample without a
	// rebuild, proving auth was re-evaluated per request while the sample was
	// shared across authorized viewers only.
	w = httptest.NewRecorder()
	r.ServeHTTP(w, vpnAdminRequest("/api/vpn/status", admin2))
	if w.Code != http.StatusOK {
		t.Fatalf("admin2 status = %d: %s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("X-VPN-Sample-Version"); got != version {
		t.Fatalf("admin2 reused sample version = %q, want %q", got, version)
	}
	if builds, _ := svc.ViewerSampleBuildCountsForTest(); builds != 1 {
		t.Fatalf("authorized viewer after refusal triggered rebuild: builds=%d want 1", builds)
	}

	// Disabling the second admin revokes it on the next request as well.
	if ok, err := db.UpdateUser(ctx, "admin2-id", map[string]any{"enabled": false}); err != nil || !ok {
		t.Fatalf("disable admin2: ok=%v err=%v", ok, err)
	}
	w = httptest.NewRecorder()
	r.ServeHTTP(w, vpnAdminRequest("/api/vpn/status", admin2))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("disabled admin2 status = %d, want 401 (body: %s)", w.Code, w.Body.String())
	}

	// An unauthenticated request is still refused and never served the sample.
	req := httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil)
	req = req.WithContext(middleware.WithCSRFToken(req.Context(), "token123"))
	req.AddCookie(&http.Cookie{Name: middleware.CSRFCookieName, Value: "token123"})
	req.Header.Set(middleware.CSRFHeaderName, "token123")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", w.Code)
	}
	if builds, _ := svc.ViewerSampleBuildCountsForTest(); builds != 1 {
		t.Fatalf("refused requests touched sample: builds=%d want 1", builds)
	}
}
