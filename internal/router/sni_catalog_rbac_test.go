package router

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/handlers"
	"github.com/devops-igor/amnezia-nexus/internal/manager"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestSNICatalogRBAC(t *testing.T) {
	db, cfg := setupTestRouterDB(t)
	reg := manager.NewRegistry()
	h := handlers.NewHandlers(handlers.Dependencies{
		Config:   cfg,
		DB:       db,
		Registry: reg,
	})
	r := NewRouterWithOptions(Options{
		Config:   cfg,
		DB:       db,
		Handlers: h,
	})

	_, _ = db.CreateUser(t.Context(), &models.User{
		ID:       "user-1",
		Username: "regular-user",
		Role:     models.RoleUser,
		Enabled:  true,
	})
	_, _ = db.CreateUser(t.Context(), &models.User{
		ID:       "support-1",
		Username: "support-user",
		Role:     models.RoleSupport,
		Enabled:  true,
	})

	csrfTok := "csrf-token-test"
	newRequest := func(method, target, body string, role models.UserRole) *http.Request {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if method == http.MethodPost {
			req.Header.Set(middleware.CSRFHeaderName, csrfTok)
			req.AddCookie(&http.Cookie{Name: middleware.CSRFCookieName, Value: csrfTok})
			req = req.WithContext(middleware.WithCSRFToken(req.Context(), csrfTok))
		}
		if role != "" {
			uid := "user-1"
			if role == models.RoleAdmin {
				uid = "admin-id"
			} else if role == models.RoleSupport {
				uid = "support-1"
			}
			req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
				UserID:   uid,
				Username: string(role) + "-user",
				Role:     role,
			}))
		}
		return req
	}

	searchTarget := "/api/admin/sni-catalog/search"
	refreshTarget := "/api/admin/sni-catalog/refresh"
	refreshBody := `{"country":"ru"}`

	for _, tc := range []struct {
		name   string
		role   models.UserRole
		status int
	}{
		{"unauthenticated", "", http.StatusUnauthorized},
		{"regular user", models.RoleUser, http.StatusForbidden},
		{"support", models.RoleSupport, http.StatusForbidden},
	} {
		t.Run("search "+tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r.ServeHTTP(w, newRequest(http.MethodGet, searchTarget, "", tc.role))
			if w.Code != tc.status {
				t.Fatalf("search status = %d, want %d (body: %s)", w.Code, tc.status, w.Body.String())
			}
		})
		t.Run("refresh "+tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			r.ServeHTTP(w, newRequest(http.MethodPost, refreshTarget, refreshBody, tc.role))
			if w.Code != tc.status {
				t.Fatalf("refresh status = %d, want %d (body: %s)", w.Code, tc.status, w.Body.String())
			}
		})
	}

	t.Run("admin search succeeds", func(t *testing.T) {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, newRequest(http.MethodGet, searchTarget, "", models.RoleAdmin))
		if w.Code != http.StatusOK {
			t.Fatalf("admin search status = %d (body: %s)", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), `"entries":[]`) {
			t.Fatalf("empty catalog response missing entries array: %s", w.Body.String())
		}
	})

	t.Run("admin refresh is disabled by default", func(t *testing.T) {
		// The shipped configuration leaves the CrUX source off. A valid Admin
		// refresh is refused before any upstream request or catalog write.
		if cfg.SNICatalogRefreshEnabled {
			t.Fatal("test configuration must not enable the catalog source by default")
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, newRequest(http.MethodPost, refreshTarget, refreshBody, models.RoleAdmin))
		if w.Code != http.StatusForbidden {
			t.Fatalf("admin refresh with source disabled status = %d (body: %s)", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), `"sni_catalog_disabled"`) {
			t.Fatalf("disabled refresh body = %s", w.Body.String())
		}
	})

	// Turning the source on explicitly lets the same Admin route reach request
	// validation.
	cfg.SNICatalogRefreshEnabled = true

	t.Run("admin refresh reaches validation", func(t *testing.T) {
		// An invalid body proves the route is reachable for admin without
		// performing an upstream download in the router test.
		w := httptest.NewRecorder()
		r.ServeHTTP(w, newRequest(http.MethodPost, refreshTarget, `{}`, models.RoleAdmin))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("admin refresh with invalid body status = %d (body: %s)", w.Code, w.Body.String())
		}
	})
}
