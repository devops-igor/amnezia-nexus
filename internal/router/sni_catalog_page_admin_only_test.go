package router

// Route-level contract for the admin CrUX reference catalog page (#1134): GET
// /sni-catalog is Admin-only, refused to Support and a plain user with the
// existing JSON denial, and redirects an anonymous visitor to login exactly as
// /settings and /routing do. The page's markup contract is in
// internal/handlers/sni_catalog_page_test.go; the controller behaviour is in
// web/sni_catalog_ui_test.go.

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

var sniCatalogPageEntry = settingsEntryPoint{"sni-catalog page", http.MethodGet, "/sni-catalog", ""}

func TestSNICatalogPageAccessMatrix(t *testing.T) {
	r, _ := newSettingsRoleRouter(t)

	t.Run("admin", func(t *testing.T) {
		w := serveAs(t, r, models.RoleAdmin, sniCatalogPageEntry)
		if w.Code != http.StatusOK {
			t.Fatalf("Admin GET /sni-catalog = %d, want 200; body=%s", w.Code, w.Body.String())
		}
		body := w.Body.String()
		for _, want := range []string{
			`id="sniCatalogCard"`, `id="sniCatalogSearchForm"`, `id="sniCatalogRefreshForm"`,
			`href="/sni-catalog"`, `/static/js/sni_catalog.js?v=`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("Admin GET /sni-catalog does not render %q", want)
			}
		}
		if loc := w.Header().Get("Location"); loc != "" {
			t.Errorf("GET /sni-catalog redirects an administrator to %q; it must render the page", loc)
		}
	})

	for _, role := range []models.UserRole{models.RoleSupport, models.RoleUser} {
		t.Run(string(role)+" is refused", func(t *testing.T) {
			w := serveAs(t, r, role, sniCatalogPageEntry)
			if w.Code != http.StatusForbidden {
				t.Fatalf("%s GET /sni-catalog = %d, want 403; body=%s", role, w.Code, w.Body.String())
			}
			body := w.Body.String()
			if !strings.Contains(body, `"forbidden"`) && !strings.Contains(body, "forbidden") {
				t.Errorf("%s refusal is not the existing JSON denial: %s", role, body)
			}
			if !strings.Contains(body, "Admin privileges required") {
				t.Errorf("%s refusal does not carry the established detail: %s", role, body)
			}
			for _, leaked := range []string{`id="sniCatalogCard"`, "sni_catalog.js"} {
				if strings.Contains(body, leaked) {
					t.Errorf("%s refusal contains the admin-only surface (%q)", role, leaked)
				}
			}
		})
	}

	t.Run("anonymous is sent to login", func(t *testing.T) {
		w := serveAnonymous(r, sniCatalogPageEntry)
		if w.Code != http.StatusFound {
			t.Fatalf("anonymous GET /sni-catalog = %d, want 302; body=%s", w.Code, w.Body.String())
		}
		if loc := w.Header().Get("Location"); loc != "/login" {
			t.Errorf("anonymous GET /sni-catalog redirects to %q, want /login", loc)
		}
	})
}

func TestSNICatalogPageRendersConfiguredRefreshSwitch(t *testing.T) {
	db, cfg := setupTestRouterDB(t)
	seedPolicySessions(t, db)
	r := newTestRouter(t, cfg, db, nil)

	t.Run("disabled by default", func(t *testing.T) {
		if cfg.SNICatalogRefreshEnabled {
			t.Fatal("router fixture must leave catalog refresh disabled by default")
		}
		w := serveAs(t, r, models.RoleAdmin, sniCatalogPageEntry)
		if w.Code != http.StatusOK {
			t.Fatalf("Admin GET /sni-catalog = %d, want 200", w.Code)
		}
		body := w.Body.String()
		if !strings.Contains(body, `data-refresh-enabled="false"`) {
			t.Error("page does not render refresh disabled from the server switch")
		}
		if !strings.Contains(body, `id="sniCatalogRefreshBtn" disabled`) {
			t.Error("refresh button is not server-rendered disabled while refresh is off")
		}
	})

	t.Run("enabled explicitly", func(t *testing.T) {
		cfg.SNICatalogRefreshEnabled = true
		w := serveAs(t, r, models.RoleAdmin, sniCatalogPageEntry)
		if w.Code != http.StatusOK {
			t.Fatalf("Admin GET /sni-catalog = %d, want 200", w.Code)
		}
		body := w.Body.String()
		if !strings.Contains(body, `data-refresh-enabled="true"`) {
			t.Error("page does not render refresh enabled from the server switch")
		}
		if strings.Contains(body, `id="sniCatalogRefreshBtn" disabled`) {
			t.Error("refresh button is still disabled while refresh is enabled")
		}
	})
}

// TestSNICatalogRefreshDisabledByDefaultRoute pins the API refusal for the
// switch default, so the page's disabled state and the API's refusal cannot
// drift apart: with the shipped configuration an Admin refresh is refused with
// the existing error code instead of reaching the importer.
func TestSNICatalogRefreshDisabledByDefaultRoute(t *testing.T) {
	db, cfg := setupTestRouterDB(t)
	seedPolicySessions(t, db)
	r := newTestRouter(t, cfg, db, nil)
	ep := settingsEntryPoint{"refresh", http.MethodPost, "/api/admin/sni-catalog/refresh", `{"country":"ru"}`}

	w := serveAs(t, r, models.RoleAdmin, ep)
	if w.Code != http.StatusForbidden {
		t.Fatalf("Admin refresh while disabled = %d, want 403; body=%s", w.Code, w.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode refusal: %v (body=%s)", err, w.Body.String())
	}
	if payload["error"] != "sni_catalog_disabled" {
		t.Fatalf("refusal error = %v, want sni_catalog_disabled", payload["error"])
	}
}
