package router

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/handlers"
	"github.com/devops-igor/amnezia-nexus/internal/manager"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestSNIWorkflow_RBACAndCSRF(t *testing.T) {
	db, cfg := setupTestRouterDB(t)
	h := handlers.NewHandlers(handlers.Dependencies{
		Config:   cfg,
		DB:       db,
		Registry: manager.NewRegistry(),
	})
	r := NewRouterWithOptions(Options{Config: cfg, DB: db, Handlers: h})

	ctx := context.Background()
	serverID, err := db.CreateServer(ctx, &models.Server{Name: "workflow-server", Host: "8.8.8.8", SSHPort: 22})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	importedAt := time.Now().UTC()
	entry := models.SNICatalogEntry{
		Country:          "us",
		Origin:           "https://example.com",
		Hostname:         "example.com",
		PopularityBucket: 1000,
		Snapshot:         "202611",
		SourceURL:        "https://example.test/data/country/us/202611.csv.gz",
		ImportedAt:       importedAt,
	}
	if err := db.ReplaceSNICatalogSnapshot(ctx, models.SNICatalogSnapshot{
		Country:    "us",
		Snapshot:   "202611",
		SourceURL:  entry.SourceURL,
		ImportedAt: importedAt,
		EntryCount: 1,
	}, []models.SNICatalogEntry{entry}); err != nil {
		t.Fatalf("seed catalog snapshot: %v", err)
	}
	for _, user := range []*models.User{
		{ID: "user-1", Username: "regular-user", Role: models.RoleUser, Enabled: true},
		{ID: "support-1", Username: "support-user", Role: models.RoleSupport, Enabled: true},
	} {
		if _, err := db.CreateUser(ctx, user); err != nil {
			t.Fatalf("create user %s: %v", user.Username, err)
		}
	}

	csrfTok := "csrf-token-test"
	newReq := func(method, path, body string, role models.UserRole, withCSRF bool) *http.Request {
		var reader io.Reader
		if body != "" {
			reader = strings.NewReader(body)
		}
		req := httptest.NewRequest(method, path, reader)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		if withCSRF {
			req.Header.Set(middleware.CSRFHeaderName, csrfTok)
			req.AddCookie(&http.Cookie{Name: middleware.CSRFCookieName, Value: csrfTok})
			req = req.WithContext(middleware.WithCSRFToken(req.Context(), csrfTok))
		}
		if role != "" {
			uid := "user-1"
			switch role {
			case models.RoleAdmin:
				uid = "admin-id"
			case models.RoleSupport:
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
	serve := func(req *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		return w
	}

	workflowURL := fmt.Sprintf("/api/servers/%d/reality/sni-workflow", serverID)
	authorizeURL := fmt.Sprintf("/api/servers/%d/reality/sni-authorizations", serverID)
	revokeURL := fmt.Sprintf("/api/servers/%d/reality/sni-authorizations/revoke", serverID)

	// Role boundary: anonymous, regular user and support are all refused; only
	// Admin reaches the workflow read.
	for _, tc := range []struct {
		name     string
		role     models.UserRole
		wantCode int
	}{
		{"anonymous", "", http.StatusUnauthorized},
		{"user", models.RoleUser, http.StatusForbidden},
		{"support", models.RoleSupport, http.StatusForbidden},
	} {
		w := serve(newReq(http.MethodGet, workflowURL, "", tc.role, false))
		if w.Code != tc.wantCode {
			t.Errorf("%s GET workflow status = %d, want %d (body: %s)", tc.name, w.Code, tc.wantCode, w.Body.String())
		}
	}
	w := serve(newReq(http.MethodGet, workflowURL, "", models.RoleAdmin, false))
	if w.Code != http.StatusOK {
		t.Fatalf("admin GET workflow status = %d body = %s", w.Code, w.Body.String())
	}
	var readState map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &readState); err != nil {
		t.Fatalf("decode workflow response: %v", err)
	}
	if readState["server_name"] != "workflow-server" || readState["country"] != "us" {
		t.Fatalf("workflow read context = %+v", readState)
	}

	// CSRF: a POST without the double-submit token is refused before any write.
	w = serve(newReq(http.MethodPost, authorizeURL, `{"domain":"example.com","permission_confirmed":true}`, models.RoleAdmin, false))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "CSRF") {
		t.Fatalf("authorize without CSRF status = %d body = %s", w.Code, w.Body.String())
	}
	if records, err := db.ListSNIServerAuthorizations(ctx, serverID); err != nil || len(records) != 0 {
		t.Fatalf("CSRF-refused authorize wrote rows: %+v err=%v", records, err)
	}

	// Role boundary on mutating endpoints, with a valid CSRF token so the role
	// check is what refuses the request.
	for _, tc := range []struct {
		name     string
		role     models.UserRole
		wantCode int
	}{
		{"anonymous", "", http.StatusUnauthorized},
		{"user", models.RoleUser, http.StatusForbidden},
		{"support", models.RoleSupport, http.StatusForbidden},
	} {
		w = serve(newReq(http.MethodPost, authorizeURL, `{"domain":"example.com","permission_confirmed":true}`, tc.role, true))
		if w.Code != tc.wantCode {
			t.Errorf("%s authorize status = %d, want %d (body: %s)", tc.name, w.Code, tc.wantCode, w.Body.String())
		}
		w = serve(newReq(http.MethodPost, revokeURL, `{"domain":"example.com"}`, tc.role, true))
		if w.Code != tc.wantCode {
			t.Errorf("%s revoke status = %d, want %d (body: %s)", tc.name, w.Code, tc.wantCode, w.Body.String())
		}
	}
	if records, err := db.ListSNIServerAuthorizations(ctx, serverID); err != nil || len(records) != 0 {
		t.Fatalf("role-refused requests wrote rows: %+v err=%v", records, err)
	}

	// Admin with CSRF authorizes the named candidate, and the record persists.
	fingerprint, err := db.GetKnownHostFingerprint(ctx, serverID)
	if err != nil {
		t.Fatalf("read known host fingerprint: %v", err)
	}
	boundBody, err := json.Marshal(map[string]any{
		"domain": "example.com", "permission_confirmed": true,
		"server_host": "8.8.8.8", "host_fingerprint": fingerprint,
	})
	if err != nil {
		t.Fatalf("marshal bound authorize body: %v", err)
	}
	w = serve(newReq(http.MethodPost, authorizeURL, string(boundBody), models.RoleAdmin, true))
	if w.Code != http.StatusOK {
		t.Fatalf("admin authorize status = %d body = %s", w.Code, w.Body.String())
	}
	records, err := db.ListSNIServerAuthorizations(ctx, serverID)
	if err != nil || len(records) != 1 || records[0].Domain != "example.com" || records[0].Country != "us" {
		t.Fatalf("stored authorization after admin POST = %+v err=%v", records, err)
	}

	// Revoke without CSRF is refused and leaves the record intact.
	w = serve(newReq(http.MethodPost, revokeURL, `{"domain":"example.com"}`, models.RoleAdmin, false))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "CSRF") {
		t.Fatalf("revoke without CSRF status = %d body = %s", w.Code, w.Body.String())
	}
	if records, err := db.ListSNIServerAuthorizations(ctx, serverID); err != nil || len(records) != 1 {
		t.Fatalf("CSRF-refused revoke changed rows: %+v err=%v", records, err)
	}
	w = serve(newReq(http.MethodPost, revokeURL, `{"domain":"example.com"}`, models.RoleAdmin, true))
	if w.Code != http.StatusOK {
		t.Fatalf("admin revoke status = %d body = %s", w.Code, w.Body.String())
	}
	if records, err := db.ListSNIServerAuthorizations(ctx, serverID); err != nil || len(records) != 0 {
		t.Fatalf("rows after admin revoke = %+v err=%v", records, err)
	}

	// Malformed and unknown server ids are refused on the routed surface.
	for _, tc := range []struct {
		method   string
		path     string
		body     string
		wantCode int
	}{
		{http.MethodGet, "/api/servers/abc/reality/sni-workflow", "", http.StatusBadRequest},
		{http.MethodPost, "/api/servers/abc/reality/sni-authorizations", `{"domain":"example.com","permission_confirmed":true}`, http.StatusBadRequest},
		{http.MethodGet, "/api/servers/999999/reality/sni-workflow", "", http.StatusNotFound},
		{http.MethodPost, "/api/servers/999999/reality/sni-authorizations", `{"domain":"example.com","permission_confirmed":true,"server_host":"198.51.100.10","host_fingerprint":""}`, http.StatusNotFound},
		{http.MethodPost, "/api/servers/999999/reality/sni-authorizations/revoke", `{"domain":"example.com"}`, http.StatusNotFound},
		{http.MethodPost, "/api/servers/abc/reality/auto-scan", `{"new_run":true}`, http.StatusBadRequest},
		{http.MethodPost, "/api/servers/999999/reality/auto-scan", `{"new_run":true}`, http.StatusNotFound},
	} {
		w := serve(newReq(tc.method, tc.path, tc.body, models.RoleAdmin, tc.method == http.MethodPost))
		if w.Code != tc.wantCode {
			t.Errorf("%s %s status = %d, want %d (body: %s)", tc.method, tc.path, w.Code, tc.wantCode, w.Body.String())
		}
	}

	// The automatic finder has the same Admin + CSRF boundary. A server whose
	// country the GeoDB cannot resolve blocks without probing, so the routed
	// success path is exercised without a deployment host.
	autoServerID, err := db.CreateServer(ctx, &models.Server{Name: "auto-server", Host: "198.51.100.10", SSHPort: 22})
	if err != nil {
		t.Fatalf("create auto-scan server: %v", err)
	}
	autoURL := fmt.Sprintf("/api/servers/%d/reality/auto-scan", autoServerID)
	for _, tc := range []struct {
		name     string
		role     models.UserRole
		wantCode int
	}{
		{"anonymous", "", http.StatusUnauthorized},
		{"user", models.RoleUser, http.StatusForbidden},
		{"support", models.RoleSupport, http.StatusForbidden},
	} {
		w := serve(newReq(http.MethodPost, autoURL, `{"new_run":true}`, tc.role, true))
		if w.Code != tc.wantCode {
			t.Errorf("%s auto-scan status = %d, want %d (body: %s)", tc.name, w.Code, tc.wantCode, w.Body.String())
		}
	}
	w = serve(newReq(http.MethodPost, autoURL, `{"new_run":true}`, models.RoleAdmin, false))
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "CSRF") {
		t.Fatalf("auto-scan without CSRF status = %d body = %s", w.Code, w.Body.String())
	}
	w = serve(newReq(http.MethodPost, autoURL, `{"new_run":true}`, models.RoleAdmin, true))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"blocked":true`) ||
		!strings.Contains(w.Body.String(), `"blocked_reason":"country_unknown"`) {
		t.Fatalf("admin auto-scan status = %d body = %s", w.Code, w.Body.String())
	}
	if records, err := db.ListSNIServerAuthorizations(ctx, autoServerID); err != nil || len(records) != 0 {
		t.Fatalf("auto-scan wrote per-server authorizations: %+v err=%v", records, err)
	}
	// The automatic endpoint must never be reachable as a GET route.
	if w := serve(newReq(http.MethodGet, autoURL, "", models.RoleAdmin, false)); w.Code != http.StatusMethodNotAllowed && w.Code != http.StatusNotFound {
		t.Fatalf("GET auto-scan status = %d, want method-not-allowed or not-found", w.Code)
	}
}
