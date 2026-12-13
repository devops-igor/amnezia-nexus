package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// findServerItem returns the listed server with the given id.
func findServerItem(servers []models.ServerItemResponse, id int64) (models.ServerItemResponse, bool) {
	for _, s := range servers {
		if s.ID == id {
			return s, true
		}
	}
	return models.ServerItemResponse{}, false
}

// TestStoredAmneziaDNSRowStillReadsBack covers acceptance 3 for an existing
// deployment: a server record that still names the retired AmneziaDNS container
// must keep reading back on every surface that lists it, and the server page must
// render without offering the removed capability.
//
// Nothing here seeds a live DNS manager — this build has none. The row is written
// the way the database still holds it, then read through the production handlers.
func TestStoredAmneziaDNSRowStillReadsBack(t *testing.T) {
	mockSSH := &testMockSSHClient{}
	h, db, _ := setupTestHandlersWithMockSSH(t, mockSSH)
	ctx := context.Background()

	serverID, err := db.CreateServer(ctx, &models.Server{
		Name:      "legacy-dns-host",
		Host:      "192.0.2.90",
		SSHPort:   22,
		SSHUser:   "root",
		Protocols: map[string]any{"awg": map[string]any{"installed": true, "port": 51820}, "dns": map[string]any{"installed": true, "port": 53}},
		CreatedAt: time.Now(),
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}

	userID, err := db.CreateUser(ctx, &models.User{
		ID:        "legacy-dns-user",
		Username:  "legacydnsuser",
		Role:      models.RoleUser,
		Enabled:   true,
		CreatedAt: time.Now(),
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if _, err := db.CreateConnection(ctx, &models.UserConnection{
		ID:        "legacy-dns-conn",
		UserID:    userID,
		ServerID:  serverID,
		Protocol:  "dns",
		ClientID:  "legacy-dns-client",
		Name:      "Legacy DNS",
		CreatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("CreateConnection: %v", err)
	}

	adminSess := &models.SessionData{UserID: "admin-1", Username: "admin", Role: models.RoleAdmin}
	userSess := &models.SessionData{UserID: userID, Username: "legacydnsuser", Role: models.RoleUser}
	withSession := func(req *http.Request, sess *models.SessionData) *http.Request {
		return req.WithContext(middleware.WithSession(req.Context(), sess))
	}

	t.Run("admin server listing returns the stored DNS entry", func(t *testing.T) {
		req := withSession(httptest.NewRequest(http.MethodGet, "/api/servers", nil), adminSess)
		w := httptest.NewRecorder()
		h.ListServersHandler(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
		}
		var servers []models.ServerItemResponse
		if err := json.Unmarshal(w.Body.Bytes(), &servers); err != nil {
			t.Fatalf("decode: %v", err)
		}
		entry, ok := findServerItem(servers, serverID)
		if !ok {
			t.Fatalf("server %d missing from listing", serverID)
		}
		dnsProto, ok := entry.Protocols["dns"].(map[string]any)
		if !ok {
			t.Fatalf("stored dns protocol missing from admin listing: %+v", entry.Protocols)
		}
		if dnsProto["installed"] != true {
			t.Fatalf("expected stored dns installed=true, got %+v", dnsProto)
		}
	})

	t.Run("sanitized user listing keeps the DNS entry", func(t *testing.T) {
		req := withSession(httptest.NewRequest(http.MethodGet, "/api/servers", nil), userSess)
		w := httptest.NewRecorder()
		h.ListServersHandler(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
		}
		var servers []models.ServerItemResponse
		if err := json.Unmarshal(w.Body.Bytes(), &servers); err != nil {
			t.Fatalf("decode: %v", err)
		}
		entry, ok := findServerItem(servers, serverID)
		if !ok {
			t.Fatalf("server %d missing from sanitized listing", serverID)
		}
		dnsProto, ok := entry.Protocols["dns"].(map[string]any)
		if !ok || dnsProto["installed"] != true {
			t.Fatalf("expected sanitized dns entry installed=true, got %+v", entry.Protocols["dns"])
		}
	})

	t.Run("dashboard renders the stored DNS badge", func(t *testing.T) {
		req := withSession(httptest.NewRequest(http.MethodGet, "/", nil), adminSess)
		w := httptest.NewRecorder()
		h.IndexPageHandler(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		if !strings.Contains(w.Body.String(), "AmneziaDNS") {
			t.Fatalf("dashboard did not render the stored AmneziaDNS row")
		}
	})

	t.Run("server page renders a stored DNS row without the removed card", func(t *testing.T) {
		r := chi.NewRouter()
		r.Get("/server/{server_id}", h.ServerPageHandler)
		req := withSession(httptest.NewRequest(http.MethodGet, fmt.Sprintf("/server/%d", serverID), nil), adminSess)
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; the page must not fail on a stored dns row", w.Code)
		}
		body := w.Body.String()
		if strings.Contains(body, `id="proto-dns"`) || strings.Contains(body, `id="dns-install-btn"`) {
			t.Fatalf("server page still offers the removed DNS card or install action")
		}
	})

	t.Run("a stored DNS connection still lists for its user", func(t *testing.T) {
		req := withSession(httptest.NewRequest(http.MethodGet, "/api/connections", nil), userSess)
		w := httptest.NewRecorder()
		h.UserGetMyConnectionsHandler(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200; body: %s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "legacy-dns-conn") {
			t.Fatalf("stored dns connection missing from the user's connection list: %s", w.Body.String())
		}
	})

	t.Run("the stored row survives every read", func(t *testing.T) {
		server, err := db.GetServer(ctx, serverID)
		if err != nil || server == nil {
			t.Fatalf("re-read server: server=%v err=%v", server, err)
		}
		dnsProto, ok := server.Protocols["dns"].(map[string]any)
		if !ok || dnsProto["installed"] != true {
			t.Fatalf("reads mutated the stored dns row: %+v", server.Protocols)
		}
		conns, err := db.GetConnectionsByServerID(ctx, serverID)
		if err != nil {
			t.Fatalf("GetConnectionsByServerID: %v", err)
		}
		found := false
		for _, c := range conns {
			if c.ID == "legacy-dns-conn" {
				found = true
			}
		}
		if !found {
			t.Fatalf("reads deleted the stored dns connection: %+v", conns)
		}
	})
}
