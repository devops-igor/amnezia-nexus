package router

// The server stats route keeps its existing authorization: a viewer without a
// server-management role is refused before the handler runs, while an admitted
// role reaches the handler and its provider-absence refusal. Coalescing lives
// below authorization and must not widen who can request a sample.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestServerStatsRouteAuthorizationPreserved(t *testing.T) {
	db, cfg := setupTestRouterDB(t)
	seedPolicySessions(t, db)
	serverID, err := db.CreateServer(context.Background(), &models.Server{
		Name: "rbac-stats", Host: "192.0.2.140", SSHPort: 22, SSHUser: "root", SSHPass: "fixture-password",
	})
	if err != nil {
		t.Fatalf("create stats server: %v", err)
	}
	pool := &countingSSHPool{err: ssh.ErrProviderAbsent}
	r := newTestRouterWithPool(t, cfg, db, nil, pool)
	statsPath := fmt.Sprintf("/api/servers/%d/stats", serverID)

	// Unauthenticated caller is refused at RequireAuth before any checkout.
	unauth := httptest.NewRequest(http.MethodPost, statsPath, nil)
	ctx := middleware.WithCSRFToken(unauth.Context(), "csrf123")
	unauth = unauth.WithContext(ctx)
	unauth.AddCookie(&http.Cookie{Name: middleware.CSRFCookieName, Value: "csrf123"})
	unauth.Header.Set(middleware.CSRFHeaderName, "csrf123")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, unauth)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated stats status = %d, want 401; body=%s", w.Code, w.Body.String())
	}
	if got := pool.checkouts(); got != 0 {
		t.Fatalf("unauthenticated stats request checked out SSH %d time(s)", got)
	}

	// A normal viewer is refused by RequireAdminOrSupport.
	viewer := roleRequest(t, models.RoleUser, http.MethodPost, statsPath, nil)
	w = httptest.NewRecorder()
	r.ServeHTTP(w, viewer)
	if w.Code != http.StatusForbidden {
		t.Fatalf("viewer stats status = %d, want 403; body=%s", w.Code, w.Body.String())
	}
	if got := pool.checkouts(); got != 0 {
		t.Fatalf("refused viewer stats request checked out SSH %d time(s)", got)
	}

	// A support/admin role still reaches the handler's provider-absence answer.
	for _, role := range []models.UserRole{models.RoleSupport, models.RoleAdmin} {
		req := roleRequest(t, role, http.MethodPost, statsPath, nil)
		w = httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s stats status = %d, want 200 not_measured; body=%s", role, w.Code, w.Body.String())
		}
	}
	if got := pool.checkouts(); got != 2 {
		t.Fatalf("admitted roles produced %d SSH checkouts, want 2 (one per role)", got)
	}
}
