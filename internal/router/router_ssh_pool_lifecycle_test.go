package router

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/devops-igor/amnezia-nexus/internal/config"
	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/handlers"
	"github.com/devops-igor/amnezia-nexus/internal/manager"
	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/dns"
	"github.com/devops-igor/amnezia-nexus/internal/manager/mtproxyl"
	"github.com/devops-igor/amnezia-nexus/internal/manager/naive"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

// newTestRouter builds the full router the way the entry point does: around a
// caller-owned SSH pool and one manager registry.
func newTestRouter(t *testing.T, cfg *config.Config, db *database.DB, vpnSvc *vpn.Service) *chi.Mux {
	t.Helper()
	return newTestRouterWithPool(t, cfg, db, vpnSvc, nil)
}

// newTestRouterWithPool is newTestRouter with a caller-supplied SSH pool, so a
// test can observe which pool the handlers behind the router actually use. A nil
// pool makes this helper build a real one and close it with the test, so no
// keepalive or idle-sweep goroutine outlives the test binary.
//
// The pool is the one resource the router must never create for itself: it runs
// lifecycle goroutines, so a second pool is a leak that no request ever shows.
// The live-pool count assertion below is therefore part of every router test's
// construction path, not a separate check somebody remembers to call.
func newTestRouterWithPool(
	t *testing.T,
	cfg *config.Config,
	db *database.DB,
	vpnSvc *vpn.Service,
	pool handlers.SSHPoolProvider,
) *chi.Mux {
	t.Helper()

	if pool == nil {
		realPool := ssh.NewSSHClientPool(ssh.PoolConfig{
			IdleTimeout:     5 * time.Minute,
			KeepAlivePeriod: 30 * time.Second,
		}, db)
		t.Cleanup(func() {
			if err := realPool.Close(); err != nil {
				t.Errorf("closing the test SSH pool: %v", err)
			}
		})
		pool = realPool
	}

	awgMgr := awg.NewAWGManager(pool)
	if db != nil {
		awgMgr.SetIPAllocator(db)
	}
	mtproxylMgr := mtproxyl.NewMTProxyLManager(pool)
	dnsMgr := dns.NewDNSManager(pool)
	xrayMgr := xray.NewXrayManager(pool)
	naiveMgr := naive.NewNaiveManager(pool)

	reg := manager.NewRegistry()
	reg.Register(awgMgr)
	reg.Register(mtproxylMgr)
	reg.Register(dnsMgr)
	reg.Register(xrayMgr)
	reg.Register(naiveMgr)

	poolsBefore := ssh.LivePoolCount()
	r := NewRouterWithDeps(handlers.Dependencies{
		Config:          cfg,
		DB:              db,
		Registry:        reg,
		SSHPool:         pool,
		AWGManager:      awgMgr,
		MTProxyLManager: mtproxylMgr,
		DNSManager:      dnsMgr,
		XrayManager:     xrayMgr,
		NaiveManager:    naiveMgr,
		VPNService:      vpnSvc,
	})
	if got := ssh.LivePoolCount(); got != poolsBefore {
		t.Fatalf("router construction left %d extra SSH pool(s) running; the entry point owns the only pool", got-poolsBefore)
	}
	return r
}

// countingSSHPool records the checkouts and evictions the handlers behind the
// router perform, and refuses every checkout so no test dials anything.
type countingSSHPool struct {
	getCalls    int32
	removeCalls int32
	err         error
}

func (p *countingSSHPool) Get(context.Context, *models.Server) (ssh.SSHClient, error) {
	atomic.AddInt32(&p.getCalls, 1)
	return nil, p.err
}

func (p *countingSSHPool) Remove(int64) {
	atomic.AddInt32(&p.removeCalls, 1)
}

func (p *countingSSHPool) checkouts() int { return int(atomic.LoadInt32(&p.getCalls)) }

// TestRouterUsesInjectedSSHPool proves that the handlers behind the router do
// their SSH work through the pool the caller injected, and that building the
// router starts no pool of its own.
func TestRouterUsesInjectedSSHPool(t *testing.T) {
	db, cfg := setupTestRouterDB(t)
	ctx := context.Background()

	if _, err := db.CreateUser(ctx, &models.User{
		ID:       "pool-admin-id",
		Username: "pooladmin",
		Role:     models.RoleAdmin,
		Enabled:  true,
	}); err != nil {
		t.Fatalf("failed to seed admin user: %v", err)
	}

	serverID, err := db.CreateServer(ctx, &models.Server{
		Name:    "injected-pool-server",
		Host:    "192.0.2.31",
		SSHPort: 22,
	})
	if err != nil {
		t.Fatalf("failed to seed server: %v", err)
	}

	pool := &countingSSHPool{err: context.DeadlineExceeded}
	r := newTestRouterWithPool(t, cfg, db, nil, pool)

	// The request below reaches the SSH pool through the server-check handler, so
	// the observer that answers it IS the pool the router serves.
	csrfTok := "csrf-token-injected-pool"
	req := httptest.NewRequest(http.MethodPost, "/api/servers/"+strconv.FormatInt(serverID, 10)+"/check", nil)
	req.Header.Set(middleware.CSRFHeaderName, csrfTok)
	req.AddCookie(&http.Cookie{Name: middleware.CSRFCookieName, Value: csrfTok})
	req = req.WithContext(middleware.WithCSRFToken(req.Context(), csrfTok))
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
		UserID:   "pool-admin-id",
		Username: "pooladmin",
		Role:     models.RoleAdmin,
	}))

	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)

	if pool.checkouts() != 1 {
		t.Fatalf("handlers behind the router used the injected pool %d time(s), want 1", pool.checkouts())
	}
	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200 from the server check, got %d (body: %s)", w.Code, w.Body.String())
	}
}
