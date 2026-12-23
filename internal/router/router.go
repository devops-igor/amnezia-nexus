package router

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	chimiddleware "github.com/go-chi/chi/v5/middleware"

	"github.com/devops-igor/amnezia-nexus/internal/config"
	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/handlers"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/web"
)

// HealthResponse defines the payload returned by /api/health.
type HealthResponse = handlers.HealthResponse

// Options holds dependencies, handlers, and limiters for the HTTP router.
type Options struct {
	Config           *config.Config
	DB               *database.DB
	Handlers         *handlers.Handlers
	LoginLimiter     *middleware.RateLimiter
	APILimiter       *middleware.RateLimiter
	CaptchaLimiter   *middleware.RateLimiter
	ShareAuthLimiter *middleware.RateLimiter
}

// NewRouterWithDeps builds the router around caller-owned managers and registry, so HTTP
// handlers and background services (orchestrator, reconciler, userops) share the same instances.
//
// The SSH pool is a caller-owned dependency for the same reason: it runs
// keepalive and idle-sweep goroutines, so exactly one component owns it, closes
// it on exit and every handler works through that instance. This package
// therefore never constructs a pool of its own.
func NewRouterWithDeps(deps handlers.Dependencies) *chi.Mux {
	EnsureAWGStatusProvider(deps)
	return NewRouterWithOptions(Options{
		Config:   deps.Config,
		DB:       deps.DB,
		Handlers: handlers.NewHandlers(deps),
	})
}

// EnsureAWGStatusProvider wires the AWG status provider into the VPN service when
// both are present and it is not already set.
//
// It is exported because an entrypoint that builds its own *handlers.Handlers (so
// that the HTTP layer and a background worker share one instance) constructs the
// router with NewRouterWithOptions and would otherwise skip this wiring.
// Callers that use NewRouterWithDeps get it automatically.
func EnsureAWGStatusProvider(deps handlers.Dependencies) {
	if vpnSvc := deps.VPNService; vpnSvc != nil && deps.AWGManager != nil && !vpnSvc.HasAWGStatusProvider() {
		vpnSvc.SetAWGStatusProvider(deps.AWGManager)
	}
}

// NewRouterWithOptions builds the complete router given explicit Options and dependencies.
func NewRouterWithOptions(opts Options) *chi.Mux {
	r := chi.NewRouter()
	cfg := opts.Config
	db := opts.DB
	h := opts.Handlers

	if h == nil {
		h = handlers.NewHandlers(handlers.Dependencies{
			Config: cfg,
			DB:     db,
		})
	}

	// 1. Global Base Middleware Stack
	r.Use(chimiddleware.RequestID)
	if cfg != nil {
		r.Use(middleware.RealIP(cfg.TrustedCIDRs, cfg.TrustedIPs))
		// Issue #100: per-request secure-connection flag. Direct TLS, or a
		// trusted proxy (same trust gate as RealIP) with
		// X-Forwarded-Proto: https, marks the client connection secure for
		// session-cookie purposes. COOKIE_INSECURE=1 still wins.
		r.Use(middleware.SecureConn(middleware.NewRealIPResolver(strings.Join(cfg.TrustedProxies, ","))))
	}
	r.Use(chimiddleware.Logger)
	r.Use(middleware.Recoverer)
	r.Use(middleware.OperationTimeout(60 * time.Second))

	if cfg != nil && cfg.SecretKey != "" {
		r.Use(middleware.Session(cfg.SecretKey))
	}
	if db != nil {
		middleware.SetUserLookup(func(ctx context.Context, userID string) (*models.User, error) {
			return db.GetUser(ctx, userID)
		})
		r.Use(middleware.SetupRedirect(db))
	}
	r.Use(middleware.PasswordChangeRequired())
	r.Use(middleware.CSRF(false))

	// Limiters
	isE2E := strings.EqualFold(os.Getenv("E2E_TESTING"), "true") || os.Getenv("E2E_TESTING") == "1"
	if isE2E {
		slog.Warn("E2E_TESTING is enabled: rate limiting is disabled — DO NOT USE IN PRODUCTION")
	}
	loginLimiter := opts.LoginLimiter
	if loginLimiter == nil {
		if isE2E {
			loginLimiter = middleware.NewRateLimiterPerMinute(100000, 100000)
		} else {
			loginLimiter = middleware.NewRateLimiterPerMinute(5, 5)
		}
	}
	apiLimiter := opts.APILimiter
	if apiLimiter == nil {
		if isE2E {
			apiLimiter = middleware.NewRateLimiterPerMinute(100000, 100000)
		} else {
			apiLimiter = middleware.NewRateLimiterPerMinute(60, 60)
		}
	}
	// Issue #84: rate limits for the previously unprotected captcha and
	// share-auth endpoints (per client IP, token bucket via middleware.RateLimit).
	captchaLimiter := opts.CaptchaLimiter
	if captchaLimiter == nil {
		if isE2E {
			captchaLimiter = middleware.NewRateLimiterPerMinute(100000, 100000)
		} else {
			captchaLimiter = middleware.NewRateLimiterPerMinute(20, 20)
		}
	}
	shareAuthLimiter := opts.ShareAuthLimiter
	if shareAuthLimiter == nil {
		if isE2E {
			shareAuthLimiter = middleware.NewRateLimiterPerMinute(100000, 100000)
		} else {
			shareAuthLimiter = middleware.NewRateLimiterPerMinute(8, 8)
		}
	}

	// 2. Static Assets Serving
	serveStatic(r)

	// 3. Health and Version Endpoints (Public)
	r.Get("/api/health", h.HealthHandler)
	r.Get("/api/version", h.VersionHandler)

	// 4. Public Page Routes
	r.Get("/login", h.LoginHandler)
	r.Get("/setup", h.SetupPageHandler)
	r.Get("/leaderboard", h.LeaderboardPageHandler)
	r.Get("/share/{token}", h.SharePageHandler)
	r.Get("/logout", h.LogoutHandler)
	r.Get("/set_lang/{lang}", h.SetLangHandler)

	// 5. Auth API Group
	r.Route("/api/auth", func(r chi.Router) {
		r.With(middleware.RateLimit(captchaLimiter)).Get("/captcha", h.CaptchaHandler)
		r.With(middleware.RateLimit(loginLimiter)).Post("/captcha/verify", h.VerifyCaptchaHandler)
		r.With(middleware.RateLimit(loginLimiter)).Post("/login", h.APILoginHandler)
		r.With(middleware.RateLimit(loginLimiter)).Post("/setup", h.APISetupHandler)
		r.With(middleware.RequireAuth).Post("/change-password", h.APIChangePasswordHandler)
		r.With(middleware.RequireAuth).Post("/logout-all", h.LogoutAllHandler)
	})

	// 6. User-facing Session Protected Pages & APIs
	r.Group(func(r chi.Router) {
		r.Use(middleware.RequireAuth)

		r.Get("/", h.IndexPageHandler)
		r.Get("/change-password", h.ChangePasswordPageHandler)
		r.Get("/my", h.MyConnectionsPageHandler)

		// Standard route group: /api/connections/*
		r.Route("/api/connections", func(r chi.Router) {
			r.Use(middleware.RateLimit(apiLimiter))

			r.Get("/", h.UserGetMyConnectionsHandler)
			r.Post("/add", h.UserAddConnectionHandler)
			r.Post("/{connection_id}/config", h.UserGetConnectionConfigHandler)
			r.Post("/{connection_id}/rename", h.UserRenameConnectionHandler)
			r.Post("/{connection_id}/delete", h.UserDeleteConnectionHandler)
		})

		r.Get("/api/vpn/my-connection", h.VPNMyConnectionHandler)
		r.Get("/api/vpn/my-config", h.VPNMyConfigHandler)

		// Server management API: GET is accessible to any authenticated user (with role-based sanitization),
		// while administrative mutating endpoints require RequireAdminOrSupport.
		r.Route("/api/servers", func(r chi.Router) {
			r.Get("/", h.ListServersHandler)

			r.Group(func(r chi.Router) {
				r.Use(middleware.RequireAdminOrSupport)
				r.Post("/add", h.AddServerHandler)
				r.Post("/confirm-fingerprint", h.ConfirmFingerprintHandler)
				r.Post("/{server_id}/rename", h.RenameServerHandler)
				r.Patch("/{server_id}/rename", h.RenameServerHandler)
				r.Post("/{server_id}/host", h.UpdateServerHostHandler)
				r.Patch("/{server_id}/host", h.UpdateServerHostHandler)
				r.Post("/{server_id}/delete", h.DeleteServerHandler)
				r.Post("/{server_id}/reboot", h.RebootServerHandler)
				r.Post("/{server_id}/stats", h.ServerStatsHandler)
				r.Post("/{server_id}/check", h.ServerCheckHandler)
				r.Post("/{server_id}/install", h.InstallProtocolHandler)
				r.Post("/{server_id}/uninstall", h.UninstallProtocolHandler)
				r.Post("/{server_id}/container/toggle", h.ToggleContainerHandler)
				r.Post("/{server_id}/server_config", h.GetServerConfigHandler)
				r.Post("/{server_id}/server_config/save", h.SaveServerConfigHandler)
				r.Get("/{server_id}/connections", h.GetServerConnectionsHandler)
				r.Post("/{server_id}/connections/add", h.AddServerConnectionHandler)
				r.Post("/{server_id}/connections/{client_id}/rotate-mimicry", h.RotateMimicryHandler)
				r.Get("/{server_id}/reachability", h.GetServerReachabilityHandler)
				r.Post("/{server_id}/connections/auto-trial", h.AutoTrialHandler)
				r.Post("/{server_id}/connections/remove", h.RemoveServerConnectionHandler)
				r.Post("/{server_id}/connections/edit", h.EditServerConnectionHandler)
				r.Post("/{server_id}/connections/config", h.GetServerConnectionConfigHandler)
				r.Post("/{server_id}/connections/toggle", h.ToggleServerConnectionHandler)
				r.Get("/{server_id}/{protocol}/clients", h.GetProtocolClientsHandler)
			})

			r.Group(func(r chi.Router) {
				r.Use(middleware.RequireAdmin)
				r.Post("/{server_id}/clear", h.ClearServerHandler)
				r.Post("/{server_id}/reality/scan-sni", h.ScanRealitySNIHandler)
				r.Get("/{server_id}/reality/scan-evidence", h.SNIEvidenceHandler)
				// Automatic Find Best SNIs: one bounded random batch of
				// retained-country CrUX candidates per request. The click is
				// the authorization for the automatic run; no per-domain grant
				// is written, and nothing is applied to the server.
				r.Post("/{server_id}/reality/auto-scan", h.AutoScanRealitySNIBatchHandler)
				// Server-scoped SNI workflow: retained country catalog context
				// and explicit per-server scan authorizations. Reading performs
				// no probe or catalog fetch; authorizing/revoking writes only the
				// named per-server record and never starts a scan or changes SNI.
				r.Get("/{server_id}/reality/sni-workflow", h.RealitySNIWorkflowHandler)
				r.Post("/{server_id}/reality/sni-authorizations", h.AuthorizeRealitySNIDomainHandler)
				r.Post("/{server_id}/reality/sni-authorizations/revoke", h.RevokeRealitySNIDomainHandler)
				r.Get("/{server_id}/engine-status", h.ServerEngineStatusHandler)
			})
		})
	})

	// 7. Admin Protected Pages & APIs
	r.Group(func(r chi.Router) {
		r.Use(middleware.RequireAdmin)

		// Settings page and settings API (#909). Admin-only: Support neither
		// opens the page nor reads or writes settings through the API. The
		// ordinary backup download deliberately stays outside this group (see
		// the Support-reachable group below).
		r.Get("/settings", h.SettingsPageHandler)
		// The policy routing page (#987) answers the questions Settings used to
		// hold, so it joins this group rather than the admin-or-support VPN one:
		// the page and the API behind it are refused to the same roles, and the
		// refusal is the existing RequireAdmin answer.
		r.Get("/routing", h.RoutingPageHandler)
		// The CrUX reference catalog page (#1134) is admin-only beside /settings
		// and /routing: its two API endpoints already live in this group, and the
		// page is reference browsing, not a VPN/dataplane surface.
		r.Get("/sni-catalog", h.SNICatalogPageHandler)
		r.Route("/api/settings", func(r chi.Router) {
			r.Get("/", h.GetSettingsHandler)
			r.Post("/save", h.SaveSettingsHandler)
		})
		r.Post("/api/settings/backup/restore", h.RestoreBackupHandler)

		// Imported CrUX country lists: searchable reference data only. A
		// refresh imports one country snapshot on demand; imported entries
		// are never deployment targets and never start a probe.
		r.Route("/api/admin/sni-catalog", func(r chi.Router) {
			r.Get("/search", h.SNICatalogSearchHandler)
			r.Post("/refresh", h.SNICatalogRefreshHandler)
		})

		r.Route("/api/admin/hosting/gigahost", func(r chi.Router) {
			r.Get("/catalog", h.GigahostCatalogHandler)
			r.Post("/order", h.GigahostOrderHandler)
			r.Get("/orders", h.GigahostOrdersHandler)
			r.Post("/deploy", h.GigahostDeployHandler)
			r.Post("/orders/{order_id}/setup", h.GigahostDeployHandler)
			r.Get("/deploy/{order_id}", h.GigahostDeployStatusHandler)
			r.Get("/orders/{order_id}/status", h.GigahostDeployStatusHandler)
			// One-time association of the server rows registered before the panel
			// recorded which hosting account owns them. The GET previews what the
			// action would associate and writes nothing; the POST applies exactly
			// that plan for the rows the administrator confirmed.
			r.Get("/account-association", h.GigahostAccountAssociationPreviewHandler)
			r.Post("/account-association", h.GigahostAccountAssociationHandler)
			// Reversal of one administrator's statement about which account owns an
			// order. It is addressed by order id and names the account it takes back,
			// because withdrawing a statement is not a decision about the provider and
			// must not be reachable as a second mode of the bulk confirmation.
			r.Delete("/orders/{order_id}/account-statement", h.GigahostOrderAccountWithdrawalHandler)
			// The legacy orders whose owning account an administrator stated, so the
			// section that offers the statement can offer its reversal beside it.
			r.Get("/stated-orders", h.GigahostStatedOrderAccountsHandler)
			// Durable setup approval, revocation and status. These record the
			// administrator's intent and expose the background tracker's progress;
			// the resume and host-confirmation routes are the two actions a pause
			// asks the administrator to take.
			r.Get("/setup-intents", h.GigahostSetupIntentsHandler)
			r.Post("/orders/{order_id}/setup-approval", h.GigahostSetupApproveHandler)
			r.Get("/orders/{order_id}/setup-approval", h.GigahostSetupStatusHandler)
			r.Delete("/orders/{order_id}/setup-approval", h.GigahostSetupCancelHandler)
			r.Post("/orders/{order_id}/setup-resume", h.GigahostSetupResumeHandler)
			r.Post("/orders/{order_id}/setup-host-confirmation", h.GigahostSetupConfirmHostHandler)
		})

		// Portal notification settings and history (epic #785 phase 1).
		// Admin-only for every verb: a support role must not read the
		// destination/history or trigger an outbound test.
		r.Route("/api/notifications", func(r chi.Router) {
			r.Get("/settings", h.GetNotificationSettingsHandler)
			r.Post("/settings", h.SaveNotificationSettingsHandler)
			r.Post("/test", h.TestNotificationHandler)
			r.Get("/history", h.GetNotificationHistoryHandler)
		})

		// Policy routing settings and status (#678). Admin-only for every
		// verb including the reads: roles without admin must not be able to
		// read or mutate policy configuration.
		r.Route("/api/vpn/policy", func(r chi.Router) {
			r.Get("/", h.GetPolicyHandler)
			r.Put("/", h.PutPolicyHandler)
			r.Post("/sync", h.SyncPolicyHandler)
			r.Get("/stats", h.GetPolicyStatsHandler)
			// Read-only per-client retained state (#861): the session
			// incarnations an administrator can select, and the evidence the
			// data plane already holds for one of them. Same group, so client
			// browsing metadata is admin-only, unlike the admin-or-support
			// session list.
			r.Get("/clients", h.ClientDiagnosisClientsHandler)
			r.Post("/client-diagnosis", h.ClientDiagnosisHandler)
		})
	})

	r.Group(func(r chi.Router) {
		r.Use(middleware.RequireAdminOrSupport)

		r.Get("/server/{server_id}", h.ServerPageHandler)
		r.Get("/users", h.UsersPageHandler)
		r.Get("/vpn", h.VPNPageHandler)
		// The VPN subject is one document; these two routes are the retired child
		// pages. They keep answering the same gate as the page they redirect to, so
		// an anonymous visitor is still sent to the login page rather than being
		// told the route is gone - and the redirect never reveals that a role it
		// does not hold would have seen a VPN page.
		r.Get("/vpn/backends", h.VPNBackendsPageHandler)
		r.Get("/vpn/diagnostics", h.VPNDiagnosticsPageHandler)

		// User management API
		r.Route("/api/users", func(r chi.Router) {
			r.Get("/", h.ListUsersHandler)
			r.Post("/add", h.AddUserHandler)
			r.Post("/{user_id}/update", h.UpdateUserHandler)
			r.Patch("/{user_id}", h.UpdateUserHandler)
			r.Post("/{user_id}/delete", h.DeleteUserHandler)
			r.Delete("/{user_id}", h.DeleteUserHandler)
			r.Post("/{user_id}/toggle", h.ToggleUserHandler)
			r.Post("/{user_id}/connections/add", h.AddUserConnectionHandler)
			r.Get("/{user_id}/connections", h.GetUserConnectionsHandler)
			r.Post("/{user_id}/share/setup", h.SetupUserShareHandler)
		})

		// Ordinary backup download stays available to Support (#893): the
		// handler withholds the administrator-only policy record for that
		// role. The rest of the settings API is Admin-only (#909).
		r.Get("/api/settings/backup/download", h.DownloadBackupHandler)

		// System API
		r.Route("/api/system", func(r chi.Router) {
			r.Get("/upstream-status", h.GetUpstreamStatusHandler)
		})

		// VPN Subsystem API (Admin endpoints)
		r.Route("/api/vpn", func(r chi.Router) {
			r.Get("/status", h.VPNStatusHandler)
			r.Get("/metrics", h.VPNMetricsHandler)
			r.Get("/sessions", h.VPNSessionsHandler)
			r.Get("/backends", h.VPNBackendsHandler)
			r.Post("/backends/{server_id}/enable", h.VPNEnableBackendHandler)
			r.Post("/backends/{server_id}/disable", h.VPNDisableBackendHandler)
			r.Post("/backends/{server_id}/delete", h.VPNDeleteBackendHandler)
			r.Delete("/backends/{server_id}", h.VPNDeleteBackendHandler)
			r.Get("/tunnels", h.VPNTunnelsHandler)
			r.Get("/config", h.VPNGetConfigHandler)
			r.Post("/config", h.VPNUpdateConfigHandler)
			r.Put("/config", h.VPNUpdateConfigHandler)
			r.Post("/disconnect", h.VPNDisconnectHandler)
		})
	})

	// 8. Public / Share API Group
	r.Get("/api/leaderboard", h.LeaderboardHandler)
	r.With(middleware.RateLimit(shareAuthLimiter)).Post("/api/share/{token}/auth", h.ShareAuthHandler)
	r.Get("/api/share/{token}/connections", h.GetShareConnectionsHandler)
	r.Post("/api/share/{token}/config/{connection_id}", h.GetShareConnectionConfigHandler)

	return r
}

func serveStatic(r *chi.Mux) {
	staticSubFS, err := web.GetStaticSubFS()
	if err == nil {
		fileServer := http.FileServer(http.FS(staticSubFS))
		r.Handle("/static/*", http.StripPrefix("/static", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "public, max-age=86400")
			fileServer.ServeHTTP(w, r)
		})))
	}
}
