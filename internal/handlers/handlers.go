package handlers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/captcha"
	"github.com/devops-igor/amnezia-nexus/internal/config"
	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager"
	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/manager/mtproxyl"
	"github.com/devops-igor/amnezia-nexus/internal/manager/naive"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/updater"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/notifications"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
	"github.com/devops-igor/amnezia-nexus/internal/service/upstream"
	"github.com/devops-igor/amnezia-nexus/internal/service/userops"
	"github.com/devops-igor/amnezia-nexus/internal/snicatalog"
	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

// SSHPoolProvider defines an interface for getting and managing active SSH clients.
type SSHPoolProvider interface {
	Get(ctx context.Context, server *models.Server) (ssh.SSHClient, error)
	Remove(serverID int64)
}

// UpstreamChecker defines an interface for checking upstream component statuses.
type UpstreamChecker interface {
	Check(ctx context.Context, forceRefresh bool) (*upstream.UpstreamStatus, error)
}

// Dependencies holds all runtime dependencies required by the HTTP handlers.
type Dependencies struct {
	Config              *config.Config
	DB                  *database.DB
	Registry            *manager.Registry
	SSHPool             SSHPoolProvider
	AWGManager          *awg.AWGManager
	MTProxyLManager     *mtproxyl.MTProxyLManager
	XrayManager         *xray.XrayManager
	NaiveManager        *naive.NaiveManager
	VPNService          *vpn.Service
	UpstreamService     UpstreamChecker
	GigahostClient      gigahost.Client
	UpdaterService      *updater.ReleaseChecker
	NotificationService *notifications.Service
}

// Handlers encapsulates all HTTP route handlers and business logic.
type Handlers struct {
	cfg             *config.Config
	db              *database.DB
	registry        *manager.Registry
	sshPool         SSHPoolProvider
	awgMgr          *awg.AWGManager
	mtproxylMgr     *mtproxyl.MTProxyLManager
	xrayMgr         *xray.XrayManager
	naiveMgr        *naive.NaiveManager
	vpnSvc          *vpn.Service
	upstreamSvc     UpstreamChecker
	notificationSvc *notifications.Service
	gigahostClient  gigahost.Client
	gigahostMu      sync.RWMutex
	// associationBindingHook, when set by a test, runs after one binding commits. It
	// exists so an interleaving (a newer preview, or a provider key saved mid-batch)
	// can be placed deterministically between two rows of the same batch.
	associationBindingHook func(serverID int64)
	// purchaseMu serializes the duplicate-purchase check with the durable intent
	// row that makes its decision visible, so two concurrent order attempts cannot
	// both pass the check. It is deliberately released before the provider call:
	// holding it across network I/O would serialize every Gigahost purchase in the
	// process. See beginPurchaseWithIntent for the exact boundary.
	purchaseMu                sync.Mutex
	updaterSvc                *updater.ReleaseChecker
	dialTimeout               func(network, address string, timeout time.Duration) (net.Conn, error)
	setupMu                   sync.Mutex
	captchaOnce               sync.Once
	captchaSt                 *captcha.Store
	serverHostMu              sync.Mutex
	serverHostLocks           map[int64]*sync.Mutex
	updateServerProtocolsHook func(context.Context, int64, map[string]any) error
	sshDialerHook             func(context.Context, ssh.Config) (ssh.SSHClient, error)
	gigahostDeployMu          sync.RWMutex
	gigahostDeployLocks       map[string]*sync.Mutex
	// gigahostIntentHook, when set, runs immediately before the durable order
	// intent is written. It exists so a test can hold an attempt inside the
	// duplicate-check-to-intent window deterministically instead of racing for
	// it; it is nil in production and adds one nil check on that path.
	gigahostIntentHook func()
	// setupNudge, when set, asks the background setup tracker to run a pass
	// immediately instead of waiting for its next interval. It is nil in unit
	// tests and costs one nil check; the interval sweep is what actually
	// guarantees a pending intent is observed.
	setupNudge func()
	// installNudge does the same for the installer that performs the
	// side-effecting install steps, which is a separate worker with a separate
	// (never-blindly-repeat) failure policy.
	installNudge func()
	// setupAutomationPolicy is the opt-in source for unattended setup. It is nil
	// in every shipped configuration, which is the default-off deployment: the
	// internal entry refuses before it reads anything, so no automatic job can be
	// created without an explicit policy installed here.
	setupAutomationPolicy AutomationPolicy
	// Repeated rejected deploy attempts are suppressed per admin for a short
	// window; see gigahost_admission.go.
	admissionOnce  sync.Once
	admissionState *orderAdmission
	// Display-side provider catalog cache, one complete snapshot per provider
	// account; see gigahost_catalog_cache.go. It is consulted only by
	// GigahostCatalogHandler - never by the purchase path. The cache also owns the
	// current provider-client generation, so retirement of a replaced client's
	// retained state is recorded next to that state instead of being inferred from
	// an entry still being present.
	catalogCacheOnce  sync.Once
	catalogCacheState *gigahostCatalogCache
	// Passive server-stats cache, one retained sample per server row with a
	// bounded freshness window and shared refreshes; see server_stats_cache.go.
	statsCacheOnce  sync.Once
	statsCacheState *serverStatsCache
	// sniCatalogImporter downloads and parses one CrUX country snapshot for
	// the manual catalog refresh. It is constructed with the production
	// upstream defaults; tests replace it with a fixture server.
	sniCatalogImporter *snicatalog.Importer
	// sniCatalogNow returns the evaluation instant for catalog freshness. It
	// is nil in production, where the handler uses time.Now().UTC(); tests set
	// it so the seeded snapshot month and the freshness evaluation share one
	// controlled clock instead of expiring against the wall clock.
	sniCatalogNow func() time.Time
	// scanPanelLookup overrides the panel resolver used for managed scan
	// exclusions. Nil selects the system resolver.
	scanPanelLookup func(context.Context, string, string) ([]netip.Addr, error)
	// sniGeoDB overrides the GeoDB table used to resolve a server's literal
	// deployment IP to a country for the SNI workflow read. Nil selects the
	// existing embedded GeoDB (geodb.DefaultGeoDB), which is the production path.
	sniGeoDB *geodb.GeoDB
}

// lockUser serializes credential admission and user disabling; the lock is shared
// with userops so background quota/expiry disables are covered too.
func (h *Handlers) lockUser(userID string) func() {
	return userops.LockUser(userID)
}

func (h *Handlers) updateServerProtocols(ctx context.Context, serverID int64, protocols map[string]any) error {
	if h.updateServerProtocolsHook != nil {
		return h.updateServerProtocolsHook(ctx, serverID, protocols)
	}
	return h.db.UpdateServerProtocols(ctx, serverID, protocols)
}

func (h *Handlers) lockServerHost(serverID int64) func() {
	h.serverHostMu.Lock()
	if h.serverHostLocks == nil {
		h.serverHostLocks = make(map[int64]*sync.Mutex)
	}
	mu, ok := h.serverHostLocks[serverID]
	if !ok {
		mu = &sync.Mutex{}
		h.serverHostLocks[serverID] = mu
	}
	h.serverHostMu.Unlock()

	mu.Lock()
	return func() {
		mu.Unlock()
	}
}

// NewHandlers creates a new Handlers instance with provided dependencies.
func NewHandlers(deps Dependencies) *Handlers {
	h := &Handlers{
		cfg:             deps.Config,
		db:              deps.DB,
		registry:        deps.Registry,
		sshPool:         deps.SSHPool,
		awgMgr:          deps.AWGManager,
		mtproxylMgr:     deps.MTProxyLManager,
		xrayMgr:         deps.XrayManager,
		naiveMgr:        deps.NaiveManager,
		vpnSvc:          deps.VPNService,
		upstreamSvc:     deps.UpstreamService,
		notificationSvc: deps.NotificationService,
		gigahostClient:  deps.GigahostClient,
		updaterSvc:      deps.UpdaterService,
	}

	if h.sniCatalogImporter == nil {
		h.sniCatalogImporter = newSNICatalogImporter(h.cfg)
	}

	if h.notificationSvc == nil && h.db != nil {
		h.notificationSvc = notifications.NewService(h.db, notifications.Options{})
	}

	if h.updaterSvc == nil {
		h.updaterSvc = updater.NewReleaseChecker()
	}

	if h.upstreamSvc == nil {
		h.upstreamSvc = upstream.NewService()
	}

	if h.registry == nil {
		h.registry = manager.NewRegistry()
	}
	if h.awgMgr != nil {
		h.registry.Register(h.awgMgr)
		if h.xrayMgr != nil {
			h.awgMgr.SetDockerBootstrapFence(h.xrayMgr.BeginServerStatusMutation)
		}
	}
	if h.mtproxylMgr != nil {
		h.registry.Register(h.mtproxylMgr)
	}
	if h.xrayMgr != nil {
		h.registry.Register(h.xrayMgr)
	}
	if h.naiveMgr != nil {
		h.registry.Register(h.naiveMgr)
	}
	if h.vpnSvc != nil && h.awgMgr != nil {
		h.vpnSvc.SetAWGStatusProvider(h.awgMgr)
	}

	return h
}

// NotificationService returns the shared notification engine. The panel
// supervisor runs the same instance as a background dispatcher.
func (h *Handlers) NotificationService() *notifications.Service {
	return h.notificationSvc
}

// UpstreamService returns the upstream service checker.
func (h *Handlers) UpstreamService() UpstreamChecker {
	return h.upstreamSvc
}

// SetUpstreamService sets the upstream service checker.
func (h *Handlers) SetUpstreamService(svc UpstreamChecker) {
	h.upstreamSvc = svc
}

// UpdaterService returns the updater release checker.
func (h *Handlers) UpdaterService() *updater.ReleaseChecker {
	return h.updaterSvc
}

// SetUpdaterService sets the updater release checker.
func (h *Handlers) SetUpdaterService(svc *updater.ReleaseChecker) {
	h.updaterSvc = svc
}

// JSON writes a typed JSON response with status code.
func (h *Handlers) JSON(w http.ResponseWriter, statusCode int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(data)
}

// JSONOK writes a 200 OK JSON response with {"status": "ok"} and optional extra key-values.
func (h *Handlers) JSONOK(w http.ResponseWriter, extra ...map[string]any) {
	resp := map[string]any{"status": "ok"}
	for _, m := range extra {
		for k, v := range m {
			resp[k] = v
		}
	}
	h.JSON(w, http.StatusOK, resp)
}

// JSONError writes a standard structured error JSON per 05-api-contract.md §1.3.
func (h *Handlers) JSONError(w http.ResponseWriter, statusCode int, errCode string, detail string) {
	middleware.WriteJSONError(w, statusCode, errCode, detail)
}

// JSONErrorWithFlag writes an error response with optional password_change_required flag.
func (h *Handlers) JSONErrorWithFlag(w http.ResponseWriter, statusCode int, errCode string, detail string, pwChangeReq bool) {
	middleware.WriteJSONErrorWithFlag(w, statusCode, errCode, detail, pwChangeReq)
}

// DecodeJSON decodes request body into the target value, validating maximum size.
func (h *Handlers) DecodeJSON(r *http.Request, v any) error {
	if r.Body == nil {
		return errors.New("request body is empty")
	}
	defer r.Body.Close()
	// Limit body to 1MB
	lr := io.LimitReader(r.Body, 1048576)
	dec := json.NewDecoder(lr)
	return dec.Decode(v)
}

// GetSession extracts the authenticated SessionData from the request context.
func (h *Handlers) GetSession(r *http.Request) *models.SessionData {
	return middleware.GetSession(r.Context())
}

// GetLang extracts preferred language code from request cookie or defaults.
func (h *Handlers) GetLang(r *http.Request) string {
	if r != nil {
		if c, err := r.Cookie("lang"); err == nil && c.Value != "" {
			return c.Value
		}
		if c, err := r.Cookie("panel_lang"); err == nil && c.Value != "" {
			return c.Value
		}
	}
	return "en"
}

// Translate translates a key using request language.
func (h *Handlers) Translate(r *http.Request, key string) string {
	lang := h.GetLang(r)
	return config.T(lang, key)
}

// checkServerReachable verifies that the server is not offline.
// If offline, it responds with HTTP 409 Conflict and returns false.
func (h *Handlers) checkServerReachable(w http.ResponseWriter, ctx context.Context, server *models.Server) bool {
	if server == nil {
		return false
	}
	status, err := h.db.GetServerStatus(ctx, server.ID)
	if (err == nil && status == models.ReachabilityOffline) || server.Status == models.ReachabilityOffline {
		h.JSONError(w, http.StatusConflict, "server_unavailable", "Server is currently unavailable or offline")
		return false
	}
	return true
}

// resolveClientID extracts the client ID from protocol manager result.
func resolveClientID(result map[string]any) string {
	if cid, ok := result["client_id"].(string); ok && cid != "" {
		return cid
	}
	cid, _ := result["clientId"].(string)
	return cid
}

// safeVLESSDisplayName hides empty and credential-derived VLESS display names.
func safeVLESSDisplayName(name, clientID string) string {
	if name == "" || strings.EqualFold(name, clientID) || (clientID != "" && strings.Contains(name, clientID)) {
		return "Unnamed"
	}
	return name
}

// buildConnectionParams aggregates protocol and optional telemt params.
func buildConnectionParams(name string, quota *string, maxIPs *int, expiry *string, mimicry *string) map[string]any {
	params := map[string]any{"name": name}
	if quota != nil {
		params["telemt_quota"] = *quota
	}
	if maxIPs != nil {
		params["telemt_max_ips"] = *maxIPs
	}
	if expiry != nil {
		params["telemt_expiry"] = *expiry
	}
	if mimicry != nil {
		params["awg_mimicry"] = *mimicry
	}
	return params
}

// GenerateVPNLink converts a client configuration into a base64 encoded vpn:// link.
func GenerateVPNLink(configText string) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(strings.TrimSpace(configText)))
	return fmt.Sprintf("vpn://%s", b64)
}

// GetSSHClient gets an active SSH client for the given server using the pool.
func (h *Handlers) GetSSHClient(ctx context.Context, server *models.Server) (ssh.SSHClient, error) {
	if server == nil {
		return nil, errors.New("server cannot be nil")
	}
	if h.sshPool == nil {
		return nil, errors.New("ssh pool is not configured")
	}
	return h.sshPool.Get(ctx, server)
}

// GetProtocolManager retrieves a registered ProtocolManager by protocol name.
func (h *Handlers) GetProtocolManager(proto string) (manager.ProtocolManager, error) {
	normalized := models.NormalizeProtocol(proto)
	if h.registry != nil {
		if mgr, ok := h.registry.Get(normalized); ok {
			return mgr, nil
		}
	}

	switch normalized {
	case "awg":
		if h.awgMgr != nil {
			return h.awgMgr, nil
		}
	case "telemt":
		if h.mtproxylMgr != nil {
			return h.mtproxylMgr, nil
		}
	case "vless":
		if h.xrayMgr != nil {
			return h.xrayMgr, nil
		}
	case "naive":
		if h.naiveMgr != nil {
			return h.naiveMgr, nil
		}
	}

	return nil, fmt.Errorf("unsupported protocol: %s", proto)
}

// isProtocolInstalled checks if a protocol is marked as installed on a server.
func isProtocolInstalled(server *models.Server, proto string) bool {
	if server == nil || server.Protocols == nil {
		return false
	}
	norm := models.NormalizeProtocol(proto)
	if protoData, ok := server.Protocols[norm].(map[string]any); ok {
		if installed, ok := protoData["installed"].(bool); ok && installed {
			return true
		}
	}
	if protoData, ok := server.Protocols[proto].(map[string]any); ok {
		if installed, ok := protoData["installed"].(bool); ok && installed {
			return true
		}
	}
	return false
}

// audit writes an audit log entry for a state-changing action.
func (h *Handlers) audit(r *http.Request, event string, details ...map[string]any) {
	middleware.LogAuditEvent(r, event, details...)
}

// rollbackClient executes compensating rollback for a provisioned client on DB failure.
// If the manager supports RollbackableManager, it invokes RollbackAddClient (which handles upsert restoration).
// Otherwise, it falls back to RemoveClient.
func (h *Handlers) rollbackClient(ctx context.Context, protoMgr manager.ProtocolManager, server *models.Server, result map[string]any, clientID string) error {
	if clientID == "" && result == nil {
		return nil
	}
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
	defer cancel()

	if rm, ok := protoMgr.(manager.RollbackableManager); ok && result != nil {
		if rbErr := rm.RollbackAddClient(cleanupCtx, server, result); rbErr != nil {
			slog.Error("Failed to rollback client on remote server after DB failure",
				"server_id", server.ID,
				"client_id", clientID,
				"err", rbErr,
			)
			return rbErr
		}
		slog.Info("Rolled back remote client after DB failure",
			"server_id", server.ID,
			"client_id", clientID,
		)
		return nil
	}

	if clientID != "" {
		if rbErr := protoMgr.RemoveClient(cleanupCtx, server, clientID); rbErr != nil {
			slog.Error("Failed to remove client on remote server after DB failure",
				"server_id", server.ID,
				"client_id", clientID,
				"err", rbErr,
			)
			return rbErr
		}
		slog.Info("Removed client on remote server after DB failure",
			"server_id", server.ID,
			"client_id", clientID,
		)
	}
	return nil
}
