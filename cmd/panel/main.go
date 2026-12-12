package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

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
	"github.com/devops-igor/amnezia-nexus/internal/notifications"
	"github.com/devops-igor/amnezia-nexus/internal/policy"
	"github.com/devops-igor/amnezia-nexus/internal/router"
	"github.com/devops-igor/amnezia-nexus/internal/service"
	"github.com/devops-igor/amnezia-nexus/internal/service/orchestrator"
	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "--version", "-version", "-v", "version":
			fmt.Printf("amnezia-nexus %s (%s)\n", config.AppVersion, config.AppCodename)
			return
		case "--check-wan-capabilities":
			// Deployment smoke assertion: report whether this process holds the
			// capabilities direct WAN egress needs, and exit non-zero when it does
			// not, so a container start-up probe or CI step fails here instead of
			// discovering the gap when PBR is first enabled.
			fmt.Printf("effective capabilities: %s\n", strings.Join(vpn.EffectiveCapabilityNames(), " "))
			failed := false
			for _, result := range vpn.RunStandaloneWANChecks(os.Stdout) {
				if !result.OK() {
					failed = true
				}
			}
			if failed {
				os.Exit(1)
			}
			return
		}
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if err := run(ctx); err != nil {
		slog.Error("Application terminated with error", "err", err)
		os.Exit(1)
	}
}

// envVPNListenPort reports the VPN_LISTEN_PORT environment variable.
//
// config.Load() always populates cfg.VPNListenPort (51820 even when the env
// var is unset), so "unset" cannot be distinguished from an explicit 51820
// via cfg.VPNListenPort. This reads the env var directly so an unset or
// invalid VPN_LISTEN_PORT leaves the DB-stored listen port in effect
// (Issue #16 edge case) instead of pinning it to the 51820 default.
func envVPNListenPort() (port int, ok bool) {
	raw := strings.TrimSpace(os.Getenv("VPN_LISTEN_PORT"))
	if raw == "" {
		return 0, false
	}
	p, err := strconv.Atoi(raw)
	if err != nil || p <= 0 || p > 65535 {
		return 0, false
	}
	return p, true
}

// startVPNDataPlane wires VPN_LISTEN_PORT into the VPN service and starts
// the VPN data plane.
//
// Issue #16: the env value is authoritative per boot - it is applied to the
// service config BEFORE Start (so the listener binds the port compose maps)
// and persisted via UpdateConfig, so subsequent boots read the persisted
// value even if the env var is later removed. If the operator changes the
// env, the next boot updates the persisted value again. An unset or invalid
// env value leaves the DB config in effect. The wiring runs before Start,
// so UpdateConfig never hits the running-listener rejection.
//
// When the TUN device is unavailable the panel continues in management-only
// mode (API up, data plane down); other startup errors are fatal.
func startVPNDataPlane(ctx context.Context, vpnSvc *vpn.Service, cfg *config.Config) (bool, bool, error) {
	envPort, envPortSet := envVPNListenPort()
	if envPortSet {
		cfgVPN, err := vpnSvc.GetConfig(ctx)
		if err != nil {
			return false, false, fmt.Errorf("failed to load VPN config for VPN_LISTEN_PORT wiring: %w", err)
		}
		if cfgVPN.ListenPort != envPort {
			wasPort := cfgVPN.ListenPort
			cfgVPN.ListenPort = envPort
			if err := vpnSvc.UpdateConfig(ctx, cfgVPN); err != nil {
				return false, false, fmt.Errorf("failed to apply VPN_LISTEN_PORT=%d to VPN config: %w", envPort, err)
			}
			slog.Info("VPN listen port set from VPN_LISTEN_PORT env", "port", envPort, "was", wasPort)
		}
	}

	if !cfg.VPNEnabled {
		// Management-only mode uses the service without requiring a portal
		// worker. Start marks confirmation required before trying to attach one.
		return false, false, nil
	}

	if err := vpnSvc.Start(ctx); err != nil {
		return false, false, fmt.Errorf("failed to start VPN service: %w", err)
	}

	// Log the port the service is actually configured to bind, not
	// cfg.VPNListenPort (a hardcoded 51820 default when the env is
	// unset - misleading, Issue #16).
	boundPort := 0
	if boundCfg, cfgErr := vpnSvc.GetConfig(ctx); cfgErr == nil && boundCfg != nil {
		boundPort = boundCfg.ListenPort
	}
	slog.Info("VPN endpoint started", "engine", "upstream", "listen_port", boundPort)
	return true, true, nil
}

// loadPolicySettings reads the persisted policy routing record. An absent row
// yields the disabled default, which keeps existing and fresh installs on the
// old all-proxy route.
//
// It reads through policy.DecodeStoredRecord, the migration reader: a record
// written by an earlier build may legitimately hold domain lines this build has no
// rule for, and that record still has to load, keeping its IPv4 prefixes, or the
// panel could fail to start over content it cannot apply. What the record could
// not carry is reported rather than dropped in silence.
//
// This leniency is specific to stored bytes. An incoming request goes through the
// wire decoder and is refused whole when any entry is unusable.
func loadPolicySettings(ctx context.Context, db *database.DB) (policy.Settings, error) {
	settings := policy.DefaultSettings()
	if db == nil {
		return settings, nil
	}
	raw, found, err := db.GetSettingRaw(ctx, policy.SettingsKey)
	if err != nil {
		return settings, err
	}
	if !found || !raw.Valid || raw.String == "" {
		return settings, nil
	}
	storedBytes := []byte(raw.String)
	stored, err := policy.DecodeStoredRecord(storedBytes)
	if err != nil {
		return settings, err
	}
	// An absent row leaves the target untouched. A row that says nothing at all
	// is the same fresh-install state, so both yield the disabled default.
	if stored.IsZero() {
		return settings, nil
	}
	// The retirement is logged where the record is actually loaded, so an operator
	// reading startup logs learns why their exception list is shorter than what
	// they saved under the predecessor representation.
	if retirement := policy.ReviewStoredRecord(storedBytes); !retirement.Empty() {
		slog.Warn("Stored policy routing record was written by an earlier build; "+
			"its IPv4 exceptions are kept and the rest cannot be applied",
			"retired", retirement.Summary())
	}
	return stored.Normalize(), nil
}

// startPersistedPolicyRouting activates policy routing from the persisted record
// before the data plane accepts traffic (#678).
//
// The persisted record is authoritative and activation fails closed through the
// VPN prerequisite guards: a missing policy snapshot or an unavailable direct
// egress path leaves PBR disabled with a logged reason instead of routing traffic
// unproxied. A disabled record is the default for existing and fresh installs and
// does nothing here.
//
// A refused activation is deliberately **not** a startup failure (#678 P2-B): the
// panel must start so the operator can reach the API and repair the configuration.
// PBR stays disabled (the pre-existing all-proxy behavior), the persisted record is
// left exactly as stored, and the reason is reported through the policy status so
// it is diagnosable from the management plane.
func startPersistedPolicyRouting(ctx context.Context, db *database.DB, vpnSvc *vpn.Service, cfg *config.Config) error {
	policySettings, err := loadPolicySettings(ctx, db)
	if err != nil {
		// Policy routing is an optional feature and its configuration read is not
		// worth failing panel start over. Failing closed here means leaving PBR
		// disabled, which is exactly the existing all-proxy behavior, so nothing
		// is routed more permissively than before the read was attempted.
		slog.Warn("Could not load policy routing settings; policy routing stays disabled", "err", err)
		return nil
	}
	if !policySettings.Enabled || !cfg.VPNEnabled {
		// Policy routing stays off.
		// The stored inventory override is reported even while policy routing is
		// off: the status describes what the record configures, and an operator
		// reading it must not see the shipped set alone when an override is stored.
		// An unparsable record keeps the shipped set, which is the fail-safe answer.
		override, overrideErr := policySettings.ParsedInventoryOverride()
		if overrideErr != nil {
			slog.Warn("Persisted inventory override is unusable; the shipped allocation set stays authoritative",
				"err", overrideErr)
			override = nil
		}
		vpnSvc.SetInventoryOverride(override)
		return nil
	}

	policyStore := policy.NewFileStore(filepath.Join(cfg.DataDir, "policy"))
	if startErr := vpnSvc.StartPolicyRouting(ctx, policySettings, policyStore); startErr != nil {
		// Fail closed on the data plane, not on the management plane: never start
		// serving with PBR reported as on but not actually activated, but keep the
		// panel reachable. Nothing here rewrites the stored record; the operator's
		// intent stays available to repair through the API.
		vpnSvc.ReportPolicyActivationFailure(fmt.Errorf("persisted policy routing could not be activated: %w", startErr))
		slog.Error("Policy routing could not be activated from persisted settings; the panel starts with policy routing disabled",
			"err", startErr)
		return nil
	}
	slog.Info("Policy routing activated from persisted settings",
		"interval_seconds", policySettings.SyncInterval)
	return nil
}

func run(ctx context.Context) error {
	// 1. Load configuration
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("failed to load configuration: %w", err)
	}

	// 2. Setup structured logging
	slog.SetDefault(slog.New(config.NewLogHandler(os.Stdout, cfg.LogLevel)))

	slog.Info("Starting Amnezia Web Panel", "version", cfg.AppVersion, "codename", cfg.AppCodename, "port", cfg.Port)

	// 3. Writability preflight check & SQLite database initialization
	if err := database.CheckPreflight(cfg.DataDir, cfg.DBPath); err != nil {
		return err
	}
	_ = config.LoadTranslations()

	if err := database.MigrateFromDataJSON(filepath.Join(cfg.DataDir, "data.json"), cfg.DBPath, cfg.SecretKey); err != nil {
		return fmt.Errorf("legacy data.json migration failed (data left untouched at %s): %w", filepath.Join(cfg.DataDir, "data.json"), err)
	}

	db, err := database.New(cfg.DBPath, cfg.SecretKey)
	if err != nil {
		return fmt.Errorf("failed to initialize database: %w", err)
	}
	defer func() {
		if closeErr := db.Close(); closeErr != nil {
			slog.Warn("Error closing database", "err", closeErr)
		}
	}()

	// 4. Initialize protocol managers & registry
	sshPool := ssh.NewSSHClientPool(ssh.PoolConfig{
		IdleTimeout:     5 * time.Minute,
		KeepAlivePeriod: 30 * time.Second,
	}, db)
	// The pool's keepalive and idle-sweep loops live as long as the process, so
	// the close is registered the moment the pool exists. An error return below
	// this line - including one that never reaches the HTTP server - still pairs
	// the start with the stop. The teardown closes the pool as its last step as
	// well when the consumers settled; when one did not, it abandons the pool and
	// this deferred close becomes a no-op, because closing a transport under a
	// remote install is worse than leaking it until exit.
	ownedPool := newOwnedDependency(sshPool)
	defer func() {
		if closeErr := ownedPool.Close(); closeErr != nil {
			slog.Warn("SSH client pool close error", "err", closeErr)
		}
	}()

	awgMgr := awg.NewAWGManager(sshPool)
	if db != nil {
		awgMgr.SetIPAllocator(db)
	}
	mtproxylMgr := mtproxyl.NewMTProxyLManager(sshPool)
	dnsMgr := dns.NewDNSManager(sshPool)
	xrayMgr := xray.NewXrayManager(sshPool)
	naiveMgr := naive.NewNaiveManager(sshPool)

	reg := manager.NewRegistry()
	reg.Register(awgMgr)
	reg.Register(mtproxylMgr)
	reg.Register(dnsMgr)
	reg.Register(xrayMgr)
	reg.Register(naiveMgr)

	// 5. Startup Protocol Reconciliation
	reconciler := service.NewReconciler(db, reg)
	if err := reconciler.CleanupStaleProtocols(ctx); err != nil {
		slog.Warn("Startup reconciliation encountered error", "err", err)
	}

	// 6. User Operations
	userOps := service.NewUserOpsService(db, reg)

	// 7. Background Orchestrator
	orch := orchestrator.New(db, reg,
		orchestrator.WithUserOps(userOps),
	)

	// 8. VPN data plane (opt-in via VPN_ENABLED). When the TUN device is
	// unavailable the panel continues in management-only mode (API up, data
	// plane down); other startup errors are fatal.
	vpnSvc, err := vpn.NewVPNService(db, nil)
	if err != nil {
		return fmt.Errorf("failed to init VPN service: %w", err)
	}
	// The notification engine is created before the data plane starts so the
	// first failover outcome has a non-blocking sink. Delivery itself runs as a
	// supervised worker later.
	notificationSvc := notifications.NewService(db, notifications.Options{})
	failoverProducer := notifications.NewFailoverProducer(db, notificationSvc)
	vpnSvc.SetFailoverOutcomeNotifier(failoverProducer)
	vpnSvc.SetAWGStatusProvider(awgMgr)
	reconciler.SetVPNService(vpnSvc)
	userOps.SetVPNService(vpnSvc)

	// Long-running services get a context this process owns, so the teardown can
	// cancel them on any exit path. A signal cancels the parent; an HTTP or
	// supervisor failure does not, and without this cancellation the VPN's
	// periodic loops and a supervisor worker that starts between Stop and its
	// own registration would keep running after they were told to stop.
	backgroundCtx, cancelBackground := context.WithCancel(ctx)
	defer cancelBackground()

	// 8b. Start persisted policy routing (#678) before the data plane accepts
	// traffic.
	//
	// A refused activation is reported through the policy status by the helper and
	// deliberately does not stop the panel (#678 P2-B): the API is how the operator
	// repairs the configuration. Any other error returned here is logged for the
	// same reason rather than taking the management plane down.
	if err := startPersistedPolicyRouting(ctx, db, vpnSvc, cfg); err != nil {
		slog.Error("Policy routing startup check failed; the panel continues with policy routing disabled", "err", err)
	}

	// The start result is deliberately not retained: the teardown stops the VPN
	// service unconditionally, because policy routing can be active even when
	// the ingress data plane never started.
	_, poolSynced, err := startVPNDataPlane(backgroundCtx, vpnSvc, cfg)
	if err != nil {
		return err
	}
	if poolSynced {
		orch.SetTunnelStatusUpdater(vpnSvc)
		orch.SetSessionMigrator(vpnSvc)
	}

	// 9. Background Supervisor (started strictly after VPN data plane and status updater wiring)
	sup := service.NewSupervisor()
	sup.RegisterService(orch)
	sup.RegisterService(reconciler)

	// 9a. Durable Gigahost setup tracking.
	//
	// The tracker is a supervised worker, so its lifetime is the panel's: closing
	// a browser cannot stop provisioning, and a panel restart resumes the same
	// saved approvals from the database. It only reads from the provider, so it
	// can never place a second order.
	//
	// It is built from the same Handlers instance the router serves, so the
	// approval path and the tracker share one provider resolution and one tracker.
	hDeps := handlers.Dependencies{
		Config:              cfg,
		DB:                  db,
		Registry:            reg,
		SSHPool:             sshPool,
		AWGManager:          awgMgr,
		MTProxyLManager:     mtproxylMgr,
		DNSManager:          dnsMgr,
		XrayManager:         xrayMgr,
		NaiveManager:        naiveMgr,
		VPNService:          vpnSvc,
		NotificationService: notificationSvc,
	}
	// NewRouterWithOptions does not perform the AWG status-provider wiring that
	// NewRouterWithDeps does, so it is applied here explicitly.
	router.EnsureAWGStatusProvider(hDeps)
	hSet := handlers.NewHandlers(hDeps)
	// The provider's server inventory is reconciled inside the same background
	// cycle that probes reachability, ahead of the probe. Nothing here is on a
	// request path: a page load never waits for a provider read, and a repeated
	// pass writes only the rows whose state the provider changed.
	orch.SetServerInventoryReconciler(hSet.ReconcileGigahostServerInventory)
	// The dispatcher is supervised, so a browser closing cannot stop delivery
	// and a panel restart resumes unfinished attempts from the durable outbox.
	sup.RegisterService(notificationSvc)
	sup.RegisterService(failoverProducer)
	sup.RegisterService(notifications.NewObserver(db, notificationSvc, notifications.ObserverOptions{}))
	// The update producer consumes the same authoritative checker the API
	// serves. Its cache/ETag policy is not duplicated here.
	sup.RegisterService(notifications.NewUpdateObserver(db, notificationSvc, hSet.UpstreamService(), notifications.UpdateObserverOptions{}))
	registerGigahostSetupWorkers(sup, hSet)

	// The router's handler set is wrapped so the teardown can tell an admitted
	// request from an idle server. net/http stops accepting new connections
	// during shutdown but returns at its deadline with handlers still running,
	// and those handlers keep using the pool and the VPN service.
	requestDrain := newHandlerTracker()

	// 10. Initialize HTTP Router and Server
	r := router.NewRouterWithOptions(router.Options{
		Config:   cfg,
		DB:       db,
		Handlers: hSet,
	})
	srv := router.NewServer(cfg, requestDrain.Wrap(r), db)

	// 11. Serve until the context is canceled or one of the two loops fails,
	// then run the one ordered teardown every exit path shares. The teardown
	// never replaces the error that brought the process here.
	slog.Info("Listening for HTTP connections", "host", cfg.Host, "port", cfg.Port)
	return servePanel(backgroundCtx, panelRuntime{
		server:           srv,
		supervisor:       sup,
		vpn:              vpnSvc,
		pool:             ownedPool,
		handlers:         requestDrain,
		cancelBackground: cancelBackground,
	})
}

// Allowances for the teardown steps. They bound how long the panel waits for a
// consumer to settle; they never authorize releasing a dependency that consumer
// is still using. Release is gated on settlement instead: when a bound expires
// the SSH pool and the VPN service stay open for process exit, which is strictly
// cheaper than cutting a remote install in half.
const (
	// httpDrainAllowance is how long net/http gets to stop admitting and let the
	// handlers it already admitted finish on their own.
	httpDrainAllowance = 15 * time.Second
	// handlerSettlementAllowance bounds the wait after the admitted requests were
	// canceled, while their remote work unwinds against the still-open pool.
	handlerSettlementAllowance = 15 * time.Second
	// supervisorStopAllowance bounds the supervised workers' own stop hooks.
	supervisorStopAllowance = 15 * time.Second
	// supervisorJoinAllowance bounds the wait for the worker group to finish.
	supervisorJoinAllowance = 15 * time.Second
)

// shutdownAllowances bounds each teardown step. The zero value selects the
// production allowances; a test shortens a step to prove its bound without
// waiting for it.
type shutdownAllowances struct {
	HTTPDrain         time.Duration
	HandlerSettlement time.Duration
	SupervisorStop    time.Duration
	SupervisorJoin    time.Duration
}

func (a shutdownAllowances) withDefaults() shutdownAllowances {
	if a.HTTPDrain <= 0 {
		a.HTTPDrain = httpDrainAllowance
	}
	if a.HandlerSettlement <= 0 {
		a.HandlerSettlement = handlerSettlementAllowance
	}
	if a.SupervisorStop <= 0 {
		a.SupervisorStop = supervisorStopAllowance
	}
	if a.SupervisorJoin <= 0 {
		a.SupervisorJoin = supervisorJoinAllowance
	}
	return a
}

// httpServer is the part of the HTTP server the exit path drives.
type httpServer interface {
	Start() error
	Shutdown(context.Context) error
}

// backgroundSupervisor is the part of the supervised worker group the exit path
// drives.
type backgroundSupervisor interface {
	Start(context.Context) error
	Stop(context.Context) error
}

// vpnStopper stops the VPN data plane and releases the policy data path it owns.
type vpnStopper interface {
	Stop() error
}

// panelRuntime holds the loops that keep the panel alive and the resources its
// teardown releases.
type panelRuntime struct {
	server     httpServer
	supervisor backgroundSupervisor
	vpn        vpnStopper
	// pool is released only after the consumers settled; Abandon leaves it open
	// for process exit when they did not.
	pool dependency
	// handlers counts the requests the HTTP server admitted, so the teardown can
	// wait for them before releasing what they use.
	handlers *handlerTracker
	// cancelBackground cancels the context the long-running services were
	// started with.
	cancelBackground func()
	// allowances bounds each teardown step; the zero value means production.
	allowances shutdownAllowances
}

// servePanel runs the HTTP server and the supervisor, blocks until the context is
// canceled or one of them fails, and then runs the ordered teardown.
//
// The teardown is the same whatever brought the process here, and it never
// replaces the reason: the termination error is returned unchanged once every
// resource has been released.
func servePanel(ctx context.Context, rt panelRuntime) error {
	// supDone closes only after Start returns, which happens after the
	// supervisor's worker group has finished. That return is the join the
	// teardown waits for: Supervisor.Stop cancels and fires hooks but does not
	// wait for the workers themselves.
	supDone := make(chan struct{})
	supErrCh := make(chan error, 1)
	go func() {
		defer close(supDone)
		// Every result reaches the panel, nil included: a supervisor whose worker
		// loops have all finished, for example after exhausting their restart
		// limits, is a panel without background services, and that has to end the
		// same way a failure does instead of being dropped here.
		supErrCh <- rt.supervisor.Start(ctx)
	}()

	serverErrCh := make(chan error, 1)
	go func() {
		if err := rt.server.Start(); err != nil {
			serverErrCh <- err
		}
	}()

	runErr := waitForTermination(ctx, serverErrCh, supErrCh)
	rt.teardown(supDone)
	return runErr
}

// waitForTermination blocks until the panel has to stop and says why.
//
// A supervisor that returns is always a reason to stop: nil after its worker loops
// finished, context.Canceled because the supervisor canceled itself, or a real
// error. Only the first case can also be the stop we asked for, and that is told
// apart by the panel's own context rather than by dropping the result: a stop we
// initiated must not be reported as an unexpected failure, but it must still run
// the ordered teardown.
func waitForTermination(ctx context.Context, serverErrCh, supErrCh <-chan error) error {
	select {
	case <-ctx.Done():
		slog.Info("Shutdown signal received, draining active connections...")
		return nil
	case err := <-serverErrCh:
		return fmt.Errorf("HTTP server error: %w", err)
	case err := <-supErrCh:
		if err == nil || errors.Is(err, context.Canceled) {
			if ctx.Err() != nil {
				slog.Info("Background supervisor stopped for the requested shutdown, draining active connections...")
			} else {
				slog.Warn("Background supervisor stopped on its own; the panel has no background services left and is shutting down")
			}
			return nil
		}
		return fmt.Errorf("background supervisor error: %w", err)
	}
}

// teardown stops the panel's consumers in order and releases the dependencies
// they share only after they settled.
//
// Settlement means the admitted work finished, rolled back, or handed its effect
// off durably; the supervisor's workers returned. Release is gated on that, not
// on an allowance: when a bound expires the SSH pool and the VPN service stay
// open, one line says what is still running and what was left open, and process
// exit reclaims the sockets. Closing them under a live install is what the
// allowances must never authorize, and no larger allowance would fix that.
func (rt panelRuntime) teardown(supDone <-chan struct{}) {
	allowances := rt.allowances.withDefaults()

	var unsettled []string
	if !rt.settleHTTP(allowances) {
		unsettled = append(unsettled, fmt.Sprintf("%d admitted HTTP handler(s)", rt.handlers.InFlight()))
	}

	// Cancel the parent of the background loops before signaling the
	// supervisor. A worker that is admitted between Stop and the group's own
	// registration still observes cancellation, so the join can end.
	if rt.cancelBackground != nil {
		rt.cancelBackground()
	}

	if !rt.settleSupervisor(allowances, supDone) {
		unsettled = append(unsettled, "supervised worker(s)")
	}

	if len(unsettled) > 0 {
		// The one decision this teardown makes on expiry: keep both dependencies
		// open and let process exit reclaim them.
		rt.pool.Abandon()
		slog.Error("Panel shutdown did not settle every consumer within its allowance; leaving the SSH pool and the VPN service open for process exit",
			"unsettled", strings.Join(unsettled, ", "),
			"http_drain_allowance", allowances.HTTPDrain,
			"handler_settlement_allowance", allowances.HandlerSettlement,
			"supervisor_join_allowance", allowances.SupervisorJoin,
		)
		return
	}

	// Everything settled: release the consumers' dependencies in the order they
	// were used. The VPN service is stopped unconditionally, so its policy data
	// path and the WAN device it owns are released even when the ingress data
	// plane never started; Stop is idempotent.
	if err := rt.vpn.Stop(); err != nil {
		slog.Warn("VPN service stop error", "err", err)
	}

	if err := rt.pool.Close(); err != nil {
		slog.Warn("SSH client pool close error", "err", err)
	}

	slog.Info("Amnezia Web Panel stopped cleanly")
}

// settleHTTP stops HTTP admission and waits for the requests it already admitted
// to settle. It reports whether every admitted handler finished.
//
// It deliberately does not cancel them. An admitted install that has already
// verified its replacement still has to write the durable record of that result;
// canceling the request would kill the finalization and leave the node running on
// the new port while the panel kept the old one. Slowing the exit is the cheaper
// failure, and when the allowance expires the caller keeps the dependencies open
// instead of releasing them under the handler.
//
// net/http stops accepting connections before it starts polling, so an expired
// allowance here means admitted work is still running, not that new work may
// still arrive.
func (rt panelRuntime) settleHTTP(allowances shutdownAllowances) bool {
	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), allowances.HTTPDrain)
	_ = rt.server.Shutdown(shutdownCtx)
	cancelShutdown()

	settleCtx, cancelSettle := context.WithTimeout(context.Background(), allowances.HandlerSettlement)
	defer cancelSettle()
	return rt.handlers.Wait(settleCtx)
}

// settleSupervisor signals the supervised workers and joins the real worker
// group. It reports whether the group finished within the allowance.
//
// Stop alone only cancels and fires hooks; the worker goroutines return through
// Start, which is what supDone reports. The join is the settlement.
func (rt panelRuntime) settleSupervisor(allowances shutdownAllowances, supDone <-chan struct{}) bool {
	stopCtx, cancelStop := context.WithTimeout(context.Background(), allowances.SupervisorStop)
	if err := rt.supervisor.Stop(stopCtx); err != nil {
		slog.Warn("Supervisor stop encountered error", "err", err)
	}
	cancelStop()

	joinCtx, cancelJoin := context.WithTimeout(context.Background(), allowances.SupervisorJoin)
	defer cancelJoin()
	select {
	case <-supDone:
		return true
	case <-joinCtx.Done():
		return false
	}
}

// registerGigahostSetupWorkers registers the two workers that carry one approved
// setup job through its whole life:
//
//   - the tracker reads the provider and settles the credential/host-trust gates;
//   - the installer performs the side-effecting install and admission steps.
//
// They are separate supervised workers because their failure policies are
// opposite: a tracker pass is a read that can be repeated freely, while an install
// pass issues a remote command that must never be repeated blindly.
//
// Extracted from run() so the startup function keeps its own complexity budget;
// this is a move of the same statements, not a behavior change.
func registerGigahostSetupWorkers(sup *service.Supervisor, hSet *handlers.Handlers) {
	if tracker := hSet.NewGigahostSetupTracker(); tracker != nil {
		hSet.SetGigahostSetupNudge(tracker.Nudge)
		sup.RegisterService(tracker)
	}
	if installer := hSet.NewGigahostSetupInstaller(); installer != nil {
		hSet.SetGigahostInstallNudge(installer.Nudge)
		sup.RegisterService(installer)
	}
}
