package vpn

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/session"
)

// Start launches the complete VPN subsystem.
func (s *Service) Start(ctx context.Context) error {
	// A new lifetime invalidates every shared viewer sample; the deferred call
	// also drops anything captured while Start was still wiring the dataplane.
	s.invalidateViewerSamples()
	defer s.invalidateViewerSamples()
	// The panel only calls Start when VPN_ENABLED is true. Require live
	// confirmation before attempting startup, not after a worker attaches:
	// failed startup or a later Stop must not look like deliberate opt-out.
	s.db.RequirePeerRuntimeSync()

	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = true
	s.startedAt = time.Time{}
	s.retiredIngressLosses = ingressLossTotals{}
	s.retiredBackendDeviceDrops = backendDeviceDropStats{}
	s.mu.Unlock()

	// This Start begins a new lifetime: lift the shutdown seal a previous Stop
	// placed on the pending-failover bookkeeping, before any prober, reconnect
	// worker or qualification path can report a health disable for this service.
	s.reopenHealthFailoverRegistry()

	// No client transport keys, endpoints, or forwarder routes survive a process
	// restart. Atomically discard persisted sessions and their pool gauges
	// before any backend device or packet pump can receive traffic. If cleanup
	// fails, do not start with a falsely connected data plane.
	if s.db != nil {
		s.assignmentMu.Lock()
		err := reservePersistedClientIPs(ctx, s.db, s.ipam)
		var invalidated int64
		if err == nil {
			invalidated, err = s.db.InvalidateVPNSessionsForRestart(ctx)
		}
		s.assignmentMu.Unlock()
		if err != nil {
			s.mu.Lock()
			s.running = false
			s.startedAt = time.Time{}
			s.mu.Unlock()
			return fmt.Errorf("failed to invalidate VPN sessions on restart: %w", err)
		}
		s.restartInvalidatedSessions.Store(invalidated)
		// The restart invalidation deleted every ephemeral session row and
		// zeroed the persisted gauges in one transaction. Only now may an
		// in-place reset release unresolved-placement records from the old
		// runtime incarnation; the reset decrements no gauge again.
		if s.sessionMgr != nil {
			s.sessionMgr.ResetUnresolvedPlacementsForRestart()
		}
		log.Printf("[vpn] restart reconciliation invalidated %d persisted connected session(s); awaiting fresh client handshakes", invalidated)
	}

	// 1. Sync tunnels from DB
	if s.pool != nil {
		// A wholesale pool reload must not adopt a row some leftover sweep has
		// claimed for destructive removal.
		s.mu.RLock()
		claimHeld := s.anySweepClaimHeldLocked()
		s.mu.RUnlock()
		if claimHeld {
			s.mu.Lock()
			s.running = false
			s.startedAt = time.Time{}
			s.mu.Unlock()
			return fmt.Errorf("%w: a leftover backend sweep is still running", ErrBackendCleanupClaimed)
		}
		if err := s.pool.SyncFromDB(ctx); err != nil {
			s.mu.Lock()
			s.running = false
			s.startedAt = time.Time{}
			s.mu.Unlock()
			return fmt.Errorf("failed to sync tunnels from DB: %w", err)
		}
		if err := s.pool.ResetEnabledHealthForStartup(ctx); err != nil {
			s.mu.Lock()
			s.running = false
			s.startedAt = time.Time{}
			s.mu.Unlock()
			return fmt.Errorf("failed to reset backend health for startup: %w", err)
		}

		// Issue #43 startup migration: backfill dedicated probe keys for
		// legacy tunnels and (re-)register both portal peers on each backend
		// BEFORE data planes are restored, so devices and probes come up
		// with their correct identities. Best-effort; logs on failure.
		s.EnsureBackendProbeKeys(ctx)

		// Enabled backends are intentionally "connecting" here, so no stale
		// data-plane device is restored. The health prober's initial sweep
		// establishes fresh health and attaches devices for successful probes.
		s.restoreBackendDevices(ctx)
	}

	// 2. Reconcile the active_connections gauge from the authoritative
	// session table (issue #54): the persisted counter drifts when older
	// deploys kill sessions without decrementing it, and the drift survives
	// restarts, distorting least-conn routing. Best-effort: startup must
	// not fail if reconciliation errors.
	s.reconcileConnectionCounts(ctx)

	// 3. Start forwarder & accountant
	if s.forwarder != nil {
		s.forwarder.Start(ctx)
		s.forwarder.StartPumps(ctx)
	}

	// 3b. Configure PBR direct egress if enabled (#677)
	pbrEnabled := false
	s.mu.RLock()
	if s.cfg != nil && s.cfg.PBREnabled {
		pbrEnabled = true
	}
	s.mu.RUnlock()
	if !pbrEnabled && s.db != nil {
		if dbCfg, err := s.db.GetVPNConfig(ctx); err == nil && dbCfg != nil && dbCfg.PBREnabled {
			pbrEnabled = true
		}
	}
	if pbrEnabled {
		if err := s.initPBR(ctx); err != nil {
			s.rollbackStartup(ctx)
			return fmt.Errorf("failed to initialize PBR direct egress: %w", err)
		}
	}

	// 4. Establish fresh backend health before accepting client traffic.
	// ResetEnabledHealthForStartup intentionally made every enabled backend
	// unroutable ("connecting"). Run one synchronous sweep here so the endpoint
	// cannot accept a handshake in the window before the prober goroutine's
	// initial sweep has completed.
	if s.prober != nil {
		_ = s.prober.ProbeAll(ctx)
		s.prober.StartAfterInitialProbe(ctx)
	}
	if s.reconnectMgr != nil {
		s.reconnectMgr.Start(ctx)
	}

	// 5. Start active client AWG engine (upstream-only)
	if err := s.startUpstreamClientEngine(ctx); err != nil {
		return err
	}

	listenPort := s.resolveActiveListenPort(ctx)
	log.Printf("[vpn] active client AWG engine=%s listen_port=%d", ClientAWGEngineUpstream, listenPort)

	// Issue #78: hourly periodic reconcile of the active_connections gauge.
	// Safety net for residual counter drift; gauge-only semantics - it never
	// touches sessions, so it cannot fight the idle-timeout reaper.
	s.StartGaugeReconciler(ctx)

	// Issue #429 review blocker 1: every Start after Stop is an explicit new
	// diagnostics generation. Bump the generation and re-prime every
	// cumulative diagnostics tracker under diagRatesMu BEFORE
	// startRollingHistory() primes the history baselines, so all sampling
	// after this point is tagged with the new generation and computed only
	// from post-start observations — a restart can never be inferred from
	// counters that moved backwards. (The forwarder's trackers are already
	// reset inside Forwarder.Start above.)
	s.resetDiagnosticsGeneration()

	s.startRollingHistory()

	s.mu.Lock()
	s.startedAt = time.Now().UTC()
	s.mu.Unlock()

	return nil
}

// resetDiagnosticsGeneration starts a new diagnostics generation and re-primes
// every cumulative diagnostics tracker for it (issue #429 review blocker 1).
// Called from Service.Start after the forwarder has started; startRollingHistory
// then primes the history baselines into the new generation.
func (s *Service) resetDiagnosticsGeneration() {
	s.diagRatesMu.Lock()
	defer s.diagRatesMu.Unlock()
	gen := diagGeneration(s.diagGeneration.Add(1))
	if s.diagRates != nil {
		s.diagRates.reset(gen)
	}
	if s.historyDiagRates != nil {
		s.historyDiagRates.reset(gen)
	}
	s.diagDeltas.reset(gen)
	// historyPrimed is keyed to the generation (historyPrimedGen): bumping
	// diagGeneration invalidates it by itself, so the next history read
	// re-primes into the new generation. The prime call here captures the
	// FIRST post-start observation as the new baseline.
	s.primeHistoryRatesLocked(gen, time.Now(), func() *DropCategoryBreakdown {
		drops := s.captureDiagnosticsInputs().collectDropCategories()
		return &drops
	}())
}

func (s *Service) rollbackStartup(ctx context.Context) {
	_ = s.TeardownPBR()
	if s.prober != nil {
		s.prober.Stop()
	}
	if s.reconnectMgr != nil {
		s.reconnectMgr.Stop()
	}
	if s.forwarder != nil {
		s.forwarder.StopPumps()
		_ = s.forwarder.Stop()
	}
	s.mu.Lock()
	s.running = false
	s.startedAt = time.Time{}
	s.mu.Unlock()
}

func (s *Service) cleanupEngineStartupFailure() {
	s.rollbackStartup(context.Background())
}

func (s *Service) startUpstreamClientEngine(ctx context.Context) error {
	s.mu.Lock()
	ingressEng := s.ingressEngine
	s.mu.Unlock()

	if ingressEng == nil {
		var err error
		ingressEng, err = s.NewIngressEngine(ctx, "nexus-portal", nil)
		if err != nil {
			s.cleanupEngineStartupFailure()
			return fmt.Errorf("failed to construct upstream ingress engine: %w", err)
		}
		s.mu.Lock()
		s.ingressEngine = ingressEng
		s.mu.Unlock()
	}

	if err := ingressEng.Start(); err != nil {
		_ = ingressEng.Stop()
		s.mu.Lock()
		s.ingressEngine = nil
		s.mu.Unlock()
		s.cleanupEngineStartupFailure()
		return fmt.Errorf("failed to start upstream ingress engine: %w", err)
	}
	return nil
}

func (s *Service) resolveActiveListenPort(ctx context.Context) int {
	if s.cfg != nil && s.cfg.ListenPort > 0 {
		return s.cfg.ListenPort
	}
	if s.db != nil {
		if dbCfg, err := s.db.GetVPNConfig(ctx); err == nil && dbCfg != nil && dbCfg.ListenPort > 0 {
			return dbCfg.ListenPort
		}
	}
	return 51820
}

// isLifecycleMutated returns true if the session manager exists and its
// lifecycle version has advanced beyond versionBefore.
func (s *Service) isLifecycleMutated(versionBefore uint64) bool {
	return s.sessionMgr != nil && s.sessionMgr.LifecycleVersion() != versionBefore
}

// reconcileSnapshotStale reports whether the snapshot the reconciler read can no
// longer be applied. Two changes invalidate it: the live session lifecycle moved
// (lifecycleVersion), and durable session placement was restored to a source
// after an ambiguous migration commit that published nothing
// (placementVersion). The restore advances no lifecycle version, so the second
// epoch is what makes a queued read of the transient target get discarded.
// The caller holds Service.mu and the session lifecycle lock.
func (s *Service) reconcileSnapshotStale(stage string, versionBefore, placementBefore uint64) bool {
	if s.isLifecycleMutated(versionBefore) {
		log.Printf("[vpn] warning: connection gauge reconciliation skipped: session lifecycle mutated during %s (version %d -> %d)",
			stage, versionBefore, s.sessionMgr.LifecycleVersion())
		return true
	}
	if s.sessionMgr != nil && s.sessionMgr.PlacementVersion() != placementBefore {
		log.Printf("[vpn] warning: connection gauge reconciliation skipped: durable session placement was restored during %s (epoch %d -> %d)",
			stage, placementBefore, s.sessionMgr.PlacementVersion())
		return true
	}
	return false
}

// liveSourceSessions counts the live connected sessions still placed on
// tunnelID. Caller must not hold the session manager lock.
func (s *Service) liveSourceSessions(tunnelID int64) int {
	if s.sessionMgr == nil {
		return 0
	}
	count := 0
	for _, live := range s.sessionMgr.ListActiveSessionsSnapshot() {
		if live.BackendTunnelID == tunnelID && live.Status == "connected" {
			count++
		}
	}
	return count
}

// liveSourceRoutes counts the live forwarder routes still pointing at tunnelID.
// It reads the structural route inventory, never a diagnostic route sample, so
// a guard cannot consume or advance the route-pressure baseline. Caller must
// not hold the forwarder lock.
func (s *Service) liveSourceRoutes(tunnelID int64) int {
	if s.forwarder == nil {
		return 0
	}
	count := 0
	for _, route := range s.forwarder.StructuralRouteReferences() {
		if route.BackendTunnelID == tunnelID {
			count++
		}
	}
	return count
}

// ensureSourceUnreferenced refuses destructive cleanup of tunnelID while a live
// connected session or a live forwarder route still references it. It reads the
// live authorities, not vpn_sessions: an unresolved uncertain drain leaves the
// durable row on the target while the live session and its route remain on the
// source, so SQLite listing no session on the source proves nothing. The
// refusal is the same typed non-success as the uncertain drain.
func (s *Service) ensureSourceUnreferenced(tunnelID, serverID int64) error {
	sessions, routes := s.liveSourceSessions(tunnelID), s.liveSourceRoutes(tunnelID)
	if sessions == 0 && routes == 0 {
		return nil
	}
	return fmt.Errorf("%w: backend %d (tunnel %d) is still referenced by %d live connected session(s) and %d live route(s) on the source; destructive cleanup refused",
		database.ErrMigrationCommitUncertain, serverID, tunnelID, sessions, routes)
}

// joinUnresolvedGaugeCounts joins the fresh durable rows to the pinned
// unresolved-placement registry and returns the desired gauge count per tunnel
// plus how many rows/sessions were counted. Every durable row for a marked
// exact session ID is suppressed (including one on the possible target), and
// each still-current live marked session is counted ONCE on its live source
// even when its row is absent or not connected. A retiring record with no live
// owner counts nothing. B is never added and A is never subtracted as separate
// compensating operations. The caller holds Service.mu and the manager
// lifecycle lock.
func joinUnresolvedGaugeCounts(sessions []models.VPNSession, sessionMgr *session.SessionManager) (map[int64]int, int) {
	desired := make(map[int64]int)
	marked := make(map[string]session.UnresolvedPlacement)
	counted := 0
	if sessionMgr != nil {
		live, recs := sessionMgr.GaugeJoinLocked()
		for _, rec := range recs {
			marked[rec.SessionID] = rec
		}
		for i := range live {
			if rec, ok := marked[live[i].ID]; ok {
				desired[rec.SourceTunnelID]++
				counted++
			}
		}
	}
	for i := range sessions {
		if _, isMarked := marked[sessions[i].ID]; isMarked {
			continue
		}
		desired[sessions[i].BackendTunnelID]++
		counted++
	}
	return desired, counted
}

// reconcileConnectionCounts recomputes the active_connections gauge of every
// tunnel in the pool from the authoritative vpn_sessions table (issue #54).
// The gauge is a LIVE count of status='connected' sessions per backend
// tunnel; it drifts when historical deploys kill sessions without
// decrementing it, and since it is persisted in backend_tunnels the drift
// survives restarts and distorts least-conn balancing. It runs once during
// Start after restart cleanup and pool sync but BEFORE the forwarder and
// endpoint accept traffic, so this read-modify-write over pool snapshots is
// safe: no live IncrementConnections/DecrementConnections traffic can race
// it at that point. On any error it logs and returns so the panel still
// comes up.
func (s *Service) reconcileConnectionCounts(ctx context.Context) {
	if s.pool == nil || s.db == nil {
		return
	}

	var versionBefore, placementBefore uint64
	if s.sessionMgr != nil {
		versionBefore = s.sessionMgr.LifecycleVersion()
		placementBefore = s.sessionMgr.PlacementVersion()
	}

	sessions, err := s.db.GetActiveVPNSessions(ctx)
	dbReadTime := time.Now().UTC()
	if err != nil {
		log.Printf("[vpn] warning: connection gauge reconciliation skipped, cannot read active sessions: %v", err)
		return
	}

	var postHook func()
	s.mu.RLock()
	postHook = s.reconcilePostSnapshotHook
	s.mu.RUnlock()
	if postHook != nil {
		postHook()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.sessionMgr != nil {
		s.sessionMgr.LockLifecycle()
		defer s.sessionMgr.UnlockLifecycle()
	}

	if s.reconcileSnapshotStale("DB snapshot", versionBefore, placementBefore) {
		return
	}

	if s.reconcilePreApplyHook != nil {
		s.reconcilePreApplyHook()
	}

	if s.reconcileSnapshotStale("pre-apply hook", versionBefore, placementBefore) {
		return
	}

	desired, counted := joinUnresolvedGaugeCounts(sessions, s.sessionMgr)

	tunnels := s.pool.ListTunnels()
	tunnelChanges := make(map[int64]int)
	stagedReconcile := make(map[int64]time.Time)
	for _, tun := range tunnels {
		want := desired[tun.ID]
		if tun.ActiveConnections == want {
			stagedReconcile[tun.ID] = dbReadTime
			continue
		}
		tunnelChanges[tun.ID] = want
		stagedReconcile[tun.ID] = dbReadTime
	}

	if s.reconcilePreCommitHook != nil {
		s.reconcilePreCommitHook()
	}

	if s.reconcileSnapshotStale("pre-commit hook", versionBefore, placementBefore) {
		return
	}

	anyDrift := len(tunnelChanges) > 0
	allSucceeded := true
	for _, tun := range tunnels {
		want, changed := tunnelChanges[tun.ID]
		if !changed {
			continue
		}
		if err := s.pool.SetConnectionCount(ctx, tun.ID, want); err != nil {
			allSucceeded = false
			delete(stagedReconcile, tun.ID)
			log.Printf("[vpn] warning: failed to reconcile active_connections for tunnel %d (server %d): %v", tun.ID, tun.ServerID, err)
			continue
		}
		log.Printf("[vpn] reconciled active_connections for tunnel %d (server %d): %d -> %d", tun.ID, tun.ServerID, tun.ActiveConnections, want)
	}

	if s.lastReconcileByTunnel == nil {
		s.lastReconcileByTunnel = make(map[int64]time.Time)
	}
	for tunID, ts := range stagedReconcile {
		s.lastReconcileByTunnel[tunID] = ts
	}

	if allSucceeded {
		s.lastReconcileTime = dbReadTime
	}

	// Sessions whose BackendTunnelID is not in the pool: count them as the
	// total minus everything accounted for by known tunnels.
	knownCount := 0
	for _, tun := range tunnels {
		knownCount += desired[tun.ID]
	}
	unknown := counted - knownCount
	if unknown > 0 {
		log.Printf("[vpn] warning: %d connected session(s) reference backend tunnels outside the pool; left for existing failover/sweeper logic", unknown)
	}

	if !anyDrift && unknown == 0 {
		log.Printf("[vpn] connection gauge reconciliation: no drift detected across %d tunnel(s)", len(tunnels))
	}
}

// ConnectionGaugeReconcileInterval is the cadence of the periodic gauge
// reconciliation (issue #78 decision: hourly - short enough that drift never
// lives longer than one interval, cheap enough to be a single indexed DB
// read over the vpn_sessions table per hour).
const ConnectionGaugeReconcileInterval = time.Hour

// StartGaugeReconciler launches the hourly periodic reconcile of the
// active_connections gauge (issue #78 short-term safety net). It reuses the
// existing, tested reconcileConnectionCounts primitive unchanged - no new
// counting logic - so the gauge is the ONLY thing it corrects: it never
// creates, closes, or resurrects sessions, and therefore cannot fight the
// session reaper. Reaper interaction: the reaper's teardown closes real
// session rows synchronously via DisconnectSession before the gauge can be
// stale; the reconcile simply recomputes the gauge FROM the (now-correct)
// session table, so ordering against reaper passes is irrelevant. The only
// race window is a session lifecycle event landing mid-reconcile, which is
// the same read-modify-write over pool snapshots Start already relies on and
// self-corrects on the next pass. Drift (before -> after per backend) is
// logged inside reconcileConnectionCounts, making the residual leak rate
// observable in production.
func (s *Service) StartGaugeReconciler(ctx context.Context) {
	if s.pool == nil || s.db == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(ConnectionGaugeReconcileInterval)
		defer ticker.Stop()
		log.Printf("[vpn] periodic connection-gauge reconciler started (interval %s)", ConnectionGaugeReconcileInterval)
		s.runMaintenanceLoop(ctx, ticker.C)
	}()
}

// runMaintenanceLoop is the body of the periodic maintenance goroutine started
// by StartGaugeReconciler. Each tick reconciles the active_connections gauge
// and then prunes expired sticky affinity; a canceled context ends the loop.
// It takes the tick channel as a parameter so a test can drive one iteration
// explicitly, while production keeps the hourly ticker created by its caller
// as the only source of ticks.
func (s *Service) runMaintenanceLoop(ctx context.Context, ticks <-chan time.Time) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticks:
			s.reconcileConnectionCounts(ctx)
			s.PruneExpiredAffinity()
		}
	}
}

// Stop gracefully shuts down the VPN subsystem.
func (s *Service) Stop() error {
	// Every lifecycle transition invalidates shared viewer samples, including a
	// stop of an idle service so a cached sample cannot outlive the state it
	// described.
	s.invalidateViewerSamples()
	defer s.invalidateViewerSamples()
	// Seal the pending-failover bookkeeping first, before any owner is torn
	// down. The registry is package-level state keyed by *Service, and a
	// health-disable callback admitted before shutdown runs its bookkeeping on
	// a deliberately detached context, so it can still finish after every
	// worker join — including an independent ProbeTunnel caller that no join
	// covers. Sealing refuses that late insert and deletes the debts this
	// service already has in one critical section, so ordering cannot leave the
	// stopped service registered. Unconditional and before the running guard: a
	// service that was never started and a repeated Stop are sealed the same
	// way, and no connected session is needed. Start unseals a new lifetime.
	s.sealHealthFailoverRegistry()

	// Stop the policy scheduling loop and release the policy data path first and
	// unconditionally. The loop is detached from any request lifetime (issue #678
	// F678-01), so shutdown is one of its two termination paths. It must run
	// before the running guard below: an admin PUT can activate policy routing on
	// a service whose data plane was never started, and an early return would
	// leave that fetcher running and the WAN device name owned against a stopped
	// service. StopPolicyRouting is idempotent when nothing was activated.
	s.StopPolicyRouting()

	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return nil
	}
	s.running = false
	s.startedAt = time.Time{}
	ingressEng := s.ingressEngine
	initialLosses := engineLossTotals(ingressEng)
	s.retiredIngressLosses = addIngressLosses(s.retiredIngressLosses, initialLosses)
	s.ingressEngine = nil
	s.mu.Unlock()

	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	if ingressEng != nil {
		if err := ingressEng.Stop(); err != nil && !errors.Is(err, ErrIngressEngineNotStarted) {
			recordErr(err)
		}
		s.mu.Lock()
		s.retiredIngressLosses = addIngressLosses(s.retiredIngressLosses, ingressLossDelta(engineLossTotals(ingressEng), initialLosses))
		s.mu.Unlock()
	}
	if s.prober != nil {
		s.prober.Stop()
	}
	if s.reconnectMgr != nil {
		s.reconnectMgr.Stop()
	}
	if s.forwarder != nil {
		_ = s.TeardownPBR()
		recordErr(s.forwarder.Stop())
	}
	s.stopRollingHistory()
	if s.pool != nil {
		_ = s.pool.Close()
	}

	s.mu.Lock()
	if s.backendDevices != nil {
		for id, dev := range s.backendDevices {
			if dev != nil {
				_ = dev.Close()
			}
			if dev != nil {
				// Snapshot AFTER Close so the shutdown drains it just
				// accounted are transferred too.
				s.retiredBackendDeviceDrops.addInto(snapshotBackendDeviceDrops(dev))
			}
			delete(s.backendDevices, id)
		}
	}
	if s.backendDeviceEndpoints != nil {
		for id := range s.backendDeviceEndpoints {
			delete(s.backendDeviceEndpoints, id)
		}
	}
	s.mu.Unlock()

	return firstErr
}
