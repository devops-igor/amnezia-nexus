package vpn

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/ingress"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/virtualtun"
)

// ErrIngressEngineStarted reports a Start on an already-running engine.
var ErrIngressEngineStarted = errors.New("ingress engine already started")

// ErrIngressEngineNotStarted reports a Stop on an engine that never started.
var ErrIngressEngineNotStarted = errors.New("ingress engine is not started")

// IngressEngine is the production integration seam for the upstream
// plaintext ingress path (issue #388): it owns the client-facing upstream
// device, the durable-ownership resolver, the router, and the receive loop
// that pumps ClientAWGDevice.ReceiveOutbound into ingress.Router.HandlePacket
// using PRODUCTION Nexus components — the service's real forwarder, the
// service's real admission primitive (EnsureBackendSessionForIngress), and
// the service's real session liveness.
//
// The engine also owns the idle reap driver (issue #390): reapLoop runs
// SessionManager.CheckTimeouts on the engine's reap cadence and hands each
// timed-out session to the service's provenance-selected reapSession
// (routing-only for ingress-admitted sessions). The sweep's idle threshold
// is the reapIdleTimeoutFn field: it defaults to reapLoopIdleTimeout (3 minutes),
// and tests can override it per engine.
//
// The engine is the active, permanent client-facing AWG data path in Nexus.
// Shutdown is clean and idempotent: Stop terminates the receive loop first,
// then closes the upstream device (which unblocks a receiver parked in
// ReceiveOutbound through the engine-owned VirtualTUN closure), then waits
// for the loop goroutine to exit. A stopped engine leaks no goroutines.
type IngressEngine struct {
	svc                    *Service
	portal                 *clientawg.ClientAWGDevice
	peerSync               *peerSynchronizer
	unsubscribePeerChanges func()
	stopPeerSyncWorker     func() error
	resolver               *ingress.Resolver
	liveness               *ingress.SessionLiveness
	router                 *ingress.Router

	mu             sync.Mutex
	stopCh         chan struct{}
	stopped        chan struct{}
	reapStopCh     chan struct{}
	reapDoneCh     chan struct{}
	peerSyncStopCh chan struct{}
	peerSyncDoneCh chan struct{}
	closed         bool
	running        bool
	returnPath     *forwarder.ReturnPath
	returnCounters returnCounters

	// reapIdleTimeoutFn is the sweep's idle threshold test seam (issue #390).
	// Production leaves it nil: sweepOnce then uses reapLoopIdleTimeout (3 minutes).
	// Tests assign it directly (same package) BEFORE Start, so the reap loop's
	// reads are ordered by goroutine creation; the field is never written after Start.
	reapIdleTimeoutFn func(*Service) time.Duration

	// reapInterval is the idle reap ticker cadence test seam (issue #390).
	// Production leaves it 0: reapLoop then uses reapLoopInterval (30s).
	// Like reapIdleTimeoutFn, tests assign it directly (same package) BEFORE
	// Start; reapLoop reads it once at loop entry, and the field is never written after Start.
	reapInterval     time.Duration
	peerSyncInterval time.Duration
	retireRoutes     func()
	stopTimeout      time.Duration
}

// reapLoopInterval is the idle reap cadence (30s) so idle sessions are retired
// promptly without excessive CPU overhead.
const reapLoopInterval = 30 * time.Second
const peerSyncLoopInterval = 30 * time.Second

// reapLoopIntervalFor is the loop's ticker cadence: the engine's test seam
// when assigned, the production 30s constant otherwise. Must be called
// before launching reapLoop (read-once-at-entry contract).
func (e *IngressEngine) reapLoopIntervalFor() time.Duration {
	if e.reapInterval > 0 {
		return e.reapInterval
	}
	return reapLoopInterval
}

// NewIngressEngine builds the production upstream ingress chain from durable
// state:
//
//	clientawg.LoadConfig (durable portal identity, fail-closed)
//	  -> clientawg.ClientAWGDevice (portal role, one VirtualTUN)
//	  -> ingress.LoadResolver (durable assigned-IP ownership, durable-only)
//	  -> Service liveness (throttled TouchSession) + Service admission
//	       (EnsureBackendSessionForIngress — clean, handshake-free)
//	  -> ingress.Router
//
// tunName labels the in-memory portal TUN. Peers is an optional compatibility
// assertion for callers that supplied a startup list before #391; durable DB
// connections now determine the actual peer set. The persisted listen port is
// bound by the upstream device. Construction validates everything and closes owned
// resources on failure; a constructed engine is Start-able.
func (s *Service) NewIngressEngine(ctx context.Context, tunName string, peers []clientawg.Peer) (*IngressEngine, error) {
	if s == nil {
		return nil, errors.New("ingress engine: nil service")
	}
	s.mu.RLock()
	db := s.db
	s.mu.RUnlock()
	if db == nil {
		return nil, errors.New("ingress engine: no configuration database")
	}

	// The portal device's plaintext boundary: same MTU the listener uses,
	// bounded queues from the virtualtun defaults.
	cfg, err := clientawg.LoadConfig(ctx, db, virtualtun.Config{Name: tunName, MTU: virtualtun.DefaultMTU}, nil)
	if err != nil {
		return nil, fmt.Errorf("ingress engine: load portal configuration: %w", err)
	}
	vpnCfg, err := db.GetVPNConfig(ctx)
	if err != nil || vpnCfg == nil {
		return nil, errors.New("ingress engine: cannot load portal subnet")
	}
	portal, err := clientawg.NewDevice(cfg)
	if err != nil {
		return nil, fmt.Errorf("ingress engine: create portal device: %w", err)
	}

	resolver := ingress.NewResolver()
	// The write boundary's authorization stamper (issue #408): every plaintext
	// packet the upstream engine emits toward Nexus is stamped with the
	// current authorization incarnation of its source address FROM THE SAME
	// BUFFER being written, before it is accepted into the queue. Installed
	// here, before the receive loop can run and before the first reconcile
	// publishes any ownership, so an unauthorized packet is enqueued
	// unstamped (and dropped at admission) rather than authorized by
	// whatever later happens to be true when it is consumed.
	portal.SetOutboundAuthorizer(resolver.NewPacketStamper())
	// The live-session snapshot is the live side of the Nexus routing cleanup
	// reconciliation (issue #391 round 4b, S1): a DELETED connection leaves no
	// user_connections row, so durable enumeration alone would never see its
	// session. It reads the SessionManager under its own RLock and never
	// mutates it.
	peerSync := newPeerSynchronizer(db, portal, resolver, cfg, vpnCfg, s.RevokeUpstreamPeerSession, s.sessionMgr.ListActiveSessionsSnapshot)
	// Durable session-row deletions a failed teardown left owed are retried by
	// every pass, outside the runtime locks (issue #408 F408-02B). Wired here,
	// before the worker starts, so no pass can observe a half-initialized
	// synchronizer.
	peerSync.retrySessionCloses = s.retryDurableSessionCloses
	// The address-scoped projection of that obligation: an address whose
	// predecessor session row cannot be deleted stays unauthorized even when
	// the lease has moved to a different peer key (issue #408 F408-02B).
	peerSync.closeOwedAddresses = s.owedDurableCloseAddresses
	// The async post-commit reconcile worker, and with it the non-blocking
	// enqueue path, must exist BEFORE the DB listener is attached: every
	// later notification is a non-blocking enqueue onto this worker (issue
	// #391 round 4a, finding 2; round 4b, finding 2). startNotifyWorker
	// starts the worker and arms the enqueue path in one critical section,
	// so there is no window in which the listener is visible but the enqueue
	// path is disarmed. The initial reconcile below stays synchronous and
	// calls reconcileNow DIRECTLY: it runs without Service.mu held, it
	// installs the durable peer set before construction returns, and its
	// failure aborts construction.
	stopPeerSyncWorker, err := peerSync.startNotifyWorker()
	if err != nil {
		_ = portal.Close()
		return nil, fmt.Errorf("ingress engine: start peer sync notify worker: %w", err)
	}
	// abortWorker stops the notify worker on a construction failure. The
	// drain is deadline-bounded, so a wedged portal device reports a timeout
	// instead of blocking construction; the construction error below is the
	// one that matters, so the drain result is logged, not returned.
	abortWorker := func() {
		if stopErr := stopPeerSyncWorker(); stopErr != nil {
			log.Printf("[vpn/ingress] peer sync worker drain during aborted construction: %v", stopErr)
		}
	}
	unsubscribe, err := db.SubscribePeerChanges(peerSync)
	if err != nil {
		abortWorker()
		_ = portal.Close()
		return nil, fmt.Errorf("ingress engine: subscribe peer changes: %w", err)
	}
	detach := unsubscribe
	unsubscribe = func() { peerSync.retireReceiptObserver(); detach() }
	// Every access commit already recorded predates this subscription and will
	// be installed by the synchronous initial reconciliation below. Claiming
	// that durable revision as the coverage base keeps a caller whose watermark
	// lies inside it from waiting for a notification that was never delivered,
	// while every commit made after this point still notifies the worker.
	peerSync.claimCoveredRevision(peerSync.authorityRevision())
	// The initial reconciliation runs DIRECTLY through reconcileNow, never
	// through the PeerChangeListener entry point: the enqueue path is armed
	// and the worker is running, so ReconcilePeers would only enqueue and
	// return nil, and construction would report success without the portal
	// ever receiving the durable peer set (the round-4a startup-install
	// defect). Running it here — after the worker is live, before the
	// listener is attached — installs the durable peer set synchronously
	// and keeps a failure fatal to construction.
	if err := startInitialPeerReconcile(ctx, peerSync); err != nil {
		unsubscribe()
		abortWorker()
		_ = portal.Close()
		return nil, fmt.Errorf("ingress engine: initial peer reconciliation: %w", err)
	}
	if peers != nil {
		desired, _, err := peerSync.desired(ctx)
		if err != nil || len(desired) != len(peers) {
			unsubscribe()
			abortWorker()
			_ = portal.Close()
			return nil, errors.New("ingress engine: supplied peers differ from durable peer registry")
		}
		for _, peer := range peers {
			entry, ok := desired[peer.PublicKey]
			if !ok || entry.peer.AllowedIP != peer.AllowedIP {
				unsubscribe()
				abortWorker()
				_ = portal.Close()
				return nil, errors.New("ingress engine: supplied peers differ from durable peer registry")
			}
		}
	}

	// Accepted plaintext refreshes the backend routing session's LastSeen
	// through the same SessionManager the transport path touches, with the
	// same throttle window (issue #294 pattern).
	liveness := ingress.NewSessionLiveness(s.sessionMgr.TouchSession)

	e := &IngressEngine{svc: s, portal: portal, peerSync: peerSync, unsubscribePeerChanges: unsubscribe, stopPeerSyncWorker: stopPeerSyncWorker, resolver: resolver, liveness: liveness}
	e.returnPath = forwarder.NewReturnPath(e.writeReturnPacket)
	// Production classification (issue #389 rework 2): the forwarder's
	// backend-reader filters reject malformed/unrouted replies before the
	// write callback runs, so the engine folds those rejections into the
	// same counters here.
	s.forwarder.SetReturnRejectClassifier(e.classifyForwarderReject)
	e.router = ingress.NewRouterWithReturnPath(resolver, serviceIngressAdmission{svc: s, returnPath: e.returnPath}, s.forwarder, liveness, e.returnPath)
	return e, nil
}

// startInitialPeerReconcile runs the synchronous initial reconciliation and
// classifies its outcome.
//
// A pass that established state and then refused ONE known credential is a
// quarantine, not a startup failure: the verified peers were published before
// the pass returned, the refused credential stays closed and stays visible in
// the pass status, and the panel must still start. Before this distinction a
// single durably recorded refusal aborted construction for everyone (issue
// #408). Every other error — an unreadable authority store, a failed
// device read, a failed removal — is still returned and still aborts.
func startInitialPeerReconcile(ctx context.Context, peerSync *peerSynchronizer) error {
	err := peerSync.reconcileNow(ctx)
	if err == nil {
		return nil
	}
	if !onlyPeerQuarantines(err) {
		return err
	}
	log.Printf("[vpn/ingress] starting with quarantined peer credentials: %v", err)
	return nil
}

// Start launches the receive loop: ClientAWGDevice.ReceiveOutbound ->
// ingress.Router.HandlePacket, forever, until Stop or portal closure.
// Drops are the router's classified, counted outcomes and never kill the
// loop; only a portal-device failure (ErrClosed after Stop/Close) ends it.
// Start also launches the upstream-mode idle reap driver (issue #390 part 1),
// which owns reaping for engine-admitted backend sessions. Start on a running
// engine reports ErrIngressEngineStarted.
func (e *IngressEngine) Start() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return forwarder.ErrReturnPathClosed
	}
	if e.running {
		e.mu.Unlock()
		return ErrIngressEngineStarted
	}
	e.running = true
	stopCh := make(chan struct{})
	stopped := make(chan struct{})
	e.stopCh, e.stopped = stopCh, stopped
	reapStop := make(chan struct{})
	reapDone := make(chan struct{})
	e.reapStopCh, e.reapDoneCh = reapStop, reapDone
	peerSyncStop := make(chan struct{})
	peerSyncDone := make(chan struct{})
	e.peerSyncStopCh, e.peerSyncDoneCh = peerSyncStop, peerSyncDone
	e.mu.Unlock()

	go e.reapLoop(reapStop, reapDone)
	go e.peerSyncLoop(peerSyncStop, peerSyncDone)

	go func() {
		defer close(stopped)
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			pkt, err := e.portal.ReceiveOutboundPacket()
			if err != nil {
				// The portal is closed (Stop or external shutdown):
				// the loop's only exit besides stopCh.
				return
			}
			// The envelope owns a private copy of the payload and the
			// authorization stamp captured when the upstream engine
			// wrote it; the router consumes both and never re-resolves
			// the address's owner.
			_ = e.router.HandlePacket(pkt)
		}
	}()
	return nil
}

// reapLoop is the idle reap driver (issue #390): the engine sweeps
// SessionManager.CheckTimeouts on its own cadence and hands each timed-out
// session to the service's provenance-selected reapSession — routing-only
// teardown for ingress-admitted sessions, and standard teardown for
// direct-admitted sessions. CheckTimeouts removes a session from the live
// map exactly once. The liveness throttle map is Forget-cleaned
// for each reaped peer so it does not retain dead peers.
func (e *IngressEngine) reapLoop(stopCh <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	// Read-once at loop entry: the cadence seam (like the threshold seam)
	// is assigned before Start and never written afterwards, so capturing
	// it here orders the read before the goroutine's first tick without
	// further synchronization.
	ticker := time.NewTicker(e.reapLoopIntervalFor())
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			e.sweepOnce(context.Background())
		}
	}
}

// peerSyncLoop retries post-commit failures and repairs device drift even when
// the backend-session reaper is delayed by unrelated routing work. It calls
// reconcileNow directly (never the enqueue-style notification entry point) and
// runs on its own goroutine without Service.mu held (issue #391 round 4a,
// finding 2).
func (e *IngressEngine) peerSyncLoop(stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	interval := e.peerSyncInterval
	if interval <= 0 {
		interval = peerSyncLoopInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			// A background retry pass: nobody awaits this outcome, so it must
			// not consume the quarantine attribution a waiting caller needs
			// (issue #408 F408-06C).
			_ = e.peerSync.reconcileRetryPass(context.Background())
		}
	}
}

// sweepOnce runs one upstream-mode idle sweep. Split from reapLoop so tests
// drive single deterministic sweeps instead of waiting on the cadence.
func (e *IngressEngine) sweepOnce(ctx context.Context) {
	if e.svc == nil || e.svc.sessionMgr == nil {
		return
	}
	timedOut, err := e.svc.sessionMgr.CheckTimeouts(ctx, e.reapIdleTimeout())
	if err != nil {
		log.Printf("[vpn/ingress] upstream idle sweep failed: %v", err)
		return
	}
	for _, sess := range timedOut {
		e.svc.reapSession(ctx, sess)
		if e.liveness != nil {
			e.liveness.Forget(sess.PeerPublicKey)
		}
	}
}

// reapIdleTimeout is the sweep's idle threshold: the engine's test seam when
// assigned, the production 3-minute constant otherwise.
func (e *IngressEngine) reapIdleTimeout() time.Duration {
	if e.reapIdleTimeoutFn != nil {
		return e.reapIdleTimeoutFn(e.svc)
	}
	return reapLoopIdleTimeout(e.svc)
}

// reapLoopIdleTimeout is the idle threshold for the upstream sweep. It uses
// the same constant the service's listener config is built with (vpn.go
// NewVPNService: IdleTimeout 3m), so engine mode and legacy mode reap at
// identical latency; tests shorten it per engine via the IngressEngine's
// reapIdleTimeoutFn field (issue #390 part 2).
func reapLoopIdleTimeout(*Service) time.Duration {
	return 3 * time.Minute
}

// SetStopTimeoutForTest sets the quiescence join timeout for route retirement during Stop.
func (e *IngressEngine) SetStopTimeoutForTest(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stopTimeout = d
}

func (e *IngressEngine) getStopTimeout() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stopTimeout > 0 {
		return e.stopTimeout
	}
	return 5 * time.Second
}

// Stop terminates the receive loop, shuts down workers, fences the return path,
// and retires and drains forwarder routes. Idempotent; stopping a never-started engine
// still closes the portal device (the engine owns it from construction) and reports
// ErrIngressEngineNotStarted.
func (e *IngressEngine) Stop() error {
	e.mu.Lock()
	e.closed = true
	wasRunning := e.running
	stopCh, stopped := e.stopCh, e.stopped
	reapStop, reapDone := e.reapStopCh, e.reapDoneCh
	peerSyncStop, peerSyncDone := e.peerSyncStopCh, e.peerSyncDoneCh
	e.running = false
	e.stopCh, e.stopped = nil, nil
	e.reapStopCh, e.reapDoneCh = nil, nil
	e.peerSyncStopCh, e.peerSyncDoneCh = nil, nil
	retireRoutes := e.retireRoutes
	e.mu.Unlock()

	// b) Close/fence ReturnPath (returnPath.Close()).
	if e.returnPath != nil {
		e.returnPath.Close()
	}

	// c) Unsubscribe peer changes & stop peer sync worker.
	e.peerSync.retireReceiptObserver()
	if e.unsubscribePeerChanges != nil {
		e.unsubscribePeerChanges()
	}
	if e.stopPeerSyncWorker != nil {
		if err := e.stopPeerSyncWorker(); err != nil {
			log.Printf("[vpn/ingress] peer sync worker drain timed out during stop: %v", err)
		}
	}

	// d) Close stopCh, reapStop, peerSyncStop.
	if stopCh != nil {
		close(stopCh)
	}
	if reapStop != nil {
		close(reapStop)
	}
	if peerSyncStop != nil {
		close(peerSyncStop)
	}

	// e) Close portal device (portal.Close()) to unblock receiver parked in ReceiveOutbound.
	_ = e.portal.Close()

	// f) Wait until receive loop (<-stopped), peer sync loop (<-peerSyncDone), and reap loop (<-reapDone) are fully quiescent.
	if peerSyncDone != nil {
		<-peerSyncDone
	}
	if stopped != nil {
		<-stopped
	}
	if reapDone != nil {
		<-reapDone
	}

	// g) ONLY THEN execute FINAL forwarder route retirement for e.returnPath (or test callback).
	// h) Join in-flight writes with a bounded deadline.
	var retireErr error
	if retireRoutes != nil {
		retireRoutes()
	} else if e.returnPath != nil && e.svc != nil && e.svc.forwarder != nil {
		if wait := e.svc.forwarder.RetireRoutesByReturnPath(e.returnPath); wait != nil {
			ctx, cancel := context.WithTimeout(context.Background(), e.getStopTimeout())
			retireErr = wait(ctx)
			cancel()
		}
	}

	if retireErr != nil {
		return retireErr
	}
	if !wasRunning {
		return ErrIngressEngineNotStarted
	}
	return nil
}

// SetRouteRetirementCallbackForTest configures a test hook for forwarder route retirement.
func (e *IngressEngine) SetRouteRetirementCallbackForTest(fn func()) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.retireRoutes = fn
}

// Router exposes the engine's router for observability (StatsSnapshot) and
// for the production-shaped integration tests. Not a seam for injecting
// alternative components — the engine owns its wiring.
func (e *IngressEngine) Router() *ingress.Router { return e.router }

// Resolver exposes the engine's durable-ownership resolver so #391's
// event-driven sync (and tests) can apply lease updates to the LIVE engine
// rather than a detached copy.
func (e *IngressEngine) Resolver() *ingress.Resolver { return e.resolver }

// PeerSyncStatus reports desired versus upstream peer state and repair errors.
func (e *IngressEngine) PeerSyncStatus() PeerSyncStatus { return e.peerSync.Status() }

// ReconcilePeers repairs runtime drift on demand from durable state. It runs
// synchronously without Service.mu held: it is the operators' and tests' "do
// one full reconciliation now and report the outcome" entry point, distinct
// from the async post-commit notification path (notifyPeerChange ->
// peerSynchronizer.ReconcilePeers), which only enqueues onto the serialized
// worker (issue #391 round 4a, finding 2).
func (e *IngressEngine) ReconcilePeers(ctx context.Context) error {
	return e.peerSync.reconcileNow(ctx)
}

// AwaitPeerRuntimeSync confirms to a CALLER that the runtime enforcement of
// the durable change it just committed actually completed, and reports the
// outcome (issue #391 round 4b, finding 4). This is the caller-visible half
// of the asynchronous post-commit design: the commit path itself stays
// non-blocking and never runs device I/O (which is what keeps it deadlock-free
// under Service.mu), and the caller learns the truth here, on its own
// goroutine, after the commit and after releasing its locks.
//
// It is bounded by the request context and by an internal deadline, so it can
// never block indefinitely; an enforcement that does not confirm in time is
// reported as database.ErrPeerRuntimeSync, never as a silent success. Callers
// MUST NOT invoke it while holding Service.mu or peerSync.mu: the worker it
// waits for takes exactly those locks.
func (e *IngressEngine) AwaitPeerRuntimeSync(ctx context.Context) error {
	return e.peerSync.AwaitPeerRuntimeSyncWithin(ctx, 0)
}

// Portal exposes the engine's upstream device for identity (public key) and
// listener status inspection.
func (e *IngressEngine) Portal() *clientawg.ClientAWGDevice { return e.portal }

// Running reports whether the receive loop is active.
func (e *IngressEngine) Running() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.running
}
