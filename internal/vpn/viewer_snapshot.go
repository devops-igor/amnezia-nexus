package vpn

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
)

// Shared admin-viewer samples (issue #1056).
//
// The VPN overview polls /api/vpn/status every five seconds and the activated
// diagnostics section polls /api/vpn/sessions on the same cadence. Before this
// change every viewer ran a full status build or a sessions DB enrichment on
// every poll, so the work grew one-for-one with the number of open admin tabs.
//
// One short-lived, versioned sample now serves every concurrent viewer inside
// viewerSampleWindow. A sample carries one coherent seed captured under
// Service.mu (lifecycle generation + running state + diagnostics inputs +
// session snapshot + route snapshot), so the status card count and the sessions
// table population are the same population by construction. The status body and
// the sessions enrichment are built lazily and at most once per sample: a
// sessions-only consumer never pays for the status response and a status-only
// consumer never pays for the sessions DB queries.
//
// The sample is bounded (one slot, replaced at expiry) and has no background
// watcher. A slow or failed refresh is bounded by the request wait timeout and
// the build timeout; a failed build is shared by the waiters that joined it and
// is never turned into a successful fresh response. Expired samples are never
// served. Authorization stays in the route middleware and is evaluated on every
// request.
const (
	// viewerSampleWindow is the freshness window shared by concurrent admin
	// viewers. It is deliberately shorter than the five-second poll cadence so
	// a viewer can never read a sample older than one poll interval.
	viewerSampleWindow = 2 * time.Second
	// viewerSampleRequestTimeout bounds one request's share of the shared
	// sample: both the initial acquisition that creates the sample and waiting
	// for another request's in-flight build. A slow first capture returns an
	// honest error instead of wedging the handler; the build may still finish
	// and serve later viewers.
	viewerSampleRequestTimeout = time.Second
	// viewerSampleBuildTimeout bounds a detached build so a stuck dependency
	// cannot retain the build goroutine indefinitely.
	viewerSampleBuildTimeout = 15 * time.Second
	// viewerSampleBuildAttempts bounds retries after a lifecycle generation
	// change invalidated the in-flight sample.
	viewerSampleBuildAttempts = 3
)

var errViewerSampleSuperseded = errors.New("vpn viewer sample superseded by lifecycle change")

// ViewerSampleMeta describes the shared sample a response was served from.
// Version advances monotonically across samples and lifecycles; Generation is
// the VPN lifecycle diagnostics generation the seed was captured in; Age is the
// time since the sample was published.
type ViewerSampleMeta struct {
	Version    uint64
	Generation uint64
	Age        time.Duration
}

// ViewerSampleTestControls configures deterministic test hooks. Production
// leaves every field zero.
type ViewerSampleTestControls struct {
	Now            func() time.Time
	Window         time.Duration
	RequestTimeout time.Duration
	BuildTimeout   time.Duration
	StatusHook     func(context.Context) error
	SessionsHook   func(context.Context) error
}

type viewerSampleSeed struct {
	generation diagGeneration
	running    bool
	db         *database.DB
	cfg        *models.VPNConfig
	startedAt  time.Time
	inputs     diagnosticsInputs
}

type viewerSample struct {
	generation diagGeneration
	epoch      uint64
	version    uint64
	createdAt  time.Time
	expiresAt  time.Time
	seed       viewerSampleSeed

	// statusPendingID is the undelivered route-pressure observation id this
	// sample's status part folded in. Delivering that status clears the
	// pending observation; abandoning the sample keeps it for the next build.
	statusPendingID uint64

	status   viewerSamplePart[*Status]
	sessions viewerSamplePart[[]models.EnrichedVPNSession]
}

type viewerSamplePart[T any] struct {
	mu     sync.Mutex
	flight *viewerSamplePartFlight[T]
	done   bool
	value  T
	err    error
}

type viewerSamplePartFlight[T any] struct {
	done  chan struct{}
	value T
	err   error
}

type viewerSampleCreation struct {
	generation diagGeneration
	epoch      uint64
	done       chan struct{}
	sample     *viewerSample
	err        error
}

type viewerSampleCache struct {
	mu       sync.Mutex
	epoch    uint64
	sample   *viewerSample
	creating *viewerSampleCreation
	seq      uint64

	// routePressureMu guards the undelivered route-pressure carry-over. It is
	// separate from mu so a status build can hold it across InspectRoutes
	// (Service.mu -> forwarder locks) without blocking sample lookup. Lock
	// order: routePressureMu -> Service.mu -> forwarder locks. No path holds
	// Service.mu or mu while taking routePressureMu.
	routePressureMu sync.Mutex
	pendingRoutes   *viewerPendingRoutePressure
	pendingSeq      uint64

	now            func() time.Time
	window         time.Duration
	requestTimeout time.Duration
	buildTimeout   time.Duration
	disabled       bool
	statusHook     func(context.Context) error
	sessionsHook   func(context.Context) error

	statusBuilds  atomic.Uint64
	sessionBuilds atomic.Uint64
}

func (c *viewerSampleCache) nowLocked() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

func (c *viewerSampleCache) windowLocked() time.Duration {
	if c.window > 0 {
		return c.window
	}
	return viewerSampleWindow
}

func (c *viewerSampleCache) requestTimeoutLocked() time.Duration {
	if c.requestTimeout > 0 {
		return c.requestTimeout
	}
	return viewerSampleRequestTimeout
}

func (c *viewerSampleCache) buildTimeoutLocked() time.Duration {
	if c.buildTimeout > 0 {
		return c.buildTimeout
	}
	return viewerSampleBuildTimeout
}

// ConfigureViewerSamplesForTest installs deterministic clock/timeout hooks and
// build interception. It starts a new sample epoch so existing cached or
// in-flight samples cannot leak into the configured run.
func (s *Service) ConfigureViewerSamplesForTest(c ViewerSampleTestControls) {
	if s == nil {
		return
	}
	cache := &s.viewerSamples
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.epoch++
	cache.sample = nil
	cache.creating = nil
	cache.routePressureMu.Lock()
	cache.pendingRoutes = nil
	cache.routePressureMu.Unlock()
	cache.now = c.Now
	cache.window = c.Window
	cache.requestTimeout = c.RequestTimeout
	cache.buildTimeout = c.BuildTimeout
	cache.statusHook = c.StatusHook
	cache.sessionsHook = c.SessionsHook
}

// SetViewerSampleSharingEnabledForTest controls the negative-control path. With
// sharing disabled, every request performs its own build, matching pre-change
// behavior; production always enables sharing.
func (s *Service) SetViewerSampleSharingEnabledForTest(enabled bool) {
	if s == nil {
		return
	}
	cache := &s.viewerSamples
	cache.mu.Lock()
	defer cache.mu.Unlock()
	cache.disabled = !enabled
	cache.sample = nil
	cache.creating = nil
}

// ViewerSampleBuildCountsForTest returns how many status and sessions builds
// this service has attempted, including disabled-sharing builds.
func (s *Service) ViewerSampleBuildCountsForTest() (statusBuilds, sessionBuilds uint64) {
	if s == nil {
		return 0, 0
	}
	return s.viewerSamples.statusBuilds.Load(), s.viewerSamples.sessionBuilds.Load()
}

func (s *Service) viewerSampleSharingDisabled() bool {
	cache := &s.viewerSamples
	cache.mu.Lock()
	defer cache.mu.Unlock()
	return cache.disabled
}

func (s *Service) viewerSampleRequestContext(ctx context.Context) (context.Context, context.CancelFunc) {
	cache := &s.viewerSamples
	cache.mu.Lock()
	timeout := cache.requestTimeoutLocked()
	cache.mu.Unlock()
	return context.WithTimeout(ctx, timeout)
}

func (s *Service) viewerSampleBuildTimeout() time.Duration {
	cache := &s.viewerSamples
	cache.mu.Lock()
	defer cache.mu.Unlock()
	return cache.buildTimeoutLocked()
}

func (s *Service) viewerSampleStatusHook() func(context.Context) error {
	cache := &s.viewerSamples
	cache.mu.Lock()
	defer cache.mu.Unlock()
	return cache.statusHook
}

func (s *Service) viewerSampleSessionsHook() func(context.Context) error {
	cache := &s.viewerSamples
	cache.mu.Lock()
	defer cache.mu.Unlock()
	return cache.sessionsHook
}

// invalidateViewerSamples starts a new sample epoch and drops the cached sample.
// Any in-flight build from the previous epoch is discarded when it completes;
// waiters retry against the new lifecycle state.
func (s *Service) invalidateViewerSamples() {
	if s == nil {
		return
	}
	cache := &s.viewerSamples
	cache.mu.Lock()
	cache.epoch++
	cache.sample = nil
	cache.creating = nil
	cache.mu.Unlock()
}

// captureViewerSampleSeed snapshots the lifecycle/session inputs shared by the
// status and sessions parts of one sample. Route pressure is deliberately NOT
// observed here: InspectRoutes advances the forwarder's per-route recency
// baseline, so sampling it while creating a sessions-only sample would consume
// a just-drained route's delta before any status response could report it.
// The status builder observes routes itself, once per status response.
func (s *Service) captureViewerSampleSeed() viewerSampleSeed {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.viewerSampleSeedLocked(s.diagnosticsInputsLocked())
}

// viewerSampleSeedLocked builds the sample seed from an already-captured
// diagnostics input snapshot. Requires Service.mu.
func (s *Service) viewerSampleSeedLocked(inputs diagnosticsInputs) viewerSampleSeed {
	seed := viewerSampleSeed{
		generation: inputs.generation,
		running:    s.running,
		db:         s.db,
		startedAt:  s.startedAt,
		inputs:     inputs,
	}
	if s.cfg != nil {
		seed.cfg = &models.VPNConfig{
			ListenPort:     s.cfg.ListenPort,
			PublicEndpoint: s.cfg.PublicEndpoint,
		}
	}
	return seed
}

// observeViewerStatus takes the ONE coherent observation a status response is
// assembled from: lifecycle/session inputs and the forwarder route inventory
// are read together under Service.mu, so a membership transition that removes
// or adds a session and its route (administrative disconnect, admission,
// revoke — all serialized by Service.mu) cannot split the two halves of one
// response.
//
// expected is the seed of the shared sample being built, or nil for a direct
// status read. A shared sample whose seeded session cohort no longer matches the
// observed membership is reported as not coherent without inspecting the
// forwarder at all: route inspection consumes the pressure recency baseline, so
// a superseded attempt must not advance it. Callers replace the stale sample
// with the observed cohort instead of joining old sessions to new routes.
//
// Route inspection happens exactly once per coherent status observation, which
// is why sessions-only seed capture never calls this.
func (s *Service) observeViewerStatus(expected *viewerSampleSeed) (viewerSampleSeed, []forwarder.RouteInfo, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	inputs := s.diagnosticsInputsLocked()
	seed := s.viewerSampleSeedLocked(inputs)
	if expected != nil && (seed.generation != expected.generation ||
		!sameViewerSessionCohort(expected.inputs.sessions, inputs.sessions)) {
		return seed, nil, false
	}
	var routes []forwarder.RouteInfo
	if inputs.forwarder != nil {
		routes = inputs.forwarder.InspectRoutes()
	}
	return seed, routes, true
}

// sameViewerSessionCohort reports whether two session snapshots describe the
// same live membership. Per-session telemetry (LastSeen, byte counters, ...)
// moves without a membership transition, so identity is compared per
// (session, peer, assigned address) tuple rather than by whole struct equality.
func sameViewerSessionCohort(a, b []Session) bool {
	if len(a) != len(b) {
		return false
	}
	identity := func(sess Session) string {
		return sess.ID + "\x00" + sess.PeerPublicKey + "\x00" + sess.AssignedIP
	}
	counts := make(map[string]int, len(a))
	for _, sess := range a {
		counts[identity(sess)]++
	}
	for _, sess := range b {
		key := identity(sess)
		if counts[key] == 0 {
			return false
		}
		counts[key]--
	}
	return true
}

// replaceStaleViewerSample retires a cached shared sample whose seeded session
// cohort no longer matches live membership and publishes a new version carrying
// the observed cohort. Published viewers keep the version they already read;
// later viewers (including the session table) read the new version, so a status
// count and its session table row set still come from one cohort per version.
// Returns true when this caller published the replacement.
func (s *Service) replaceStaleViewerSample(stale *viewerSample, seed viewerSampleSeed) bool {
	cache := &s.viewerSamples
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.sample != stale || stale.epoch != cache.epoch ||
		seed.generation != stale.generation || seed.generation != s.currentDiagGeneration() {
		return false
	}
	now := cache.nowLocked()
	if !now.Before(stale.expiresAt) {
		return false
	}
	cache.seq++
	cache.sample = &viewerSample{
		generation: seed.generation,
		epoch:      cache.epoch,
		version:    cache.seq,
		createdAt:  now,
		expiresAt:  now.Add(cache.windowLocked()),
		seed:       seed,
	}
	return true
}

// buildStatusSample builds one status response part: it records the build, runs
// the optional test hook and assembles the response from the caller's coherent
// observation.
func (s *Service) buildStatusSample(
	ctx context.Context,
	seed viewerSampleSeed,
	routes []forwarder.RouteInfo,
	resolveEndpoint func(context.Context, *Service, *models.VPNConfig, int) string,
) (*Status, error) {
	s.viewerSamples.statusBuilds.Add(1)
	if hook := s.viewerSampleStatusHook(); hook != nil {
		if err := hook(ctx); err != nil {
			return nil, err
		}
	}
	return s.buildStatusFromSeedWithRoutes(ctx, seed, routes, resolveEndpoint)
}

// buildSharedStatusSample builds the status part of a shared viewer sample. The
// response must describe one coherent cohort: session membership and route
// inventory come from the same locked observation. When the observation's
// cohort no longer matches the sample's seed (a completed disconnect, admission
// or revoke inside the sample window), the sample is retired in favor of a new
// version carrying the observed cohort and the requester retries against it —
// never serving the old session count/table beside the new route inventory.
func (s *Service) buildSharedStatusSample(ctx context.Context, sample *viewerSample) (*Status, error) {
	seed, routes, coherent := s.observeSharedStatusRoutes(sample)
	if !coherent {
		s.replaceStaleViewerSample(sample, seed)
		return nil, errViewerSampleSuperseded
	}
	return s.buildStatusSample(ctx, seed, routes, resolveKnownClientEndpoint)
}

func (s *Service) buildSessionsSample(ctx context.Context, seed viewerSampleSeed) ([]models.EnrichedVPNSession, error) {
	s.viewerSamples.sessionBuilds.Add(1)
	if hook := s.viewerSampleSessionsHook(); hook != nil {
		if err := hook(ctx); err != nil {
			return nil, err
		}
	}
	return s.buildSessionsLiveFromSeed(ctx, seed)
}

// SharedStatus returns the shared versioned status sample for the calling
// viewer plus the delivery handle for the route-pressure observation it
// carries. The returned Status is shared and must be treated as read-only.
//
// The route-pressure observation is not acknowledged here. The caller must
// acknowledge the delivery handle only after the response reaches a viable
// viewer, so a canceled request or a failed write never discards an
// observation nobody received (see ViewerStatusDelivery).
func (s *Service) SharedStatus(ctx context.Context) (*Status, ViewerSampleMeta, ViewerStatusDelivery, error) {
	if s == nil {
		return nil, ViewerSampleMeta{}, ViewerStatusDelivery{}, errors.New("vpn service not initialized")
	}
	if s.viewerSampleSharingDisabled() {
		seed, routes, _ := s.observeViewerStatus(nil)
		status, err := s.buildStatusSample(ctx, seed, routes, resolveKnownClientEndpoint)
		return status, ViewerSampleMeta{Generation: uint64(seed.generation)}, ViewerStatusDelivery{}, err
	}
	status, meta, sample, err := fetchSharedViewerSample(s, ctx, func(reqCtx context.Context, sample *viewerSample) (*Status, error) {
		return sample.getStatus(reqCtx, s)
	})
	if err != nil {
		return status, meta, ViewerStatusDelivery{}, err
	}
	return status, meta, ViewerStatusDelivery{svc: s, sample: sample}, nil
}

// SharedSessions returns the shared versioned live-session enrichment for the
// calling viewer. The returned slice is shared and must be treated as read-only.
func (s *Service) SharedSessions(ctx context.Context) ([]models.EnrichedVPNSession, ViewerSampleMeta, error) {
	if s == nil {
		return nil, ViewerSampleMeta{}, errors.New("vpn service not initialized")
	}
	if s.viewerSampleSharingDisabled() {
		seed := s.captureViewerSampleSeed()
		sessions, err := s.buildSessionsSample(ctx, seed)
		return sessions, ViewerSampleMeta{Generation: uint64(seed.generation)}, err
	}
	rows, meta, _, err := fetchSharedViewerSample(s, ctx, func(reqCtx context.Context, sample *viewerSample) ([]models.EnrichedVPNSession, error) {
		return sample.getSessions(reqCtx, s)
	})
	return rows, meta, err
}

// fetchSharedViewerSample resolves the shared sample a request reads and
// returns it alongside the sample that served it. Delivery acknowledgment is
// deliberately NOT performed here: the pending route-pressure observation is
// cleared only at the caller's response boundary after the write succeeds.
func fetchSharedViewerSample[T any](
	s *Service,
	ctx context.Context,
	get func(context.Context, *viewerSample) (T, error),
) (T, ViewerSampleMeta, *viewerSample, error) {
	var zero T
	reqCtx, cancel := s.viewerSampleRequestContext(ctx)
	defer cancel()
	var lastMeta ViewerSampleMeta
	for attempt := 0; attempt < viewerSampleBuildAttempts; attempt++ {
		sample, err := s.acquireViewerSample(reqCtx)
		if err != nil {
			if errors.Is(err, errViewerSampleSuperseded) && reqCtx.Err() == nil {
				continue
			}
			return zero, ViewerSampleMeta{}, nil, err
		}
		value, err := get(reqCtx, sample)
		meta := s.viewerSampleMeta(sample)
		lastMeta = meta
		if s.viewerSampleCurrent(sample) {
			if err != nil {
				return zero, meta, nil, err
			}
			return value, meta, sample, nil
		}
		if reqCtx.Err() != nil {
			return zero, meta, nil, reqCtx.Err()
		}
	}
	return zero, lastMeta, nil, errViewerSampleSuperseded
}

func (s *Service) acquireViewerSample(ctx context.Context) (*viewerSample, error) {
	cache := &s.viewerSamples
	cache.mu.Lock()
	gen := s.currentDiagGeneration()
	if sample := cache.validSampleLocked(gen, cache.nowLocked()); sample != nil {
		cache.mu.Unlock()
		return sample, nil
	}
	creating := cache.pendingCreationLocked(gen)
	started := false
	if creating == nil {
		creating = &viewerSampleCreation{
			generation: gen,
			epoch:      cache.epoch,
			done:       make(chan struct{}),
		}
		cache.creating = creating
		started = true
	}
	cache.mu.Unlock()
	if started {
		s.startViewerSampleCreation(creating)
	}
	// Every caller — the request that admitted the creation included — waits
	// for the sample under its own request context, exactly like waiting on
	// another request's in-flight build.
	return waitViewerSampleCreation(ctx, creating)
}

func (c *viewerSampleCache) validSampleLocked(gen diagGeneration, now time.Time) *viewerSample {
	sample := c.sample
	if sample == nil {
		return nil
	}
	if sample.generation != gen || sample.epoch != c.epoch || !now.Before(sample.expiresAt) {
		return nil
	}
	return sample
}

func (c *viewerSampleCache) pendingCreationLocked(gen diagGeneration) *viewerSampleCreation {
	creating := c.creating
	if creating == nil {
		return nil
	}
	if creating.generation != gen || creating.epoch != c.epoch {
		return nil
	}
	return creating
}

func waitViewerSampleCreation(ctx context.Context, creating *viewerSampleCreation) (*viewerSample, error) {
	select {
	case <-creating.done:
		if creating.err != nil {
			return nil, creating.err
		}
		return creating.sample, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// startViewerSampleCreation runs one sample creation on its own goroutine. The
// admitting request does not perform the capture inline: it waits for the
// result through waitViewerSampleCreation under the same request timeout as any
// joiner, so the initial acquisition path is bounded by the request deadline
// too. The creation finishes on its own and publishes the sample for later
// viewers even when the admitting request has already returned, matching the
// detached status/sessions build contract.
func (s *Service) startViewerSampleCreation(creating *viewerSampleCreation) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				cache := &s.viewerSamples
				cache.mu.Lock()
				if cache.creating == creating {
					cache.creating = nil
				}
				cache.mu.Unlock()
				creating.sample = nil
				creating.err = fmt.Errorf("vpn viewer sample creation panic: %v", r)
			}
			close(creating.done)
		}()
		sample, err := s.finishViewerSampleCreation(creating, s.captureViewerSampleSeed())
		if err == nil {
			creating.sample = sample
		}
	}()
}

func (s *Service) finishViewerSampleCreation(creating *viewerSampleCreation, seed viewerSampleSeed) (*viewerSample, error) {
	sample, err := s.publishViewerSample(creating, seed)
	if err != nil {
		creating.sample = nil
		creating.err = err
		return nil, err
	}
	creating.err = nil
	creating.sample = sample
	return sample, nil
}

func (s *Service) publishViewerSample(creating *viewerSampleCreation, seed viewerSampleSeed) (*viewerSample, error) {
	cache := &s.viewerSamples
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.creating == creating {
		cache.creating = nil
	}
	if creating.epoch != cache.epoch || seed.generation != creating.generation ||
		seed.generation != s.currentDiagGeneration() {
		creating.err = errViewerSampleSuperseded
		return nil, creating.err
	}
	now := cache.nowLocked()
	cache.seq++
	sample := &viewerSample{
		generation: seed.generation,
		epoch:      creating.epoch,
		version:    cache.seq,
		createdAt:  now,
		expiresAt:  now.Add(cache.windowLocked()),
		seed:       seed,
	}
	cache.sample = sample
	creating.sample = sample
	return sample, nil
}

func (s *Service) viewerSampleCurrent(sample *viewerSample) bool {
	cache := &s.viewerSamples
	cache.mu.Lock()
	defer cache.mu.Unlock()
	return cache.sample == sample &&
		sample.epoch == cache.epoch &&
		sample.generation == s.currentDiagGeneration() &&
		cache.nowLocked().Before(sample.expiresAt)
}

func (s *Service) viewerSampleMeta(sample *viewerSample) ViewerSampleMeta {
	cache := &s.viewerSamples
	cache.mu.Lock()
	now := cache.nowLocked()
	cache.mu.Unlock()
	age := now.Sub(sample.createdAt)
	if age < 0 {
		age = 0
	}
	return ViewerSampleMeta{
		Version:    sample.version,
		Generation: uint64(sample.generation),
		Age:        age,
	}
}

func (sample *viewerSample) getStatus(ctx context.Context, s *Service) (*Status, error) {
	timeout := s.viewerSampleBuildTimeout()
	return sample.status.get(ctx, timeout, func(buildCtx context.Context) (*Status, error) {
		return s.buildSharedStatusSample(buildCtx, sample)
	})
}

func (sample *viewerSample) getSessions(ctx context.Context, s *Service) ([]models.EnrichedVPNSession, error) {
	timeout := s.viewerSampleBuildTimeout()
	return sample.sessions.get(ctx, timeout, func(buildCtx context.Context) ([]models.EnrichedVPNSession, error) {
		return s.buildSessionsSample(buildCtx, sample.seed)
	})
}

func (p *viewerSamplePart[T]) get(
	ctx context.Context,
	buildTimeout time.Duration,
	build func(context.Context) (T, error),
) (T, error) {
	p.mu.Lock()
	if p.done {
		value, err := p.value, p.err
		p.mu.Unlock()
		return value, err
	}
	if flight := p.flight; flight != nil {
		p.mu.Unlock()
		return awaitViewerSamplePart(ctx, flight)
	}
	flight := &viewerSamplePartFlight[T]{done: make(chan struct{})}
	p.flight = flight
	p.mu.Unlock()

	buildCtx, cancel := context.WithTimeout(context.Background(), buildTimeout)
	go func() {
		defer cancel()
		defer func() {
			if r := recover(); r != nil {
				flight.err = fmt.Errorf("vpn viewer sample build panic: %v", r)
			}
			p.mu.Lock()
			p.done = true
			p.value = flight.value
			p.err = flight.err
			if p.flight == flight {
				p.flight = nil
			}
			p.mu.Unlock()
			close(flight.done)
		}()
		flight.value, flight.err = build(buildCtx)
	}()
	return awaitViewerSamplePart(ctx, flight)
}

func awaitViewerSamplePart[T any](ctx context.Context, flight *viewerSamplePartFlight[T]) (T, error) {
	select {
	case <-flight.done:
		return flight.value, flight.err
	default:
	}
	select {
	case <-flight.done:
		return flight.value, flight.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

// buildStatusFromSeedWithRoutes is the Service.GetStatus/shared-sample
// assembly boundary. Both callers pass ONE coherent observation captured under
// Service.mu (session membership together with the forwarder route inventory),
// so the status count, routing diagnostics and route pressure all describe the
// same instant: route pressure is a status-owned consuming observation, and a
// sessions-only sample must never advance the recency baseline a later status
// response needs.
func (s *Service) buildStatusFromSeedWithRoutes(
	ctx context.Context,
	seed viewerSampleSeed,
	routes []forwarder.RouteInfo,
	resolveEndpoint func(context.Context, *Service, *models.VPNConfig, int) string,
) (*Status, error) {
	inputs := seed.inputs
	listenPort := resolveStatusListenPort(ctx, seed)
	status := &Status{
		SchemaVersion:              VPNStatusSchemaVersion,
		ConfiguredEngine:           ClientAWGEngineUpstream,
		ActiveEngine:               "none",
		ListenPort:                 listenPort,
		ReturnRouteOwner:           "none",
		RestartInvalidatedSessions: s.restartInvalidatedSessions.Load(),
		FreshSessionRegistrations:  s.freshSessionRegistrations.Load(),
	}
	applyStatusLifetime(status, seed.startedAt)
	applyStatusEngine(status, inputs, seed.running)
	status.ActiveTunnels = countEligibleTunnels(inputs.tunnels)
	if inputs.sessionMgr != nil {
		status.ConnectedSessions = len(inputs.sessions)
	}

	populateForwarderStatusFromRoutes(status, inputs.forwarder, routes)
	status.DroppedPackets = s.backendDeviceDropTotal(inputs.backendDevices)
	if status.DroppedPackets > 0 {
		prev := s.lastLoggedDrops.Load()
		if prev == 0 || status.DroppedPackets-prev >= 100 {
			if s.lastLoggedDrops.CompareAndSwap(prev, status.DroppedPackets) {
				// #nosec G706 -- integer counters only.
				log.Printf("[vpn] warning: %d packets dropped across backend devices due to full queues", status.DroppedPackets)
			}
		}
	}

	status.PublicEndpoint = resolveEndpoint(ctx, s, seed.cfg, listenPort)
	s.populateOperationalDiagnosticsFromInputs(status, routes, inputs)
	return status, nil
}

func resolveStatusListenPort(ctx context.Context, seed viewerSampleSeed) int {
	const defaultListenPort = 51820
	if seed.cfg != nil && seed.cfg.ListenPort > 0 {
		return seed.cfg.ListenPort
	}
	if seed.db != nil {
		dbCfg, err := seed.db.GetVPNConfig(ctx)
		if err == nil && dbCfg != nil && dbCfg.ListenPort > 0 {
			return dbCfg.ListenPort
		}
	}
	return defaultListenPort
}

func applyStatusLifetime(status *Status, startedAt time.Time) {
	if !startedAt.IsZero() {
		status.CountersSince = startedAt.UTC().Format("2006-01-02 15:04 UTC")
	}
}

// listenerStateFor classifies the evidence the status observation has about
// the VPN listener: a running service with an engine handle answers running or
// stopped; a running service without one has no evidence and reports
// unavailable; a stopped service has no listener running. This is the single
// derivation every status consumer reads.
func listenerStateFor(inputs diagnosticsInputs, running bool) string {
	if !running {
		return ListenerStateStopped
	}
	if inputs.ingressEngine == nil {
		return ListenerStateUnavailable
	}
	if inputs.ingressEngine.Running() {
		return ListenerStateRunning
	}
	return ListenerStateStopped
}

func applyStatusEngine(status *Status, inputs diagnosticsInputs, running bool) {
	if running && inputs.ingressEngine != nil && inputs.ingressEngine.Running() {
		status.EngineRunning = true
		status.ActiveEngine = ClientAWGEngineUpstream
		syncStat := inputs.ingressEngine.PeerSyncStatus()
		status.UpstreamDesiredPeers = syncStat.DesiredPeers
		status.UpstreamActualPeers = syncStat.ActualPeers
		status.PeerSync = &syncStat
	}
	status.ListenerState = listenerStateFor(inputs, running)
	status.ListenerRunning = status.ListenerState == ListenerStateRunning
	if status.EngineRunning && inputs.forwarder != nil {
		status.ReturnRouteOwner = inputs.forwarder.ReturnRouteOwner()
	}
}

func countEligibleTunnels(tunnels []*models.BackendTunnel) int {
	count := 0
	for _, tun := range tunnels {
		if backendEligible(tun) {
			count++
		}
	}
	return count
}

func (s *Service) backendDeviceDropTotal(devices map[int64]BackendDevice) uint64 {
	var total uint64
	for _, dev := range devices {
		if dev != nil {
			total += dev.DroppedPackets()
		}
	}
	return total
}

func (s *Service) buildSessionsLiveFromSeed(ctx context.Context, seed viewerSampleSeed) ([]models.EnrichedVPNSession, error) {
	if seed.db == nil {
		return nil, errors.New("database not available")
	}
	if seed.inputs.sessionMgr == nil {
		return nil, errors.New("session manager not initialized")
	}
	return s.enrichLiveSessions(ctx, seed.inputs.sessions)
}
