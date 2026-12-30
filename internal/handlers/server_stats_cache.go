package handlers

// Passive per-host SSH server-stats coalescing.
//
// A server page polls /api/servers/{id}/stats for every open viewer. The page's
// configured poll window is 30 seconds, so within one window all passive views
// of the same host should share a single remote sample instead of each opening
// an SSH session and running the same shell pipeline.
//
// FRESHNESS POLICY (the documented contract for this cache):
//
//	fresh window      30s   matches the server page's stats poll interval; a
//	                        sample inside this window is served without SSH
//	refresh timeout   10s   bounds one remote stats command and releases
//	                        waiters; a slow or failed host cannot wedge them
//	concurrent hosts  8     bounds remote SSH stats work across hosts so a
//	                        fleet of viewers cannot create unbounded goroutines
//	retained entries  256   per server row; least recently used is evicted
//	retired scopes    512   oldest retired scope metadata is reclaimed first
//
// A failed or timed-out refresh never publishes a sample. If an earlier complete
// sample is retained it is served explicitly as stale with its original
// measured_at, age_seconds and ttl_seconds; with nothing retained the response
// reports unavailable rather than a fabricated sample. A hard refusal (provider
// absence or host-key mismatch) retires that retained sample when the shared
// refresh worker completes, whether or not any request is still waiting for the
// outcome; retirement drops only the sample and keeps the scope's authority. An
// explicit live refresh bypasses this cache in both directions: it neither
// reads a retained answer nor overwrites one.
//
// IDENTITY AND INVALIDATION: the cache is keyed by server row, and its scope
// records the host/port/user identity that produced the answer plus four
// tokens allocated from one global monotonic counter:
//
//	incarnation authority token, advanced with epoch; only an observation of
//	            the current incarnation may bind the tuple or act on the cache.
//	epoch       ownership generation, advanced on scope creation, host
//	            identity change and retirement. A refresh records the epoch
//	            it started in and may only publish or retire while the scope
//	            still carries that epoch.
//	generation  content generation, advanced on every publish as well as on
//	            creation, identity change and retirement. A request records the
//	            pair it observed before reading the server row; adopting a new
//	            identity and retiring the scope require the pair to still match.
//	            A delayed result or failure response from an older observation
//	            therefore cannot replace or invalidate a newer host measurement.
//	retirement  retirement token, reallocated on scope creation, identity
//	            change and retirement, never on publish. A response outcome
//	            carries the token it was produced under and final response
//	            selection refuses it once the token has moved, so a sample
//	            retired after the outcome was obtained is not returned as a
//	            measurement even though the authority pair still matches.
//
// Because generations come from one global counter, reclaiming a retired scope
// cannot make its stale epoch collide with a later scope: in-flight refreshes
// and older observations are refused rather than matched. Invalidating a scope
// that has never held an entry still creates a retired scope with a fresh
// generation; retirement is a property of the store, not inferred from an entry
// being present.

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const (
	serverStatsTTL            = 30 * time.Second
	serverStatsRefreshTimeout = 10 * time.Second
	serverStatsMaxConcurrent  = 8
	serverStatsMaxEntries     = 256
	// Twice the retained-entry bound leaves room for retired scopes that carry
	// no entry while the oldest of them are reclaimed.
	serverStatsMaxScopes = serverStatsMaxEntries * 2
)

// serverStatsHostIdentity is the target identity of one server row: a cached
// sample belongs to exactly this host, port and SSH user. A row whose identity
// changes is a different scope even if it keeps the same database id.
type serverStatsHostIdentity struct {
	host string
	port int
	user string
}

// serverStatsSnapshot is one complete parsed sample and the instant it was
// captured. It is immutable once published; handlers only copy it.
type serverStatsSnapshot struct {
	sample     models.ServerStatsResponse
	capturedAt time.Time
}

// serverStatsEntry is the retained sample of one server row.
type serverStatsEntry struct {
	snapshot *serverStatsSnapshot
	lastUsed time.Time
}

// serverStatsScope is the store-level identity state of one server row. It
// exists even when no entry is retained, so retirement is remembered after the
// entry table is empty and an older in-flight refresh is refused on publish.
type serverStatsScope struct {
	identity    serverStatsHostIdentity
	bound       bool
	incarnation uint64
	epoch       uint64
	generation  uint64
	retirement  uint64
	pending     int
	lastUsed    time.Time
}

// serverStatsObservation is the scope state a request saw before it read the
// server row. A zero value means no scope existed. Mutations based on that row
// are refused once the scope has moved to another state.
type serverStatsObservation struct {
	epoch       uint64
	generation  uint64
	incarnation uint64
	serial      uint64
	pending     bool
}

// serverStatsRead is the handler-facing answer: the sample, whether it is being
// served stale, and the freshness window it was measured against.
type serverStatsRead struct {
	sample     models.ServerStatsResponse
	capturedAt time.Time
	stale      bool
	age        time.Duration
	ttl        time.Duration
	retirement uint64
}

// serverStatsLive is an explicit live refresh result, which is never retained or
// read from the passive cache.
type serverStatsLive struct {
	sample     models.ServerStatsResponse
	capturedAt time.Time
	retirement uint64
}

// serverStatsFetcher performs one remote stats measurement.
type serverStatsFetcher func(context.Context) (models.ServerStatsResponse, error)

// serverStatsFailureKind keeps the endpoint's existing error contract distinct
// from the cache's sharing behavior.
type serverStatsFailureKind uint8

const (
	serverStatsFailureCollect serverStatsFailureKind = iota
	serverStatsFailureConnect
	serverStatsFailureMalformed
	serverStatsFailureProviderAbsent
	serverStatsFailureHostKey
)

// serverStatsFetchError carries the failure kind with the underlying error, so
// every waiter on a shared refresh receives the same classification.
type serverStatsFetchError struct {
	kind serverStatsFailureKind
	err  error
}

func (e *serverStatsFetchError) Error() string {
	if e.err != nil {
		return e.err.Error()
	}
	return "server stats fetch failed"
}

func (e *serverStatsFetchError) Unwrap() error { return e.err }

// clearsRetained reports that this failure describes the host identity itself
// (provider-absent inventory, or a host-key mismatch), so a predecessor sample
// must not be presented even as stale.
func (e *serverStatsFetchError) clearsRetained() bool {
	return e.kind == serverStatsFailureProviderAbsent || e.kind == serverStatsFailureHostKey
}

var errServerStatsInvalidated = fmt.Errorf("server stats refresh invalidated")

// serverStatsRefreshOutcome is what one coalesced refresh returns to all of its
// waiters. A failure is a value rather than a singleflight error so a shared
// failure is observed by every waiter the same way.
type serverStatsRefreshOutcome struct {
	read serverStatsRead
	err  error
}

// serverStatsCacheConfig holds the bounded freshness and concurrency policy and
// the clock. Zero values select the production defaults.
type serverStatsCacheConfig struct {
	ttl            time.Duration
	refreshTimeout time.Duration
	maxConcurrent  int
	maxEntries     int
	maxScopes      int
	now            func() time.Time
}

// serverStatsCache is the bounded passive sample cache. mu guards only the
// scope/entry maps and is never held across remote I/O or while waiting for a
// concurrency slot; group coalesces concurrent refreshes of one scope, and sem
// bounds concurrent remote samples across different hosts.
type serverStatsCache struct {
	mu             sync.Mutex
	scopes         map[int64]*serverStatsScope
	entries        map[int64]*serverStatsEntry
	group          singleflight.Group
	sem            chan struct{}
	ttl            time.Duration
	timeout        time.Duration
	maxEntries     int
	maxScopes      int
	nextGeneration uint64
	writerSerial   uint64
	now            func() time.Time
}

var serverStatsTestHook func(kind string, serverID int64)

func newServerStatsCache(cfg serverStatsCacheConfig) *serverStatsCache {
	if cfg.ttl <= 0 {
		cfg.ttl = serverStatsTTL
	}
	if cfg.refreshTimeout <= 0 {
		cfg.refreshTimeout = serverStatsRefreshTimeout
	}
	if cfg.maxConcurrent <= 0 {
		cfg.maxConcurrent = serverStatsMaxConcurrent
	}
	if cfg.maxEntries <= 0 {
		cfg.maxEntries = serverStatsMaxEntries
	}
	if cfg.maxScopes <= 0 {
		cfg.maxScopes = serverStatsMaxScopes
	}
	if cfg.maxScopes < cfg.maxEntries {
		cfg.maxScopes = cfg.maxEntries
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	return &serverStatsCache{
		scopes:     make(map[int64]*serverStatsScope),
		entries:    make(map[int64]*serverStatsEntry),
		sem:        make(chan struct{}, cfg.maxConcurrent),
		ttl:        cfg.ttl,
		timeout:    cfg.refreshTimeout,
		maxEntries: cfg.maxEntries,
		maxScopes:  cfg.maxScopes,
		now:        cfg.now,
	}
}

// statsCache returns the lazily created cache for this handler. A test may set
// statsCacheState before the first call to supply a controlled clock, timeout or
// concurrency bound; an existing state is preserved.
func (h *Handlers) statsCache() *serverStatsCache {
	h.statsCacheOnce.Do(func() {
		if h.statsCacheState == nil {
			h.statsCacheState = newServerStatsCache(serverStatsCacheConfig{})
		}
	})
	return h.statsCacheState
}

// invalidateServerStats retires one server row's retained sample and advances
// its ownership and content generations, fencing any refresh already in flight
// from publishing into the retired scope. It performs no remote I/O and holds
// no global lock across hosts beyond the short map update.
func (h *Handlers) invalidateServerStats(serverID int64) {
	if h == nil || serverID <= 0 {
		return
	}
	c := h.statsCache()
	c.mu.Lock()
	c.retireLocked(serverID, c.now())
	c.mu.Unlock()
}

// beginServerStatsAuthorityChange opens a paired writer fence.
func (h *Handlers) beginServerStatsAuthorityChange(serverID int64) func() {
	c := h.statsCache()
	c.mu.Lock()
	scope := c.scopes[serverID]
	if scope == nil {
		scope = &serverStatsScope{}
		c.scopes[serverID] = scope
	}
	scope.pending++
	c.fenceLocked(scope)
	delete(c.entries, serverID)
	c.evictScopesLocked(serverID)
	c.mu.Unlock()
	if serverStatsTestHook != nil {
		serverStatsTestHook("authority", serverID)
	}
	return func() {
		c.mu.Lock()
		if scope := c.scopes[serverID]; scope != nil {
			scope.pending--
			c.evictScopesLocked(0)
		}
		c.mu.Unlock()
	}
}

// retireServerStatsIfGeneration retires a server row's scope only while it is
// still in the state the caller observed before reading the server row. A
// delayed failure response from an older observation is therefore refused
// instead of invalidating a newer host measurement.
func (h *Handlers) retireServerStatsIfGeneration(serverID int64, observed serverStatsObservation) {
	if h == nil || serverID <= 0 {
		return
	}
	c := h.statsCache()
	c.mu.Lock()
	defer c.mu.Unlock()
	scope := c.scopes[serverID]
	if scope == nil || observed.incarnation == 0 || observed.pending || scope.pending > 0 ||
		scope.incarnation != observed.incarnation || scope.epoch != observed.epoch || scope.generation != observed.generation {
		return
	}
	c.retireLocked(serverID, c.now())
}

// observe records the authority state a request sees before reading the row.
func (c *serverStatsCache) observe(serverID int64) serverStatsObservation {
	c.mu.Lock()
	defer c.mu.Unlock()
	observed := serverStatsObservation{serial: c.writerSerial}
	if scope := c.scopes[serverID]; scope != nil {
		observed.epoch = scope.epoch
		observed.generation = scope.generation
		observed.incarnation = scope.incarnation
		observed.pending = scope.pending > 0
	}
	return observed
}

// observationCurrent reports whether an observation names the current authority.
func (c *serverStatsCache) observationCurrent(serverID int64, observed serverStatsObservation) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.observationCurrentLocked(serverID, observed)
}

// responseCurrent reports whether the observation still names the current
// authority and the response outcome was produced after the scope's latest
// retirement. An ordinary publish leaves the retirement token unchanged, so the
// request's own publish and a coalesced co-waiter of it remain current while a
// sample retired after the outcome was captured is refused.
func (c *serverStatsCache) responseCurrent(serverID int64, observed serverStatsObservation, retirement uint64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.observationCurrentLocked(serverID, observed) {
		return false
	}
	scope := c.scopes[serverID]
	return scope != nil && scope.retirement == retirement
}

func (c *serverStatsCache) observationCurrentLocked(serverID int64, observed serverStatsObservation) bool {
	if observed.incarnation == 0 {
		return !observed.pending && observed.serial == c.writerSerial
	}
	scope := c.scopes[serverID]
	return !observed.pending && scope != nil && scope.pending == 0 &&
		scope.incarnation == observed.incarnation && scope.epoch == observed.epoch
}

func (c *serverStatsCache) nextGenerationLocked() uint64 {
	c.nextGeneration++
	return c.nextGeneration
}

// advanceLocked starts a new ownership epoch and content generation for scope.
// The caller holds c.mu.
func (c *serverStatsCache) advanceLocked(scope *serverStatsScope) {
	scope.incarnation = c.nextGenerationLocked()
	next := c.nextGenerationLocked()
	scope.epoch = next
	scope.generation = next
	scope.retirement = c.nextGenerationLocked()
}

func (c *serverStatsCache) fenceLocked(scope *serverStatsScope) {
	c.advanceLocked(scope)
	c.writerSerial = scope.incarnation
	scope.bound = false
	scope.identity = serverStatsHostIdentity{}
}

// retireSampleLocked removes the retained sample of one scope without touching
// its authority: the incarnation and ownership epoch stay current, so a waiter
// handling the same refusal still belongs to the authority, while the content
// generation and retirement token advance, so an older observation cannot
// retire a later sample and a response captured before the retirement cannot be
// written as a measurement. The caller holds c.mu.
func (c *serverStatsCache) retireSampleLocked(serverID int64, now time.Time) {
	scope := c.scopes[serverID]
	scope.generation = c.nextGenerationLocked()
	scope.retirement = c.nextGenerationLocked()
	scope.lastUsed = now
	delete(c.entries, serverID)
}

// retireLocked advances the scope generations and removes the retained entry.
// The caller holds c.mu.
func (c *serverStatsCache) retireLocked(serverID int64, now time.Time) {
	scope := c.scopes[serverID]
	if scope == nil {
		scope = &serverStatsScope{}
		c.scopes[serverID] = scope
	}
	c.fenceLocked(scope)
	scope.lastUsed = now
	delete(c.entries, serverID)
	c.evictScopesLocked(serverID)
}

// evictScopesLocked bounds retired scope metadata by discarding the oldest
// scopes that hold no retained entry. A discarded scope's generations are
// already unique, so its in-flight refreshes and older observations are
// refused rather than matched by a later scope. The caller holds c.mu.
func (c *serverStatsCache) evictScopesLocked(keepID int64) {
	for len(c.scopes) > c.maxScopes {
		var oldestID int64
		var oldest time.Time
		found := false
		for id, scope := range c.scopes {
			if id == keepID || scope.pending > 0 {
				continue
			}
			if _, hasEntry := c.entries[id]; hasEntry {
				continue
			}
			if !found || scope.lastUsed.Before(oldest) {
				oldestID, oldest, found = id, scope.lastUsed, true
			}
		}
		if !found {
			return
		}
		delete(c.scopes, oldestID)
	}
}

// read returns a fresh retained sample, joins or starts one coalesced refresh,
// and falls back to an explicitly stale retained sample or an error if that
// refresh cannot produce a new one.
func (c *serverStatsCache) read(ctx context.Context, serverID int64, identity serverStatsHostIdentity, observed serverStatsObservation, fetch serverStatsFetcher) (serverStatsRead, error) {
	if err := ctx.Err(); err != nil {
		return serverStatsRead{}, err
	}
	now := c.now()
	read, fresh, epoch, err := c.lookup(serverID, identity, observed, now)
	if err != nil {
		return serverStatsRead{}, err
	}
	if fresh {
		return read, nil
	}
	return c.joinRefresh(ctx, serverID, identity, epoch, fetch)
}

// lookup returns a fresh retained sample when one exists; admission and the
// entry read share one critical section.
func (c *serverStatsCache) lookup(serverID int64, identity serverStatsHostIdentity, observed serverStatsObservation, now time.Time) (serverStatsRead, bool, uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	scope := c.scopes[serverID]
	if observed.pending || (scope != nil && scope.pending > 0) ||
		(observed.incarnation == 0 && observed.serial != c.writerSerial) ||
		(observed.incarnation != 0 && (scope == nil || scope.incarnation != observed.incarnation || scope.epoch != observed.epoch)) {
		return serverStatsRead{}, false, 0, errServerStatsInvalidated
	}
	if scope == nil {
		scope = &serverStatsScope{identity: identity, bound: true}
		c.advanceLocked(scope)
		c.scopes[serverID] = scope
		c.evictScopesLocked(serverID)
	} else if scope.bound && scope.identity != identity {
		return serverStatsRead{}, false, 0, errServerStatsInvalidated
	} else {
		scope.identity, scope.bound = identity, true
	}
	scope.lastUsed = now
	entry := c.entries[serverID]
	if entry != nil {
		entry.lastUsed = now
	}
	if snapshot := c.freshSnapshotLocked(serverID, now); snapshot != nil {
		return c.readFromSnapshot(snapshot, false, now, scope.retirement), true, scope.epoch, nil
	}
	return serverStatsRead{}, false, scope.epoch, nil
}

func (c *serverStatsCache) joinRefresh(ctx context.Context, serverID int64, identity serverStatsHostIdentity, epoch uint64, fetch serverStatsFetcher) (serverStatsRead, error) {
	key := strconv.FormatInt(serverID, 10) + ":" + strconv.FormatUint(epoch, 10)
	ch := c.group.DoChan(key, func() (any, error) {
		return c.refresh(ctx, serverID, identity, epoch, fetch), nil
	})
	select {
	case res := <-ch:
		outcome, ok := res.Val.(serverStatsRefreshOutcome)
		if !ok {
			return serverStatsRead{}, &serverStatsFetchError{kind: serverStatsFailureCollect}
		}
		if outcome.err != nil {
			return serverStatsRead{}, outcome.err
		}
		return outcome.read, nil
	case <-ctx.Done():
		return serverStatsRead{}, ctx.Err()
	}
}

// refresh performs at most one coalesced remote measurement for a scope epoch.
func (c *serverStatsCache) refresh(ctx context.Context, serverID int64, identity serverStatsHostIdentity, epoch uint64, fetch serverStatsFetcher) serverStatsRefreshOutcome {
	if outcome, ok := c.reuseFresh(serverID, identity, epoch, c.now()); ok {
		return outcome
	}
	// The shared refresh outlives one waiter's request cancellation: otherwise a
	// closing browser tab would fail the other viewers sharing the same sample.
	// It remains bounded by the refresh timeout and the concurrency bound.
	fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.timeout)
	defer cancel()
	if err := c.acquire(fetchCtx); err != nil {
		// A collect failure never retires the retained sample, so it needs no
		// starting content generation.
		return c.recordFailure(serverID, identity, epoch, 0, &serverStatsFetchError{
			kind: serverStatsFailureCollect,
			err:  err,
		})
	}
	defer c.release()
	generation, ok := c.authorityGeneration(serverID, identity, epoch)
	if !ok {
		return serverStatsRefreshOutcome{err: errServerStatsInvalidated}
	}

	sample, err := fetch(fetchCtx)
	if err != nil {
		return c.recordFailure(serverID, identity, epoch, generation, asServerStatsFetchError(err))
	}
	return c.publish(serverID, identity, epoch, sample)
}

// reuseFresh re-checks the scope after entering the singleflight slot: another
// refresh may have completed between the caller's fast-path read and this slot.
// A published sample advances only the content generation, so the ownership
// epoch still matches and a coalesced late caller reuses the fresh sample.
func (c *serverStatsCache) reuseFresh(serverID int64, identity serverStatsHostIdentity, epoch uint64, now time.Time) (serverStatsRefreshOutcome, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.scopeMatchesLocked(serverID, identity, epoch) {
		return serverStatsRefreshOutcome{err: errServerStatsInvalidated}, true
	}
	if snapshot := c.freshSnapshotLocked(serverID, now); snapshot != nil {
		return serverStatsRefreshOutcome{read: c.readFromSnapshot(snapshot, false, now, c.scopes[serverID].retirement)}, true
	}
	return serverStatsRefreshOutcome{}, false
}

func (c *serverStatsCache) publish(serverID int64, identity serverStatsHostIdentity, epoch uint64, sample models.ServerStatsResponse) serverStatsRefreshOutcome {
	capturedAt := c.now()
	snapshot := &serverStatsSnapshot{sample: sample, capturedAt: capturedAt}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.scopeMatchesLocked(serverID, identity, epoch) {
		// A successful predecessor read must not publish into a retired or
		// replaced scope.
		return serverStatsRefreshOutcome{err: errServerStatsInvalidated}
	}
	scope := c.scopes[serverID]
	scope.generation = c.nextGenerationLocked()
	scope.lastUsed = capturedAt
	entry := c.entries[serverID]
	if entry == nil {
		entry = &serverStatsEntry{}
		c.entries[serverID] = entry
	}
	entry.snapshot = snapshot
	entry.lastUsed = capturedAt
	c.evictLocked()
	return serverStatsRefreshOutcome{read: c.readFromSnapshot(snapshot, false, capturedAt, scope.retirement)}
}

// recordFailure ends one shared worker run that could not produce a sample.
// generation is the content generation the worker started from: a hard refusal
// retires the retained sample only while that generation is still current, so
// a successor sample published in between is never cleared. The shared worker
// owns this retirement, so it happens whether or not an HTTP waiter survives to
// consume the refusal; the refusal keeps its own classification for waiters.
func (c *serverStatsCache) recordFailure(serverID int64, identity serverStatsHostIdentity, epoch, generation uint64, fetchErr *serverStatsFetchError) serverStatsRefreshOutcome {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.scopeMatchesLocked(serverID, identity, epoch) {
		return serverStatsRefreshOutcome{err: errServerStatsInvalidated}
	}
	now := c.now()
	scope := c.scopes[serverID]
	if fetchErr.clearsRetained() {
		if scope.generation == generation {
			c.retireSampleLocked(serverID, now)
		}
		return serverStatsRefreshOutcome{err: fetchErr}
	}
	var snap *serverStatsSnapshot
	if entry := c.entries[serverID]; entry != nil && entry.snapshot != nil {
		snap = entry.snapshot
	}
	scope.lastUsed = now
	if snap != nil {
		return serverStatsRefreshOutcome{read: c.readFromSnapshot(snap, true, now, scope.retirement)}
	}
	return serverStatsRefreshOutcome{err: fetchErr}
}

// authorityRetirement reports the scope's retirement token and content
// generation while the scope still belongs to this worker's identity and
// ownership epoch. A live measurement carries the retirement token so final
// response selection refuses the response if a retirement happened while the
// measurement was in flight; the content generation lets a hard refusal retire
// only the sample that was already retained when the measurement started.
func (c *serverStatsCache) authorityRetirement(serverID int64, identity serverStatsHostIdentity, epoch uint64) (uint64, uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.scopeMatchesLocked(serverID, identity, epoch) {
		return 0, 0, false
	}
	scope := c.scopes[serverID]
	return scope.retirement, scope.generation, true
}

// retireLiveRefusal retires the retained sample after an explicit measurement
// failed with a refusal that clears the host identity (provider absent or
// host-key mismatch), but only while the scope still matches that measurement
// and its content generation is the one captured when the measurement started.
// A sample published after the explicit measurement began has a newer
// generation and is preserved.
func (c *serverStatsCache) retireLiveRefusal(serverID int64, identity serverStatsHostIdentity, epoch, generation uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.scopeMatchesLocked(serverID, identity, epoch) || c.scopes[serverID].generation != generation {
		return
	}
	c.retireSampleLocked(serverID, c.now())
}

// authorityGeneration reports the scope's current content generation while the
// scope still belongs to this worker's identity and ownership epoch.
func (c *serverStatsCache) authorityGeneration(serverID int64, identity serverStatsHostIdentity, epoch uint64) (uint64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.scopeMatchesLocked(serverID, identity, epoch) {
		return 0, false
	}
	return c.scopes[serverID].generation, true
}

func (c *serverStatsCache) scopeMatchesLocked(serverID int64, identity serverStatsHostIdentity, epoch uint64) bool {
	scope := c.scopes[serverID]
	return scope != nil && scope.pending == 0 && scope.bound &&
		scope.identity == identity && scope.epoch == epoch
}

func (c *serverStatsCache) freshSnapshotLocked(serverID int64, now time.Time) *serverStatsSnapshot {
	entry := c.entries[serverID]
	if entry == nil || entry.snapshot == nil {
		return nil
	}
	if now.Sub(entry.snapshot.capturedAt) >= c.ttl {
		return nil
	}
	return entry.snapshot
}

func asServerStatsFetchError(err error) *serverStatsFetchError {
	var converted *serverStatsFetchError
	if errors.As(err, &converted) {
		return converted
	}
	return &serverStatsFetchError{kind: serverStatsFailureCollect, err: err}
}

// live performs one explicit refresh without reading or updating the passive
// sample cache. The only cache mutation is retiring a sample that predates the
// measurement when the fetch refuses the host identity (provider absent or
// host-key mismatch). It still shares the bounded remote-concurrency gate so
// explicit refreshes cannot exceed the same fleet-wide bound.
func (c *serverStatsCache) live(ctx context.Context, serverID int64, identity serverStatsHostIdentity, epoch uint64, fetch serverStatsFetcher) (serverStatsLive, error) {
	if err := ctx.Err(); err != nil {
		return serverStatsLive{}, err
	}
	timeout := c.timeout
	if deadline, ok := ctx.Deadline(); ok {
		if remaining := time.Until(deadline); remaining < timeout {
			timeout = remaining
		}
	}
	fetchCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := c.acquire(fetchCtx); err != nil {
		return serverStatsLive{}, &serverStatsFetchError{kind: serverStatsFailureCollect, err: err}
	}
	defer c.release()
	retirement, generation, ok := c.authorityRetirement(serverID, identity, epoch)
	if !ok {
		return serverStatsLive{}, errServerStatsInvalidated
	}
	sample, err := fetch(fetchCtx)
	if err != nil {
		fetchErr := asServerStatsFetchError(err)
		if fetchErr.clearsRetained() {
			c.retireLiveRefusal(serverID, identity, epoch, generation)
		}
		return serverStatsLive{}, fetchErr
	}
	return serverStatsLive{sample: sample, capturedAt: c.now(), retirement: retirement}, nil
}

func (c *serverStatsCache) acquire(ctx context.Context) error {
	select {
	case c.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (c *serverStatsCache) release() { <-c.sem }

func (c *serverStatsCache) readFromSnapshot(snapshot *serverStatsSnapshot, stale bool, now time.Time, retirement uint64) serverStatsRead {
	age := now.Sub(snapshot.capturedAt)
	if age < 0 {
		age = 0
	}
	return serverStatsRead{
		sample:     snapshot.sample,
		capturedAt: snapshot.capturedAt,
		stale:      stale,
		age:        age,
		ttl:        c.ttl,
		retirement: retirement,
	}
}

func (c *serverStatsCache) evictLocked() {
	for len(c.entries) > c.maxEntries {
		var oldestID int64
		var oldest time.Time
		first := true
		for id, entry := range c.entries {
			if first || entry.lastUsed.Before(oldest) {
				oldestID, oldest, first = id, entry.lastUsed, false
			}
		}
		delete(c.entries, oldestID)
	}
}
