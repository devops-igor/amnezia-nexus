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
// reports unavailable rather than a fabricated sample. An explicit live refresh
// bypasses this cache in both directions: it neither reads a retained answer
// nor overwrites one.
//
// IDENTITY AND INVALIDATION: the cache is keyed by server row, and its scope
// records the host/port/user identity that produced the answer plus two
// generations allocated from one global monotonic counter:
//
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
	identity   serverStatsHostIdentity
	epoch      uint64
	generation uint64
	lastUsed   time.Time
}

// serverStatsObservation is the scope state a request saw before it read the
// server row. A zero value means no scope existed. Mutations based on that row
// are refused once the scope has moved to another state.
type serverStatsObservation struct {
	epoch      uint64
	generation uint64
}

// serverStatsRead is the handler-facing answer: the sample, whether it is being
// served stale, and the freshness window it was measured against.
type serverStatsRead struct {
	sample     models.ServerStatsResponse
	capturedAt time.Time
	stale      bool
	age        time.Duration
	ttl        time.Duration
}

// serverStatsLive is an explicit live refresh result, which is never retained or
// read from the passive cache.
type serverStatsLive struct {
	sample     models.ServerStatsResponse
	capturedAt time.Time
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
	now            func() time.Time
}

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
	if scope == nil || observed.epoch == 0 {
		return
	}
	if scope.epoch != observed.epoch || scope.generation != observed.generation {
		return
	}
	c.retireLocked(serverID, c.now())
}

// observe records the scope state a request sees before it reads the server
// row. A zero observation means no scope exists yet.
func (c *serverStatsCache) observe(serverID int64) serverStatsObservation {
	c.mu.Lock()
	defer c.mu.Unlock()
	scope := c.scopes[serverID]
	if scope == nil {
		return serverStatsObservation{}
	}
	return serverStatsObservation{epoch: scope.epoch, generation: scope.generation}
}

// nextGenerationLocked allocates the next globally unique generation. The
// caller holds c.mu.
func (c *serverStatsCache) nextGenerationLocked() uint64 {
	c.nextGeneration++
	return c.nextGeneration
}

// advanceLocked starts a new ownership epoch and content generation for scope.
// The caller holds c.mu.
func (c *serverStatsCache) advanceLocked(scope *serverStatsScope) {
	next := c.nextGenerationLocked()
	scope.epoch = next
	scope.generation = next
}

// retireLocked advances the scope generations and removes the retained entry.
// The caller holds c.mu.
func (c *serverStatsCache) retireLocked(serverID int64, now time.Time) {
	scope := c.scopes[serverID]
	if scope == nil {
		scope = &serverStatsScope{}
		c.scopes[serverID] = scope
	}
	c.advanceLocked(scope)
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
			if id == keepID {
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

// lookup records the current host identity and returns a fresh retained sample
// when one exists. Every retained read is preceded by the identity check in the
// same critical section that reads the entry. An observation from before the
// scope moved may still serve a fresh retained sample, but it cannot adopt a
// changed identity or reset the scope to a predecessor identity.
func (c *serverStatsCache) lookup(serverID int64, identity serverStatsHostIdentity, observed serverStatsObservation, now time.Time) (serverStatsRead, bool, uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	scope := c.scopes[serverID]
	if scope == nil {
		if observed.epoch != 0 {
			// The scope this request observed was reclaimed; do not let the
			// outdated request recreate it from a stale server row.
			return serverStatsRead{}, false, 0, errServerStatsInvalidated
		}
		scope = &serverStatsScope{identity: identity}
		c.advanceLocked(scope)
		c.scopes[serverID] = scope
		c.evictScopesLocked(serverID)
	} else if scope.identity != identity {
		if observed.epoch != scope.epoch || observed.generation != scope.generation {
			// This request read a server row older than the current scope: it
			// must not reset the scope to a predecessor identity or replace a
			// newer host measurement.
			return serverStatsRead{}, false, 0, errServerStatsInvalidated
		}
		scope.identity = identity
		c.advanceLocked(scope)
		delete(c.entries, serverID)
	}
	scope.lastUsed = now
	entry := c.entries[serverID]
	if entry != nil {
		entry.lastUsed = now
	}
	if snapshot := c.freshSnapshotLocked(serverID, now); snapshot != nil {
		return c.readFromSnapshot(snapshot, false, now), true, scope.epoch, nil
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
		return c.recordFailure(serverID, identity, epoch, &serverStatsFetchError{
			kind: serverStatsFailureCollect,
			err:  err,
		})
	}
	defer c.release()

	sample, err := fetch(fetchCtx)
	if err != nil {
		return c.recordFailure(serverID, identity, epoch, asServerStatsFetchError(err))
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
		return serverStatsRefreshOutcome{read: c.readFromSnapshot(snapshot, false, now)}, true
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
	return serverStatsRefreshOutcome{read: c.readFromSnapshot(snapshot, false, capturedAt)}
}

func (c *serverStatsCache) recordFailure(serverID int64, identity serverStatsHostIdentity, epoch uint64, fetchErr *serverStatsFetchError) serverStatsRefreshOutcome {
	c.mu.Lock()
	if !c.scopeMatchesLocked(serverID, identity, epoch) {
		c.mu.Unlock()
		return serverStatsRefreshOutcome{err: errServerStatsInvalidated}
	}
	if fetchErr.clearsRetained() {
		c.retireLocked(serverID, c.now())
		c.mu.Unlock()
		return serverStatsRefreshOutcome{err: fetchErr}
	}
	var snap *serverStatsSnapshot
	if entry := c.entries[serverID]; entry != nil && entry.snapshot != nil {
		snap = entry.snapshot
	}
	now := c.now()
	c.scopes[serverID].lastUsed = now
	c.mu.Unlock()
	if snap != nil {
		return serverStatsRefreshOutcome{read: c.readFromSnapshot(snap, true, now)}
	}
	return serverStatsRefreshOutcome{err: fetchErr}
}

func (c *serverStatsCache) scopeMatchesLocked(serverID int64, identity serverStatsHostIdentity, epoch uint64) bool {
	scope := c.scopes[serverID]
	return scope != nil && scope.identity == identity && scope.epoch == epoch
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

// live performs one explicit refresh without reading or writing the passive
// cache. It still shares the bounded remote-concurrency gate so explicit
// refreshes cannot exceed the same fleet-wide bound.
func (c *serverStatsCache) live(ctx context.Context, fetch serverStatsFetcher) (serverStatsLive, error) {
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
	sample, err := fetch(fetchCtx)
	if err != nil {
		return serverStatsLive{}, asServerStatsFetchError(err)
	}
	return serverStatsLive{sample: sample, capturedAt: c.now()}, nil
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

func (c *serverStatsCache) readFromSnapshot(snapshot *serverStatsSnapshot, stale bool, now time.Time) serverStatsRead {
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
