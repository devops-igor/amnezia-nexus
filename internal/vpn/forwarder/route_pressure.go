package forwarder

import (
	"sync"
	"time"
)

// routePressureSampleInterval is the minimum spacing between two accepted
// samples of one route's lifetime counters (issue #424 round 6, finding 3).
//
// It matches the 200ms floor the diagnostics layer already uses for its
// windowed counters (diagDeltaTracker), and it exists for a concrete reason
// rather than as smoothing: a single diagnostics collection reads each route's
// stats MORE THAN ONCE (the routing-invariant pass and the problem-routes pass
// each take a snapshot), so without a floor the first read would consume the
// delta and the second, a few microseconds later, would report zero and hide
// the very incident the collection exists to surface. Inside the floor the
// previous delta is returned unchanged, so both reads of one collection agree.
const routePressureSampleInterval = 200 * time.Millisecond

// routePressureReplayHorizon bounds how long an accepted window stays visible
// to the protected admin status observation (build + poll + cache + retry budget).
const routePressureReplayHorizon = 25 * time.Second

// routePressureReplaySlots bounds retained windows per route: ceil(25s/200ms)+1.
const routePressureReplaySlots = int(routePressureReplayHorizon/routePressureSampleInterval) + 1

// SetClockForTest installs a logical clock shared with viewer freshness (test-only; nil is time.Now).
func (f *Forwarder) SetClockForTest(now func() time.Time) {
	if f == nil {
		return
	}
	f.clockFn = now
}

// SetRouteObservationHookForTest installs a test-only callback invoked at the
// route observation handoff: after the guarded raw row has been copied and its
// guards released, before that row is applied to its route's pressure ledger.
// It runs with no forwarder lock held and once per entry-point observation (not
// for the bounded same-route recapture, which runs under the route's pressure
// mutex). nil removes the hook.
func (f *Forwarder) SetRouteObservationHookForTest(hook func(peerKey string, captureSeq uint64)) {
	if f == nil {
		return
	}
	if hook == nil {
		f.observeHook.Store(nil)
		return
	}
	f.observeHook.Store(&hook)
}

func (f *Forwarder) callRouteObservationHook(raw rawRouteObservation) {
	if hook := f.observeHook.Load(); hook != nil {
		(*hook)(raw.peerKey, raw.captureSeq)
	}
}

func (f *Forwarder) nowTime() time.Time {
	if f.clockFn != nil {
		return f.clockFn()
	}
	return time.Now()
}

// rawRouteObservation is ONE guarded raw row copy: the single input from which
// a route's pressure sample and its rendered stats are derived. It is taken
// while the raw capture guards are held (membership under f.mu.RLock, queue
// fields under aggregateQueueMu, writes under writeMetricsMu) and is never
// updated afterwards.
type rawRouteObservation struct {
	route      *sessionRoute // immutable registration generation
	epoch      Generation    // forwarder generation at capture
	captureSeq uint64        // guarded capture token (see Forwarder.routeCaptureSeq)
	// capturedAt is read inside the capture acquisition, adjacent to the one
	// atomic per-route drop load, and never moves backwards.
	capturedAt       time.Time
	peerKey          string
	assignedIP       string
	sessionID        string
	connectionID     string
	backendTunnelID  int64
	writes           DeviceWriteTelemetry // completed telemetry; no provisional stall
	inFlight         bool
	oldestInFlight   time.Duration
	latencies        routeLatencyReservoir
	occupancy        int
	capacity         int
	highWater        int
	queueFullDrops   uint64
	hasReturnPath    bool
	returnPathClosed bool
	createdAt        time.Time
}

// baseline returns the three COMPLETED cumulative counters the pressure ledger
// samples. The provisional in-flight stall is display-only and never enters
// the baseline, so a write flags live immediately and contributes exactly once
// when its completion is accounted.
func (raw rawRouteObservation) baseline() (drops, writeErrors, writeStalls uint64) {
	return raw.queueFullDrops, raw.writes.Errors, raw.writes.Stalls
}

// windowLocked is the current accepted single-window view. Caller holds w.mu.
func (w *routePressureWindow) windowLocked() pressureSnapshot {
	return pressureSnapshot{
		QueueFullDropsRecent: w.dropsDelta,
		WriteErrorsRecent:    w.errorsDelta,
		WriteStallsRecent:    w.stallsDelta,
		DropRatePPS:          w.dropRatePPS,
		ElapsedSec:           w.elapsedSec,
	}
}

// queueStats renders caller-visible stats from ONE resolved observation. The
// displayed lifetime telemetry keeps the instantaneous provisional in-flight
// stall (WritesInFlight/OldestWriteMS and the adjusted display count); the
// pressure baseline sampled from the same row never includes it.
func (raw rawRouteObservation) queueStats(projected pressureSnapshot, p95 time.Duration) RouteQueueStats {
	writes := raw.writes
	if raw.inFlight {
		writes.InFlight = 1
		writes.OldestInFlight = raw.oldestInFlight
		if writes.OldestInFlight >= DeviceWriteStallThreshold {
			writes.Stalls++
		}
	}
	return RouteQueueStats{
		Occupancy:            raw.occupancy,
		Capacity:             raw.capacity,
		HighWater:            raw.highWater,
		QueueFullDrops:       raw.queueFullDrops,
		WriteCount:           writes.Count,
		WriteErrors:          writes.Errors,
		WriteStalls:          writes.Stalls,
		WritesInFlight:       writes.InFlight,
		OldestWriteMS:        writes.OldestInFlight.Milliseconds(),
		MaxWriteDurationMS:   writes.MaxDuration.Milliseconds(),
		P95WriteMS:           p95.Milliseconds(),
		P95WriteSamples:      raw.latencies.count,
		QueueFullDropsRecent: projected.QueueFullDropsRecent,
		WriteErrorsRecent:    projected.WriteErrorsRecent,
		WriteStallsRecent:    projected.WriteStallsRecent,
	}
}

// routePressureWindow tracks RECENT change in one route's lifetime failure
// counters, so current pressure can be distinguished from history.
//
// The counters themselves (queueFullDrops, writeMetrics.Errors, writeMetrics
// .Stalls) are monotonic for the lifetime of a route and production NEVER
// resets them, so "> 0" on any of them means "this route has ever had a
// problem", not "this route has a problem now". Gating HasPressure on them
// pinned every route that ever dropped a packet into the CURRENT problem-routes
// list until its sessionRoute was destroyed.
//
// The lifetime values stay on the payload, untouched, because an admin still
// needs "this route dropped 4 packets since it was created". Only the
// decision to call a route a problem moved onto these deltas.
//
// Ordering contract (guarded by mu): every applied row carries the capture
// token and clock read of ONE guarded raw observation. A capture token at or
// below lastAppliedCapture is stale and changes nothing; lastAppliedCapture
// advances for every coherent processed capture, while the accepted baseline,
// anchor and seq advance only at priming or when the floor allows a new
// sample. A legitimate reset is identified by owner/generation (epoch), never
// inferred from a smaller counter.
type routePressureWindow struct {
	mu                 sync.Mutex
	primed             bool
	epoch              Generation
	lastAppliedCapture uint64
	lastDrops          uint64
	lastErrors         uint64
	lastStalls         uint64
	lastSampleAt       time.Time
	dropsDelta         uint64
	errorsDelta        uint64
	stallsDelta        uint64
	dropRatePPS        float64
	elapsedSec         float64
	// seq advances per accepted sample; floor repeats keep it and never insert.
	seq uint64
	// recent retains accepted nonzero windows for status replay (lazy, mu-guarded).
	recent []recentPressureWindow
}

// recentPressureWindow is one accepted nonzero window retained until its horizon.
// intervalStart is the previous accepted sample time (the interval the delta
// was measured over); acceptedAt is the capture time that accepted it.
type recentPressureWindow struct {
	sampleSeq     uint64
	acceptedAt    time.Time
	intervalStart time.Time
	drops         uint64
	errors        uint64
	stalls        uint64
}

// pressureSnapshot is one route's recent-change view of its lifetime counters.
type pressureSnapshot struct {
	QueueFullDropsRecent uint64
	WriteErrorsRecent    uint64
	WriteStallsRecent    uint64
	DropRatePPS          float64
	ElapsedSec           float64
}

// observedRoute is the immutable result of one ordered route observation: the
// raw row that was applied (the original, or the single recapture that
// replaced it) and the pressure projected from it. No replay slice escapes.
type observedRoute struct {
	raw      rawRouteObservation
	pressure pressureSnapshot
	seq      uint64
}

// observeRoute applies one raw observation to its own route's pressure ledger.
//
// The raw capture guards are already released. This takes only that route's
// pressure mutex; a stale capture token (a newer observation has already been
// applied) triggers exactly one full recapture of the same route while the
// mutex is still held, so no older row renders against newer history and no
// newer capture can overtake the recapture. It reports false when the route
// retired or the epoch moved and the row must be discarded.
func (f *Forwarder) observeRoute(raw rawRouteObservation, replay bool) (observedRoute, bool) {
	if raw.route == nil {
		return observedRoute{}, false
	}
	f.callRouteObservationHook(raw)
	w := &raw.route.pressure
	w.mu.Lock()
	defer w.mu.Unlock()
	snap, seq, stale, ok := w.applyLocked(raw, replay)
	if !ok {
		return observedRoute{}, false
	}
	if stale {
		resolved, ok := f.recaptureSameRouteLocked(raw)
		if !ok {
			return observedRoute{}, false
		}
		raw = resolved
		snap, seq, stale, ok = w.applyLocked(raw, replay)
		if !ok || stale {
			return observedRoute{}, false
		}
	}
	return observedRoute{raw: raw, pressure: snap, seq: seq}, true
}

// recaptureSameRouteLocked re-copies the full raw row of the same route
// instance while the caller owns that route's pressure mutex. It takes the raw
// guards in their documented order for a short window, verifies the map still
// holds the same pointer/registration and that the forwarder epoch has not
// moved, and mints a fresh capture token and clock read. One recapture only:
// the new token is above every previously applied token, so the caller's
// re-apply cannot be stale.
func (f *Forwarder) recaptureSameRouteLocked(prev rawRouteObservation) (rawRouteObservation, bool) {
	if prev.route == nil {
		return rawRouteObservation{}, false
	}
	f.mu.RLock()
	f.aggregateQueueMu.Lock()
	f.writeMetricsMu.Lock()
	var obs rawRouteObservation
	ok := false
	if route, exists := f.routesByPeer[prev.peerKey]; exists && route == prev.route &&
		route.generation == prev.route.generation && !route.retired.Load() &&
		f.currentGeneration() == prev.epoch {
		f.routeCaptureSeq++
		obs = f.captureRouteLocked(prev.peerKey, route, prev.epoch, f.routeCaptureSeq)
		ok = true
	}
	f.writeMetricsMu.Unlock()
	f.aggregateQueueMu.Unlock()
	f.mu.RUnlock()
	if !ok {
		return rawRouteObservation{}, false
	}
	return obs, true
}

// applyLocked applies one raw route observation to this window. Caller holds w.mu.
//
//   - owner/generation first: a retired route, or an observation from an older
//     forwarder generation, is discarded (ok=false) and changes nothing;
//   - a newer generation primes the ledger fresh from this row (baseline,
//     anchor, deltas, retained history), without touching the route's lifetime
//     counters or the forwarder capture token;
//   - a capture token at or below lastAppliedCapture is stale (stale=true):
//     nothing changes and nothing is rendered against current history;
//   - lastAppliedCapture advances for every coherent processed capture,
//     including floor-only reads and lower-vector rejections;
//   - only a floor-eligible observation whose whole completed vector is
//     monotonic advances the accepted baseline, anchor and seq. A lower vector
//     within one epoch is rejected wholesale: no rebase, no per-field max and
//     no delta, so no old lifetime value is paired with a new delta.
func (w *routePressureWindow) applyLocked(raw rawRouteObservation, replay bool) (snap pressureSnapshot, seq uint64, stale, ok bool) {
	if !w.acceptsOwnerLocked(raw) {
		return pressureSnapshot{}, 0, false, false
	}
	if w.primeNewEpochLocked(raw) {
		return pressureSnapshot{}, w.seq, false, true
	}
	if raw.captureSeq <= w.lastAppliedCapture {
		return pressureSnapshot{}, w.seq, true, true
	}
	w.lastAppliedCapture = raw.captureSeq
	if !w.floorOrLowerLocked(raw) {
		w.acceptLocked(raw)
	}
	return w.projectLocked(raw.capturedAt, replay), w.seq, false, true
}

// acceptsOwnerLocked validates the observation's owner and generation: a
// retired route or an observation below the primed generation is discarded.
func (w *routePressureWindow) acceptsOwnerLocked(raw rawRouteObservation) bool {
	if raw.route == nil || raw.route.retired.Load() {
		return false
	}
	return !w.primed || raw.epoch >= w.epoch
}

// primeNewEpochLocked primes the ledger for the first observation or a newer
// forwarder generation, reporting whether it did. The route's lifetime
// counters and the forwarder capture token are untouched.
func (w *routePressureWindow) primeNewEpochLocked(raw rawRouteObservation) bool {
	if w.primed && raw.epoch <= w.epoch {
		return false
	}
	drops, writeErrors, writeStalls := raw.baseline()
	w.primed, w.epoch = true, raw.epoch
	w.lastDrops, w.lastErrors, w.lastStalls = drops, writeErrors, writeStalls
	w.lastSampleAt = raw.capturedAt
	w.dropsDelta, w.errorsDelta, w.stallsDelta = 0, 0, 0
	w.dropRatePPS, w.elapsedSec = 0, 0
	w.recent = nil
	w.seq++
	w.lastAppliedCapture = raw.captureSeq
	return true
}

// floorOrLowerLocked reports whether this observation must not open a new
// window: it arrived inside the sampling floor, or its whole completed vector
// is not monotonic against the accepted baseline within this epoch.
func (w *routePressureWindow) floorOrLowerLocked(raw rawRouteObservation) bool {
	if raw.capturedAt.Sub(w.lastSampleAt) < routePressureSampleInterval {
		return true
	}
	drops, writeErrors, writeStalls := raw.baseline()
	return drops < w.lastDrops || writeErrors < w.lastErrors || writeStalls < w.lastStalls
}

// acceptLocked opens one accepted window: it advances the baseline and anchor
// to the observation, records its deltas and retains a nonzero window.
func (w *routePressureWindow) acceptLocked(raw rawRouteObservation) {
	drops, writeErrors, writeStalls := raw.baseline()
	intervalStart := w.lastSampleAt
	elapsedSec := raw.capturedAt.Sub(intervalStart).Seconds()
	dropsDelta := drops - w.lastDrops
	errorsDelta := writeErrors - w.lastErrors
	stallsDelta := writeStalls - w.lastStalls
	var dropRate float64
	if dropsDelta > 0 && elapsedSec > 0 {
		dropRate = float64(dropsDelta) / elapsedSec
	}
	w.lastDrops, w.lastErrors, w.lastStalls = drops, writeErrors, writeStalls
	w.lastSampleAt = raw.capturedAt
	w.dropsDelta, w.errorsDelta, w.stallsDelta = dropsDelta, errorsDelta, stallsDelta
	w.dropRatePPS, w.elapsedSec = dropRate, elapsedSec
	w.seq++
	w.recordRecentLocked(raw.capturedAt, intervalStart, w.seq, dropsDelta, errorsDelta, stallsDelta)
}

// projectLocked returns the caller-facing projection at asOf: the replay sum
// for the protected admin paths, or the legacy single accepted window.
func (w *routePressureWindow) projectLocked(asOf time.Time, replay bool) pressureSnapshot {
	if replay {
		return w.replayLocked(asOf)
	}
	return w.windowLocked()
}

// recordRecentLocked retains one accepted nonzero window; priming, quiet
// accepted samples and floor repeats never call it. Caller holds w.mu.
func (w *routePressureWindow) recordRecentLocked(acceptedAt, intervalStart time.Time, seq, drops, errors, stalls uint64) {
	if drops == 0 && errors == 0 && stalls == 0 {
		return
	}
	w.pruneRecentLocked(acceptedAt)
	if len(w.recent) >= routePressureReplaySlots {
		copy(w.recent, w.recent[1:])
		w.recent = w.recent[:len(w.recent)-1]
	}
	w.recent = append(w.recent, recentPressureWindow{seq, acceptedAt, intervalStart, drops, errors, stalls})
}

// pruneRecentLocked drops windows with acceptedAt <= asOf - horizon. Caller holds w.mu.
func (w *routePressureWindow) pruneRecentLocked(asOf time.Time) {
	cutoff := asOf.Add(-routePressureReplayHorizon)
	kept := w.recent[:0]
	for _, rec := range w.recent {
		if rec.acceptedAt.After(cutoff) {
			kept = append(kept, rec)
		}
	}
	w.recent = kept
}

// replayLocked sums visible retained windows (cutoff < acceptedAt <= asOf) once.
// The drop-rate denominator is the latest accepted sample at or before asOf —
// a quiet accepted sample moves it — minus the oldest retained contributing
// interval's start. Floor repeats move neither; their projection may still
// expire a record. Caller holds w.mu.
func (w *routePressureWindow) replayLocked(asOf time.Time) pressureSnapshot {
	cutoff := asOf.Add(-routePressureReplayHorizon)
	w.pruneRecentLocked(asOf)
	var out pressureSnapshot
	var start time.Time
	for _, rec := range w.recent {
		if !rec.acceptedAt.After(cutoff) || rec.acceptedAt.After(asOf) {
			continue
		}
		out.QueueFullDropsRecent += rec.drops
		out.WriteErrorsRecent += rec.errors
		out.WriteStallsRecent += rec.stalls
		if start.IsZero() || rec.intervalStart.Before(start) {
			start = rec.intervalStart
		}
	}
	if start.IsZero() {
		return out
	}
	if elapsed := w.lastSampleAt.Sub(start).Seconds(); elapsed > 0 {
		out.ElapsedSec = elapsed
		if out.QueueFullDropsRecent > 0 {
			out.DropRatePPS = float64(out.QueueFullDropsRecent) / elapsed
		}
	}
	return out
}
