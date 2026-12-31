package forwarder

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Route pressure observation ordering (#1056): one guarded raw row is captured
// under the raw guards with a capture token and capturedAt, then applied to
// that route's pressure ledger through the common handoff. A stale token is
// recaptured once; a newer floor read cannot erase history an older capture
// still projects. Interleavings are forced by a channel barrier at the
// handoff — never inside a lock, never by sleeping.

const (
	orderPeer = "order-peer"
	orderIP   = "198.51.100.44"
	orderStep = routePressureSampleInterval + 50*time.Millisecond
)

type orderClock struct {
	mu sync.Mutex
	at time.Time
}

func (c *orderClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *orderClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.at = c.at.Add(d)
	c.mu.Unlock()
}

type orderFixture struct {
	t     *testing.T
	f     *Forwarder
	clock *orderClock
}

func newOrderFixture(t *testing.T) *orderFixture {
	t.Helper()
	f, err := NewForwarderWithLimits(nil, "192.0.2.0/24", 2, 10)
	if err != nil {
		t.Fatalf("NewForwarderWithLimits: %v", err)
	}
	clock := &orderClock{at: time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)}
	f.SetClockForTest(clock.Now)
	f.RegisterSession("order-session", "order-connection", orderPeer, orderIP, 1)
	if prime := f.InspectRoutes(); len(prime) != 1 || prime[0].HasPressure {
		t.Fatalf("route pressure baseline = %+v, want one quiet route", prime)
	}
	return &orderFixture{t: t, f: f, clock: clock}
}

// drop records exactly one real queue-full drop through the production enqueue
// path and drains the queue. It never touches the pressure ledger.
func (o *orderFixture) drop() {
	o.t.Helper()
	q, ok := o.f.GetClientPacketChannel(orderPeer)
	if !ok {
		o.t.Fatal("order fixture has no client queue")
	}
	pkt := returnPacketFor(orderIP)
	for i := 0; i < cap(q); i++ {
		if err := o.f.RouteBackendToClient(1, pkt, orderIP); err != nil {
			o.t.Fatalf("fill queue %d: %v", i, err)
		}
	}
	if err := o.f.RouteBackendToClient(1, pkt, orderIP); !errors.Is(err, ErrQueueFull) {
		o.t.Fatalf("expected queue-full drop, got %v", err)
	}
	for len(q) > 0 {
		<-q
	}
}

func (o *orderFixture) setWriteMetric(apply func(route *sessionRoute)) {
	o.t.Helper()
	o.f.writeMetricsMu.Lock()
	apply(o.f.routesByPeer[orderPeer])
	o.f.writeMetricsMu.Unlock()
}

// pauseHandoff blocks the next observation at the common handoff: after the
// guarded raw row was copied and its guards released, before the row is
// applied to the route's pressure ledger.
func pauseHandoff(t *testing.T, f *Forwarder) (reached <-chan struct{}, release func()) {
	t.Helper()
	entered, opened := make(chan struct{}), make(chan struct{})
	var armed atomic.Bool
	var once sync.Once
	armed.Store(true)
	f.SetRouteObservationHookForTest(func(string, uint64) {
		if !armed.Swap(false) {
			return
		}
		close(entered)
		<-opened
	})
	release = func() { once.Do(func() { close(opened) }) }
	t.Cleanup(func() { release(); f.SetRouteObservationHookForTest(nil) })
	return entered, release
}

func waitReached(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func assertOrderCounts(t *testing.T, routes []RouteInfo, wantLifetime, wantRecent uint64) RouteInfo {
	t.Helper()
	if len(routes) != 1 {
		t.Fatalf("routes = %+v, want exactly one", routes)
	}
	got := routes[0]
	if got.PeerKey != orderPeer || got.Stats.QueueFullDrops != wantLifetime || got.Stats.QueueFullDropsRecent != wantRecent {
		t.Fatalf("route %s lifetime/recent = %d/%d, want %s %d/%d", got.PeerKey,
			got.Stats.QueueFullDrops, got.Stats.QueueFullDropsRecent, orderPeer, wantLifetime, wantRecent)
	}
	return got
}

// TestRouteObservationOrderedControl pins the ordered baseline: one real drop
// is reported once by every entry point, a quiet observation neither loses nor
// duplicates it, and a second real drop advances the replay to 2/2.
func TestRouteObservationOrderedControl(t *testing.T) {
	o := newOrderFixture(t)
	o.clock.Advance(orderStep)
	o.drop()

	if dropped := assertOrderCounts(t, o.f.InspectRoutes(), 1, 1); !dropped.HasPressure {
		t.Fatalf("a real drop window must report current pressure: %+v", dropped)
	}
	assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 1)
	stats, ok := o.f.RouteQueueStats(orderPeer)
	if !ok || stats.QueueFullDrops != 1 || stats.QueueFullDropsRecent != 1 {
		t.Fatalf("single-peer stats = %+v ok=%v, want 1/1", stats, ok)
	}
	if all := o.f.AllRouteQueueStats(); all[orderPeer].QueueFullDrops != 1 || all[orderPeer].QueueFullDropsRecent != 1 {
		t.Fatalf("bulk stats = %+v, want 1/1", all)
	}
	if problems := o.f.ProblemRoutes(10); len(problems) != 1 || problems[0].Stats.QueueFullDropsRecent != 1 {
		t.Fatalf("problem routes = %+v, want one route with recent 1", problems)
	}

	o.clock.Advance(orderStep)
	o.drop()
	assertOrderCounts(t, o.f.InspectRoutesForStatus(), 2, 2)
}

// TestRouteObservationStaleCaptureRecaptures forces an older observation to
// resume after a newer one has already been applied. The stale row must never
// rewrite the baseline or render against current history: it either resolves a
// fresh coherent row (one recapture) or keeps the still-valid previous window,
// never a mixed lifetime/recent pair or a doubled drop.
func TestRouteObservationStaleCaptureRecaptures(t *testing.T) {
	// paused captures raw lifetime 0; the winner (at the same instant) accepts
	// the +1 drop; the paused arm resumes after advance.
	arm := func(name string, pause func(o *orderFixture, done chan<- any), winner func(o *orderFixture),
		advance time.Duration, check func(t *testing.T, o *orderFixture, got any)) {
		t.Run(name, func(t *testing.T) {
			o := newOrderFixture(t)
			o.clock.Advance(orderStep)
			reached, release := pauseHandoff(t, o.f)
			done := make(chan any, 1)
			go func() { pause(o, done) }()
			waitReached(t, reached, name)
			o.drop()
			winner(o)
			o.clock.Advance(advance)
			release()
			got := <-done
			check(t, o, got)
		})
	}
	replayWinner := func(o *orderFixture) { assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 1) }
	legacyWinner := func(o *orderFixture) { assertOrderCounts(t, o.f.InspectRoutes(), 1, 1) }

	arm("paused_legacy_recaptures_within_floor", func(o *orderFixture, done chan<- any) { done <- o.f.InspectRoutes() },
		replayWinner, 0, func(t *testing.T, o *orderFixture, got any) {
			row := assertOrderCounts(t, got.([]RouteInfo), 1, 1)
			if row.PressureSampleSeq != 2 {
				t.Fatalf("sample seq = %d, want the winner's accepted window 2", row.PressureSampleSeq)
			}
			// The ledger is a replay one: the retained window is still there.
			assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 1)
		})

	arm("paused_legacy_past_floor_reports_fresh_row", func(o *orderFixture, done chan<- any) { done <- o.f.InspectRoutes() },
		replayWinner, orderStep, func(t *testing.T, o *orderFixture, got any) {
			row := assertOrderCounts(t, got.([]RouteInfo), 1, 0)
			if row.PressureSampleSeq != 3 {
				t.Fatalf("sample seq = %d, want the fresh quiet accepted sample 3", row.PressureSampleSeq)
			}
			// The rejected raw lifetime 0 did not rewrite the baseline: the next
			// admin observation still reports the drop exactly once.
			assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 1)
			// A later window still reports it once: a rebased baseline would
			// re-count the same drop as a second fresh window (2/2).
			o.clock.Advance(orderStep)
			assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 1)
		})

	arm("paused_replay_recaptures_within_floor", func(o *orderFixture, done chan<- any) { done <- o.f.InspectRoutesForStatus() },
		legacyWinner, time.Millisecond, func(t *testing.T, o *orderFixture, got any) {
			// Forced schedule recaptures: the within-floor read keeps the
			// accepted window (1/1), never the impossible 0/1.
			assertOrderCounts(t, got.([]RouteInfo), 1, 1)
			if problems := o.f.ProblemRoutes(10); len(problems) != 1 || problems[0].Stats.QueueFullDropsRecent != 1 {
				t.Fatalf("problem routes = %+v, want one recent-1 route", problems)
			}
			if all := o.f.AllRouteQueueStats(); all[orderPeer].QueueFullDropsRecent != 1 {
				t.Fatalf("bulk stats = %+v, want recent 1", all)
			}
		})
}

// TestRouteObservationFloorPruneKeepsResumeCoherent pins case C. A newer floor
// read may expire a retained record for its own projection; an older paused
// capture resuming afterwards must resolve a FRESH coherent row (post-cutoff
// 1/0 with the resolved sample token and time) or the still-valid pre-cutoff
// 1/1 — never 1/0 rendering expired history through an old row.
func TestRouteObservationFloorPruneKeepsResumeCoherent(t *testing.T) {
	t.Run("resume_after_prune_uses_resolved_row", func(t *testing.T) {
		o := newOrderFixture(t)
		o.clock.Advance(time.Second)
		o.drop()
		assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 1) // record accepted at 1s, interval start 0

		o.clock.Advance(24950 * time.Millisecond) // 25.95s: quiet accepted sample moves the anchor
		if got := assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 1); got.PressureSampleSeq != 3 {
			t.Fatalf("quiet accepted sample seq = %d, want 3", got.PressureSampleSeq)
		}

		o.clock.Advance(40 * time.Millisecond) // 25.99s
		reached, release := pauseHandoff(t, o.f)
		done := make(chan []RouteInfo, 1)
		go func() { done <- o.f.InspectRoutes() }()
		waitReached(t, reached, "paused observation at 25.99s")

		o.clock.Advance(10 * time.Millisecond) // 26.00s: newer floor read prunes the 1s record
		pruned := assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 0)
		if pruned.PressureSampleSeq != 3 {
			t.Fatalf("floor read advanced the accepted sample: seq=%d, want 3", pruned.PressureSampleSeq)
		}

		o.clock.Advance(time.Second) // 27.00s
		release()
		resumed := assertOrderCounts(t, <-done, 1, 0)
		if resumed.PressureSampleSeq != 4 {
			t.Fatalf("resumed observation seq = %d, want a fresh accepted sample 4", resumed.PressureSampleSeq)
		}
		if resumed.PressureElapsedSec < 1.049 || resumed.PressureElapsedSec > 1.051 {
			t.Fatalf("resumed elapsed = %f, want 1.05s measured at the resolved row time 27s", resumed.PressureElapsedSec)
		}
		assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 0)
	})

	t.Run("pre_cutoff_positive_control", func(t *testing.T) {
		o := newOrderFixture(t)
		o.clock.Advance(time.Second)
		o.drop()
		assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 1)

		o.clock.Advance(23900 * time.Millisecond) // 24.90s: still inside the 25s horizon
		assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 1)

		o.clock.Advance(1100 * time.Millisecond) // 26.00s: acceptedAt == asOf - horizon expires
		assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 0)
	})

	t.Run("exact_cutoff_expires", func(t *testing.T) {
		o := newOrderFixture(t)
		o.clock.Advance(time.Second)
		o.drop()
		assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 1)

		o.clock.Advance(25 * time.Second) // asOf == acceptedAt + horizon: equality expires
		assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 0)
	})

	t.Run("sustained_second_positive_survives_first_expiry", func(t *testing.T) {
		o := newOrderFixture(t)
		o.clock.Advance(time.Second)
		o.drop()
		assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 1)

		o.clock.Advance(time.Second)
		o.drop()
		assertOrderCounts(t, o.f.InspectRoutesForStatus(), 2, 2)

		o.clock.Advance(24 * time.Second) // 26s: the 1s record expires, the 2s record remains
		assertOrderCounts(t, o.f.InspectRoutesForStatus(), 2, 1)
	})
}

// TestRouteObservationOwnership pins owner/epoch identity: a retired route is
// discarded (never looked up again by peer), a replacement starts fresh with
// equal registration text, an idempotent rebind on the same object keeps its
// ledger, and a new forwarder generation primes fresh without resetting the
// route's lifetime counters or the capture token.
func TestRouteObservationOwnership(t *testing.T) {
	t.Run("retired_route_is_omitted", func(t *testing.T) {
		o := newOrderFixture(t)
		o.clock.Advance(orderStep)
		reached, release := pauseHandoff(t, o.f)
		done := make(chan []RouteInfo, 1)
		go func() { done <- o.f.InspectRoutes() }()
		waitReached(t, reached, "paused observation before removal")

		// Retirement must not wait for the route's pressure mutex held by the
		// paused observer's reservation; it only takes the raw guards.
		retired := make(chan struct{})
		go func() { o.f.UnregisterSession(orderPeer); close(retired) }()
		waitReached(t, retired, "route retirement while an observation is paused")

		o.clock.Advance(orderStep)
		release()
		if resumed := <-done; len(resumed) != 0 {
			t.Fatalf("retired route still rendered: %+v", resumed)
		}
		if _, ok := o.f.RouteQueueStats(orderPeer); ok {
			t.Fatal("single-peer view returned a retired route")
		}
	})

	t.Run("replacement_with_equal_tuple_starts_fresh", func(t *testing.T) {
		o := newOrderFixture(t)
		o.clock.Advance(orderStep)
		reached, release := pauseHandoff(t, o.f)
		done := make(chan []RouteInfo, 1)
		go func() { done <- o.f.InspectRoutes() }()
		waitReached(t, reached, "paused observation of the replaced route")

		o.drop()
		assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 1)
		o.f.RegisterSession("order-session-2", "order-connection-2", orderPeer, orderIP, 1)

		release()
		if resumed := <-done; len(resumed) != 0 {
			t.Fatalf("old capture leaked into the replacement's batch: %+v", resumed)
		}
		successor := assertOrderCounts(t, o.f.InspectRoutesForStatus(), 0, 0)
		if successor.SessionID != "order-session-2" || successor.PressureSampleSeq == 0 {
			t.Fatalf("successor = %+v, want fresh priming of the new registration", successor)
		}
	})

	t.Run("idempotent_rebind_keeps_ledger", func(t *testing.T) {
		o := newOrderFixture(t)
		o.clock.Advance(orderStep)
		o.drop()
		assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 1)
		before := o.f.routesByPeer[orderPeer]

		if _, err := o.f.BindSessionReturnPath("order-session", "order-connection", orderPeer, orderIP, 1, nil); err != nil {
			t.Fatalf("idempotent rebind: %v", err)
		}
		if after := o.f.routesByPeer[orderPeer]; after != before {
			t.Fatal("idempotent rebind replaced the route object")
		}
		o.clock.Advance(orderStep)
		assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 1)
	})

	t.Run("generation_change_primes_fresh", func(t *testing.T) {
		o := newOrderFixture(t)
		o.clock.Advance(orderStep)
		o.drop()
		assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 1)
		tokenBefore := o.f.routeCaptureSeq

		// An observation captured before the generation change is discarded once
		// the window has primed into the new generation.
		o.clock.Advance(orderStep)
		reached, release := pauseHandoff(t, o.f)
		stale := make(chan []RouteInfo, 1)
		go func() { stale <- o.f.InspectRoutesForStatus() }()
		waitReached(t, reached, "paused pre-transition observation")

		o.f.Start(context.Background())
		o.clock.Advance(orderStep)
		o.f.SetRouteObservationHookForTest(nil) // let the fresh observation through
		primed := assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 0)
		if primed.PressureSampleSeq != 3 {
			t.Fatalf("new-generation prime seq = %d, want 3 (priming after two samples)", primed.PressureSampleSeq)
		}
		if o.f.routeCaptureSeq <= tokenBefore {
			t.Fatalf("capture token reset across generation change: %d <= %d", o.f.routeCaptureSeq, tokenBefore)
		}

		release()
		if resumed := <-stale; len(resumed) != 0 {
			t.Fatalf("pre-transition capture mixed into the new generation: %+v", resumed)
		}
	})

	t.Run("equal_logical_timestamps", func(t *testing.T) {
		o := newOrderFixture(t)
		o.clock.Advance(orderStep)
		o.drop()
		first := assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 1)
		second := assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 1)
		if second.PressureSampleSeq != first.PressureSampleSeq {
			t.Fatalf("equal timestamp advanced the accepted sample: %d -> %d", first.PressureSampleSeq, second.PressureSampleSeq)
		}
		o.clock.Advance(orderStep)
		third := assertOrderCounts(t, o.f.InspectRoutesForStatus(), 1, 1)
		if third.PressureSampleSeq != first.PressureSampleSeq+1 {
			t.Fatalf("later quiet window seq = %d, want %d", third.PressureSampleSeq, first.PressureSampleSeq+1)
		}
	})
}

// TestRouteObservationWriteStallAndErrorBoundary pins the provisional/finalized
// stall boundary (the baseline samples completed telemetry only) and the
// write-error ordering: each real completion counts once, recent never exceeds
// lifetime, and a live threshold-crossing write still flags immediately.
func TestRouteObservationWriteStallAndErrorBoundary(t *testing.T) {
	t.Run("provisional_stall_is_display_only", func(t *testing.T) {
		o := newOrderFixture(t)
		o.clock.Advance(orderStep)
		// Models a live threshold-crossing write: the guarded fixture seeds the
		// real metrics phase (a completed write telemetry record plus one
		// in-flight start older than the stall threshold) rather than a device.
		o.setWriteMetric(func(route *sessionRoute) {
			o.f.writesInFlight[route] = time.Now().Add(-DeviceWriteStallThreshold - 50*time.Millisecond)
		})
		live := assertOrderCounts(t, o.f.InspectRoutes(), 0, 0)
		if live.Stats.WritesInFlight != 1 || live.Stats.OldestWriteMS < 100 || live.Stats.WriteStalls != 1 || !live.HasPressure {
			t.Fatalf("live display = %+v has_pressure=%v, want in-flight stall flagged immediately", live.Stats, live.HasPressure)
		}
		if live.Stats.WriteStallsRecent != 0 {
			t.Fatalf("provisional stall entered the recent baseline: %+v", live.Stats)
		}

		// The same write completes without qualifying: the display clears and no
		// recent event was ever inserted.
		o.setWriteMetric(func(route *sessionRoute) {
			delete(o.f.writesInFlight, route)
			route.writeMetrics.Count++
		})
		o.clock.Advance(orderStep)
		settled := assertOrderCounts(t, o.f.InspectRoutes(), 0, 0)
		if settled.Stats.WritesInFlight != 0 || settled.Stats.WriteStalls != 0 || settled.HasPressure {
			t.Fatalf("completed short write = %+v has_pressure=%v, want no stall and no pressure", settled.Stats, settled.HasPressure)
		}
	})

	t.Run("completed_stall_counts_once", func(t *testing.T) {
		o := newOrderFixture(t)
		o.clock.Advance(orderStep)
		o.setWriteMetric(func(route *sessionRoute) { route.writeMetrics.Stalls++ })
		first := assertOrderCounts(t, o.f.InspectRoutes(), 0, 0)
		if first.Stats.WriteStalls != 1 || first.Stats.WriteStallsRecent != 1 || !first.HasPressure {
			t.Fatalf("completed stall = %+v has_pressure=%v, want lifetime 1 recent 1", first.Stats, first.HasPressure)
		}
		same := assertOrderCounts(t, o.f.InspectRoutesForStatus(), 0, 0)
		if same.Stats.WriteStallsRecent != 1 || same.PressureSampleSeq != first.PressureSampleSeq {
			t.Fatalf("within-floor repeat = %+v, want the same window once", same.Stats)
		}
		o.clock.Advance(orderStep)
		quiet := assertOrderCounts(t, o.f.InspectRoutesForStatus(), 0, 0)
		if quiet.Stats.WriteStalls != 1 || quiet.Stats.WriteStallsRecent != 1 {
			t.Fatalf("in-horizon replay = %+v, want one retained stall", quiet.Stats)
		}
	})

	t.Run("write_error_ordered_and_out_of_order", func(t *testing.T) {
		o := newOrderFixture(t)
		o.clock.Advance(orderStep)
		reached, release := pauseHandoff(t, o.f)
		done := make(chan []RouteInfo, 1)
		go func() { done <- o.f.InspectRoutes() }()
		waitReached(t, reached, "paused observation before the write error")

		o.setWriteMetric(func(route *sessionRoute) { route.writeMetrics.Errors++ })
		winner := assertOrderCounts(t, o.f.InspectRoutesForStatus(), 0, 0)
		if winner.Stats.WriteErrors != 1 || winner.Stats.WriteErrorsRecent != 1 {
			t.Fatalf("winner write error = %+v, want 1/1", winner.Stats)
		}
		release()
		resumed := assertOrderCounts(t, <-done, 0, 0)
		if resumed.Stats.WriteErrors != 1 || resumed.Stats.WriteErrorsRecent != 1 {
			t.Fatalf("resumed write error = %+v, want one recent error, not doubled", resumed.Stats)
		}
		if resumed.Stats.WriteErrorsRecent > resumed.Stats.WriteErrors {
			t.Fatalf("recent %d exceeds lifetime %d", resumed.Stats.WriteErrorsRecent, resumed.Stats.WriteErrors)
		}
	})
}
