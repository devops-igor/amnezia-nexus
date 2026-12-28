package vpn

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
)

// Route-pressure ownership regressions for shared viewer samples (#1056).
//
// InspectRoutes consumes a route's recent-drop delta: the forwarder records a
// new baseline timestamp and the delta windows from it. Only the status
// response renders that pressure (problem_routes, all_routes, legacy queue
// stats and actionable problems), so only the status builder may take that
// observation. A sessions-only sample must leave the baseline untouched for
// the next status consumer, even when it expires before status arrives.

const (
	viewerRoutePressurePeer = "route-pressure-owner-peer"
	viewerRoutePressureIP   = "192.0.2.44"
)

// newViewerRoutePressureFixture returns a real service with a real in-memory
// forwarder holding one primed route whose queue can be drained to produce a
// recent queue-full drop delta. The test clock drives the viewer sample window
// while the forwarder keeps its real 200ms sampling floor.
func newViewerRoutePressureFixture(t *testing.T) (*Service, *viewerTestClock, *forwarder.Forwarder) {
	t.Helper()
	svc, _, _, _, _ := setupTestVPNService(t, setupTestDB(t))
	clock := newViewerTestClock()
	svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         viewerSampleWindow,
		RequestTimeout: 2 * time.Second,
	})
	fwd, err := forwarder.NewForwarderWithLimits(nil, "192.0.2.0/24", 2, 10)
	if err != nil {
		t.Fatalf("NewForwarderWithLimits: %v", err)
	}
	svc.mu.Lock()
	svc.forwarder = fwd
	svc.mu.Unlock()
	fwd.RegisterSession("viewer-route-session", "viewer-route-connection", viewerRoutePressurePeer, viewerRoutePressureIP, 1)
	prime := fwd.InspectRoutes()
	if len(prime) != 1 || prime[0].HasPressure {
		t.Fatalf("route pressure fixture baseline = %+v, want one quiet route", prime)
	}
	return svc, clock, fwd
}

// triggerViewerRouteQueueDrop fills the route's client queue and records one
// real ErrQueueFull drop, then drains the queue so only the recent delta marks
// the incident. The sleep crosses the real forwarder 200ms sampling floor
// measured from the baseline read.
func triggerViewerRouteQueueDrop(t *testing.T, fwd *forwarder.Forwarder) {
	t.Helper()
	time.Sleep(250 * time.Millisecond)
	q, ok := fwd.GetClientPacketChannel(viewerRoutePressurePeer)
	if !ok {
		t.Fatal("route pressure fixture has no client queue")
	}
	packet := returnPacket(viewerRoutePressureIP)
	for i := 0; i < cap(q); i++ {
		if err := fwd.RouteBackendToClient(1, packet, viewerRoutePressureIP); err != nil {
			t.Fatalf("fill queue %d: %v", i, err)
		}
	}
	if err := fwd.RouteBackendToClient(1, packet, viewerRoutePressureIP); !errors.Is(err, forwarder.ErrQueueFull) {
		t.Fatalf("expected queue-full drop, got %v", err)
	}
	for len(q) > 0 {
		<-q
	}
}

// assertRoutePressureCounts checks lifetime/recent/problem counts (the
// 1/1/1 contract), the current-pressure reason, and the actionable DEGRADED
// route problem for the incident, or its absence once the window has moved on.
func assertRoutePressureCounts(t *testing.T, status *Status, wantLifetime, wantRecent uint64, wantProblems int) {
	t.Helper()
	if status == nil {
		t.Fatal("nil status")
	}
	var route routePressureCounts
	if len(status.AllRoutes) != 1 {
		t.Fatalf("all_routes = %+v, want one route", status.AllRoutes)
	}
	for _, item := range status.AllRoutes {
		if item.AssignedIP == viewerRoutePressureIP {
			route = routePressureCounts{
				Drops:       item.Drops,
				Recent:      item.QueueFullDropsRecent,
				HasPressure: item.HasPressure,
				Note:        item.PressureNote,
			}
			break
		}
	}
	if route.Drops != wantLifetime || route.Recent != wantRecent {
		t.Fatalf("route lifetime/recent drops = %d/%d, want %d/%d (all_routes=%+v)",
			route.Drops, route.Recent, wantLifetime, wantRecent, status.AllRoutes)
	}
	if len(status.ProblemRoutes) != wantProblems {
		t.Fatalf("problem_routes = %d, want %d (all_routes=%+v)",
			len(status.ProblemRoutes), wantProblems, status.AllRoutes)
	}
	if wantProblems > 0 {
		if route.Note != "Recent queue drops: 1" {
			t.Fatalf("problem route reason = %q, want recent queue-drop cause", status.ProblemRoutes[0].PressureNote)
		}
		if !route.HasPressure {
			t.Fatal("route must report current pressure")
		}
	} else if route.HasPressure {
		t.Fatalf("route fabricates current pressure after the incident window: %+v", status.AllRoutes)
	}

	var routeProblems int
	for _, p := range status.HealthAssessment.ActionableProblems {
		if p.MessageKey == "vpn_problem_route_queue_drops" && p.AssignedIP == viewerRoutePressureIP {
			routeProblems++
			if p.Severity != "DEGRADED" || p.Category != "dataplane" {
				t.Fatalf("route problem severity/category = %s/%s, want DEGRADED/dataplane", p.Severity, p.Category)
			}
		}
	}
	if routeProblems != wantProblems {
		t.Fatalf("actionable route-pressure problems = %d, want %d (problems=%+v)",
			routeProblems, wantProblems, status.HealthAssessment.ActionableProblems)
	}
}

// routePressureCounts is a small readable holder for assertion failures.
type routePressureCounts struct {
	Drops       uint64
	Recent      uint64
	HasPressure bool
	Note        string
}

func TestSharedViewerSessionsOnlyDoesNotConsumeRoutePressure(t *testing.T) {
	svc, clock, fwd := newViewerRoutePressureFixture(t)
	triggerViewerRouteQueueDrop(t, fwd)

	rows, sessionMeta, err := svc.SharedSessions(t.Context())
	if err != nil {
		t.Fatalf("SharedSessions: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("fixture unexpectedly has %d session rows", len(rows))
	}
	if statusBuilds, sessionBuilds := svc.ViewerSampleBuildCountsForTest(); statusBuilds != 0 || sessionBuilds != 1 {
		t.Fatalf("sessions-only sample builds = status %d sessions %d, want 0/1", statusBuilds, sessionBuilds)
	}

	// Status arrives after the shared sample's window and the forwarder floor.
	clock.Advance(viewerSampleWindow + time.Second)
	time.Sleep(250 * time.Millisecond)
	status, meta, delivery, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("SharedStatus after sessions-only window: %v", err)
	}
	delivery.Acknowledge()
	if meta.Version <= sessionMeta.Version {
		t.Fatalf("status sampled version %d, want new version after sessions version %d",
			meta.Version, sessionMeta.Version)
	}
	assertRoutePressureCounts(t, status, 1, 1, 1)
	if statusBuilds, sessionBuilds := svc.ViewerSampleBuildCountsForTest(); statusBuilds != 1 || sessionBuilds != 1 {
		t.Fatalf("post-expiry builds = status %d sessions %d, want 1/1", statusBuilds, sessionBuilds)
	}

	// A cached viewer inside the status sample window reuses the same pressure
	// observation rather than resampling it.
	time.Sleep(250 * time.Millisecond)
	cached, cachedMeta, cachedDelivery, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("cached SharedStatus: %v", err)
	}
	cachedDelivery.Acknowledge()
	if cachedMeta.Version != meta.Version {
		t.Fatalf("cached status version = %d, want %d", cachedMeta.Version, meta.Version)
	}
	assertRoutePressureCounts(t, cached, 1, 1, 1)
	if statusBuilds, _ := svc.ViewerSampleBuildCountsForTest(); statusBuilds != 1 {
		t.Fatalf("cached status rebuilt: status builds = %d, want 1", statusBuilds)
	}
}

func TestSharedViewerSameWindowSessionsAndStatusKeepPressure(t *testing.T) {
	for _, statusFirst := range []bool{false, true} {
		name := "sessions_then_status"
		if statusFirst {
			name = "status_then_sessions"
		}
		t.Run(name, func(t *testing.T) {
			svc, _, fwd := newViewerRoutePressureFixture(t)
			triggerViewerRouteQueueDrop(t, fwd)

			var statusMeta, sessionMeta ViewerSampleMeta
			var status *Status
			var statusDelivery ViewerStatusDelivery
			var err error
			if statusFirst {
				status, statusMeta, statusDelivery, err = svc.SharedStatus(t.Context())
				if err != nil {
					t.Fatalf("SharedStatus: %v", err)
				}
				if _, sessionMeta, err = svc.SharedSessions(t.Context()); err != nil {
					t.Fatalf("SharedSessions: %v", err)
				}
			} else {
				if _, sessionMeta, err = svc.SharedSessions(t.Context()); err != nil {
					t.Fatalf("SharedSessions: %v", err)
				}
				status, statusMeta, statusDelivery, err = svc.SharedStatus(t.Context())
				if err != nil {
					t.Fatalf("SharedStatus: %v", err)
				}
			}
			statusDelivery.Acknowledge()
			if statusMeta.Version == 0 || statusMeta.Version != sessionMeta.Version {
				t.Fatalf("same-window versions differ: status=%d sessions=%d", statusMeta.Version, sessionMeta.Version)
			}
			assertRoutePressureCounts(t, status, 1, 1, 1)
			if statusBuilds, sessionBuilds := svc.ViewerSampleBuildCountsForTest(); statusBuilds != 1 || sessionBuilds != 1 {
				t.Fatalf("same-window builds = status %d sessions %d, want 1/1", statusBuilds, sessionBuilds)
			}
		})
	}
}

func TestSharedViewerUnsharedSessionsControlsKeepPressure(t *testing.T) {
	t.Run("direct_sessions_live", func(t *testing.T) {
		svc, _, fwd := newViewerRoutePressureFixture(t)
		triggerViewerRouteQueueDrop(t, fwd)
		if _, err := svc.SessionsLive(t.Context()); err != nil {
			t.Fatalf("SessionsLive: %v", err)
		}
		time.Sleep(250 * time.Millisecond)
		status, _, delivery, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("SharedStatus: %v", err)
		}
		delivery.Acknowledge()
		assertRoutePressureCounts(t, status, 1, 1, 1)
	})

	t.Run("sharing_disabled_sessions_then_status", func(t *testing.T) {
		svc, _, fwd := newViewerRoutePressureFixture(t)
		svc.SetViewerSampleSharingEnabledForTest(false)
		triggerViewerRouteQueueDrop(t, fwd)
		if _, _, err := svc.SharedSessions(t.Context()); err != nil {
			t.Fatalf("SharedSessions with sharing disabled: %v", err)
		}
		time.Sleep(250 * time.Millisecond)
		status, _, delivery, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("SharedStatus with sharing disabled: %v", err)
		}
		delivery.Acknowledge()
		assertRoutePressureCounts(t, status, 1, 1, 1)
	})

	t.Run("direct_get_status", func(t *testing.T) {
		svc, _, fwd := newViewerRoutePressureFixture(t)
		triggerViewerRouteQueueDrop(t, fwd)
		status, err := svc.GetStatus(t.Context())
		if err != nil {
			t.Fatalf("GetStatus: %v", err)
		}
		assertRoutePressureCounts(t, status, 1, 1, 1)
	})
}

func TestSharedViewerStatusOnlyRepeatedWindowsDoNotDuplicateOrFabricate(t *testing.T) {
	svc, clock, fwd := newViewerRoutePressureFixture(t)
	triggerViewerRouteQueueDrop(t, fwd)

	first, firstMeta, firstDelivery, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("first SharedStatus: %v", err)
	}
	assertRoutePressureCounts(t, first, 1, 1, 1)

	// Same window: cached observation keeps 1/1/1 without a second build.
	same, sameMeta, sameDelivery, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("same-window SharedStatus: %v", err)
	}
	if sameMeta.Version != firstMeta.Version {
		t.Fatalf("same-window version = %d, want %d", sameMeta.Version, firstMeta.Version)
	}
	assertRoutePressureCounts(t, same, 1, 1, 1)
	if statusBuilds, _ := svc.ViewerSampleBuildCountsForTest(); statusBuilds != 1 {
		t.Fatalf("same-window status builds = %d, want 1", statusBuilds)
	}
	sameDelivery.Acknowledge()
	firstDelivery.Acknowledge()

	// Next window after the floor: lifetime stays, but the single recent-drop
	// observation is not duplicated into a fabricated stale incident.
	clock.Advance(viewerSampleWindow + time.Second)
	time.Sleep(250 * time.Millisecond)
	next, nextMeta, nextDelivery, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("next-window SharedStatus: %v", err)
	}
	if nextMeta.Version <= firstMeta.Version {
		t.Fatalf("next-window version = %d, want > %d", nextMeta.Version, firstMeta.Version)
	}
	assertRoutePressureCounts(t, next, 1, 0, 0)
	nextDelivery.Acknowledge()
	if statusBuilds, _ := svc.ViewerSampleBuildCountsForTest(); statusBuilds != 2 {
		t.Fatalf("next-window status builds = %d, want 2", statusBuilds)
	}

	// A later incident in a fresh window is reported again with the accumulated
	// lifetime count, not lost behind the previous observation.
	triggerViewerRouteQueueDrop(t, fwd)
	clock.Advance(viewerSampleWindow + time.Second)
	if err := func() error {
		status, _, delivery, err := svc.SharedStatus(t.Context())
		if err == nil {
			delivery.Acknowledge()
			assertRoutePressureCounts(t, status, 2, 1, 1)
		}
		return err
	}(); err != nil {
		t.Fatalf("second-incident SharedStatus: %v", err)
	}
}

// configureViewerRoutePressureHook reinstalls the route-pressure fixture's
// viewer sample controls with a status hook, keeping its fake clock and window.
func configureViewerRoutePressureHook(svc *Service, clock *viewerTestClock, hook func(context.Context) error) {
	svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         viewerSampleWindow,
		RequestTimeout: 2 * time.Second,
		StatusHook:     hook,
	})
}

// An expired status build has already consumed the route-pressure delta when
// its sample stops being deliverable. The next delivered status response must
// still report that incident instead of dropping it.
func TestSharedViewerExpiredStatusBuildKeepsRoutePressure(t *testing.T) {
	t.Run("rebuild_after_floor", func(t *testing.T) {
		svc, clock, fwd := newViewerRoutePressureFixture(t)
		var calls atomic.Int32
		configureViewerRoutePressureHook(svc, clock, func(context.Context) error {
			if calls.Add(1) == 1 {
				// The sample expires while its status build is in flight and the
				// forwarder sampling floor passes before the retry inspects.
				clock.Advance(viewerSampleWindow + time.Second)
				time.Sleep(250 * time.Millisecond)
			}
			return nil
		})
		triggerViewerRouteQueueDrop(t, fwd)

		status, meta, delivery, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("SharedStatus: %v", err)
		}
		delivery.Acknowledge()
		assertRoutePressureCounts(t, status, 1, 1, 1)
		if meta.Version < 2 {
			t.Fatalf("expired first build was delivered as version %d; want a fresh version", meta.Version)
		}
		if builds, _ := svc.ViewerSampleBuildCountsForTest(); builds != 2 {
			t.Fatalf("status builds = %d, want 2 (expired build + delivered rebuild)", builds)
		}
	})

	t.Run("rebuild_within_floor_no_double_count", func(t *testing.T) {
		svc, clock, fwd := newViewerRoutePressureFixture(t)
		var calls atomic.Int32
		configureViewerRoutePressureHook(svc, clock, func(context.Context) error {
			if calls.Add(1) == 1 {
				clock.Advance(viewerSampleWindow + time.Second)
			}
			return nil
		})
		triggerViewerRouteQueueDrop(t, fwd)

		status, _, delivery, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("SharedStatus: %v", err)
		}
		delivery.Acknowledge()
		// The retry inspects inside the forwarder sampling floor and re-reads the
		// same window; the carried observation is reported once, not doubled.
		assertRoutePressureCounts(t, status, 1, 1, 1)
	})
}

// A status build superseded before delivery (the sample is retired while the
// build is in flight) consumed the pressure delta too; the next delivered
// response must carry it.
func TestSharedViewerSupersededStatusBuildKeepsRoutePressure(t *testing.T) {
	svc, clock, fwd := newViewerRoutePressureFixture(t)
	var calls atomic.Int32
	configureViewerRoutePressureHook(svc, clock, func(context.Context) error {
		if calls.Add(1) == 1 {
			// A lifecycle/sample invalidation retires the sample mid-build; the
			// forwarder sampling floor passes before the retry inspects.
			svc.invalidateViewerSamples()
			time.Sleep(250 * time.Millisecond)
		}
		return nil
	})
	triggerViewerRouteQueueDrop(t, fwd)

	status, _, delivery, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("SharedStatus: %v", err)
	}
	delivery.Acknowledge()
	assertRoutePressureCounts(t, status, 1, 1, 1)
	if builds, _ := svc.ViewerSampleBuildCountsForTest(); builds != 2 {
		t.Fatalf("status builds = %d, want 2 (superseded build + delivered rebuild)", builds)
	}
}

// A failed status build consumed the pressure delta before returning its error.
// The recovered build after the failed sample expires must still report it.
func TestSharedViewerFailedStatusBuildKeepsRoutePressure(t *testing.T) {
	svc, clock, fwd := newViewerRoutePressureFixture(t)
	var calls atomic.Int32
	configureViewerRoutePressureHook(svc, clock, func(context.Context) error {
		if calls.Add(1) == 1 {
			return errors.New("simulated shared status build failure")
		}
		return nil
	})
	triggerViewerRouteQueueDrop(t, fwd)

	if _, _, _, err := svc.SharedStatus(t.Context()); err == nil {
		t.Fatal("first status build unexpectedly succeeded")
	}
	// Expire the failed sample and let the forwarder floor pass: the retry's
	// fresh inspection reports no new drops, so only the carried observation can
	// still report the incident the failed build consumed.
	clock.Advance(viewerSampleWindow + time.Second)
	time.Sleep(250 * time.Millisecond)
	status, _, delivery, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("recovered SharedStatus: %v", err)
	}
	delivery.Acknowledge()
	assertRoutePressureCounts(t, status, 1, 1, 1)
}

// startCancelledSharedStatusBuild runs one shared status build, cancels its
// request while the detached build is in flight, and returns once the detached
// build has published its status part. No delivery is acknowledged.
func startCancelledSharedStatusBuild(t *testing.T, svc *Service, clock *viewerTestClock) {
	t.Helper()
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	configureViewerRoutePressureHook(svc, clock, func(context.Context) error {
		first := false
		once.Do(func() { first = true })
		if first {
			close(entered)
			<-release
		}
		return nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, _, _, err := svc.SharedStatus(ctx)
		done <- err
	}()
	<-entered
	cancel()
	close(release)
	if err := <-done; err == nil {
		t.Fatal("cancelled shared status reader unexpectedly received a status")
	}
}

// A shared status response acknowledges the route-pressure observation it
// rendered only after the response reached a viable viewer. A cancelled
// request, an unacknowledged (failed-write) response and a reader that never
// receives the ready sample all retain the observation for the next viable
// status response.
func TestSharedViewerDeliveryBeforeAcknowledgment(t *testing.T) {
	t.Run("cancelled_ready_reader_keeps_pressure", func(t *testing.T) {
		svc, clock, fwd := newViewerRoutePressureFixture(t)
		triggerViewerRouteQueueDrop(t, fwd)
		startCancelledSharedStatusBuild(t, svc, clock)

		// The detached build published a ready sample carrying the drop. A
		// reader whose request is cancelled before the response boundary must
		// not acknowledge that observation.
		readyCtx, cancelReady := context.WithCancel(context.Background())
		status, _, delivery, err := svc.SharedStatus(readyCtx)
		if err != nil {
			t.Fatalf("ready SharedStatus: %v", err)
		}
		assertRoutePressureCounts(t, status, 1, 1, 1)
		cancelReady()
		if readyCtx.Err() == nil {
			t.Fatal("ready reader context was not cancelled before the response boundary")
		}
		_ = delivery // cancelled request: the handler boundary never acknowledges.

		clock.Advance(viewerSampleWindow + time.Second)
		time.Sleep(250 * time.Millisecond)
		next, _, nextDelivery, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("next-window SharedStatus: %v", err)
		}
		assertRoutePressureCounts(t, next, 1, 1, 1)
		nextDelivery.Acknowledge()
	})

	t.Run("failed_write_retains_pressure", func(t *testing.T) {
		svc, clock, fwd := newViewerRoutePressureFixture(t)
		triggerViewerRouteQueueDrop(t, fwd)

		status, _, delivery, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("SharedStatus: %v", err)
		}
		assertRoutePressureCounts(t, status, 1, 1, 1)
		_ = delivery // response write failed: no acknowledgment was delivered.

		clock.Advance(viewerSampleWindow + time.Second)
		time.Sleep(250 * time.Millisecond)
		next, _, nextDelivery, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("next-window SharedStatus: %v", err)
		}
		assertRoutePressureCounts(t, next, 1, 1, 1)
		nextDelivery.Acknowledge()
	})

	t.Run("delivered_once_control", func(t *testing.T) {
		svc, clock, fwd := newViewerRoutePressureFixture(t)
		triggerViewerRouteQueueDrop(t, fwd)

		status, meta, delivery, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("SharedStatus: %v", err)
		}
		delivery.Acknowledge()
		assertRoutePressureCounts(t, status, 1, 1, 1)

		same, sameMeta, sameDelivery, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("same-window SharedStatus: %v", err)
		}
		if sameMeta.Version != meta.Version {
			t.Fatalf("same-window version = %d, want %d", sameMeta.Version, meta.Version)
		}
		sameDelivery.Acknowledge()
		assertRoutePressureCounts(t, same, 1, 1, 1)

		clock.Advance(viewerSampleWindow + time.Second)
		time.Sleep(250 * time.Millisecond)
		next, _, nextDelivery, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("next-window SharedStatus: %v", err)
		}
		nextDelivery.Acknowledge()
		// Delivered exactly once: the next window reports the lifetime total
		// without repeating the recent incident.
		assertRoutePressureCounts(t, next, 1, 0, 0)
	})

	t.Run("no_reader_control", func(t *testing.T) {
		svc, clock, fwd := newViewerRoutePressureFixture(t)
		triggerViewerRouteQueueDrop(t, fwd)
		startCancelledSharedStatusBuild(t, svc, clock)

		// Nobody reads the ready sample at all. The next viable reader still
		// receives the incident instead of a fabricated recent count.
		clock.Advance(viewerSampleWindow + time.Second)
		time.Sleep(250 * time.Millisecond)
		next, _, nextDelivery, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("next-window SharedStatus: %v", err)
		}
		assertRoutePressureCounts(t, next, 1, 1, 1)
		nextDelivery.Acknowledge()
	})
}
