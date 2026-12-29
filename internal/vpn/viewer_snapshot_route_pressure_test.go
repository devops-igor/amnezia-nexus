package vpn

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
)

// Route-pressure replay regressions for shared viewer samples (#1056): the
// forwarder retains accepted windows and status projects each once. A status
// outcome never retires pressure; sessions-only seeds never sample routes.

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
		wantNote := fmt.Sprintf("Recent queue drops: %d", wantRecent)
		if route.Note != wantNote {
			t.Fatalf("problem route reason = %q, want %q", status.ProblemRoutes[0].PressureNote, wantNote)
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
	status, meta, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("SharedStatus after sessions-only window: %v", err)
	}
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
	cached, cachedMeta, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("cached SharedStatus: %v", err)
	}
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
			var err error
			if statusFirst {
				status, statusMeta, err = svc.SharedStatus(t.Context())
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
				status, statusMeta, err = svc.SharedStatus(t.Context())
				if err != nil {
					t.Fatalf("SharedStatus: %v", err)
				}
			}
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
		status, _, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("SharedStatus: %v", err)
		}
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
		status, _, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("SharedStatus with sharing disabled: %v", err)
		}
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

	first, firstMeta, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("first SharedStatus: %v", err)
	}
	assertRoutePressureCounts(t, first, 1, 1, 1)

	// Same window: cached observation keeps 1/1/1 without a second build.
	same, sameMeta, err := svc.SharedStatus(t.Context())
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

	// Next window after the floor: the retained window is still in the replay
	// horizon, so an in-horizon snapshot reports 1/1.
	clock.Advance(viewerSampleWindow + time.Second)
	time.Sleep(250 * time.Millisecond)
	next, nextMeta, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("next-window SharedStatus: %v", err)
	}
	if nextMeta.Version <= firstMeta.Version {
		t.Fatalf("next-window version = %d, want > %d", nextMeta.Version, firstMeta.Version)
	}
	assertRoutePressureCounts(t, next, 1, 1, 1)
	if statusBuilds, _ := svc.ViewerSampleBuildCountsForTest(); statusBuilds != 2 {
		t.Fatalf("next-window status builds = %d, want 2", statusBuilds)
	}

	// A second incident inside the horizon sums each retained window once.
	triggerViewerRouteQueueDrop(t, fwd)
	clock.Advance(viewerSampleWindow + time.Second)
	if err := func() error {
		status, _, err := svc.SharedStatus(t.Context())
		if err == nil {
			assertRoutePressureCounts(t, status, 2, 2, 1)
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

// An expired status build recorded its pressure window when its sample stops
// being deliverable; the next in-horizon observation still projects it.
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

		status, meta, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("SharedStatus: %v", err)
		}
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

		status, _, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("SharedStatus: %v", err)
		}
		// The retry inspects inside the forwarder sampling floor and re-reads the
		// same window; the retained window is projected once, not doubled.
		assertRoutePressureCounts(t, status, 1, 1, 1)
	})
}

// A build superseded mid-flight recorded the pressure window too; the next
// in-horizon status response still projects it.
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

	status, _, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("SharedStatus: %v", err)
	}
	assertRoutePressureCounts(t, status, 1, 1, 1)
	if builds, _ := svc.ViewerSampleBuildCountsForTest(); builds != 2 {
		t.Fatalf("status builds = %d, want 2 (superseded build + delivered rebuild)", builds)
	}
}

// A failed status build recorded the pressure window before returning its
// error; the recovered in-horizon build still projects it.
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

	if _, _, err := svc.SharedStatus(t.Context()); err == nil {
		t.Fatal("first status build unexpectedly succeeded")
	}
	// Expire the failed sample and let the forwarder floor pass: the retry's
	// fresh inspection reports no new drops, so only the retained replay
	// window can still report the incident.
	clock.Advance(viewerSampleWindow + time.Second)
	time.Sleep(250 * time.Millisecond)
	status, _, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("recovered SharedStatus: %v", err)
	}
	assertRoutePressureCounts(t, status, 1, 1, 1)
}

// startCancelledSharedStatusBuild runs one shared status build, cancels its
// request in flight, and waits for the cancelled SharedStatus call to return.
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
		_, _, err := svc.SharedStatus(ctx)
		done <- err
	}()
	<-entered
	cancel()
	close(release)
	if err := <-done; err == nil {
		t.Fatal("cancelled shared status reader unexpectedly received a status")
	}
}

// Route pressure is projected from the forwarder-owned replay window; no
// response outcome retires it. Cancelled, failed-write and no-reader outcomes
// all leave the window visible to the next in-horizon status response.
func TestSharedViewerReplayWindowWithoutResponseRetirement(t *testing.T) {
	t.Run("cancelled_ready_reader_keeps_pressure", func(t *testing.T) {
		svc, clock, fwd := newViewerRoutePressureFixture(t)
		triggerViewerRouteQueueDrop(t, fwd)
		startCancelledSharedStatusBuild(t, svc, clock)

		// The detached build published a ready sample carrying the drop. A
		// reader whose request is cancelled adds no retirement outcome.
		readyCtx, cancelReady := context.WithCancel(context.Background())
		status, _, err := svc.SharedStatus(readyCtx)
		if err != nil {
			t.Fatalf("ready SharedStatus: %v", err)
		}
		assertRoutePressureCounts(t, status, 1, 1, 1)
		cancelReady()
		if readyCtx.Err() == nil {
			t.Fatal("ready reader context was not cancelled before the response boundary")
		}

		clock.Advance(viewerSampleWindow + time.Second)
		time.Sleep(250 * time.Millisecond)
		next, _, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("next-window SharedStatus: %v", err)
		}
		assertRoutePressureCounts(t, next, 1, 1, 1)
	})

	t.Run("failed_write_retains_pressure", func(t *testing.T) {
		svc, clock, fwd := newViewerRoutePressureFixture(t)
		triggerViewerRouteQueueDrop(t, fwd)

		status, _, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("SharedStatus: %v", err)
		}
		assertRoutePressureCounts(t, status, 1, 1, 1)

		clock.Advance(viewerSampleWindow + time.Second)
		time.Sleep(250 * time.Millisecond)
		next, _, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("next-window SharedStatus: %v", err)
		}
		assertRoutePressureCounts(t, next, 1, 1, 1)
	})

	t.Run("in_horizon_repeat_control", func(t *testing.T) {
		svc, clock, fwd := newViewerRoutePressureFixture(t)
		triggerViewerRouteQueueDrop(t, fwd)

		status, meta, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("SharedStatus: %v", err)
		}
		assertRoutePressureCounts(t, status, 1, 1, 1)

		same, sameMeta, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("same-window SharedStatus: %v", err)
		}
		if sameMeta.Version != meta.Version {
			t.Fatalf("same-window version = %d, want %d", sameMeta.Version, meta.Version)
		}
		assertRoutePressureCounts(t, same, 1, 1, 1)

		clock.Advance(viewerSampleWindow + time.Second)
		time.Sleep(250 * time.Millisecond)
		next, _, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("next-window SharedStatus: %v", err)
		}
		// Once per snapshot: each in-horizon response reports the retained
		// window once (1/1), not 1/2 and not 1/0.
		assertRoutePressureCounts(t, next, 1, 1, 1)
	})

	t.Run("no_reader_control", func(t *testing.T) {
		svc, clock, fwd := newViewerRoutePressureFixture(t)
		triggerViewerRouteQueueDrop(t, fwd)
		startCancelledSharedStatusBuild(t, svc, clock)

		// Nobody reads the ready sample at all. The next viable reader still
		// receives the incident instead of a fabricated recent count.
		clock.Advance(viewerSampleWindow + time.Second)
		time.Sleep(250 * time.Millisecond)
		next, _, err := svc.SharedStatus(t.Context())
		if err != nil {
			t.Fatalf("next-window SharedStatus: %v", err)
		}
		assertRoutePressureCounts(t, next, 1, 1, 1)
	})
}
