package vpn

import (
	"errors"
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

	// Next window after the floor: lifetime stays, but the single recent-drop
	// observation is not duplicated into a fabricated stale incident.
	clock.Advance(viewerSampleWindow + time.Second)
	time.Sleep(250 * time.Millisecond)
	next, nextMeta, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("next-window SharedStatus: %v", err)
	}
	if nextMeta.Version <= firstMeta.Version {
		t.Fatalf("next-window version = %d, want > %d", nextMeta.Version, firstMeta.Version)
	}
	assertRoutePressureCounts(t, next, 1, 0, 0)
	if statusBuilds, _ := svc.ViewerSampleBuildCountsForTest(); statusBuilds != 2 {
		t.Fatalf("next-window status builds = %d, want 2", statusBuilds)
	}

	// A later incident in a fresh window is reported again with the accumulated
	// lifetime count, not lost behind the previous observation.
	triggerViewerRouteQueueDrop(t, fwd)
	clock.Advance(viewerSampleWindow + time.Second)
	if err := func() error {
		status, _, err := svc.SharedStatus(t.Context())
		if err == nil {
			assertRoutePressureCounts(t, status, 2, 1, 1)
		}
		return err
	}(); err != nil {
		t.Fatalf("second-incident SharedStatus: %v", err)
	}
}
