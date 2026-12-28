package vpn

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
)

type viewerTestClock struct {
	mu sync.Mutex
	at time.Time
}

func newViewerTestClock() *viewerTestClock {
	return &viewerTestClock{at: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
}

func (c *viewerTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *viewerTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.at = c.at.Add(d)
	c.mu.Unlock()
}

func vieweredWriterResultMeta(meta ViewerSampleMeta) string {
	return fmt.Sprintf("v=%d g=%d age=%s", meta.Version, meta.Generation, meta.Age)
}

func TestSharedViewerSampleConcurrentViewersOneBuildPerWindow(t *testing.T) {
	db := setupTestDB(t)
	svc, _, _, _, peerKeyAlice := setupTestVPNService(t, db)
	ctx := t.Context()

	lbTunnel(t, svc, db, 960, "awg960", "pub960", "priv960", "10.9.9.160:51820")
	if _, _, err := svc.HandleIncomingPeerForTest(ctx, peerKeyAlice); err != nil {
		t.Fatalf("HandleIncomingPeerForTest failed: %v", err)
	}

	clock := newViewerTestClock()
	svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         time.Minute,
		RequestTimeout: 5 * time.Second,
	})

	const viewers = 24
	start := make(chan struct{})
	var wg sync.WaitGroup
	statuses := make([]*Status, viewers)
	statusMeta := make([]ViewerSampleMeta, viewers)
	sessions := make([][]models.EnrichedVPNSession, viewers)
	sessionMeta := make([]ViewerSampleMeta, viewers)
	errs := make(chan error, viewers*2)

	for i := 0; i < viewers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			st, smeta, _, err := svc.SharedStatus(ctx)
			if err != nil {
				errs <- fmt.Errorf("viewer %d status: %w", i, err)
				return
			}
			rows, sessmeta, err := svc.SharedSessions(ctx)
			if err != nil {
				errs <- fmt.Errorf("viewer %d sessions: %w", i, err)
				return
			}
			statuses[i], statusMeta[i] = st, smeta
			sessions[i], sessionMeta[i] = rows, sessmeta
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	statusBuilds, sessionBuilds := svc.ViewerSampleBuildCountsForTest()
	if statusBuilds != 1 {
		t.Fatalf("status builds for %d concurrent viewers = %d, want 1", viewers, statusBuilds)
	}
	if sessionBuilds != 1 {
		t.Fatalf("session builds for %d concurrent viewers = %d, want 1", viewers, sessionBuilds)
	}

	first := statusMeta[0]
	if first.Version == 0 {
		t.Fatal("shared status sample has version 0; want a published version")
	}
	for i := 0; i < viewers; i++ {
		if statusMeta[i] != first {
			t.Fatalf("viewer %d status meta = %s, want shared %s", i, vieweredWriterResultMeta(statusMeta[i]), vieweredWriterResultMeta(first))
		}
		if sessionMeta[i] != first {
			t.Fatalf("viewer %d sessions meta = %s, want shared %s", i, vieweredWriterResultMeta(sessionMeta[i]), vieweredWriterResultMeta(first))
		}
		if len(sessions[i]) != 1 {
			t.Fatalf("viewer %d session rows = %d, want 1", i, len(sessions[i]))
		}
		if statuses[i].ConnectedSessions != len(sessions[i]) {
			t.Fatalf("viewer %d status count %d != table population %d", i, statuses[i].ConnectedSessions, len(sessions[i]))
		}
		if statuses[i].ConnectedSessions != svc.sessionMgr.ActiveCount() {
			t.Fatalf("viewer %d status count %d != manager active count %d", i, statuses[i].ConnectedSessions, svc.sessionMgr.ActiveCount())
		}
	}

	// The sample is reused inside its window without rebuilding.
	clock.Advance(30 * time.Second)
	again, metaAgain, _, err := svc.SharedStatus(ctx)
	if err != nil {
		t.Fatalf("second status failed: %v", err)
	}
	if metaAgain.Version != first.Version || metaAgain.Age != 30*time.Second {
		t.Fatalf("within-window status meta = %s, want version %d age 30s", vieweredWriterResultMeta(metaAgain), first.Version)
	}
	if statusBuilds, sessionBuilds = svc.ViewerSampleBuildCountsForTest(); statusBuilds != 1 || sessionBuilds != 1 {
		t.Fatalf("within-window rebuilds = status %d sessions %d, want 1/1", statusBuilds, sessionBuilds)
	}
	if again.ConnectedSessions != 1 {
		t.Fatalf("within-window status count = %d, want 1", again.ConnectedSessions)
	}

	// Crossing the window publishes a new version and rebuilds once.
	clock.Advance(31 * time.Second)
	_, metaNext, _, err := svc.SharedStatus(ctx)
	if err != nil {
		t.Fatalf("post-window status failed: %v", err)
	}
	if metaNext.Version <= first.Version {
		t.Fatalf("post-window version = %d, want > %d", metaNext.Version, first.Version)
	}
	rows, _, err := svc.SharedSessions(ctx)
	if err != nil {
		t.Fatalf("post-window sessions failed: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("post-window session rows = %d, want 1", len(rows))
	}
	if statusBuilds, sessionBuilds = svc.ViewerSampleBuildCountsForTest(); statusBuilds != 2 || sessionBuilds != 2 {
		t.Fatalf("post-window builds = status %d sessions %d, want 2/2", statusBuilds, sessionBuilds)
	}
}

func TestSharedViewerSampleLifecycleAndGenerationIsolation(t *testing.T) {
	db := setupTestDB(t)
	svc, _, _, _, _ := setupTestVPNService(t, db)
	ctx := t.Context()
	clock := newViewerTestClock()
	svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         time.Minute,
		RequestTimeout: 5 * time.Second,
	})

	if _, meta1, _, err := svc.SharedStatus(ctx); err != nil {
		t.Fatal(err)
	} else if meta1.Version != 1 {
		t.Fatalf("first sample version = %d, want 1", meta1.Version)
	}

	// A real lifecycle Stop invalidates even a cached unexpired sample.
	if err := svc.Stop(); err != nil {
		t.Fatalf("Stop failed: %v", err)
	}
	_, metaAfterStop, _, err := svc.SharedStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if metaAfterStop.Version <= 1 {
		t.Fatalf("version after Stop = %d, want > 1 (sample was invalidated)", metaAfterStop.Version)
	}

	// A generation bump alone must also prevent the old sample from being served.
	oldGeneration := uint64(svc.currentDiagGeneration())
	svc.resetDiagnosticsGeneration()
	newGeneration := uint64(svc.currentDiagGeneration())
	if newGeneration <= oldGeneration {
		t.Fatalf("resetDiagnosticsGeneration did not advance: old=%d new=%d", oldGeneration, newGeneration)
	}
	_, metaAfterGen, _, err := svc.SharedStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if metaAfterGen.Generation != newGeneration {
		t.Fatalf("status generation = %d, want new generation %d (old %d leaked)", metaAfterGen.Generation, newGeneration, oldGeneration)
	}
	if metaAfterGen.Version <= metaAfterStop.Version {
		t.Fatalf("version after generation bump = %d, want > %d", metaAfterGen.Version, metaAfterStop.Version)
	}

	// In-flight build from the old generation must not be published or returned;
	// waiters retry against the new lifecycle state.
	svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         time.Minute,
		RequestTimeout: 5 * time.Second,
	})
	started := make(chan struct{})
	release := make(chan struct{})
	var hookCalls atomic.Int32
	var startedOnce sync.Once
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         time.Minute,
		RequestTimeout: 5 * time.Second,
		StatusHook: func(ctx context.Context) error {
			if hookCalls.Add(1) == 1 {
				startedOnce.Do(func() { close(started) })
				select {
				case <-release:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		},
	})

	oldBuildGen := uint64(svc.currentDiagGeneration())
	baseStatusBuilds, _ := svc.ViewerSampleBuildCountsForTest()
	oldDone := make(chan ViewerSampleMeta, 1)
	oldErr := make(chan error, 1)
	go func() {
		_, meta, _, err := svc.SharedStatus(ctx)
		if err != nil {
			oldErr <- err
			return
		}
		oldDone <- meta
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("old generation build never reached the hook")
	}

	svc.resetDiagnosticsGeneration()
	svc.invalidateViewerSamples()
	newGen := uint64(svc.currentDiagGeneration())
	if newGen <= oldBuildGen {
		t.Fatalf("generation did not advance during in-flight build: old=%d new=%d", oldBuildGen, newGen)
	}

	_, newMeta, _, err := svc.SharedStatus(ctx)
	if err != nil {
		t.Fatalf("new-generation status failed: %v", err)
	}
	if newMeta.Generation != newGen {
		t.Fatalf("new request generation = %d, want %d", newMeta.Generation, newGen)
	}

	releaseOnce.Do(func() { close(release) })
	select {
	case err := <-oldErr:
		if err != nil && !errors.Is(err, context.Canceled) {
			t.Fatalf("old-generation waiter error: %v", err)
		}
		t.Fatalf("old-generation waiter returned error instead of retrying into the new sample: %v", err)
	case oldMeta := <-oldDone:
		if oldMeta.Generation != newGen {
			t.Fatalf("old-generation waiter observed generation %d, want retry into new generation %d", oldMeta.Generation, newGen)
		}
		if oldMeta.Version != newMeta.Version {
			t.Fatalf("old-generation waiter version = %d, want shared new sample %d", oldMeta.Version, newMeta.Version)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("old-generation waiter did not finish after release")
	}
	if statusBuilds, _ := svc.ViewerSampleBuildCountsForTest(); statusBuilds != baseStatusBuilds+2 {
		t.Fatalf("status builds = %d, want %d (one discarded old-generation build, one new build)",
			statusBuilds, baseStatusBuilds+2)
	}
}

func TestSharedViewerSampleSlowFailureBoundedAndHonest(t *testing.T) {
	svc, _, _, _, _ := setupTestVPNService(t, setupTestDB(t))
	ctx := t.Context()
	clock := newViewerTestClock()
	var call atomic.Int32
	svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         time.Minute,
		RequestTimeout: 30 * time.Millisecond,
		BuildTimeout:   2 * time.Second,
		StatusHook: func(ctx context.Context) error {
			switch call.Add(1) {
			case 1:
				return nil
			case 2:
				return errors.New("simulated shared status build failure")
			default:
				return nil
			}
		},
	})

	status1, meta1, _, err := svc.SharedStatus(ctx)
	if err != nil {
		t.Fatalf("initial status failed: %v", err)
	}
	if status1 == nil || meta1.Version == 0 {
		t.Fatal("initial status sample missing")
	}
	if builds, _ := svc.ViewerSampleBuildCountsForTest(); builds != 1 {
		t.Fatalf("initial status builds = %d, want 1", builds)
	}

	// Expire the first sample. The refresh fails; concurrent viewers must share
	// that single failure and must never receive the expired sample as fresh.
	clock.Advance(2 * time.Minute)
	const viewers = 12
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, viewers)
	statuses := make(chan *Status, viewers)
	for i := 0; i < viewers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			st, _, _, err := svc.SharedStatus(ctx)
			if err != nil {
				errs <- err
				return
			}
			statuses <- st
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	close(statuses)
	if len(statuses) != 0 {
		t.Fatalf("failed refresh returned %d successful status payloads; stale/failed data must not be fresh", len(statuses))
	}
	var firstErr error
	for err := range errs {
		if firstErr == nil {
			firstErr = err
		}
		if !strings.Contains(err.Error(), "simulated shared status build failure") {
			t.Fatalf("unexpected failure: %v", err)
		}
	}
	if firstErr == nil {
		t.Fatal("expected shared refresh failure")
	}
	if builds, _ := svc.ViewerSampleBuildCountsForTest(); builds != 2 {
		t.Fatalf("status builds after %d concurrent failing viewers = %d, want 2 (no stampede)", viewers, builds)
	}

	// A repeated viewer inside the same window gets the cached failure without
	// another build: the single waiter failure is shared.
	if _, _, _, err := svc.SharedStatus(ctx); err == nil || !strings.Contains(err.Error(), "simulated shared status build failure") {
		t.Fatalf("repeated failure = %v, want cached shared failure", err)
	}
	if builds, _ := svc.ViewerSampleBuildCountsForTest(); builds != 2 {
		t.Fatalf("cached failure rebuilt: builds=%d, want 2", builds)
	}

	// Crossing the window recovers honestly with a new version.
	clock.Advance(2 * time.Minute)
	status3, meta3, _, err := svc.SharedStatus(ctx)
	if err != nil {
		t.Fatalf("recovered status failed: %v", err)
	}
	if status3 == nil {
		t.Fatal("recovered status is nil")
	}
	if meta3.Version <= meta1.Version {
		t.Fatalf("recovered version = %d, want > %d", meta3.Version, meta1.Version)
	}
	if builds, _ := svc.ViewerSampleBuildCountsForTest(); builds != 3 {
		t.Fatalf("recovered builds = %d, want 3", builds)
	}
}

func TestSharedViewerSampleSlowRefreshDoesNotWedgeWaiters(t *testing.T) {
	svc, _, _, _, _ := setupTestVPNService(t, setupTestDB(t))
	ctx := t.Context()
	clock := newViewerTestClock()
	release := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
	svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         time.Minute,
		RequestTimeout: 40 * time.Millisecond,
		BuildTimeout:   2 * time.Second,
		StatusHook: func(ctx context.Context) error {
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	})

	start := time.Now()
	_, _, _, err := svc.SharedStatus(ctx)
	if err == nil {
		t.Fatal("slow build returned success before being released")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("slow build wedged request for %s, want bounded near 40ms", elapsed)
	}
	if builds, _ := svc.ViewerSampleBuildCountsForTest(); builds != 1 {
		t.Fatalf("status builds after slow timeout = %d, want 1 shared build", builds)
	}

	releaseOnce.Do(func() { close(release) })
	deadline := time.Now().Add(2 * time.Second)
	for {
		st, meta, _, err := svc.SharedStatus(ctx)
		if err == nil {
			if st == nil || meta.Version == 0 {
				t.Fatal("completed slow build sample is missing")
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("slow build never completed for later viewer: %v", err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if builds, _ := svc.ViewerSampleBuildCountsForTest(); builds != 1 {
		t.Fatalf("later viewer triggered rebuild instead of sharing completion: builds=%d", builds)
	}
}

func TestSharedViewerSampleSessionsFailureAndLazyDetail(t *testing.T) {
	svc, _, _, _, _ := setupTestVPNService(t, setupTestDB(t))
	ctx := t.Context()
	clock := newViewerTestClock()
	svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         time.Minute,
		RequestTimeout: time.Second,
		SessionsHook: func(context.Context) error {
			return errors.New("simulated sessions enrichment failure")
		},
	})

	// Detail is lazy: a status-only viewer does not invoke the sessions builder.
	if _, _, _, err := svc.SharedStatus(ctx); err != nil {
		t.Fatalf("status failed: %v", err)
	}
	if statusBuilds, sessionBuilds := svc.ViewerSampleBuildCountsForTest(); statusBuilds != 1 || sessionBuilds != 0 {
		t.Fatalf("status-only builds = status %d sessions %d, want 1/0", statusBuilds, sessionBuilds)
	}

	const viewers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, viewers)
	for i := 0; i < viewers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, _, err := svc.SharedSessions(ctx); err != nil {
				errs <- err
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		if !strings.Contains(err.Error(), "simulated sessions enrichment failure") {
			t.Fatalf("unexpected sessions failure: %v", err)
		}
	}
	if statusBuilds, sessionBuilds := svc.ViewerSampleBuildCountsForTest(); statusBuilds != 1 || sessionBuilds != 1 {
		t.Fatalf("mixed builds = status %d sessions %d, want 1/1 (session failure shared once)", statusBuilds, sessionBuilds)
	}
}

func TestSharedViewerSampleParityAndRoutePressure(t *testing.T) {
	db := setupTestDB(t)
	svc, _, _, uID, peerKeyAlice := setupTestVPNService(t, db)
	ctx := t.Context()
	clock := newViewerTestClock()
	svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         time.Minute,
		RequestTimeout: 5 * time.Second,
	})

	// Two live sessions through the real handshake/session manager path.
	lbTunnel(t, svc, db, 961, "awg961", "pub961", "priv961", "10.9.9.161:51820")
	tun := lbTunnel(t, svc, db, 962, "awg962", "pub962", "priv962", "10.9.9.162:51820")
	sess1, _, err := svc.HandleIncomingPeerForTest(ctx, peerKeyAlice)
	if err != nil {
		t.Fatalf("HandleIncomingPeerForTest failed: %v", err)
	}
	sess2, err := svc.sessionMgr.CreateSession(ctx, uID, "peer-parity-2", "10.201.0.22", tun.ID, "phone-2")
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	_ = sess1
	if sess2 == nil {
		t.Fatal("second session missing")
	}

	// Route pressure fixture: a real route with a queue-full drop recent delta.
	fwd, err := forwarder.NewForwarderWithLimits(nil, "10.100.0.0/16", 2, 10)
	if err != nil {
		t.Fatalf("NewForwarderWithLimits: %v", err)
	}
	svc.mu.Lock()
	svc.forwarder = fwd
	svc.mu.Unlock()
	const peer = "peer-pressure"
	ip := "192.0.2.44"
	fwd.RegisterSession("pressure-session", "pressure-conn", peer, ip, tun.ID)
	// Prime the pressure baseline, then cross the 200ms sampling floor.
	fwd.InspectRoutes()
	time.Sleep(250 * time.Millisecond)
	queue, ok := fwd.GetClientPacketChannel(peer)
	if !ok {
		t.Fatal("client queue missing")
	}
	packet := returnPacket(ip)
	for i := 0; i < cap(queue); i++ {
		if err := fwd.RouteBackendToClient(tun.ID, packet, ip); err != nil {
			t.Fatalf("fill queue %d: %v", i, err)
		}
	}
	if err := fwd.RouteBackendToClient(tun.ID, packet, ip); !errors.Is(err, forwarder.ErrQueueFull) {
		t.Fatalf("expected queue-full drop, got %v", err)
	}
	for len(queue) > 0 {
		<-queue
	}

	status, meta, _, err := svc.SharedStatus(ctx)
	if err != nil {
		t.Fatalf("SharedStatus failed: %v", err)
	}
	rows, sessionMeta, err := svc.SharedSessions(ctx)
	if err != nil {
		t.Fatalf("SharedSessions failed: %v", err)
	}
	if meta.Version != sessionMeta.Version || meta.Generation != sessionMeta.Generation {
		t.Fatalf("status/session sample versions differ: %s vs %s",
			vieweredWriterResultMeta(meta), vieweredWriterResultMeta(sessionMeta))
	}
	if status.ConnectedSessions != len(rows) || len(rows) != 2 {
		t.Fatalf("count/table population: status=%d table=%d manager=%d, want 2/2/2",
			status.ConnectedSessions, len(rows), svc.sessionMgr.ActiveCount())
	}
	if len(status.ProblemRoutes) != 1 || !status.ProblemRoutes[0].HasPressure {
		t.Fatalf("shared status lost route pressure: %+v", status.ProblemRoutes)
	}
	if status.ProblemRoutes[0].QueueFullDropsRecent != 1 {
		t.Fatalf("route recent queue drops = %d, want 1", status.ProblemRoutes[0].QueueFullDropsRecent)
	}
	if len(status.AllRoutes) != 1 || !status.AllRoutes[0].HasPressure {
		t.Fatalf("all_routes must carry the same route pressure: %+v", status.AllRoutes)
	}
	if len(status.ForwarderRouteQueues) != 1 {
		t.Fatalf("default status must preserve forwarder_route_queues: %d entries", len(status.ForwarderRouteQueues))
	}

	// Cached viewers inside the window see the same route pressure observation
	// rather than a second sampling that consumes the recent event.
	cached, _, _, err := svc.SharedStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(cached.ProblemRoutes) != 1 || cached.ProblemRoutes[0].QueueFullDropsRecent != 1 {
		t.Fatalf("cached status re-sampled/consumed route pressure: %+v", cached.ProblemRoutes)
	}

	// The summary view is opt-in and strips detail without touching the shared
	// status sample or its route-pressure semantics.
	summary := OverviewStatusSummary(status)
	if summary == status {
		t.Fatal("overview summary must return a copy, not the shared sample pointer")
	}
	if summary.ForwarderRouteQueues != nil || summary.AllRoutes != nil {
		t.Fatalf("summary retained heavy detail: queues=%d all_routes=%d",
			len(summary.ForwarderRouteQueues), len(summary.AllRoutes))
	}
	if len(summary.ProblemRoutes) != 1 || !summary.ProblemRoutes[0].HasPressure {
		t.Fatalf("summary dropped capped problem route pressure: %+v", summary.ProblemRoutes)
	}
	if len(summary.HistoricalSeries.Window1m) != 0 {
		t.Fatalf("summary retained historical series: %d", len(summary.HistoricalSeries.Window1m))
	}
	if status.ForwarderRouteQueues == nil || len(status.AllRoutes) != 1 {
		t.Fatal("summary mutated the shared status sample")
	}
}

func TestSharedViewerSampleNegativeControlDisablingSharingBuildsPerViewer(t *testing.T) {
	svc, _, _, _, _ := setupTestVPNService(t, setupTestDB(t))
	ctx := t.Context()
	clock := newViewerTestClock()
	svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         time.Minute,
		RequestTimeout: 5 * time.Second,
	})
	svc.SetViewerSampleSharingEnabledForTest(false)

	const viewers = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make(chan error, viewers*2)
	for i := 0; i < viewers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if _, _, _, err := svc.SharedStatus(ctx); err != nil {
				errs <- err
				return
			}
			if _, _, err := svc.SharedSessions(ctx); err != nil {
				errs <- err
			}
		}()
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	statusBuilds, sessionBuilds := svc.ViewerSampleBuildCountsForTest()
	if statusBuilds < viewers {
		t.Fatalf("disabled sharing status builds = %d, want >= %d (one per viewer negative control)", statusBuilds, viewers)
	}
	if sessionBuilds < viewers {
		t.Fatalf("disabled sharing session builds = %d, want >= %d (one per viewer negative control)", sessionBuilds, viewers)
	}
}

func TestSharedViewerSampleZeroValueCacheAndNilService(t *testing.T) {
	var nilSvc *Service
	if _, _, _, err := nilSvc.SharedStatus(context.Background()); err == nil {
		t.Fatal("nil service SharedStatus must error")
	}
	if _, _, err := nilSvc.SharedSessions(context.Background()); err == nil {
		t.Fatal("nil service SharedSessions must error")
	}
	if s, r := nilSvc.ViewerSampleBuildCountsForTest(); s != 0 || r != 0 {
		t.Fatalf("nil service build counts = %d/%d, want 0/0", s, r)
	}

	svc := &Service{}
	svc.mu.RLock()
	running := svc.running
	svc.mu.RUnlock()
	if running {
		t.Fatal("zero-value service unexpectedly running")
	}
}
