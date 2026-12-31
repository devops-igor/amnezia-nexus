package handlers

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
	"github.com/go-chi/chi/v5/middleware"
)

// The status handler renders route pressure from the forwarder-owned replay
// window. Failed writes, cancelled readers and complete bodies do not retire it.

const (
	handlerPressurePeer     = "handler-route-pressure-peer"
	handlerPressureIP       = "198.51.100.24"
	handlerPressureCacheTTL = 2 * time.Second
	handlerPressureStep     = 250 * time.Millisecond
	handlerPressureHorizon  = 25 * time.Second
)

type failingStatusWriter struct {
	header http.Header
	code   int
}

func (w *failingStatusWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *failingStatusWriter) WriteHeader(code int) { w.code = code }

func (w *failingStatusWriter) Write(p []byte) (int, error) {
	return 0, errors.New("simulated status write failure")
}

type shortStatusWriter struct {
	header http.Header
	code   int
}

func (w *shortStatusWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *shortStatusWriter) WriteHeader(code int) { w.code = code }

func (w *shortStatusWriter) Write(p []byte) (int, error) {
	if len(p) <= 1 {
		return len(p), nil
	}
	return len(p) - 1, nil
}

func handlerReturnPacket(destination string) []byte {
	p := make([]byte, 28)
	p[0] = 0x45
	p[9] = 17
	binary.BigEndian.PutUint16(p[2:4], 28)
	ip := netip.MustParseAddr(destination).As4()
	copy(p[16:20], ip[:])
	return p
}

type handlerPressureFixture struct {
	h     *Handlers
	clock *handlerSampleClock
	fwd   *forwarder.Forwarder
}

func newHandlerPressureFixture(t *testing.T) *handlerPressureFixture {
	t.Helper()
	t.Setenv("VPN_PUBLIC_ENDPOINT", "203.0.113.9:51820")
	h, _, _ := setupTestHandlers(t)
	svc := h.vpnSvc
	if svc == nil {
		t.Fatal("handler fixture has no VPN service")
	}
	clock := &handlerSampleClock{at: time.Now()}
	svc.ConfigureViewerSamplesForTest(vpn.ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         handlerPressureCacheTTL,
		RequestTimeout: 2 * time.Second,
	})
	fwd, err := forwarder.NewForwarderWithLimits(nil, "192.0.2.0/24", 2, 10)
	if err != nil {
		t.Fatalf("NewForwarderWithLimits: %v", err)
	}
	fwd.SetClockForTest(clock.Now)
	svc.SetForwarderForTest(fwd)
	fwd.RegisterSession("handler-pressure-session", "handler-pressure-connection", handlerPressurePeer, handlerPressureIP, 1)
	prime := fwd.InspectRoutes()
	if len(prime) != 1 || prime[0].HasPressure {
		t.Fatalf("route pressure baseline = %+v, want one quiet route", prime)
	}
	return &handlerPressureFixture{h: h, clock: clock, fwd: fwd}
}

// triggerDrop records exactly one real queue-full drop after the sampling floor
// passes and drains the queue.
func (f *handlerPressureFixture) triggerDrop(t *testing.T) {
	t.Helper()
	f.clock.Advance(handlerPressureStep)
	f.injectDrop(t)
}

func (f *handlerPressureFixture) injectDrop(t *testing.T) {
	t.Helper()
	q, ok := f.fwd.GetClientPacketChannel(handlerPressurePeer)
	if !ok {
		t.Fatal("pressure fixture has no client queue")
	}
	packet := handlerReturnPacket(handlerPressureIP)
	for i := 0; i < cap(q); i++ {
		if err := f.fwd.RouteBackendToClient(1, packet, handlerPressureIP); err != nil {
			t.Fatalf("fill queue %d: %v", i, err)
		}
	}
	if err := f.fwd.RouteBackendToClient(1, packet, handlerPressureIP); !errors.Is(err, forwarder.ErrQueueFull) {
		t.Fatalf("expected queue-full drop, got %v", err)
	}
	for len(q) > 0 {
		<-q
	}
}

// decodeHandlerStatus decodes a handler response and returns the route
// pressure counters for the fixture route.
func decodeHandlerStatus(t *testing.T, rec *httptest.ResponseRecorder) (lifetime, recent uint64) {
	t.Helper()
	var status vpn.Status
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil {
		t.Fatalf("decode status response: %v (%s)", err, rec.Body.String())
	}
	for _, route := range status.AllRoutes {
		if route.AssignedIP == handlerPressureIP {
			return route.Drops, route.QueueFullDropsRecent
		}
	}
	t.Fatalf("status response lost route %s: %s", handlerPressureIP, rec.Body.String())
	return 0, 0
}

// nextWindowStatus crosses the sample window and the forwarder sampling floor,
// then performs one delivered status request and returns the route counts.
func (f *handlerPressureFixture) nextWindowStatus(t *testing.T) (lifetime, recent uint64) {
	t.Helper()
	f.clock.Advance(handlerPressureCacheTTL + handlerPressureStep)
	rec := httptest.NewRecorder()
	f.h.VPNStatusHandler(rec, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("next-window status = %d: %s", rec.Code, rec.Body.String())
	}
	return decodeHandlerStatus(t, rec)
}

func assertHandlerPressure(t *testing.T, lifetime, recent, wantLifetime, wantRecent uint64) {
	t.Helper()
	if lifetime != wantLifetime || recent != wantRecent {
		t.Fatalf("route lifetime/recent drops = %d/%d, want %d/%d", lifetime, recent, wantLifetime, wantRecent)
	}
}

func TestVPNStatusHandlerRoutePressureResponseOutcomes(t *testing.T) {
	t.Run("failed_write_retains", func(t *testing.T) {
		f := newHandlerPressureFixture(t)
		f.triggerDrop(t)

		failed := &failingStatusWriter{}
		f.h.VPNStatusHandler(failed, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))
		if failed.code != http.StatusOK {
			t.Fatalf("failed writer status = %d, want 200 headers written before body failure", failed.code)
		}

		lifetime, recent := f.nextWindowStatus(t)
		assertHandlerPressure(t, lifetime, recent, 1, 1)
	})

	t.Run("short_write_retains", func(t *testing.T) {
		f := newHandlerPressureFixture(t)
		f.triggerDrop(t)

		short := &shortStatusWriter{}
		f.h.VPNStatusHandler(short, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))

		lifetime, recent := f.nextWindowStatus(t)
		assertHandlerPressure(t, lifetime, recent, 1, 1)
	})

	t.Run("cancelled_ready_reader_retains", func(t *testing.T) {
		f := newHandlerPressureFixture(t)
		f.triggerDrop(t)

		// First attempt fails its write after the shared build consumed the
		// drop: the ready sample stays cached and the observation stays pending.
		failed := &failingStatusWriter{}
		f.h.VPNStatusHandler(failed, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))

		// A ready-sample reader whose request was cancelled after admission is
		// still served the built sample into the recorder, but the handler must
		// not acknowledge the observation for a cancelled request.
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		rec := httptest.NewRecorder()
		f.h.VPNStatusHandler(rec, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil).WithContext(ctx))
		if rec.Code != http.StatusOK {
			t.Fatalf("cancelled ready reader status = %d: %s", rec.Code, rec.Body.String())
		}
		if rec.Header().Get("X-VPN-Sample-Version") == "" {
			t.Fatalf("cancelled ready reader did not read the cached sample: %s", rec.Body.String())
		}
		sampleLifetime, sampleRecent := decodeHandlerStatus(t, rec)
		assertHandlerPressure(t, sampleLifetime, sampleRecent, 1, 1)

		lifetime, recent := f.nextWindowStatus(t)
		assertHandlerPressure(t, lifetime, recent, 1, 1)
	})

	t.Run("in_horizon_repeat_control", func(t *testing.T) {
		f := newHandlerPressureFixture(t)
		f.triggerDrop(t)

		rec := httptest.NewRecorder()
		f.h.VPNStatusHandler(rec, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("delivered status = %d: %s", rec.Code, rec.Body.String())
		}

		lifetime, recent := f.nextWindowStatus(t)
		// Once per snapshot: each in-horizon response reports the retained
		// window once (1/1), not 1/2 and not 1/0.
		assertHandlerPressure(t, lifetime, recent, 1, 1)
	})
}

// Route-pressure replay component regression: one shared logical clock drives viewer freshness and forwarder sampling.
func (f *handlerPressureFixture) configure(hook func(context.Context) error) {
	f.h.vpnSvc.ConfigureViewerSamplesForTest(vpn.ViewerSampleTestControls{Now: f.clock.Now, Window: handlerPressureCacheTTL, RequestTimeout: 2 * time.Second, StatusHook: hook})
}
func (f *handlerPressureFixture) replayStatus(t *testing.T, target string) (vpn.Status, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	f.h.VPNStatusHandler(rec, httptest.NewRequest(http.MethodGet, target, nil))
	var st vpn.Status
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &st) != nil {
		t.Fatalf("status %s = %d: %s", target, rec.Code, rec.Body.String())
	}
	return st, rec.Header().Get("X-VPN-Sample-Version")
}
func (f *handlerPressureFixture) ok(t *testing.T, target string, wantL, wantR uint64, wantP int) string {
	t.Helper()
	st, version := f.replayStatus(t, target)
	assertReplayPressure(t, &st, wantL, wantR, wantP)
	return version
}
func (f *handlerPressureFixture) next(t *testing.T, wantL, wantR uint64, wantP int) string {
	t.Helper()
	f.clock.Advance(handlerPressureCacheTTL + handlerPressureStep)
	return f.ok(t, "/api/vpn/status", wantL, wantR, wantP)
}
func assertReplayPressure(t *testing.T, st *vpn.Status, wantL, wantR uint64, wantP int) {
	t.Helper()
	found := false
	for _, r := range st.AllRoutes {
		if r.AssignedIP == handlerPressureIP {
			found = true
			if r.Drops != wantL || r.QueueFullDropsRecent != wantR || r.HasPressure != (wantP > 0) {
				t.Fatalf("all_routes = %+v, want %d/%d problems=%d", r, wantL, wantR, wantP)
			}
		}
	}
	problemOK := wantP == 0 || (len(st.ProblemRoutes) == 1 && st.ProblemRoutes[0].Drops == wantL && st.ProblemRoutes[0].QueueFullDropsRecent == wantR)
	if !found || len(st.ProblemRoutes) != wantP || !problemOK || len(st.ForwarderRouteQueues) != 1 {
		t.Fatalf("route=%v problems=%+v queues=%d, want %d/%d/%d", found, st.ProblemRoutes, len(st.ForwarderRouteQueues), wantL, wantR, wantP)
	}
	for _, q := range st.ForwarderRouteQueues {
		if q.QueueFullDrops != wantL || q.QueueFullDropsRecent != wantR {
			t.Fatalf("forwarder_route_queues = %d/%d, want %d/%d", q.QueueFullDrops, q.QueueFullDropsRecent, wantL, wantR)
		}
	}
	actions := 0
	for _, p := range st.HealthAssessment.ActionableProblems {
		if p.MessageKey == "vpn_problem_route_queue_drops" && p.AssignedIP == handlerPressureIP {
			actions++
		}
	}
	if actions != wantP {
		t.Fatalf("actionable route problems = %d, want %d", actions, wantP)
	}
}
func assertReplaySummary(t *testing.T, st *vpn.Status, wantL, wantR uint64) {
	t.Helper()
	if st.AllRoutes != nil || st.ForwarderRouteQueues != nil || len(st.ProblemRoutes) != 1 ||
		st.ProblemRoutes[0].Drops != wantL || st.ProblemRoutes[0].QueueFullDropsRecent != wantR {
		t.Fatalf("summary all=%d queues=%d problems=%+v, want %d/%d", len(st.AllRoutes), len(st.ForwarderRouteQueues), st.ProblemRoutes, wantL, wantR)
	}
}

type replayListener struct {
	conn     net.Conn
	accepted bool
	done     chan struct{}
	once     sync.Once
}

func (l *replayListener) Accept() (net.Conn, error) {
	if !l.accepted {
		l.accepted = true
		return l.conn, nil
	}
	<-l.done
	return nil, net.ErrClosed
}
func (l *replayListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}
func (l *replayListener) Addr() net.Addr { return l.conn.LocalAddr() }

// replayConn faults only the terminating chunk, after the handler has returned.
type replayConn struct {
	net.Conn
	failFinal bool
	returned  atomic.Bool
	final     atomic.Bool
	early     atomic.Bool
}

func (c *replayConn) Write(p []byte) (int, error) {
	if bytes.HasSuffix(p, []byte("\r\n0\r\n\r\n")) {
		c.final.Store(true)
		if !c.returned.Load() {
			c.early.Store(true)
		}
		if c.failFinal {
			return 0, io.ErrClosedPipe
		}
	}
	return c.Conn.Write(p)
}
func runReplayHTTP(t *testing.T, f *handlerPressureFixture, failFinal bool) (string, []byte, error, bool) {
	t.Helper()
	serverEnd, clientEnd := net.Pipe()
	defer clientEnd.Close()
	if err := clientEnd.SetDeadline(time.Now().Add(4 * time.Second)); err != nil {
		t.Fatalf("deadline: %v", err)
	}
	conn := &replayConn{Conn: serverEnd, failFinal: failFinal}
	listener := &replayListener{conn: conn, done: make(chan struct{})}
	exit := make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/vpn/status", func(w http.ResponseWriter, r *http.Request) {
		f.h.VPNStatusHandler(w, r)
		conn.returned.Store(true)
		exit <- r.Context().Err()
	})
	srv := &http.Server{Handler: middleware.RequestLogger(&middleware.DefaultLogFormatter{Logger: log.New(io.Discard, "", 0)})(mux)}
	serveErr := make(chan error, 1)
	go func() { serveErr <- srv.Serve(listener) }()
	defer func() {
		_ = srv.Close()
		if err := <-serveErr; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("server exit: %v", err)
		}
	}()
	if _, err := fmt.Fprint(clientEnd, "GET /api/vpn/status HTTP/1.1\r\nHost: panel.invalid\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("request: %v", err)
	}
	res, err := http.ReadResponse(bufio.NewReader(clientEnd), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatalf("headers: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || len(res.TransferEncoding) != 1 || res.TransferEncoding[0] != "chunked" || res.Header.Get("X-VPN-Sample-Version") == "" {
		t.Fatalf("headers: code=%d framing=%v version=%q", res.StatusCode, res.TransferEncoding, res.Header.Get("X-VPN-Sample-Version"))
	}
	body, readErr := io.ReadAll(res.Body)
	select {
	case ctxErr := <-exit:
		if ctxErr != nil {
			t.Fatalf("handler context dead at return: %v", ctxErr)
		}
	case <-time.After(time.Second):
		t.Fatal("handler did not return")
	}
	if !conn.final.Load() {
		t.Fatal("terminal write not reached")
	}
	return res.Header.Get("X-VPN-Sample-Version"), body, readErr, conn.early.Load()
}
func testReplayTerminalHTTP(t *testing.T, fault bool) {
	f := newHandlerPressureFixture(t)
	f.triggerDrop(t)
	version, body, readErr, early := runReplayHTTP(t, f, fault)
	if fault {
		if early || !errors.Is(readErr, io.ErrUnexpectedEOF) || len(body) == 0 || json.Valid(body) {
			t.Fatalf("fault: early=%v readErr=%v bytes=%d valid=%v", early, readErr, len(body), json.Valid(body))
		}
		if f.next(t, 1, 1, 1) == version {
			t.Fatalf("next sample reused faulted version %s", version)
		}
		return
	}
	if readErr != nil || !json.Valid(body) {
		t.Fatalf("twin readErr=%v valid=%v", readErr, json.Valid(body))
	}
	var st vpn.Status
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("decode: %v", err)
	}
	assertReplayPressure(t, &st, 1, 1, 1)
	if f.ok(t, "/api/vpn/status", 1, 1, 1) != version {
		t.Fatalf("cached repeat changed version %s", version)
	}
	f.next(t, 1, 1, 1)
}
func testReplayNoReader(t *testing.T) {
	f := newHandlerPressureFixture(t)
	entered, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	f.configure(func(context.Context) error { once.Do(func() { close(entered); <-release }); return nil })
	f.triggerDrop(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.h.VPNStatusHandler(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil).WithContext(ctx))
	}()
	<-entered
	cancel()
	close(release)
	<-done
	f.next(t, 1, 1, 1)
}
func testReplayBuildFailure(t *testing.T, advance bool) {
	f := newHandlerPressureFixture(t)
	var calls atomic.Int32
	var hook func(context.Context) error
	hook = func(context.Context) error {
		if calls.Add(1) == 1 {
			if advance {
				f.clock.Advance(handlerPressureCacheTTL + handlerPressureStep)
			} else {
				return errors.New("simulated status build failure")
			}
		}
		return nil
	}
	f.configure(hook)
	f.triggerDrop(t)
	if advance {
		f.ok(t, "/api/vpn/status", 1, 1, 1)
	} else {
		rec := httptest.NewRecorder()
		f.h.VPNStatusHandler(rec, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))
		if rec.Code != http.StatusOK || rec.Header().Get("X-VPN-Sample-Version") != "" {
			t.Fatalf("fallback status=%d version=%q", rec.Code, rec.Header().Get("X-VPN-Sample-Version"))
		}
		f.next(t, 1, 1, 1)
	}
	if builds, _ := f.h.vpnSvc.ViewerSampleBuildCountsForTest(); builds < 2 {
		t.Fatalf("status builds = %d, want >= 2", builds)
	}
}
func testReplaySupersededBuild(t *testing.T) {
	f := newHandlerPressureFixture(t)
	var calls atomic.Int32
	var hook func(context.Context) error
	hook = func(context.Context) error {
		if calls.Add(1) == 1 {
			f.configure(hook)
			f.clock.Advance(handlerPressureCacheTTL + handlerPressureStep)
		}
		return nil
	}
	f.configure(hook)
	f.triggerDrop(t)
	f.ok(t, "/api/vpn/status", 1, 1, 1)
	if builds, _ := f.h.vpnSvc.ViewerSampleBuildCountsForTest(); builds < 2 {
		t.Fatalf("status builds = %d, want >= 2", builds)
	}
}
func testReplaySameFloor(t *testing.T) {
	f := newHandlerPressureFixture(t)
	f.triggerDrop(t)
	first := f.ok(t, "/api/vpn/status", 1, 1, 1)
	f.configure(nil)
	if f.ok(t, "/api/vpn/status", 1, 1, 1) == first {
		t.Fatalf("same-floor sample reused version %s", first)
	}
}
func testReplayHealthInterposition(t *testing.T) {
	f := newHandlerPressureFixture(t)
	f.triggerDrop(t)
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		f.h.HealthHandler(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("health read %d status = %d", i, rec.Code)
		}
		if i == 0 {
			f.clock.Advance(handlerPressureStep)
		}
	}
	f.ok(t, "/api/vpn/status", 1, 1, 1)
}
func testReplaySummaryThenFull(t *testing.T) {
	f := newHandlerPressureFixture(t)
	f.triggerDrop(t)
	summary, _ := f.replayStatus(t, "/api/vpn/status?view=summary")
	assertReplaySummary(t, &summary, 1, 1)
	f.ok(t, "/api/vpn/status", 1, 1, 1)
	f.next(t, 1, 1, 1)
}
func testReplayTwoAgingDrops(t *testing.T) {
	f := newHandlerPressureFixture(t)
	f.clock.Advance(handlerPressureStep)
	f.injectDrop(t)
	f.ok(t, "/api/vpn/status", 1, 1, 1)
	f.clock.Advance(handlerPressureCacheTTL + handlerPressureStep)
	f.injectDrop(t)
	f.ok(t, "/api/vpn/status", 2, 2, 1)
	f.clock.Advance(handlerPressureHorizon - (handlerPressureCacheTTL + handlerPressureStep))
	f.ok(t, "/api/vpn/status", 2, 1, 1)
	f.clock.Advance(3 * time.Second)
	f.ok(t, "/api/vpn/status", 2, 0, 0)
}
func testReplayQuietAfterCutoff(t *testing.T) {
	f := newHandlerPressureFixture(t)
	f.triggerDrop(t)
	f.ok(t, "/api/vpn/status", 1, 1, 1)
	f.clock.Advance(handlerPressureHorizon)
	f.ok(t, "/api/vpn/status", 1, 0, 0)
}
func testReplaySameIdentityReplacement(t *testing.T) {
	f := newHandlerPressureFixture(t)
	f.triggerDrop(t)
	f.ok(t, "/api/vpn/status", 1, 1, 1)
	f.fwd.RegisterSession("handler-pressure-session-2", "handler-pressure-connection-2", handlerPressurePeer, handlerPressureIP, 1)
	f.next(t, 0, 0, 0)
	f.next(t, 0, 0, 0)
}
func testReplayRouteRemoval(t *testing.T) {
	f := newHandlerPressureFixture(t)
	f.triggerDrop(t)
	f.ok(t, "/api/vpn/status", 1, 1, 1)
	f.fwd.UnregisterSession(handlerPressurePeer)
	f.clock.Advance(handlerPressureCacheTTL + handlerPressureStep)
	removed, _ := f.replayStatus(t, "/api/vpn/status")
	if len(removed.AllRoutes) != 0 || len(removed.ProblemRoutes) != 0 || len(removed.ForwarderRouteQueues) != 0 {
		t.Fatalf("removed route replayed pressure: all=%+v problems=%+v queues=%+v", removed.AllRoutes, removed.ProblemRoutes, removed.ForwarderRouteQueues)
	}
}
func TestVPNStatusHandlerRoutePressureReplay(t *testing.T) {
	arms := []struct {
		name string
		run  func(*testing.T)
	}{
		{"terminal_transport_cut_after_handler_exit", func(t *testing.T) { testReplayTerminalHTTP(t, true) }},
		{"complete_twin_repeat_and_next_sample", func(t *testing.T) { testReplayTerminalHTTP(t, false) }},
		{"no_reader", testReplayNoReader},
		{"failed_build", func(t *testing.T) { testReplayBuildFailure(t, false) }},
		{"expired_build", func(t *testing.T) { testReplayBuildFailure(t, true) }},
		{"superseded_build", testReplaySupersededBuild},
		{"same_floor_new_sample", testReplaySameFloor},
		{"health_interposition", testReplayHealthInterposition},
		{"summary_then_full", testReplaySummaryThenFull},
		{"two_separately_aging_drops", testReplayTwoAgingDrops},
		{"quiet_sample_after_cutoff", testReplayQuietAfterCutoff},
		{"same_identity_replacement", testReplaySameIdentityReplacement},
		{"route_removal_no_replay", testReplayRouteRemoval},
	}
	for _, arm := range arms {
		t.Run(arm.name, arm.run)
	}
}

// pauseHandlerHandoff blocks the first route-pressure observation at the
// forwarder's common handoff: after its guarded raw row was copied and the
// raw guards released, before the row is applied to the route's pressure
// ledger. It never blocks inside a lock, and the clock stays non-blocking.
func pauseHandlerHandoff(t *testing.T, f *handlerPressureFixture) (reached <-chan struct{}, release func()) {
	t.Helper()
	entered, opened := make(chan struct{}), make(chan struct{})
	var armed atomic.Bool
	var once sync.Once
	armed.Store(true)
	f.fwd.SetRouteObservationHookForTest(func(string, uint64) {
		if !armed.Swap(false) {
			return
		}
		close(entered)
		<-opened
	})
	release = func() { once.Do(func() { close(opened) }) }
	t.Cleanup(func() { release(); f.fwd.SetRouteObservationHookForTest(nil) })
	return entered, release
}

func waitHandlerHandoff(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// TestVPNStatusHandlerRoutePressureObservationOrder forces the two R8
// counterexamples through the real handlers: an older observation is paused
// after its guarded raw copy, a newer observation accepts one real drop, and
// the older one resumes. The older read must never publish a mixed
// lifetime/recent pair (never 1/2 after one drop, never 0/1) and the retained
// replay window stays exactly once.
func TestVPNStatusHandlerRoutePressureObservationOrder(t *testing.T) {
	t.Run("older_health_paused_at_zero_then_admin", func(t *testing.T) {
		f := newHandlerPressureFixture(t)
		f.clock.Advance(handlerPressureStep)
		statusSampled := make(chan struct{})
		var sampledOnce sync.Once
		// StatusHook fires after the shared admin observation sampled its
		// routes; health (GetStatus) never runs it. Waiting for the whole HTTP
		// response would block the later problem-onset writer behind the
		// paused health reader's Service.mu.RLock.
		f.configure(func(context.Context) error { sampledOnce.Do(func() { close(statusSampled) }); return nil })
		entered, release := pauseHandlerHandoff(t, f)

		health, healthDone := httptest.NewRecorder(), make(chan struct{})
		go func() {
			defer close(healthDone)
			f.h.HealthHandler(health, httptest.NewRequest(http.MethodGet, "/api/health", nil))
		}()
		t.Cleanup(func() { release(); <-healthDone })
		waitHandlerHandoff(t, entered, "health observation at raw lifetime zero")

		f.injectDrop(t)
		admin, adminDone := httptest.NewRecorder(), make(chan struct{})
		go func() {
			defer close(adminDone)
			f.h.VPNStatusHandler(admin, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))
		}()
		t.Cleanup(func() { release(); <-adminDone })
		waitHandlerHandoff(t, statusSampled, "admin accepted the one-drop window")

		f.clock.Advance(handlerPressureStep)
		release()
		<-adminDone
		<-healthDone
		if health.Code != http.StatusOK || admin.Code != http.StatusOK {
			t.Fatalf("HTTP statuses health=%d admin=%d", health.Code, admin.Code)
		}
		first := admin.Header().Get("X-VPN-Sample-Version")
		lifetime, recent := decodeHandlerStatus(t, admin)
		assertHandlerPressure(t, lifetime, recent, 1, 1)

		f.clock.Advance(handlerPressureCacheTTL + handlerPressureStep)
		st, next := f.replayStatus(t, "/api/vpn/status")
		if first == "" || next == "" || next == first {
			t.Fatalf("not independent new-version samples: first=%q next=%q", first, next)
		}
		if len(st.AllRoutes) != 1 {
			t.Fatalf("expected the same live route: %+v", st.AllRoutes)
		}
		assertReplayPressure(t, &st, 1, 1, 1)
	})

	t.Run("older_admin_paused_at_zero_then_legacy", func(t *testing.T) {
		f := newHandlerPressureFixture(t)
		f.clock.Advance(handlerPressureStep)
		entered, release := pauseHandlerHandoff(t, f)

		admin, adminDone := httptest.NewRecorder(), make(chan struct{})
		go func() {
			defer close(adminDone)
			f.h.VPNStatusHandler(admin, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))
		}()
		t.Cleanup(func() { release(); <-adminDone })
		waitHandlerHandoff(t, entered, "admin observation at raw lifetime zero")

		f.injectDrop(t)
		legacy := f.fwd.InspectRoutes()
		if len(legacy) != 1 || legacy[0].Stats.QueueFullDrops != 1 || legacy[0].Stats.QueueFullDropsRecent != 1 {
			t.Fatalf("competing legacy observation did not accept one drop: %+v", legacy)
		}
		f.clock.Advance(time.Millisecond)
		release()
		<-adminDone
		old := admin.Header().Get("X-VPN-Sample-Version")
		if admin.Code != http.StatusOK || old == "" {
			t.Fatalf("admin HTTP status=%d version=%q", admin.Code, old)
		}
		lifetime, recent := decodeHandlerStatus(t, admin)
		if (lifetime != 0 || recent != 0) && (lifetime != 1 || recent != 1) {
			t.Fatalf("impossible older DTO lifetime/recent=%d/%d (never 0/1)", lifetime, recent)
		}
		if lifetime != 1 || recent != 1 {
			t.Fatalf("forced schedule = %d/%d, want the coherent recapture 1/1", lifetime, recent)
		}
		if next := f.next(t, 1, 1, 1); next == "" || next == old {
			t.Fatalf("not independent new-version samples: old=%q next=%q", old, next)
		}
	})
}

// TestHealthProjectionSelectorLegacyRecordsForAdminReplay pins the projection
// placement: public health and internal GetStatus keep the legacy
// latest-window answer and still record the accepted window into the shared
// ledger, while the protected status paths (including sharing disabled) project
// the retained replay window. The public HealthResponse shape is unchanged.
func TestHealthProjectionSelectorLegacyRecordsForAdminReplay(t *testing.T) {
	f := newHandlerPressureFixture(t)
	f.triggerDrop(t)

	rec := httptest.NewRecorder()
	f.h.HealthHandler(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health HTTP status = %d", rec.Code)
	}
	var shape map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &shape); err != nil {
		t.Fatalf("decode health body: %v (%s)", err, rec.Body.String())
	}
	for _, forbidden := range []string{"all_routes", "problem_routes", "forwarder_route_queues"} {
		if _, present := shape[forbidden]; present {
			t.Fatalf("public health response gained %q: %s", forbidden, rec.Body.String())
		}
	}
	var healthResp HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &healthResp); err != nil || healthResp.Status != "ok" {
		t.Fatalf("public HealthResponse = %+v err=%v", healthResp, err)
	}

	// A later quiet legacy read through the internal GetStatus DTO sees only
	// the latest window: the drop is lifetime history, not current pressure.
	f.clock.Advance(handlerPressureStep)
	st, err := f.h.vpnSvc.GetStatus(context.Background())
	if err != nil {
		t.Fatalf("GetStatus: %v", err)
	}
	if len(st.AllRoutes) != 1 || st.AllRoutes[0].Drops != 1 || st.AllRoutes[0].QueueFullDropsRecent != 0 {
		t.Fatalf("internal legacy health routes = %+v, want lifetime 1 recent 0", st.AllRoutes)
	}

	// The protected admin path still projects the window the health read
	// recorded, and the sharing-disabled protected path selects replay too.
	shared, version := f.replayStatus(t, "/api/vpn/status")
	if version == "" {
		t.Fatal("protected status missing sample version")
	}
	assertReplayPressure(t, &shared, 1, 1, 1)

	f.h.vpnSvc.SetViewerSampleSharingEnabledForTest(false)
	unshared, _ := f.replayStatus(t, "/api/vpn/status")
	assertReplayPressure(t, &unshared, 1, 1, 1)
}
