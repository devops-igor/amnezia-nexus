package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/service"
)

// settlementObservationWindow is how long a test lets the teardown run before it
// inspects the dependencies when the expiry path is the subject. The assertions
// read durable state (closed / abandoned / stopped) and the recorded order, so the
// window only decides when the test looks.
const settlementObservationWindow = 250 * time.Millisecond

// TestHandlerTrackerWaitsForAdmittedHandlers covers the record the teardown
// consults: an idle tracker is idle, an admitted handler keeps it busy, and once
// that handler returns the tracker reports idle again.
func TestHandlerTrackerWaitsForAdmittedHandlers(t *testing.T) {
	tracker := newHandlerTracker()
	if !tracker.Wait(context.Background()) {
		t.Fatal("an idle tracker did not report idle")
	}

	admitted := make(chan struct{})
	release := make(chan struct{})
	handler := tracker.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(admitted)
		<-release
	}))
	go handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	<-admitted

	if got := tracker.InFlight(); got != 1 {
		t.Fatalf("tracker reports %d admitted handler(s), want 1", got)
	}
	// An already-canceled context answers "is the server idle now?" with the
	// current state, so this needs no clock.
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if tracker.Wait(cancelled) {
		t.Fatal("the tracker reported idle while a handler was still admitted")
	}

	close(release)
	if !tracker.Wait(context.Background()) {
		t.Fatal("the tracker never reported idle after the admitted handler finished")
	}
	if got := tracker.InFlight(); got != 0 {
		t.Fatalf("tracker reports %d admitted handler(s) after completion, want 0", got)
	}
}

// TestHandlerTrackerCancelsAdmittedRequests covers the panel's owned cancellation
// phase: the admitted request runs under a context the tracker can cancel, and its
// request values survive the wrapper.
func TestHandlerTrackerCancelsAdmittedRequests(t *testing.T) {
	type ctxKey string

	tracker := newHandlerTracker()
	requestCtx := make(chan context.Context, 1)
	settled := make(chan struct{})
	handler := tracker.Wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		requestCtx <- r.Context()
		<-r.Context().Done() // settles only when the panel cancels it
		close(settled)
	}))

	req := httptest.NewRequest(http.MethodPost, "/api/servers/7/install", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxKey("session"), "admin"))
	go handler.ServeHTTP(httptest.NewRecorder(), req)

	ctx := <-requestCtx
	if got := ctx.Value(ctxKey("session")); got != "admin" {
		t.Fatalf("the wrapped request lost its context values: %v", got)
	}
	if ctx.Err() != nil {
		t.Fatal("the admitted request was canceled before the teardown asked for it")
	}

	if cancelled := tracker.CancelAdmitted(); cancelled != 1 {
		t.Fatalf("CancelAdmitted reported %d canceled request(s), want 1", cancelled)
	}
	<-settled
	if ctx.Err() == nil {
		t.Fatal("the admitted request context was not canceled")
	}
	if !tracker.Wait(context.Background()) {
		t.Fatal("the tracker never reported settlement after the canceled request returned")
	}
}

// TestServePanelCancelsAdmittedHandlersAndWaitsForSettlement is the settled case
// for admitted work: a handler that never finishes on its own is canceled by the
// panel, settles against the still-open pool, and only then are the dependencies
// released in order.
func TestServePanelCancelsAdmittedHandlersAndWaitsForSettlement(t *testing.T) {
	log := &teardownLog{}
	rt, released := newTestRuntime(log)
	tracker := newHandlerTracker()
	rt.handlers = tracker
	pool := rt.pool.(*fakePool)

	admitted := make(chan struct{})
	handler := tracker.Wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(admitted)
		select {
		case <-r.Context().Done():
			log.record("handler-settled")
		case <-released.ch:
			log.record("released-under-handler")
		}
	}))
	go handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/servers/7/install", nil))
	<-admitted

	startErr := errors.New("listen tcp 0.0.0.0:5000: bind: address already in use")
	rt.server = &fakeHTTPServer{log: log, startErr: startErr}
	// A bound only keeps a broken cancellation phase from hanging the test: with
	// the cancellation working, the handler settles immediately.
	rt.allowances = shutdownAllowances{HandlerSettlement: 2 * time.Second}

	err := servePanel(context.Background(), rt)

	if !errors.Is(err, startErr) {
		t.Fatalf("servePanel returned %v, want the HTTP server error %v", err, startErr)
	}
	if log.has("released-under-handler") {
		t.Errorf("a dependency was released before the canceled handler settled: %q", log.order())
	}
	if got, want := log.order(), "http,handler-settled,supervisor,vpn,pool"; got != want {
		t.Fatalf("teardown order was %q, want %q", got, want)
	}
	if closed, abandoned := pool.state(); !closed || abandoned {
		t.Fatalf("pool state after settlement: closed=%v abandoned=%v, want closed and not abandoned", closed, abandoned)
	}
}

// TestServePanelReleasesEverythingWhenHandlersSettledOnTheirOwn is the plain
// settled control: nothing is in flight, the exit releases everything in order,
// returns the original error, and never cancels a request that already finished.
func TestServePanelReleasesEverythingWhenHandlersSettledOnTheirOwn(t *testing.T) {
	log := &teardownLog{}
	rt, _ := newTestRuntime(log)
	tracker := newHandlerTracker()
	rt.handlers = tracker
	pool := rt.pool.(*fakePool)

	admitted := make(chan struct{})
	release := make(chan struct{})
	canceledAtExit := make(chan bool, 1)
	handler := tracker.Wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(admitted)
		<-release
		canceledAtExit <- r.Context().Err() != nil
	}))
	go handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	<-admitted
	close(release)
	wasCanceled := <-canceledAtExit
	waitForTrackerIdle(t, tracker)

	startErr := errors.New("listen tcp 0.0.0.0:5000: bind: address already in use")
	rt.server = &fakeHTTPServer{log: log, startErr: startErr}

	if err := servePanel(context.Background(), rt); !errors.Is(err, startErr) {
		t.Fatalf("servePanel returned %v, want the HTTP server error %v", err, startErr)
	}
	if wasCanceled {
		t.Fatal("a request that finished before shutdown was canceled by the teardown")
	}
	if got, want := log.order(), "http,supervisor,vpn,pool"; got != want {
		t.Fatalf("teardown order was %q, want %q", got, want)
	}
	if closed, abandoned := pool.state(); !closed || abandoned {
		t.Fatalf("pool state after settlement: closed=%v abandoned=%v, want closed and not abandoned", closed, abandoned)
	}
	if calls := rt.vpn.(*fakeVPN).stopCalls.Load(); calls != 1 {
		t.Fatalf("VPN stop called %d time(s) on a settled exit, want 1", calls)
	}
}

// TestServePanelLeavesDependenciesOpenWhenHandlerSettlementExpires is the expiry
// regression for admitted work: the handler outlives the HTTP allowance, ignores
// its canceled context and outlives the settlement allowance too. The panel must
// leave the SSH pool and the VPN service open, report that once, and return the
// original error; releasing them here is what can cut a remote install in half.
func TestServePanelLeavesDependenciesOpenWhenHandlerSettlementExpires(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	log := &teardownLog{}
	rt, released := newTestRuntime(log)
	tracker := newHandlerTracker()
	rt.handlers = tracker
	pool := rt.pool.(*fakePool)

	admitted := make(chan struct{})
	neverSettles := make(chan struct{})
	t.Cleanup(func() { close(neverSettles) })
	handler := tracker.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(admitted)
		<-neverSettles // a stalled remote operation that does not observe cancellation
	}))
	go handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/servers/7/install", nil))
	<-admitted

	startErr := errors.New("listen tcp 0.0.0.0:5000: bind: address already in use")
	rt.server = &fakeHTTPServer{log: log, startErr: startErr, shutdownErr: context.DeadlineExceeded}
	rt.allowances = shutdownAllowances{
		HTTPDrain:         20 * time.Millisecond,
		HandlerSettlement: 30 * time.Millisecond,
	}

	err := servePanel(context.Background(), rt)

	if !errors.Is(err, startErr) {
		t.Fatalf("servePanel returned %v, want the HTTP server error %v", err, startErr)
	}
	if closed, abandoned := pool.state(); closed || !abandoned {
		t.Fatalf("pool state after an unsettled handler: closed=%v abandoned=%v, want open and abandoned", closed, abandoned)
	}
	if calls := rt.vpn.(*fakeVPN).stopCalls.Load(); calls != 0 {
		t.Fatalf("VPN stop called %d time(s) while a handler had not settled, want 0", calls)
	}
	select {
	case <-released.ch:
		t.Fatal("a dependency was released while a handler had not settled")
	case <-time.After(settlementObservationWindow):
	}
	assertSingleTimeoutReport(t, logs.String(), "admitted HTTP handler")
}

// TestServePanelLeavesDependenciesOpenWhenSupervisorJoinExpires is the expiry
// regression for the supervisor: the real worker group does not finish within the
// join allowance, so VPN and SSH stay open and the timeout is reported once with
// the original error preserved.
func TestServePanelLeavesDependenciesOpenWhenSupervisorJoinExpires(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	log := &teardownLog{}
	rt, released := newTestRuntime(log)
	pool := rt.pool.(*fakePool)

	sup := service.NewSupervisor()
	neverReleased := make(chan struct{})
	t.Cleanup(func() { close(neverReleased) })
	workerStarted := make(chan struct{})
	sup.Register("stubborn-worker", func(context.Context) error {
		close(workerStarted)
		<-neverReleased
		return nil
	})

	startErr := errors.New("listen tcp 0.0.0.0:5000: bind: address already in use")
	startTrigger := make(chan struct{})
	rt.server = &fakeHTTPServer{log: log, startErr: startErr, startBlock: startTrigger}
	rt.supervisor = sup
	rt.allowances = shutdownAllowances{SupervisorJoin: 50 * time.Millisecond}

	done := make(chan error, 1)
	go func() { done <- servePanel(context.Background(), rt) }()

	// The worker must be admitted before the exit starts, otherwise cancellation
	// reaches it first and the join legitimately completes without waiting.
	<-workerStarted
	close(startTrigger)

	var err error
	select {
	case err = <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("servePanel did not return after the join allowance expired")
	}

	if !errors.Is(err, startErr) {
		t.Fatalf("servePanel returned %v, want the HTTP server error %v", err, startErr)
	}
	if closed, abandoned := pool.state(); closed || !abandoned {
		t.Fatalf("pool state after an unsettled supervisor worker: closed=%v abandoned=%v, want open and abandoned", closed, abandoned)
	}
	if calls := rt.vpn.(*fakeVPN).stopCalls.Load(); calls != 0 {
		t.Fatalf("VPN stop called %d time(s) while a supervisor worker had not settled, want 0", calls)
	}
	select {
	case <-released.ch:
		t.Fatal("a dependency was released while a supervisor worker had not settled")
	case <-time.After(settlementObservationWindow):
	}
	assertSingleTimeoutReport(t, logs.String(), "supervised worker(s)")
}

// TestServePanelJoinsSupervisorWorkersBeforeReleasingResources proves a settled
// supervisor worker is joined before release: the real worker group records its
// own settlement and the dependencies follow it.
func TestServePanelJoinsSupervisorWorkersBeforeReleasingResources(t *testing.T) {
	log := &teardownLog{}
	rt, released := newTestRuntime(log)

	sup := service.NewSupervisor()
	workerStarted := make(chan struct{})
	workerCancelled := make(chan struct{})
	release := make(chan struct{})
	sup.Register("gated-reconciler", func(ctx context.Context) error {
		close(workerStarted)
		<-ctx.Done()
		close(workerCancelled)
		select {
		case <-release:
		case <-released.ch:
			// Recorded from inside the running worker: evidence that VPN or SSH
			// was released while it was still doing its work.
			log.record("released-under-worker")
		}
		log.record("worker-settled")
		return nil
	})

	startErr := errors.New("listen tcp 0.0.0.0:5000: bind: address already in use")
	startTrigger := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	rt.server = &fakeHTTPServer{log: log, startErr: startErr, startBlock: startTrigger}
	rt.supervisor = sup
	rt.cancelBackground = cancel

	done := make(chan error, 1)
	go func() { done <- servePanel(ctx, rt) }()

	<-workerStarted
	close(startTrigger) // the listener now fails, before the worker settles
	<-workerCancelled   // it was signaled and is still working

	select {
	case <-released.ch:
		t.Error("VPN or SSH released while a supervisor worker was still running")
	case <-time.After(settlementObservationWindow):
	}

	close(release)

	select {
	case err := <-done:
		if !errors.Is(err, startErr) {
			t.Fatalf("servePanel returned %v, want the HTTP server error %v", err, startErr)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("servePanel did not return after the supervisor worker settled")
	}

	if log.has("released-under-worker") {
		t.Errorf("VPN or SSH released under the running supervisor worker: %q", log.order())
	}
	if got, want := log.order(), "http,worker-settled,vpn,pool"; got != want {
		t.Fatalf("teardown order was %q, want %q", got, want)
	}
}

// assertSingleTimeoutReport requires exactly one report line that names what was
// left open and the unsettled consumer, and requires that the run did not claim a
// clean stop.
func assertSingleTimeoutReport(t *testing.T, logs, unsettled string) {
	t.Helper()
	if got := strings.Count(logs, "leaving the SSH pool and the VPN service open"); got != 1 {
		t.Fatalf("timeout report appeared %d time(s), want exactly 1; log: %s", got, logs)
	}
	if !strings.Contains(logs, unsettled) {
		t.Fatalf("timeout report does not name the unsettled consumer %q; log: %s", unsettled, logs)
	}
	if strings.Contains(logs, "stopped cleanly") {
		t.Fatalf("an unsettled shutdown claimed a clean stop; log: %s", logs)
	}
}

// waitForTrackerIdle blocks until the tracker reports no admitted handler, so a
// test can start the teardown after a handler has genuinely finished.
func waitForTrackerIdle(t *testing.T, tracker *handlerTracker) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for tracker.InFlight() != 0 {
		if time.Now().After(deadline) {
			t.Fatalf("handler did not finish: %d still admitted", tracker.InFlight())
		}
		time.Sleep(time.Millisecond)
	}
}
