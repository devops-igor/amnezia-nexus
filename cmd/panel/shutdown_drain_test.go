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

// teardownObservationWindow is how long a test lets the teardown run while the
// work it must wait for is still in flight. It only decides when the test
// releases that work; the assertion itself is causal, because the blocked
// handler or worker records the violation if a resource is released under it.
const teardownObservationWindow = 200 * time.Millisecond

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

// TestServePanelKeepsResourcesOpenForAdmittedHandlerPastHTTPAllowance proves the
// SSH pool and the VPN service are not released while a handler admitted before
// the shutdown is still running, even when net/http's own allowance has already
// expired. A VLESS replacement stages the existing container and rolls back over
// the same pooled transport, so releasing it under that handler can leave the
// remote node with the old container stopped and no verified replacement.
func TestServePanelKeepsResourcesOpenForAdmittedHandlerPastHTTPAllowance(t *testing.T) {
	log := &teardownLog{}
	rt, released := newTestRuntime(log)
	tracker := newHandlerTracker()
	rt.handlers = tracker

	admitted := make(chan struct{})
	release := make(chan struct{})
	handler := tracker.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(admitted)
		select {
		case <-release:
		case <-released.ch:
			// Recorded from inside the admitted handler, so this is evidence that
			// the release happened while it was still running, however the
			// teardown got there.
			log.record("released-under-handler")
		}
		log.record("handler-finished")
	}))
	go handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/servers/7/install", nil))
	<-admitted

	startErr := errors.New("listen tcp 0.0.0.0:5000: bind: address already in use")
	rt.server = &fakeHTTPServer{log: log, startErr: startErr, shutdownErr: context.DeadlineExceeded}

	done := make(chan error, 1)
	go func() { done <- servePanel(context.Background(), rt) }()

	// The HTTP allowance has expired with the handler still admitted. Let the
	// teardown run for the observation window: a release in that window is the
	// defect, and the handler reports it whether or not it lands in the window.
	select {
	case <-released.ch:
		t.Errorf("a resource was released while an admitted handler was still running")
	case <-time.After(teardownObservationWindow):
	}

	close(release)

	select {
	case err := <-done:
		if !errors.Is(err, startErr) {
			t.Fatalf("servePanel returned %v, want the HTTP server error %v", err, startErr)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("servePanel did not return after the admitted handler finished")
	}

	if log.has("released-under-handler") {
		t.Errorf("SSH pool or VPN released under the admitted handler: %q", log.order())
	}
	// The handler finished before the supervisor was stopped and before the pool
	// was closed: the drain held the resources open for it.
	if got, want := log.order(), "http,handler-finished,supervisor,vpn,pool"; got != want {
		t.Fatalf("teardown order was %q, want %q", got, want)
	}
}

// TestServePanelHandlerDrainIsBoundedAndReported keeps the drain from becoming a
// hang: a handler that never returns must not stop the process forever, and the
// release that follows it has to be reported rather than silent.
func TestServePanelHandlerDrainIsBoundedAndReported(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	log := &teardownLog{}
	rt, _ := newTestRuntime(log)
	tracker := newHandlerTracker()
	rt.handlers = tracker

	admitted := make(chan struct{})
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	handler := tracker.Wrap(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		close(admitted)
		<-release
	}))
	go handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/servers/7/install", nil))
	<-admitted

	startErr := errors.New("listen tcp 0.0.0.0:5000: bind: address already in use")
	rt.server = &fakeHTTPServer{log: log, startErr: startErr, shutdownErr: context.DeadlineExceeded}
	rt.allowances = shutdownAllowances{HandlerDrain: 20 * time.Millisecond}

	err := servePanel(context.Background(), rt)

	if !errors.Is(err, startErr) {
		t.Fatalf("servePanel returned %v, want the HTTP server error %v", err, startErr)
	}
	if !strings.Contains(logs.String(), "outlived the drain allowance") {
		t.Fatalf("the teardown did not report the expired handler drain; log: %s", logs.String())
	}
	if got := log.order(); got != "http,supervisor,vpn,pool" {
		t.Fatalf("teardown order was %q, want %q once the drain bound expired", got, "http,supervisor,vpn,pool")
	}
}

// TestServePanelJoinsSupervisorWorkersBeforeReleasingResources proves the error
// exit path waits for the real supervisor's worker group, not merely for its stop
// hooks. Supervisor.Stop cancels and fires hooks, while only Start returns after
// its workers finish; VPN and SSH must not be released before that.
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
	<-workerCancelled   // it was signalled and is still working

	select {
	case <-released.ch:
		t.Errorf("VPN or SSH released while a supervisor worker was still running")
	case <-time.After(teardownObservationWindow):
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

// TestServePanelSupervisorJoinIsBoundedAndReported keeps the join from becoming a
// hang: a worker that ignores cancellation must not stop the process forever, and
// the release that follows it has to be reported rather than silent.
func TestServePanelSupervisorJoinIsBoundedAndReported(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	log := &teardownLog{}
	rt, _ := newTestRuntime(log)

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
		t.Fatal("servePanel did not return after the join bound expired")
	}

	if !errors.Is(err, startErr) {
		t.Fatalf("servePanel returned %v, want the HTTP server error %v", err, startErr)
	}
	if !strings.Contains(logs.String(), "outlived the join allowance") {
		t.Fatalf("the teardown did not report the expired supervisor join; log: %s", logs.String())
	}
	if got := log.order(); got != "http,vpn,pool" {
		t.Fatalf("teardown order was %q, want %q once the join bound expired", got, "http,vpn,pool")
	}
}
