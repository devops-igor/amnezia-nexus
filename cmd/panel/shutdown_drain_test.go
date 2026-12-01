package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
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

// TestServePanelWaitsForAdmittedHandlerSettlement is the settled case for admitted
// work: the panel stops admission, waits for the handler to finish on its own, and
// only then releases the dependencies in order. The handler is never canceled,
// because its last steps may be the durable record of a verified replacement.
func TestServePanelWaitsForAdmittedHandlerSettlement(t *testing.T) {
	log := &teardownLog{}
	rt, released := newTestRuntime(log)
	tracker := newHandlerTracker()
	rt.handlers = tracker
	pool := rt.pool.(*fakePool)

	admitted := make(chan struct{})
	release := make(chan struct{})
	canceledAtExit := make(chan bool, 1)
	handler := tracker.Wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(admitted)
		select {
		case <-release:
		case <-released.ch:
			log.record("released-under-handler")
		}
		canceledAtExit <- r.Context().Err() != nil
		log.record("handler-finished")
	}))
	go handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/servers/7/install", nil))
	<-admitted

	startErr := errors.New("listen tcp 0.0.0.0:5000: bind: address already in use")
	shutdownStarted := make(chan struct{})
	rt.server = &fakeHTTPServer{
		log:             log,
		startErr:        startErr,
		shutdownErr:     context.DeadlineExceeded,
		shutdownStarted: shutdownStarted,
	}
	rt.allowances = shutdownAllowances{HTTPDrain: 20 * time.Millisecond, HandlerSettlement: 10 * time.Second}

	done := make(chan error, 1)
	go func() { done <- servePanel(context.Background(), rt) }()

	<-shutdownStarted
	if log.has("vpn") || log.has("pool") {
		t.Fatalf("resources released while an admitted handler was still running: %q", log.order())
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

	if wasCanceled := <-canceledAtExit; wasCanceled {
		t.Error("the shutdown canceled the admitted handler instead of waiting for it")
	}
	if log.has("released-under-handler") {
		t.Errorf("a dependency was released before the admitted handler finished: %q", log.order())
	}
	if got, want := log.order(), "http,handler-finished,supervisor,vpn,pool"; got != want {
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

// installNode is the node an install has just replaced: its port is what the node
// is actually running, and the durable record has to agree with it after shutdown.
type installNode struct {
	mu   sync.Mutex
	port int
}

func (n *installNode) setPort(port int) {
	n.mu.Lock()
	n.port = port
	n.mu.Unlock()
}

func (n *installNode) currentPort() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.port
}

// TestShutdownDoesNotCancelADurableInstallRecord is the regression for the
// cancellation that used to run at shutdown.
//
// The admitted install has already replaced and verified its container, so the node
// is running on the new port. Its last step is the slow durable write that records
// that port for the panel. Canceling the request to shorten the exit kills exactly
// that write: the handler returns, the shutdown looks settled and reports a clean
// stop, and the durable record keeps the old port while the node serves the new
// one. The teardown must wait for the write instead.
func TestShutdownDoesNotCancelADurableInstallRecord(t *testing.T) {
	_, dbPath, secretKey := lifecycleEnv(t)
	db, err := database.Open(dbPath, secretKey)
	if err != nil {
		t.Fatalf("failed to open the test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	const (
		oldPort = 22
		newPort = 2200
	)
	node := &installNode{port: oldPort}
	serverID, err := db.CreateServer(context.Background(), &models.Server{
		Name:    "verified-install",
		Host:    "192.0.2.44",
		SSHPort: oldPort,
		SSHUser: "root",
	})
	if err != nil {
		t.Fatalf("failed to seed the server record: %v", err)
	}

	log := &teardownLog{}
	rt, _ := newTestRuntime(log)
	tracker := newHandlerTracker()
	rt.handlers = tracker

	admitted := make(chan struct{})
	gate := make(chan struct{}) // the slow final record
	recorded := make(chan error, 1)
	canceledAtRecord := make(chan bool, 1)

	handler := tracker.Wrap(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		reqCtx := r.Context()
		// The replacement is verified and live on the node.
		node.setPort(newPort)
		close(admitted)
		select {
		case <-gate: // the record write takes its time
		case <-reqCtx.Done(): // a shutdown that cancels finalization
		}
		canceledAtRecord <- reqCtx.Err() != nil
		recorded <- db.UpdateServer(reqCtx, serverID, map[string]any{"ssh_port": node.currentPort()})
	}))
	go handler.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/api/servers/7/install", nil))
	<-admitted

	startErr := errors.New("listen tcp 0.0.0.0:5000: bind: address already in use")
	rt.server = &fakeHTTPServer{log: log, startErr: startErr, shutdownErr: context.DeadlineExceeded}
	rt.allowances = shutdownAllowances{HTTPDrain: 20 * time.Millisecond, HandlerSettlement: 10 * time.Second}

	done := make(chan error, 1)
	go func() { done <- servePanel(context.Background(), rt) }()

	var runErr error
	select {
	case runErr = <-done:
		// The teardown finished while the record was still unwritten, which means it
		// released the handler instead of waiting for it.
	case <-time.After(settlementObservationWindow):
		// The teardown is waiting for the admitted install: let the record be written.
		close(gate)
		select {
		case runErr = <-done:
		case <-time.After(20 * time.Second):
			t.Fatal("servePanel did not return after the install record was written")
		}
	}

	if !errors.Is(runErr, startErr) {
		t.Fatalf("servePanel returned %v, want the HTTP server error %v", runErr, startErr)
	}
	if wasCanceled := <-canceledAtRecord; wasCanceled {
		t.Error("shutdown canceled the admitted install before it wrote its final record")
	}
	if writeErr := <-recorded; writeErr != nil {
		t.Fatalf("the durable install record was not written: %v", writeErr)
	}

	persisted, err := db.GetServer(context.Background(), serverID)
	if err != nil {
		t.Fatalf("failed to read the server record back: %v", err)
	}
	if persisted.SSHPort != node.currentPort() {
		t.Fatalf("durable record keeps port %d while the node runs on %d", persisted.SSHPort, node.currentPort())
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
