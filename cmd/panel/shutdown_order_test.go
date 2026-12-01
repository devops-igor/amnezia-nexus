package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// teardownLog records the order in which teardown steps ran. It is read from the
// test while servePanel is still running, so it carries its own lock.
type teardownLog struct {
	mu    sync.Mutex
	steps []string
}

func (l *teardownLog) record(step string) {
	l.mu.Lock()
	l.steps = append(l.steps, step)
	l.mu.Unlock()
}

func (l *teardownLog) order() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.steps, ",")
}

func (l *teardownLog) has(step string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, recorded := range l.steps {
		if recorded == step {
			return true
		}
	}
	return false
}

// fakeHTTPServer stands in for router.Server. It either fails to start (an error
// exit path) or stays up until the context ends. Shutdown models net/http in the
// case that matters here: its allowance can expire while a handler is still
// admitted, and it returns that deadline error without waiting for the handler.
type fakeHTTPServer struct {
	log             *teardownLog
	startErr        error
	shutdownErr     error
	startBlock      <-chan struct{}
	shutdownStarted chan struct{}
	once            sync.Once
}

func (s *fakeHTTPServer) Start() error {
	if s.startBlock != nil {
		<-s.startBlock
	}
	return s.startErr
}

func (s *fakeHTTPServer) Shutdown(context.Context) error {
	s.log.record("http")
	if s.shutdownStarted != nil {
		s.once.Do(func() { close(s.shutdownStarted) })
	}
	return s.shutdownErr
}

// fakeSupervisor stands in for service.Supervisor: it either returns its own
// failure immediately, or runs until the teardown stops it.
type fakeSupervisor struct {
	log      *teardownLog
	startErr error
	// nilStart makes Start return nil immediately, which is what the supervisor
	// looks like when its worker loops finish on their own.
	nilStart bool

	stopCh   chan struct{}
	stopOnce sync.Once
	started  chan struct{}
	startOce sync.Once

	mu             sync.Mutex
	backgroundCtx  context.Context
	stopCtxErr     error
	stopBudget     time.Duration
	sawCanceledCtx bool
}

func newFakeSupervisor(log *teardownLog) *fakeSupervisor {
	return &fakeSupervisor{log: log, stopCh: make(chan struct{}), started: make(chan struct{})}
}

func (s *fakeSupervisor) Start(ctx context.Context) error {
	s.mu.Lock()
	s.backgroundCtx = ctx
	s.mu.Unlock()
	s.startOce.Do(func() { close(s.started) })

	if s.startErr != nil {
		return s.startErr
	}
	if s.nilStart {
		return nil
	}
	<-s.stopCh
	return nil
}

func (s *fakeSupervisor) Stop(ctx context.Context) error {
	s.mu.Lock()
	s.stopCtxErr = ctx.Err()
	if deadline, ok := ctx.Deadline(); ok {
		s.stopBudget = time.Until(deadline)
	}
	if s.backgroundCtx != nil && s.backgroundCtx.Err() != nil {
		s.sawCanceledCtx = true
	}
	s.mu.Unlock()

	s.log.record("supervisor")
	s.stopOnce.Do(func() { close(s.stopCh) })
	return nil
}

// stopContext reports the state of the context handed to Stop: an error means
// the budget was already spent when Stop was called.
func (s *fakeSupervisor) stopContext() (error, time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stopCtxErr, s.stopBudget
}

// backgroundCanceledAtStop reports whether the context the supervisor was
// started with had already been canceled when Stop was called.
func (s *fakeSupervisor) backgroundCanceledAtStop() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sawCanceledCtx
}

// releaseSignal fires when one of the resources the teardown releases is
// actually released. A test hands it to the blocked handler or worker, which
// records the violation if the release happened while it was still running: that
// makes "released under live work" a causal observation instead of a timing
// guess.
type releaseSignal struct {
	once sync.Once
	ch   chan struct{}
}

func newReleaseSignal() *releaseSignal {
	return &releaseSignal{ch: make(chan struct{})}
}

func (s *releaseSignal) fire() {
	if s == nil {
		return
	}
	s.once.Do(func() { close(s.ch) })
}

// fakeVPN stands in for the VPN service. It can model the policy data path and
// WAN device the service owns even when the ingress data plane never started, so
// a test can prove that releasing them happens before the pool close.
type fakeVPN struct {
	log *teardownLog

	stopCalls  atomic.Int32
	policyDone chan struct{}
	policyOnce sync.Once
	released   *releaseSignal
}

func (v *fakeVPN) Stop() error {
	v.log.record("vpn")
	v.stopCalls.Add(1)
	v.released.fire()
	if v.policyDone != nil {
		v.policyOnce.Do(func() { close(v.policyDone) })
	}
	return nil
}

type fakePool struct {
	log      *teardownLog
	released *releaseSignal

	mu        sync.Mutex
	closed    bool
	abandoned bool
}

func (p *fakePool) Close() error {
	p.mu.Lock()
	alreadyClosed := p.closed
	p.closed = true
	p.mu.Unlock()
	if alreadyClosed {
		return nil
	}
	p.log.record("pool")
	p.released.fire()
	return nil
}

// Abandon records that the teardown deliberately left the pool open for process
// exit instead of releasing it under an unsettled consumer.
func (p *fakePool) Abandon() {
	p.mu.Lock()
	p.abandoned = true
	p.mu.Unlock()
}

func (p *fakePool) state() (closed, abandoned bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed, p.abandoned
}

// newTestRuntime wires the fakes around one log with every teardown step
// present, so a test replaces only what it exercises. The returned signal fires
// when the VPN or the pool is released.
func newTestRuntime(log *teardownLog) (panelRuntime, *releaseSignal) {
	released := newReleaseSignal()
	rt := panelRuntime{
		server:           &fakeHTTPServer{log: log},
		supervisor:       newFakeSupervisor(log),
		vpn:              &fakeVPN{log: log, released: released},
		pool:             &fakePool{log: log, released: released},
		handlers:         newHandlerTracker(),
		cancelBackground: func() {},
	}
	return rt, released
}

// TestServePanelErrorExitRunsOrderedTeardown proves the error exit path releases
// every resource in the one agreed order and still returns the error that caused
// the exit.
func TestServePanelErrorExitRunsOrderedTeardown(t *testing.T) {
	log := &teardownLog{}
	startErr := errors.New("listen tcp 0.0.0.0:5000: bind: address already in use")

	rt, _ := newTestRuntime(log)
	rt.server = &fakeHTTPServer{log: log, startErr: startErr}

	err := servePanel(context.Background(), rt)

	if !errors.Is(err, startErr) {
		t.Fatalf("servePanel returned %v, want the HTTP server error %v", err, startErr)
	}
	if got := log.order(); got != "http,supervisor,vpn,pool" {
		t.Fatalf("teardown order was %q, want %q", got, "http,supervisor,vpn,pool")
	}
}

// TestServePanelSupervisorErrorExitUsesTheSameTeardown covers the other terminal
// error: whichever loop fails first, the cleanup and the returned error are the
// same, and the supervisor stop still receives a usable budget of its own.
func TestServePanelSupervisorErrorExitUsesTheSameTeardown(t *testing.T) {
	log := &teardownLog{}
	startErr := errors.New("worker crashed")

	rt, _ := newTestRuntime(log)
	sup := newFakeSupervisor(log)
	sup.startErr = startErr
	rt.supervisor = sup

	err := servePanel(context.Background(), rt)

	if !errors.Is(err, startErr) {
		t.Fatalf("servePanel returned %v, want the supervisor error %v", err, startErr)
	}
	if got := log.order(); got != "http,supervisor,vpn,pool" {
		t.Fatalf("teardown order was %q, want %q", got, "http,supervisor,vpn,pool")
	}
	stopCtxErr, budget := sup.stopContext()
	if stopCtxErr != nil {
		t.Fatalf("supervisor Stop received an already-canceled context: %v", stopCtxErr)
	}
	if budget <= 0 {
		t.Fatalf("supervisor Stop received no remaining budget: %s", budget)
	}
}

// TestServePanelCancelsBackgroundContextBeforeStoppingSupervisor covers the
// adjacent window in the same finding: a worker admitted between Stop and the
// worker group's own registration still has to see cancellation, otherwise the
// join waits for work that was never told to stop. The context the supervisor is
// started with must therefore be canceled before it is signaled.
func TestServePanelCancelsBackgroundContextBeforeStoppingSupervisor(t *testing.T) {
	log := &teardownLog{}
	rt, _ := newTestRuntime(log)

	sup := newFakeSupervisor(log)
	rt.supervisor = sup
	ctx, cancel := context.WithCancel(context.Background())
	rt.cancelBackground = cancel

	// The listener fails only after the supervisor has captured its context, so
	// the observation inside Stop is about ordering, not about scheduling.
	startTrigger := make(chan struct{})
	rt.server = &fakeHTTPServer{log: log, startErr: errors.New("bind failed"), startBlock: startTrigger}

	done := make(chan error, 1)
	go func() { done <- servePanel(ctx, rt) }()

	<-sup.started
	close(startTrigger)

	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal("servePanel did not return")
	}

	if !sup.backgroundCanceledAtStop() {
		t.Fatal("the background context was not canceled before the supervisor was signaled")
	}
}

// TestServePanelManagementOnlyExitReleasesVPNPolicyState proves the teardown
// always calls the VPN service's stop path. Management-only is the shipped
// configuration in which the ingress data plane never starts, yet policy routing
// can still be activated from Settings: the service's Stop releases the policy
// scheduler and the WAN INPUT rules before its own running guard, so skipping it
// would leave that state behind after exit.
func TestServePanelManagementOnlyExitReleasesVPNPolicyState(t *testing.T) {
	log := &teardownLog{}

	rt, _ := newTestRuntime(log)
	vpn := &fakeVPN{log: log, policyDone: make(chan struct{})}
	rt.vpn = vpn

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := servePanel(ctx, rt); err != nil {
		t.Fatalf("cancelled panel returned %v, want nil", err)
	}

	if got := vpn.stopCalls.Load(); got != 1 {
		t.Fatalf("VPN stop called %d time(s), want exactly 1", got)
	}
	select {
	case <-vpn.policyDone:
	default:
		t.Fatal("VPN policy data path and WAN state were not released")
	}
	if got := log.order(); got != "http,supervisor,vpn,pool" {
		t.Fatalf("teardown order was %q, want %q (VPN released before the pool)", got, "http,supervisor,vpn,pool")
	}
}

// TestServePanelShutsDownWhenTheSupervisorStopsWithoutAnError is the regression for
// a supervisor that finishes its worker loops and returns nil — what exhausted
// restart limits look like. The panel used to ignore that result and keep serving
// HTTP with no background services. A nil termination has to run the same ordered
// teardown, and it is reported as unexpected rather than as a stop we asked for.
func TestServePanelShutsDownWhenTheSupervisorStopsWithoutAnError(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	log := &teardownLog{}
	rt, _ := newTestRuntime(log)
	sup := newFakeSupervisor(log)
	sup.nilStart = true // the worker loops finished; Start returns nil
	rt.supervisor = sup

	done := make(chan error, 1)
	go func() { done <- servePanel(context.Background(), rt) }()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("servePanel returned %v, want nil for a supervisor that stopped without an error", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("servePanel kept serving after the supervisor returned nil; the termination was dropped")
	}

	if got, want := log.order(), "http,supervisor,vpn,pool"; got != want {
		t.Fatalf("teardown order was %q, want %q", got, want)
	}
	if !strings.Contains(logs.String(), "Background supervisor stopped on its own") {
		t.Fatalf("the unexpected supervisor stop was not reported; log: %s", logs.String())
	}
	if strings.Contains(logs.String(), "background supervisor error") {
		t.Fatalf("a nil termination was reported as a supervisor error; log: %s", logs.String())
	}
}

// TestRunClosesTheSSHPoolOnShutdown proves the process's single pool is released
// before run returns. The live-pool count is the observable the pool keeps for
// exactly this question: a pool whose lifecycles are still running is counted,
// and a closed one is not.
func TestRunClosesTheSSHPoolOnShutdown(t *testing.T) {
	lifecycleEnv(t)
	port := freePort(t)

	poolsBefore := ssh.LivePoolCount()
	cancel, errCh := runPanel(t, port)

	// Wait until the panel is actually serving, which is past every startup step
	// that owns a resource. This is a bounded readiness wait, not the closure
	// proof: the assertions below are what prove the pool stopped, and they need
	// no clock.
	waitForListening(t, port)

	if got := ssh.LivePoolCount(); got <= poolsBefore {
		t.Fatalf("serving panel owns no SSH pool: %d live pool(s), want more than %d", got, poolsBefore)
	}

	stopPanel(t, cancel, errCh)

	if got := ssh.LivePoolCount(); got != poolsBefore {
		t.Fatalf("run() returned with %d SSH pool(s) still running, want %d", got, poolsBefore)
	}
}

// waitForListening blocks until the panel answers on port, so a test never
// cancels a half-started process.
func waitForListening(t *testing.T, port string) {
	t.Helper()
	addr := net.JoinHostPort("127.0.0.1", port)
	deadline := time.Now().Add(20 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the panel never started listening on %s: %v", addr, err)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
