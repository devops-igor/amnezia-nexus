package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// teardownLog records the order in which teardown steps ran.
type teardownLog struct {
	steps []string
}

func (l *teardownLog) record(step string) {
	l.steps = append(l.steps, step)
}

func (l *teardownLog) order() string {
	return strings.Join(l.steps, ",")
}

// fakeHTTPServer stands in for router.Server: it either fails to start (the
// error exit path) or stays up until the context ends.
type fakeHTTPServer struct {
	log      *teardownLog
	startErr error
}

func (s *fakeHTTPServer) Start() error {
	if s.startErr != nil {
		return s.startErr
	}
	return nil
}

func (s *fakeHTTPServer) Shutdown(context.Context) error {
	s.log.record("http")
	return nil
}

// fakeSupervisor stands in for service.Supervisor: it either returns its own
// failure immediately, or runs until the teardown stops it.
type fakeSupervisor struct {
	log      *teardownLog
	startErr error

	stopCh   chan struct{}
	stopOnce sync.Once
}

func newFakeSupervisor(log *teardownLog) *fakeSupervisor {
	return &fakeSupervisor{log: log, stopCh: make(chan struct{})}
}

func (s *fakeSupervisor) Start(context.Context) error {
	if s.startErr != nil {
		return s.startErr
	}
	<-s.stopCh
	return nil
}

func (s *fakeSupervisor) Stop(context.Context) error {
	s.log.record("supervisor")
	s.stopOnce.Do(func() { close(s.stopCh) })
	return nil
}

type fakeVPN struct {
	log *teardownLog
}

func (v *fakeVPN) Stop() error {
	v.log.record("vpn")
	return nil
}

type fakePool struct {
	log *teardownLog
}

func (p *fakePool) Close() error {
	p.log.record("pool")
	return nil
}

// TestServePanelErrorExitRunsOrderedTeardown proves the error exit path releases
// every resource in the one agreed order and still returns the error that caused
// the exit - the pre-fix behaviour returned immediately and closed nothing.
func TestServePanelErrorExitRunsOrderedTeardown(t *testing.T) {
	log := &teardownLog{}
	startErr := errors.New("listen tcp 0.0.0.0:5000: bind: address already in use")

	rt := panelRuntime{
		server:     &fakeHTTPServer{log: log, startErr: startErr},
		supervisor: newFakeSupervisor(log),
		vpn:        &fakeVPN{log: log},
		pool:       &fakePool{log: log},
		vpnStarted: true,
	}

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
// same.
func TestServePanelSupervisorErrorExitUsesTheSameTeardown(t *testing.T) {
	log := &teardownLog{}
	startErr := errors.New("worker crashed")

	sup := newFakeSupervisor(log)
	sup.startErr = startErr

	rt := panelRuntime{
		server:     &fakeHTTPServer{log: log},
		supervisor: sup,
		vpn:        &fakeVPN{log: log},
		pool:       &fakePool{log: log},
		vpnStarted: true,
	}

	err := servePanel(context.Background(), rt)

	if !errors.Is(err, startErr) {
		t.Fatalf("servePanel returned %v, want the supervisor error %v", err, startErr)
	}
	if got := log.order(); got != "http,supervisor,vpn,pool" {
		t.Fatalf("teardown order was %q, want %q", got, "http,supervisor,vpn,pool")
	}
}

// TestServePanelCancelledDoesNotStopVPNDataPlaneThatNeverStarted keeps the
// existing contract of the shutdown path: the data plane is only stopped when
// this process started it, and a cancelled context is a clean exit.
func TestServePanelCancelledDoesNotStopVPNDataPlaneThatNeverStarted(t *testing.T) {
	log := &teardownLog{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	rt := panelRuntime{
		server:     &fakeHTTPServer{log: log},
		supervisor: newFakeSupervisor(log),
		vpn:        &fakeVPN{log: log},
		pool:       &fakePool{log: log},
		vpnStarted: false,
	}

	if err := servePanel(ctx, rt); err != nil {
		t.Fatalf("cancelled panel returned %v, want nil", err)
	}
	if got := log.order(); got != "http,supervisor,pool" {
		t.Fatalf("teardown order was %q, want %q", got, "http,supervisor,pool")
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
