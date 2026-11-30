package main

import (
	"context"
	"net/http"
	"sync"
)

// handlerTracker counts the requests the HTTP server has admitted and that have
// not finished yet.
//
// The SSH pool and the VPN service are released at the end of the panel's
// teardown, but a request that is already running keeps using them: a VLESS
// replacement stages the existing container over pooled SSH and rolls back over
// the same transport when the replacement does not become ready. net/http's
// Shutdown returns when its allowance expires even if such a handler is still
// running, so the panel needs its own record of who was admitted: waiting for that
// count to reach zero is what makes releasing their dependencies safe.
//
// Counting is deliberately the only thing the panel does to admitted requests.
// Canceling them would also cancel an install that has already verified its
// replacement and is only writing the durable record of that result, leaving the
// node on the new port while the panel kept the old one. A slower exit is the
// cheaper failure, and an allowance that expires leaves the dependencies open
// instead of releasing them under the handler.
type handlerTracker struct {
	mu       sync.Mutex
	inflight int
	// idle is closed while inflight is zero. It is replaced, not reused, when a
	// handler is admitted, so a waiter that woke on the closed channel rechecks
	// the count instead of assuming the server stayed idle.
	idle chan struct{}
}

// newHandlerTracker returns a tracker that starts idle.
func newHandlerTracker() *handlerTracker {
	t := &handlerTracker{idle: make(chan struct{})}
	close(t.idle)
	return t
}

// Wrap returns a handler that records one admission for as long as next runs.
func (t *handlerTracker) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.enter()
		defer t.leave()
		next.ServeHTTP(w, r)
	})
}

func (t *handlerTracker) enter() {
	t.mu.Lock()
	if t.inflight == 0 {
		t.idle = make(chan struct{})
	}
	t.inflight++
	t.mu.Unlock()
}

func (t *handlerTracker) leave() {
	t.mu.Lock()
	t.inflight--
	if t.inflight == 0 {
		close(t.idle)
	}
	t.mu.Unlock()
}

// InFlight reports how many admitted handlers are still running.
func (t *handlerTracker) InFlight() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.inflight
}

// Wait blocks until no admitted handler is running and reports whether it saw
// that state before ctx ended.
//
// It rechecks the count after every wakeup because a handler can be admitted
// between the idle signal and the return, and it reports the state it observed
// when the deadline fires so an exactly-finished settlement is not misreported.
func (t *handlerTracker) Wait(ctx context.Context) bool {
	for {
		t.mu.Lock()
		if t.inflight == 0 {
			t.mu.Unlock()
			return true
		}
		idle := t.idle
		t.mu.Unlock()

		select {
		case <-idle:
			// Re-read the count: admission may have happened again.
		case <-ctx.Done():
			t.mu.Lock()
			done := t.inflight == 0
			t.mu.Unlock()
			return done
		}
	}
}
