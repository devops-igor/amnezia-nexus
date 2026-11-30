package main

import (
	"context"
	"net/http"
	"sync"
)

// handlerTracker counts the requests the HTTP server has admitted and that have
// not finished yet, and owns the cancellation of the ones still running when the
// panel has to stop.
//
// The SSH pool and the VPN service are released at the end of the panel's
// teardown, but a request that is already running keeps using them: a VLESS
// replacement stages the existing container over pooled SSH and rolls back over
// the same transport when the replacement does not become ready. net/http's
// Shutdown returns when its allowance expires even if such a handler is still
// running, so the panel needs its own record of who was admitted: stopping
// admission and counting settlement is what makes releasing their dependencies
// safe, and canceling their contexts is what gives them the chance to settle
// while those dependencies are still usable.
type handlerTracker struct {
	mu       sync.Mutex
	inflight int
	// cancels holds the cancel function of every admitted request, so the
	// teardown can cancel work that outlived the HTTP allowance instead of
	// releasing the SSH pool under it.
	cancels map[uint64]context.CancelFunc
	nextID  uint64
	// idle is closed while inflight is zero. It is replaced, not reused, when a
	// handler is admitted, so a waiter that woke on the closed channel rechecks
	// the count instead of assuming the server stayed idle.
	idle chan struct{}
}

// newHandlerTracker returns a tracker that starts idle.
func newHandlerTracker() *handlerTracker {
	t := &handlerTracker{
		cancels: make(map[uint64]context.CancelFunc),
		idle:    make(chan struct{}),
	}
	close(t.idle)
	return t
}

// Wrap returns a handler that records one admission for as long as next runs and
// runs it under a context the teardown can cancel.
//
// The request keeps its own context values; only cancellation is added, so a
// handler that inspects the request context sees exactly what it saw before
// except when the panel is shutting down.
func (t *handlerTracker) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithCancel(r.Context())
		id := t.enter(cancel)
		defer func() {
			t.leave(id)
			cancel()
		}()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (t *handlerTracker) enter(cancel context.CancelFunc) uint64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.inflight == 0 {
		t.idle = make(chan struct{})
	}
	t.inflight++
	t.nextID++
	id := t.nextID
	t.cancels[id] = cancel
	return id
}

func (t *handlerTracker) leave(id uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.cancels, id)
	t.inflight--
	if t.inflight == 0 {
		close(t.idle)
	}
}

// CancelAdmitted cancels the context of every admitted request whose handler is
// still running, and reports how many it canceled.
//
// This is the panel's owned cancellation phase: the handler sees its context
// end and can unwind its remote effect while the SSH pool and the VPN service are
// still open. Settlement is then counted below rather than assumed from a timer.
func (t *handlerTracker) CancelAdmitted() int {
	t.mu.Lock()
	cancels := make([]context.CancelFunc, 0, len(t.cancels))
	for _, cancel := range t.cancels {
		cancels = append(cancels, cancel)
	}
	t.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
	return len(cancels)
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
