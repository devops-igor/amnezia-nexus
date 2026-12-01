package main

import (
	"sync"
	"testing"
)

// countingCloser records how many times it was closed.
type countingCloser struct {
	mu    sync.Mutex
	calls int
}

func (c *countingCloser) Close() error {
	c.mu.Lock()
	c.calls++
	c.mu.Unlock()
	return nil
}

func (c *countingCloser) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calls
}

// TestOwnedDependencyClosesOnce proves the creation-time deferred close and the
// teardown close share one release.
func TestOwnedDependencyClosesOnce(t *testing.T) {
	closer := &countingCloser{}
	dep := newOwnedDependency(closer)

	if err := dep.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := dep.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if got := closer.count(); got != 1 {
		t.Fatalf("dependency was closed %d time(s), want 1", got)
	}
}

// TestOwnedDependencyAbandonSkipsClose proves an abandoned dependency stays open
// for process exit, and that a later deferred close cannot release it under the
// consumer that had not settled.
func TestOwnedDependencyAbandonSkipsClose(t *testing.T) {
	closer := &countingCloser{}
	dep := newOwnedDependency(closer)

	dep.Abandon()
	if err := dep.Close(); err != nil {
		t.Fatalf("Close after Abandon: %v", err)
	}
	if got := closer.count(); got != 0 {
		t.Fatalf("an abandoned dependency was closed %d time(s), want 0", got)
	}
}
