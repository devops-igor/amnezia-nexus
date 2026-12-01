package main

import (
	"io"
	"sync"
)

// dependency is a process-wide resource the panel releases only after the work
// that uses it has settled.
//
// Abandon exists because release is gated on settlement: if a consumer did not
// settle within its allowance, closing the dependency under it would cut a remote
// install in half, so the panel deliberately leaves it open for process exit to
// reclaim. The creation-time deferred close still covers the early error paths,
// where no consumer was ever handed the resource.
type dependency interface {
	Close() error
	Abandon()
}

// ownedDependency wraps a closer with that decision and makes the two closes
// (creation-time deferred and teardown) release it at most once.
type ownedDependency struct {
	closer io.Closer

	mu     sync.Mutex
	left   bool
	closed bool
}

func newOwnedDependency(closer io.Closer) *ownedDependency {
	return &ownedDependency{closer: closer}
}

// Abandon marks the dependency as deliberately left open. Every later Close is a
// no-op.
func (d *ownedDependency) Abandon() {
	d.mu.Lock()
	d.left = true
	d.mu.Unlock()
}

// Close releases the dependency unless it was abandoned, and closes at most once.
func (d *ownedDependency) Close() error {
	d.mu.Lock()
	if d.left || d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	d.mu.Unlock()
	return d.closer.Close()
}
