package ssh

import (
	"testing"
	"time"
)

// TestPoolCloseStopsMaintainerGoroutines proves pool closure stops the keepalive
// and idle-sweep loops. The observation is ordered by Close itself rather than
// timed: Close waits for the same signal the loops close on their way out, so a
// still-running loop would leave that signal open instead of merely being slow.
func TestPoolCloseStopsMaintainerGoroutines(t *testing.T) {
	before := LivePoolCount()

	p := NewSSHClientPool(PoolConfig{
		IdleTimeout:     time.Minute,
		KeepAlivePeriod: time.Hour,
		SweepInterval:   time.Hour,
	}, nil)

	if got := LivePoolCount(); got != before+1 {
		t.Fatalf("a running pool is counted %d time(s), want exactly one more than %d", got-before, before)
	}
	select {
	case <-p.maintainersDone:
		t.Fatal("the pool reported its maintainers stopped before Close was called")
	default:
	}

	if err := p.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	select {
	case <-p.maintainersDone:
	default:
		t.Fatal("Close returned while the keepalive and sweep goroutines were still running")
	}
	if got := LivePoolCount(); got != before {
		t.Fatalf("a closed pool is still counted as live: %d pool(s) running, want %d", got, before)
	}

	// Closing twice is the ordinary case for an exit path that also has a
	// deferred close, so it must neither fail nor change the count.
	if err := p.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if got := LivePoolCount(); got != before {
		t.Fatalf("repeated Close changed the live pool count to %d, want %d", got, before)
	}
}
