package vpn

// The goroutine-dump observation shared by the tests that must find one frame
// among thousands of goroutines.
//
// Issue #1084: runtime.Stack truncates silently at len(buf), so a single fixed
// buffer turns a frame that lies past the cut into a false absence. A full
// package race run parks enough goroutines from earlier tests that the dump
// exceeds the 1 MiB buffer the migration-frame observation used to read, and
// the two VPN tests that inspect the dump then failed with "truncated
// migration stack" while passing in isolation.

import (
	"bytes"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	// stackDumpInitial is the buffer those observations read before they grew.
	// runtime.Stack fills it exactly when the dump does not fit, so a full
	// buffer is the truncation signal rather than a short read.
	stackDumpInitial = 1 << 20
	// stackDumpMax bounds growth. A dump that does not fit it is an
	// inconclusive observation: never evidence that the searched frame is
	// absent, and never a pass.
	stackDumpMax = 1 << 26
	// stackDumpBallast is parked-goroutine load that pushes the whole dump past
	// stackDumpInitial, reproducing under control what a finished package run
	// leaves behind. Every ballast goroutine is joined in cleanup, so the load
	// never outlives the test.
	stackDumpBallast = 14000
)

// probeFrame is the frame the load controls look for: a goroutine blocked
// acquiring a mutex, the same shape the VPN migration observations inspect.
const probeFrame = "vpn.probeFrameOnMutex("

// probeFrameReached records that the probe's critical section ran, so the probe
// body is real work rather than an empty critical section.
var probeFrameReached atomic.Bool

// probeFrameOnMutex blocks on mu until the test releases it, so its stack holds
// probeFrame and sync.(*Mutex).Lock together.
func probeFrameOnMutex(mu *sync.Mutex) {
	mu.Lock()
	probeFrameReached.Store(true)
	mu.Unlock()
}

// goroutineDump captures the whole goroutine dump, growing the buffer while
// runtime.Stack fills it. complete is false when the dump did not fit max: the
// returned bytes are then a prefix, so any frame missing from them is unproven
// rather than absent. max == initial keeps the pre-growth single-shot capture,
// which the controls use to reproduce the blind observation.
func goroutineDump(initial, max int) (dump []byte, complete bool) {
	size := initial
	for {
		buf := make([]byte, size)
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			return buf[:n], true
		}
		if size >= max {
			return buf[:n], false
		}
		size *= 2
		if size > max {
			size = max
		}
	}
}

// parkGoroutines parks n goroutines until the test ends, then joins them.
func parkGoroutines(t *testing.T, n int) {
	t.Helper()
	park := make(chan struct{})
	var load sync.WaitGroup
	load.Add(n)
	for range n {
		go func() { defer load.Done(); <-park }()
	}
	t.Cleanup(func() { close(park); load.Wait() })
}

// blockOnMutexUntilCleanup starts one goroutine blocked in probeFrameOnMutex on
// the returned mutex. Cleanup releases it and joins it, so a failed assertion
// never strands a waiter.
func blockOnMutexUntilCleanup(t *testing.T) *sync.Mutex {
	t.Helper()
	mu := &sync.Mutex{}
	mu.Lock()
	var waiter sync.WaitGroup
	waiter.Add(1)
	go func() { defer waiter.Done(); probeFrameOnMutex(mu) }()
	t.Cleanup(func() { mu.Unlock(); waiter.Wait() })
	return mu
}

// TestStackObservationGrowsPastFixedBuffer pins issue #1084's mechanism: under
// parked-goroutine load the whole dump is larger than the fixed 1 MiB buffer a
// single-shot observation read, and the grown observation returns it complete
// with the blocked frame present, while the fixed bound reports truncation
// instead of deciding from a prefix.
func TestStackObservationGrowsPastFixedBuffer(t *testing.T) {
	parkGoroutines(t, stackDumpBallast)
	_ = blockOnMutexUntilCleanup(t)
	// The probe goroutine still has to be scheduled and reach its Lock, so wait
	// for the frame through the growing observation before measuring a capture:
	// a dump taken while it is still runnable would not hold the frame, and that
	// absence would be the fixture's, not the capture's.
	if err := awaitMigrationFrame(probeFrame, stackDumpInitial, stackDumpMax, migrationFrameBudget); err != nil {
		t.Fatalf("waiting for the probe frame: %v", err)
	}

	full, complete := goroutineDump(stackDumpInitial, stackDumpMax)
	if !complete {
		t.Fatalf("grown observation did not fit %d bytes", stackDumpMax)
	}
	t.Logf("complete dump: %d bytes with %d parked goroutines", len(full), stackDumpBallast)
	if len(full) <= stackDumpInitial {
		t.Fatalf("dump is %d bytes, not past the %d-byte fixed buffer; raise stackDumpBallast",
			len(full), stackDumpInitial)
	}
	if !bytes.Contains(full, []byte(probeFrame)) {
		t.Fatalf("complete dump does not hold the blocked %s frame", probeFrame)
	}
	if cut, ok := goroutineDump(stackDumpInitial, stackDumpInitial); ok {
		t.Fatalf("a %d-byte single-shot capture was not truncated; the control is not exercising the defect (dump=%d bytes)",
			stackDumpInitial, len(cut))
	}
}

// TestWaitMigrationFrameDistinguishesTruncationFromAbsence pins issue #1084's
// failure classification through the observation the two VPN tests use: the
// grown capture finds the blocked frame under load, the fixed bound reports the
// truncation reason, and a frame that no goroutine holds reports the absence
// reason. The two reasons can never be mistaken for one another.
func TestWaitMigrationFrameDistinguishesTruncationFromAbsence(t *testing.T) {
	parkGoroutines(t, stackDumpBallast)
	_ = blockOnMutexUntilCleanup(t)

	if err := awaitMigrationFrame(probeFrame, stackDumpInitial, stackDumpMax, 3*time.Second); err != nil {
		t.Fatalf("grown observation: %v", err)
	}
	err := awaitMigrationFrame(probeFrame, stackDumpInitial, stackDumpInitial, 100*time.Millisecond)
	if err == nil || !strings.Contains(err.Error(), "truncated migration stack") {
		t.Fatalf("fixed-bound observation error=%v, want the truncation reason", err)
	}
	if strings.Contains(err.Error(), "never reached") {
		t.Fatalf("truncation was reported as an absent frame: %v", err)
	}
	if err := awaitMigrationFrame("vpn.frameThatNoGoroutineHolds(", stackDumpInitial, stackDumpMax, 100*time.Millisecond); err == nil ||
		!strings.Contains(err.Error(), "never reached") {
		t.Fatalf("absent frame error=%v, want the absence reason", err)
	}
}

// TestWaitMigrationFrameRefusesTinyTruncatedDump forces truncation with a tiny
// bound: one goroutine trace is longer than 64 bytes, so runtime.Stack fills
// the buffer exactly and the observation must refuse with the truncation
// reason. Reading the prefix as a completed observation would report the frame
// as absent.
func TestWaitMigrationFrameRefusesTinyTruncatedDump(t *testing.T) {
	err := awaitMigrationFrame(probeFrame, 64, 64, 100*time.Millisecond)
	if err == nil {
		t.Fatal("a truncated 64-byte capture was accepted as a completed observation")
	}
	if !strings.Contains(err.Error(), "truncated migration stack") {
		t.Fatalf("error=%v, want the truncation reason", err)
	}
	if strings.Contains(err.Error(), "never reached") {
		t.Fatalf("truncation was reported as an absent frame: %v", err)
	}
}
