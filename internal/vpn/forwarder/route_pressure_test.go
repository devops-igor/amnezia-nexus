package forwarder

import (
	"math"
	"testing"
	"time"
)

func TestRoutePressureWindowCalculatesDropRateFromElapsedTime(t *testing.T) {
	base := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	var w routePressureWindow

	// 1. Priming sample records baseline and reports zero rate and zero recent drops.
	snap0 := w.sample(base, 10, 2, 1)
	if snap0.DropRatePPS != 0 || snap0.QueueFullDropsRecent != 0 || snap0.ElapsedSec != 0 {
		t.Fatalf("priming sample must have zero drop rate and recent drops, got %+v", snap0)
	}

	// 2. 500ms later: 20 drops occurred (delta = 10 drops over 0.5s -> 20.0 drops/s).
	t1 := base.Add(500 * time.Millisecond)
	snap1 := w.sample(t1, 20, 2, 1)
	if snap1.QueueFullDropsRecent != 10 {
		t.Fatalf("expected 10 recent drops, got %d", snap1.QueueFullDropsRecent)
	}
	if math.Abs(snap1.ElapsedSec-0.5) > 1e-6 {
		t.Fatalf("expected ElapsedSec 0.5, got %f", snap1.ElapsedSec)
	}
	expectedRate1 := 10.0 / 0.5 // 20.0 drops/s
	if math.Abs(snap1.DropRatePPS-expectedRate1) > 1e-6 {
		t.Fatalf("expected DropRatePPS %f, got %f", expectedRate1, snap1.DropRatePPS)
	}

	// 3. Immediate re-read within 200ms sample floor returns previous drop rate and delta unchanged.
	tImmediate := t1.Add(50 * time.Millisecond)
	snapImmediate := w.sample(tImmediate, 35, 5, 2)
	if snapImmediate.QueueFullDropsRecent != 10 || math.Abs(snapImmediate.DropRatePPS-expectedRate1) > 1e-6 {
		t.Fatalf("sample within floor must return previous delta and rate, got %+v", snapImmediate)
	}

	// 4. 2 seconds after t1: 5 new drops occurred (delta = 5 drops over 2.0s -> 2.5 drops/s).
	t2 := t1.Add(2 * time.Second)
	snap2 := w.sample(t2, 25, 2, 1)
	if snap2.QueueFullDropsRecent != 5 {
		t.Fatalf("expected 5 recent drops, got %d", snap2.QueueFullDropsRecent)
	}
	if math.Abs(snap2.ElapsedSec-2.0) > 1e-6 {
		t.Fatalf("expected ElapsedSec 2.0, got %f", snap2.ElapsedSec)
	}
	expectedRate2 := 5.0 / 2.0 // 2.5 drops/s
	if math.Abs(snap2.DropRatePPS-expectedRate2) > 1e-6 {
		t.Fatalf("expected DropRatePPS %f, got %f", expectedRate2, snap2.DropRatePPS)
	}

	// 5. 1 second after t2 with 0 new drops: rate must be 0.
	t3 := t2.Add(1 * time.Second)
	snap3 := w.sample(t3, 25, 2, 1)
	if snap3.QueueFullDropsRecent != 0 || snap3.DropRatePPS != 0 {
		t.Fatalf("expected 0 drops and 0 rate, got %+v", snap3)
	}

	// 6. Counter decrease (route generation replaced): must contribute 0 rate.
	t4 := t3.Add(1 * time.Second)
	snap4 := w.sample(t4, 5, 2, 1)
	if snap4.QueueFullDropsRecent != 0 || snap4.DropRatePPS != 0 {
		t.Fatalf("expected 0 drops and 0 rate on counter reset, got %+v", snap4)
	}
}

func TestRoutePressureWindowReplayRingBoundAndHorizon(t *testing.T) {
	if routePressureReplaySlots != 126 {
		t.Fatalf("replay slots = %d, want 126", routePressureReplaySlots)
	}
	base := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	var w routePressureWindow
	w.sampleWithReplay(base, 10, 0, 0)
	w.sampleWithReplay(base.Add(time.Second), 10, 0, 0)
	if len(w.recent) != 0 {
		t.Fatalf("priming/quiet windows inserted %d replay records", len(w.recent))
	}
	check := func(at time.Time, drops, want uint64) {
		t.Helper()
		replay, _ := w.sampleWithReplay(at, drops, 0, 0)
		if replay.QueueFullDropsRecent != want {
			t.Fatalf("at %s replay drops = %d, want %d (replay=%+v)", at.Sub(base), replay.QueueFullDropsRecent, want, replay)
		}
	}
	check(base.Add(2*time.Second), 13, 3) // nonzero accepted window
	if len(w.recent) != 1 {
		t.Fatalf("retained = %d, want 1", len(w.recent))
	}
	check(base.Add(2*time.Second+100*time.Millisecond), 14, 3) // floor repeat
	check(base.Add(3*time.Second), 15, 5)                      // second nonzero window
	check(base.Add(2500*time.Millisecond), 15, 3)              // delayed older capture excludes newer
	if len(w.recent) != 2 {
		t.Fatalf("retained = %d, want 2", len(w.recent))
	}
	replay, _ := w.sampleWithReplay(base.Add(27*time.Second), 15, 0, 0)
	if replay.QueueFullDropsRecent != 2 || replay.ElapsedSec != 1 || len(w.recent) != 1 {
		t.Fatalf("after first expiry replay=%+v retained=%d, want 2/1s/1", replay, len(w.recent))
	}
	var bounded routePressureWindow
	bounded.mu.Lock()
	for i := 0; i < routePressureReplaySlots+20; i++ {
		bounded.recordRecentLocked(base.Add(time.Duration(i)*time.Millisecond), uint64(i+1), 1, 1, 0, 0)
	}
	got, firstSeq := len(bounded.recent), bounded.recent[0].sampleSeq
	bounded.mu.Unlock()
	if got != routePressureReplaySlots || firstSeq != 21 {
		t.Fatalf("bounded ring len/oldest = %d/%d, want %d/21", got, firstSeq, routePressureReplaySlots)
	}
}

func TestInspectRoutesPopulatesQueueFullDropRatePPS(t *testing.T) {
	f, err := NewForwarderWithLimits(nil, "10.100.0.0/16", 10, 100)
	if err != nil {
		t.Fatalf("NewForwarderWithLimits: %v", err)
	}
	f.RegisterSession("s1", "c1", "peer-droprate", "10.100.0.3", 1)

	// Prime
	routes := f.InspectRoutes()
	if len(routes) != 1 {
		t.Fatalf("expected 1 route, got %d", len(routes))
	}
	if routes[0].Stats.QueueFullDropRatePPS != 0 {
		t.Fatalf("primed route must have 0 drop rate, got %f", routes[0].Stats.QueueFullDropRatePPS)
	}

	// Advance past routePressureSampleInterval
	time.Sleep(routePressureSampleInterval + 25*time.Millisecond)

	// Simulate queue full drops
	f.mu.RLock()
	route := f.routesByPeer["peer-droprate"]
	route.queueFullDrops.Add(20)
	f.mu.RUnlock()

	// Inspect again: QueueFullDropRatePPS must be populated from pressure window
	routes = f.InspectRoutes()
	if len(routes) != 1 {
		t.Fatalf("expected 1 route, got %d", len(routes))
	}
	r := routes[0]
	if r.Stats.QueueFullDropsRecent != 20 {
		t.Fatalf("expected 20 recent drops, got %d", r.Stats.QueueFullDropsRecent)
	}
	if r.Stats.QueueFullDropRatePPS <= 0 {
		t.Fatalf("expected positive QueueFullDropRatePPS, got %f", r.Stats.QueueFullDropRatePPS)
	}
}
