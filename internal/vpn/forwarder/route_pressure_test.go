package forwarder

import (
	"math"
	"testing"
	"time"
)

// pressureProbe drives one routePressureWindow through the production apply
// path from a synthetic raw row (unit scope: no forwarder, so no capture
// token arbitration — the probe feeds strictly increasing tokens itself).
type pressureProbe struct {
	route *sessionRoute
	w     *routePressureWindow
	seq   uint64
}

func newPressureProbe() *pressureProbe {
	route := &sessionRoute{}
	return &pressureProbe{route: route, w: &route.pressure}
}

func (p *pressureProbe) observe(t *testing.T, at time.Time, drops, writeErrors, writeStalls uint64, replay bool) pressureSnapshot {
	t.Helper()
	p.seq++
	raw := rawRouteObservation{
		route:          p.route,
		captureSeq:     p.seq,
		capturedAt:     at,
		queueFullDrops: drops,
		writes:         DeviceWriteTelemetry{Errors: writeErrors, Stalls: writeStalls},
	}
	snap, _, stale, ok := p.w.applyLocked(raw, replay)
	if stale || !ok {
		t.Fatalf("unit observation %d: stale=%v ok=%v", p.seq, stale, ok)
	}
	return snap
}

func TestRoutePressureWindowCalculatesDropRateFromElapsedTime(t *testing.T) {
	base := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	p := newPressureProbe()

	// 1. Priming sample records baseline and reports zero rate and zero recent drops.
	snap0 := p.observe(t, base, 10, 2, 1, false)
	if snap0.DropRatePPS != 0 || snap0.QueueFullDropsRecent != 0 || snap0.ElapsedSec != 0 {
		t.Fatalf("priming sample must have zero drop rate and recent drops, got %+v", snap0)
	}

	// 2. 500ms later: 20 drops occurred (delta = 10 drops over 0.5s -> 20.0 drops/s).
	t1 := base.Add(500 * time.Millisecond)
	snap1 := p.observe(t, t1, 20, 2, 1, false)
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
	snapImmediate := p.observe(t, tImmediate, 35, 5, 2, false)
	if snapImmediate.QueueFullDropsRecent != 10 || math.Abs(snapImmediate.DropRatePPS-expectedRate1) > 1e-6 {
		t.Fatalf("sample within floor must return previous delta and rate, got %+v", snapImmediate)
	}

	// 4. 2 seconds after t1: 5 new drops occurred (delta = 5 drops over 2.0s -> 2.5 drops/s).
	t2 := t1.Add(2 * time.Second)
	snap2 := p.observe(t, t2, 25, 2, 1, false)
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
	snap3 := p.observe(t, t3, 25, 2, 1, false)
	if snap3.QueueFullDropsRecent != 0 || snap3.DropRatePPS != 0 {
		t.Fatalf("expected 0 drops and 0 rate, got %+v", snap3)
	}

	// 6. A LOWER vector inside one epoch is rejected wholesale: no rebase, no
	// per-field max and no manufactured delta, so the accepted baseline and
	// anchor stay put. (A legitimate reset is a replaced route object or a new
	// forwarder generation, which primes a fresh ledger — never a smaller
	// number on the same one.)
	seqBefore, anchorBefore := p.w.seq, p.w.lastSampleAt
	snap4 := p.observe(t, t3.Add(1*time.Second), 5, 2, 1, false)
	if snap4 != snap3 {
		t.Fatalf("rejected lower vector changed the rendered window: %+v, want %+v", snap4, snap3)
	}
	if p.w.seq != seqBefore || !p.w.lastSampleAt.Equal(anchorBefore) || p.w.lastDrops != 25 {
		t.Fatalf("lower vector mutated accepted state: seq=%d/%d anchor=%s/%s baseline=%d",
			p.w.seq, seqBefore, p.w.lastSampleAt, anchorBefore, p.w.lastDrops)
	}
	// The next floor-eligible monotonic observation measures from the old
	// baseline and anchor (3 -> 4 seconds, 25 -> 28 drops).
	snap5 := p.observe(t, t3.Add(2*time.Second), 28, 2, 1, false)
	if snap5.QueueFullDropsRecent != 3 || math.Abs(snap5.ElapsedSec-2.0) > 1e-6 {
		t.Fatalf("post-rejection window = %+v, want 3 drops over the full 2s", snap5)
	}
}

func TestRoutePressureWindowReplayRingBoundAndHorizon(t *testing.T) {
	if routePressureReplaySlots != 126 {
		t.Fatalf("replay slots = %d, want 126", routePressureReplaySlots)
	}
	base := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	p := newPressureProbe()
	p.observe(t, base, 10, 0, 0, true)
	p.observe(t, base.Add(time.Second), 10, 0, 0, true)
	if len(p.w.recent) != 0 {
		t.Fatalf("priming/quiet windows inserted %d replay records", len(p.w.recent))
	}
	check := func(at time.Time, drops, want uint64) pressureSnapshot {
		t.Helper()
		replay := p.observe(t, at, drops, 0, 0, true)
		if replay.QueueFullDropsRecent != want {
			t.Fatalf("at %s replay drops = %d, want %d (replay=%+v)", at.Sub(base), replay.QueueFullDropsRecent, want, replay)
		}
		return replay
	}
	check(base.Add(2*time.Second), 13, 3) // nonzero accepted window
	if len(p.w.recent) != 1 {
		t.Fatalf("retained = %d, want 1", len(p.w.recent))
	}
	check(base.Add(2*time.Second+100*time.Millisecond), 14, 3) // floor repeat
	check(base.Add(3*time.Second), 15, 5)                      // second nonzero window
	check(base.Add(2500*time.Millisecond), 15, 3)              // delayed older capture excludes newer
	if len(p.w.recent) != 2 {
		t.Fatalf("retained = %d, want 2", len(p.w.recent))
	}
	// At 27s the record accepted at 2s is exactly at the cutoff (expires), the
	// 3s record (interval start 2s) remains; the quiet acceptance at 27s moves
	// the denominator end to 27s: (27-2) = 25s.
	replay := p.observe(t, base.Add(27*time.Second), 15, 0, 0, true)
	if replay.QueueFullDropsRecent != 2 || math.Abs(replay.ElapsedSec-25) > 1e-6 || len(p.w.recent) != 1 {
		t.Fatalf("after first expiry replay=%+v retained=%d, want 2 / 25s / 1", replay, len(p.w.recent))
	}
	var bounded routePressureWindow
	bounded.mu.Lock()
	for i := 0; i < routePressureReplaySlots+20; i++ {
		at := base.Add(time.Duration(i) * time.Millisecond)
		bounded.recordRecentLocked(at, at.Add(-time.Second), uint64(i+1), 1, 0, 0)
	}
	got, firstSeq := len(bounded.recent), bounded.recent[0].sampleSeq
	bounded.mu.Unlock()
	if got != routePressureReplaySlots || firstSeq != 21 {
		t.Fatalf("bounded ring len/oldest = %d/%d, want %d/21", got, firstSeq, routePressureReplaySlots)
	}
}

// TestRoutePressureReplayDenominatorUsesQuietAcceptedAnchor pins the replay
// rate denominator: latest accepted sample at or before asOf (including a
// quiet one) minus the oldest contributing interval start. A floor read leaves
// it unchanged; a fresh read past the horizon expires the only record.
func TestRoutePressureReplayDenominatorUsesQuietAcceptedAnchor(t *testing.T) {
	base := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	p := newPressureProbe()
	p.observe(t, base, 0, 0, 0, true)                             // prime at 0s
	drop := p.observe(t, base.Add(time.Second), 1, 0, 0, true)    // accepted at 1s
	quiet := p.observe(t, base.Add(2*time.Second), 1, 0, 0, true) // quiet acceptance at 2s
	if drop.QueueFullDropsRecent != 1 || quiet.QueueFullDropsRecent != 1 {
		t.Fatalf("replay drops = %d then %d, want 1/1", drop.QueueFullDropsRecent, quiet.QueueFullDropsRecent)
	}
	if math.Abs(quiet.ElapsedSec-2) > 1e-6 || math.Abs(quiet.DropRatePPS-0.5) > 1e-6 {
		t.Fatalf("quiet acceptance must extend the denominator: elapsed=%f rate=%f, want 2 / 0.5", quiet.ElapsedSec, quiet.DropRatePPS)
	}
	floor := p.observe(t, base.Add(2100*time.Millisecond), 1, 0, 0, true)
	if math.Abs(floor.ElapsedSec-2) > 1e-6 || math.Abs(floor.DropRatePPS-0.5) > 1e-6 || floor.QueueFullDropsRecent != 1 {
		t.Fatalf("floor read must leave the denominator unchanged: %+v", floor)
	}
	fresh := p.observe(t, base.Add(26*time.Second), 1, 0, 0, true)
	if fresh.QueueFullDropsRecent != 0 || fresh.DropRatePPS != 0 || fresh.ElapsedSec != 0 {
		t.Fatalf("fresh read at 26s must see expired history: %+v", fresh)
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
