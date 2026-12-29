package handlers

// Response-selection controls for sample retirement. A response outcome whose
// sample is retired before the handler writes it must be refused as
// unavailable rather than returned as a measurement, while ordinary publishes
// and cache hits keep their existing response behaviour.

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// statsRetirementPool is the existing refusal fixture with one checkout
// returning a host-key mismatch so the shared worker retires the retained
// sample through the real cache path.
func statsRetirementPool(mock *testMockSSHClient, refuseCall int32) *statsRefusalPool {
	pool := &statsRefusalPool{testMockSSHPool: testMockSSHPool{client: mock}}
	pool.hook = func(_ context.Context, row *models.Server, call int32) (ssh.SSHClient, error, bool) {
		if call != refuseCall {
			return nil, nil, false
		}
		return nil, &ssh.ErrHostKeyMismatch{ServerID: row.ID, Host: row.Host, Expected: "fixture-old", Actual: "fixture-new"}, true
	}
	return pool
}

// pauseFirstStatsResponse holds only the first handler that reaches response
// selection, so a later request can drive a retirement through the real worker
// path while the paused response is waiting to write.
func pauseFirstStatsResponse(t *testing.T) (entered <-chan struct{}, release func(), restore func()) {
	t.Helper()
	ent, rel := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	var relOnce sync.Once
	release = func() { relOnce.Do(func() { close(rel) }) }
	prev := serverStatsTestHook
	serverStatsTestHook = func(kind string, _ int64) {
		if kind != "response" || calls.Add(1) != 1 {
			return
		}
		close(ent)
		<-rel
	}
	restore = func() {
		release()
		serverStatsTestHook = prev
	}
	t.Cleanup(restore)
	return ent, release, restore
}

func requireStatsRetiredRefusal(t *testing.T, res statsHTTPResult, label string) {
	t.Helper()
	if res.code != http.StatusBadGateway || res.body["status"] != models.ServerStatsStatusUnavailable {
		t.Fatalf("%s = %d %s, want 502 unavailable", label, res.code, res.raw)
	}
	if res.body["error"] != "stats_failed" {
		t.Errorf("%s error = %v, want stats_failed", label, res.body["error"])
	}
	for _, key := range []string{"cpu", "ram_used", "disk_used", "net_rx", "measured_at", "stale"} {
		if _, exists := res.body[key]; exists {
			t.Errorf("%s carried %q: %v", label, key, res.body)
		}
	}
}

func TestServerStatsResponseFenceRejectsRetiredSample(t *testing.T) {
	const (
		predecessorCPU = 11.0
		liveCPU        = 55.0
		recoveryCPU    = 77.0
	)

	t.Run("publish outcome", func(t *testing.T) {
		clock := newStatsTestClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
		h, mock, id := newStatsHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
		var commands atomic.Int32
		mock.cmdFunc = func(context.Context, string) (string, string, int, error) {
			if commands.Add(1) == 1 {
				return statsOutput(predecessorCPU), "", 0, nil
			}
			return statsOutput(recoveryCPU), "", 0, nil
		}
		h.sshPool = statsRetirementPool(mock, 2)

		entered, release, restore := pauseFirstStatsResponse(t)
		defer restore()
		paused := startStats(t, h, id, "")
		waitSignal(t, entered, "publish response selection")

		// The paused response carries the sample this request published. A
		// later request expires it and the shared worker's hard refusal
		// retires that sample without changing the scope authority.
		clock.Advance(31 * time.Second)
		refusal := performStatsRequest(h, id, "", nil)
		if refusal.code != http.StatusBadRequest || refusal.body["error"] != "connection_failed" {
			t.Fatalf("host-key refusal = %d %s, want 400 connection_failed", refusal.code, refusal.raw)
		}
		cache := h.statsCache()
		cache.mu.Lock()
		_, retained := cache.entries[id]
		cache.mu.Unlock()
		if retained {
			t.Fatal("hard refusal did not retire the retained sample")
		}

		release()
		res := awaitStats(t, paused)
		requireStatsRetiredRefusal(t, res, "overlapping publish response after retirement")

		recovered := performStatsRequest(h, id, "", nil)
		if recovered.code != http.StatusOK || recovered.body["status"] != models.ServerStatsStatusFresh ||
			statsFloat(t, recovered.body, "cpu") != recoveryCPU {
			t.Fatalf("fresh read after retirement = %d %s, want 200 fresh cpu %v", recovered.code, recovered.raw, recoveryCPU)
		}
	})

	t.Run("cache hit outcome", func(t *testing.T) {
		clock := newStatsTestClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
		h, mock, id := newStatsHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
		var commands atomic.Int32
		mock.cmdFunc = func(context.Context, string) (string, string, int, error) {
			if commands.Add(1) == 1 {
				return statsOutput(predecessorCPU), "", 0, nil
			}
			return statsOutput(recoveryCPU), "", 0, nil
		}
		h.sshPool = statsRetirementPool(mock, 2)

		warm := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, warm, predecessorCPU)

		entered, release, restore := pauseFirstStatsResponse(t)
		defer restore()
		paused := startStats(t, h, id, "")
		waitSignal(t, entered, "cache-hit response selection")
		if got := commands.Load(); got != 1 {
			t.Fatalf("cache-hit read issued a remote command; commands = %d, want 1", got)
		}

		clock.Advance(31 * time.Second)
		refusal := performStatsRequest(h, id, "", nil)
		if refusal.code != http.StatusBadRequest || refusal.body["error"] != "connection_failed" {
			t.Fatalf("host-key refusal = %d %s, want 400 connection_failed", refusal.code, refusal.raw)
		}

		release()
		res := awaitStats(t, paused)
		requireStatsRetiredRefusal(t, res, "overlapping cache-hit response after retirement")

		recovered := performStatsRequest(h, id, "", nil)
		if recovered.code != http.StatusOK || recovered.body["status"] != models.ServerStatsStatusFresh ||
			statsFloat(t, recovered.body, "cpu") != recoveryCPU {
			t.Fatalf("fresh read after retirement = %d %s, want 200 fresh cpu %v", recovered.code, recovered.raw, recoveryCPU)
		}
	})

	t.Run("explicit live outcome", func(t *testing.T) {
		clock := newStatsTestClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
		h, mock, id := newStatsHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
		var commands atomic.Int32
		mock.cmdFunc = func(context.Context, string) (string, string, int, error) {
			if commands.Add(1) == 1 {
				return statsOutput(liveCPU), "", 0, nil
			}
			return statsOutput(recoveryCPU), "", 0, nil
		}
		h.sshPool = statsRetirementPool(mock, 2)

		entered, release, restore := pauseFirstStatsResponse(t)
		defer restore()
		paused := startStats(t, h, id, "refresh=true")
		waitSignal(t, entered, "explicit live response selection")

		refusal := performStatsRequest(h, id, "", nil)
		if refusal.code != http.StatusBadRequest || refusal.body["error"] != "connection_failed" {
			t.Fatalf("host-key refusal = %d %s, want 400 connection_failed", refusal.code, refusal.raw)
		}

		release()
		res := awaitStats(t, paused)
		requireStatsRetiredRefusal(t, res, "overlapping explicit live response after retirement")

		recovered := performStatsRequest(h, id, "", nil)
		if recovered.code != http.StatusOK || recovered.body["status"] != models.ServerStatsStatusFresh ||
			statsFloat(t, recovered.body, "cpu") != recoveryCPU {
			t.Fatalf("fresh read after retirement = %d %s, want 200 fresh cpu %v", recovered.code, recovered.raw, recoveryCPU)
		}
	})
}

func TestServerStatsResponseFenceKeepsCurrentMeasurements(t *testing.T) {
	t.Run("own publish and cache hit", func(t *testing.T) {
		clock := newStatsTestClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
		h, mock, id := newStatsHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
		var commands atomic.Int32
		mock.cmdFunc = func(context.Context, string) (string, string, int, error) {
			commands.Add(1)
			return statsOutput(21), "", 0, nil
		}
		h.sshPool = &testMockSSHPool{client: mock}

		fresh := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, fresh, 21)
		measured, _ := fresh.body["measured_at"].(string)
		if measured == "" {
			t.Fatalf("own publish response missing measured_at: %s", fresh.raw)
		}
		if got := commands.Load(); got != 1 {
			t.Fatalf("own publish commands = %d, want 1", got)
		}
		hit := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, hit, 21)
		if got, _ := hit.body["measured_at"].(string); got != measured {
			t.Fatalf("cache-hit measured_at = %q, want retained %q", got, measured)
		}
		if got := commands.Load(); got != 1 {
			t.Fatalf("cache-hit read issued a command; commands = %d, want 1", got)
		}
	})

	t.Run("coalesced co-waiter", func(t *testing.T) {
		clock := newStatsTestClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
		h, mock, id := newStatsHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
		var calls atomic.Int32
		started := make(chan struct{})
		release := make(chan struct{})
		var startOnce, releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		t.Cleanup(unblock)
		mock.cmdFunc = func(ctx context.Context, _ string) (string, string, int, error) {
			calls.Add(1)
			startOnce.Do(func() { close(started) })
			select {
			case <-release:
				return statsOutput(15.5), "", 0, nil
			case <-ctx.Done():
				return "", "", -1, ctx.Err()
			}
		}
		h.sshPool = &testMockSSHPool{client: mock}

		first := startStats(t, h, id, "")
		waitSignal(t, started, "shared refresh command")
		second := startStats(t, h, id, "")
		time.Sleep(150 * time.Millisecond)
		select {
		case res := <-second:
			t.Fatalf("co-waiter returned before the shared publish completed: %d %s", res.code, res.raw)
		default:
		}
		unblock()
		a := awaitStats(t, first)
		b := awaitStats(t, second)
		statsFreshCPU(t, a, 15.5)
		statsFreshCPU(t, b, 15.5)
		ma, _ := a.body["measured_at"].(string)
		mb, _ := b.body["measured_at"].(string)
		if ma == "" || ma != mb {
			t.Fatalf("coalesced measured_at = %q vs %q, want the same fresh sample", ma, mb)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("coalesced co-waiter commands = %d, want 1", got)
		}
	})

	t.Run("explicit refresh", func(t *testing.T) {
		clock := newStatsTestClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
		h, mock, id := newStatsHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
		var calls atomic.Int32
		var liveMode atomic.Bool
		mock.cmdFunc = func(context.Context, string) (string, string, int, error) {
			calls.Add(1)
			if liveMode.Load() {
				return statsOutput(33), "", 0, nil
			}
			return statsOutput(21), "", 0, nil
		}
		h.sshPool = &testMockSSHPool{client: mock}

		warm := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, warm, 21)
		measured, _ := warm.body["measured_at"].(string)

		liveMode.Store(true)
		live := performStatsRequest(h, id, "refresh=true", nil)
		statsFreshCPU(t, live, 33)
		if got := statsFloat(t, live.body, "ttl_seconds"); got != 0 {
			t.Fatalf("explicit refresh ttl_seconds = %v, want 0", got)
		}
		if live.body["stale"] != false {
			t.Fatalf("explicit refresh stale = %v, want false", live.body["stale"])
		}
		after := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, after, 21)
		if got, _ := after.body["measured_at"].(string); got != measured {
			t.Fatalf("passive after explicit measured_at = %q, want retained %q", got, measured)
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("explicit refresh commands = %d, want 2", got)
		}
	})
}
