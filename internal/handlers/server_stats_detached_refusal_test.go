package handlers

// Regression controls for retirement of a retained sample when the shared
// passive refresh worker completes a hard refusal (host-key mismatch). The
// shared worker owns that retirement, so it must hold even when no HTTP waiter
// is left to consume the refusal, without clearing a successor sample and
// without changing the refusal's own classification.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// statsRefusalPool simulates only the SSH boundary: ordinary checkouts return
// the fixture client, while a hook can hold or refuse one checkout.
type statsRefusalPool struct {
	testMockSSHPool
	mu   sync.Mutex
	gets int32
	hook func(ctx context.Context, row *models.Server, call int32) (ssh.SSHClient, error, bool)
}

func (p *statsRefusalPool) Get(ctx context.Context, row *models.Server) (ssh.SSHClient, error) {
	p.mu.Lock()
	p.gets++
	call := p.gets
	p.mu.Unlock()
	if p.hook != nil {
		if client, err, handled := p.hook(ctx, row, call); handled {
			return client, err
		}
	}
	return p.client, nil
}

func (p *statsRefusalPool) count() int32 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.gets
}

func TestServerStatsDetachedHostKeyRefusalRetiresSample(t *testing.T) {
	clock := newStatsTestClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	h, remote, id := newStatsHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
	var commands atomic.Int32
	remote.cmdFunc = func(context.Context, string) (string, string, int, error) {
		switch commands.Add(1) {
		case 1:
			return statsOutput(11), "", 0, nil
		case 2:
			return "", "fixture generic command failure", 1, nil
		default:
			return statsOutput(77), "", 0, nil
		}
	}
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	unblock := func() { releaseOnce.Do(func() { close(release) }) }
	t.Cleanup(unblock)
	pool := &statsRefusalPool{testMockSSHPool: testMockSSHPool{client: remote}}
	pool.hook = func(ctx context.Context, row *models.Server, call int32) (ssh.SSHClient, error, bool) {
		if call != 2 {
			return nil, nil, false
		}
		close(started)
		select {
		case <-release:
			return nil, &ssh.ErrHostKeyMismatch{ServerID: row.ID, Host: row.Host, Expected: "fixture-old", Actual: "fixture-new"}, true
		case <-ctx.Done():
			return nil, ctx.Err(), true
		}
	}
	h.sshPool = pool

	warm := performStatsRequest(h, id, "", nil)
	if warm.code != http.StatusOK || warm.body["status"] != models.ServerStatsStatusFresh || statsFloat(t, warm.body, "cpu") != 11 {
		t.Fatalf("warm response = %d %s, want 200 fresh CPU 11", warm.code, warm.raw)
	}
	clock.Advance(31 * time.Second)

	cache := h.statsCache()
	observed := cache.observe(id)
	if observed.epoch == 0 {
		t.Fatal("warm scope missing")
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan statsHTTPResult, 1)
	var waiters sync.WaitGroup
	t.Cleanup(func() { cancel(); unblock(); waiters.Wait() })
	waiters.Add(1)
	go func() {
		defer waiters.Done()
		done <- performStatsRequest(h, id, "", ctx)
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("expired passive refresh did not enter SSH checkout")
	}

	// Join the already running worker for observation only: the guard callback
	// would fail this fixture if it were not the worker started by the handler.
	witness := cache.group.DoChan(fmt.Sprintf("%d:%d", id, observed.epoch), func() (any, error) {
		return nil, errors.New("fixture did not join the running shared worker")
	})
	cancel()
	select {
	case abandoned := <-done:
		if abandoned.code != http.StatusBadGateway || abandoned.body["status"] != models.ServerStatsStatusUnavailable {
			t.Fatalf("abandoned waiter = %d %s, want 502 unavailable", abandoned.code, abandoned.raw)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("HTTP waiter did not leave before the refusal")
	}
	unblock()

	var result singleflight.Result
	select {
	case result = <-witness:
	case <-time.After(5 * time.Second):
		t.Fatal("detached shared worker did not finish")
	}
	outcome, ok := result.Val.(serverStatsRefreshOutcome)
	var mismatch *ssh.ErrHostKeyMismatch
	if result.Err != nil || !result.Shared || !ok || !errors.As(outcome.err, &mismatch) {
		t.Fatalf("shared worker outcome = %+v, want the completed host-key refusal", result)
	}

	cache.mu.Lock()
	_, retained := cache.entries[id]
	cache.mu.Unlock()
	if retained {
		t.Fatal("detached host-key refusal left the retained sample in the cache")
	}

	after := performStatsRequest(h, id, "", nil)
	if after.code != http.StatusBadGateway || after.body["status"] != models.ServerStatsStatusUnavailable ||
		after.body["cpu"] != nil || after.body["measured_at"] != nil {
		t.Errorf("ordinary collection failure after the refusal = %d %s, want 502 unavailable without metrics", after.code, after.raw)
	}
	recovery := performStatsRequest(h, id, "", nil)
	if recovery.code != http.StatusOK || recovery.body["status"] != models.ServerStatsStatusFresh || statsFloat(t, recovery.body, "cpu") != 77 {
		t.Fatalf("recovery = %d %s, want 200 fresh CPU 77", recovery.code, recovery.raw)
	}
	if pool.count() != 4 || commands.Load() != 3 {
		t.Fatalf("checkout/command counts = %d/%d, want 4/3", pool.count(), commands.Load())
	}
}

func TestServerStatsLiveWaiterHardRefusalKeepsClassificationAndRetiresSample(t *testing.T) {
	clock := newStatsTestClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	h, remote, id := newStatsHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
	var commands atomic.Int32
	remote.cmdFunc = func(context.Context, string) (string, string, int, error) {
		switch commands.Add(1) {
		case 1:
			return statsOutput(11), "", 0, nil
		case 2:
			return "", "fixture generic command failure", 1, nil
		default:
			return statsOutput(66), "", 0, nil
		}
	}
	pool := &statsRefusalPool{testMockSSHPool: testMockSSHPool{client: remote}}
	pool.hook = func(ctx context.Context, row *models.Server, call int32) (ssh.SSHClient, error, bool) {
		if call != 2 {
			return nil, nil, false
		}
		return nil, &ssh.ErrHostKeyMismatch{ServerID: row.ID, Host: row.Host, Expected: "fixture-old", Actual: "fixture-new"}, true
	}
	h.sshPool = pool

	warm := performStatsRequest(h, id, "", nil)
	if warm.code != http.StatusOK || statsFloat(t, warm.body, "cpu") != 11 {
		t.Fatalf("warm response = %d %s, want 200 CPU 11", warm.code, warm.raw)
	}
	clock.Advance(31 * time.Second)
	cache := h.statsCache()
	before := cache.observe(id)

	refusal := performStatsRequest(h, id, "", nil)
	if refusal.code != http.StatusBadRequest || refusal.body["error"] != "connection_failed" ||
		refusal.body["status"] != models.ServerStatsStatusUnavailable || refusal.body["cpu"] != nil {
		t.Fatalf("live waiter host-key refusal = %d %s, want 400 connection_failed/unavailable", refusal.code, refusal.raw)
	}
	after := cache.observe(id)
	if after.incarnation != before.incarnation || after.epoch != before.epoch {
		t.Fatalf("sample retirement changed the scope authority: incarnation %d->%d epoch %d->%d",
			before.incarnation, after.incarnation, before.epoch, after.epoch)
	}
	if after.generation == before.generation {
		t.Fatal("sample retirement did not advance the content generation")
	}
	cache.mu.Lock()
	_, retained := cache.entries[id]
	cache.mu.Unlock()
	if retained {
		t.Fatal("host-key refusal retained the refused sample")
	}

	failure := performStatsRequest(h, id, "", nil)
	if failure.code != http.StatusBadGateway || failure.body["status"] != models.ServerStatsStatusUnavailable || failure.body["cpu"] != nil {
		t.Errorf("ordinary collection failure after the refusal = %d %s, want 502 unavailable without metrics", failure.code, failure.raw)
	}
	recovery := performStatsRequest(h, id, "", nil)
	if recovery.code != http.StatusOK || recovery.body["status"] != models.ServerStatsStatusFresh || statsFloat(t, recovery.body, "cpu") != 66 {
		t.Fatalf("recovery = %d %s, want 200 fresh CPU 66", recovery.code, recovery.raw)
	}
}

func TestServerStatsLateRefusalKeepsSuccessorSample(t *testing.T) {
	t.Run("late refusal delivery from the same authority", func(t *testing.T) {
		clock := newStatsTestClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
		h, oldClient, id := newStatsHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
		var oldCommands, successorCommands atomic.Int32
		oldClient.cmdFunc = func(context.Context, string) (string, string, int, error) {
			oldCommands.Add(1)
			return statsOutput(11), "", 0, nil
		}
		successor := fixedStatsClient(77)
		successor.cmdFunc = func(context.Context, string) (string, string, int, error) {
			successorCommands.Add(1)
			return statsOutput(77), "", 0, nil
		}
		pool := &statsRefusalPool{testMockSSHPool: testMockSSHPool{client: oldClient}}
		pool.hook = func(ctx context.Context, row *models.Server, call int32) (ssh.SSHClient, error, bool) {
			switch call {
			case 1:
				return oldClient, nil, true
			case 2:
				return nil, &ssh.ErrHostKeyMismatch{ServerID: row.ID, Host: row.Host, Expected: "fixture-old", Actual: "fixture-new"}, true
			default:
				return successor, nil, true
			}
		}
		h.sshPool = pool

		warm := performStatsRequest(h, id, "", nil)
		if warm.code != http.StatusOK || statsFloat(t, warm.body, "cpu") != 11 {
			t.Fatalf("warm response = %d %s, want 200 CPU 11", warm.code, warm.raw)
		}
		clock.Advance(31 * time.Second)

		prevHook := serverStatsTestHook
		entered := make(chan struct{})
		releaseCh := make(chan struct{})
		var hookCalls atomic.Int32
		var releaseOnce sync.Once
		release := func() { releaseOnce.Do(func() { close(releaseCh) }) }
		serverStatsTestHook = func(kind string, _ int64) {
			if kind != "response" || hookCalls.Add(1) != 1 {
				return
			}
			close(entered)
			<-releaseCh
		}
		t.Cleanup(func() {
			release()
			serverStatsTestHook = prevHook
		})
		refusalDone := startStats(t, h, id, "")
		waitSignal(t, entered, "refusal response selection")

		// The refusal worker already retired the predecessor sample; a newer
		// poll publishes a successor sample in the same authority before the
		// refusal response is delivered.
		next := startStats(t, h, id, "")
		successorRes := awaitStats(t, next)
		if successorRes.code != http.StatusOK || successorRes.body["status"] != models.ServerStatsStatusFresh || statsFloat(t, successorRes.body, "cpu") != 77 {
			t.Fatalf("successor response = %d %s, want 200 fresh CPU 77", successorRes.code, successorRes.raw)
		}
		successorMeasured, _ := successorRes.body["measured_at"].(string)

		release()
		refusal := awaitStats(t, refusalDone)
		if refusal.code != http.StatusBadRequest || refusal.body["error"] != "connection_failed" {
			t.Fatalf("late refusal delivery = %d %s, want 400 connection_failed", refusal.code, refusal.raw)
		}
		again := performStatsRequest(h, id, "", nil)
		if again.code != http.StatusOK || again.body["status"] != models.ServerStatsStatusFresh || statsFloat(t, again.body, "cpu") != 77 {
			t.Fatalf("successor after late refusal delivery = %d %s, want 200 fresh CPU 77", again.code, again.raw)
		}
		if got, _ := again.body["measured_at"].(string); got != successorMeasured {
			t.Fatalf("successor measured_at = %q, want retained %q", got, successorMeasured)
		}
		if successorCommands.Load() != 1 {
			t.Fatalf("successor commands = %d, want 1", successorCommands.Load())
		}
		if oldCommands.Load() != 1 {
			t.Fatalf("predecessor commands = %d, want 1", oldCommands.Load())
		}
	})

	t.Run("obsolete predecessor worker refusal", func(t *testing.T) {
		clock := newStatsTestClock(time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
		h, oldClient, id := newStatsHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
		oldClient.cmdFunc = func(context.Context, string) (string, string, int, error) {
			return statsOutput(11), "", 0, nil
		}
		successor := fixedStatsClient(77)
		started := make(chan struct{})
		release := make(chan struct{})
		var releaseOnce sync.Once
		unblock := func() { releaseOnce.Do(func() { close(release) }) }
		t.Cleanup(unblock)
		pool := &statsRefusalPool{testMockSSHPool: testMockSSHPool{client: oldClient}}
		pool.hook = func(ctx context.Context, row *models.Server, call int32) (ssh.SSHClient, error, bool) {
			switch {
			case row.Host == "192.0.2.10" && call >= 2:
				close(started)
				select {
				case <-release:
					return nil, &ssh.ErrHostKeyMismatch{ServerID: row.ID, Host: row.Host, Expected: "fixture-old", Actual: "fixture-new"}, true
				case <-ctx.Done():
					return nil, ctx.Err(), true
				}
			case row.Host == "192.0.2.99":
				return successor, nil, true
			}
			return nil, nil, false
		}
		h.sshPool = pool

		warm := performStatsRequest(h, id, "", nil)
		if warm.code != http.StatusOK || statsFloat(t, warm.body, "cpu") != 11 {
			t.Fatalf("warm response = %d %s, want 200 CPU 11", warm.code, warm.raw)
		}
		clock.Advance(31 * time.Second)

		oldDone := startStats(t, h, id, "")
		waitSignal(t, started, "predecessor host-key checkout")

		if rec := doHostEdit(t, h, id, "192.0.2.99"); rec.Code != http.StatusOK {
			t.Fatalf("host edit = %d %s", rec.Code, rec.Body.String())
		}
		b := performStatsRequest(h, id, "", nil)
		if b.code != http.StatusOK || b.body["status"] != models.ServerStatsStatusFresh || statsFloat(t, b.body, "cpu") != 77 {
			t.Fatalf("successor host response = %d %s, want 200 fresh CPU 77", b.code, b.raw)
		}
		bMeasured, _ := b.body["measured_at"].(string)

		unblock()
		old := awaitStats(t, oldDone)
		if old.code != http.StatusBadGateway || old.body["status"] != models.ServerStatsStatusUnavailable || old.body["cpu"] != nil {
			t.Fatalf("obsolete predecessor refusal = %d %s, want 502 unavailable without metrics", old.code, old.raw)
		}
		again := performStatsRequest(h, id, "", nil)
		if again.code != http.StatusOK || again.body["status"] != models.ServerStatsStatusFresh || statsFloat(t, again.body, "cpu") != 77 {
			t.Fatalf("successor host after predecessor refusal = %d %s, want 200 fresh CPU 77", again.code, again.raw)
		}
		if got, _ := again.body["measured_at"].(string); got != bMeasured {
			t.Fatalf("successor measured_at = %q, want retained %q", got, bMeasured)
		}
	})
}
