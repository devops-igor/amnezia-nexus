package handlers

// Incarnation-fence behavioural fixture for the committed-row host authority.
// The real host-edit, delete, provider-writer and stats handlers run against
// SQLite and a fake SSH pool that records the actual checkout tuple.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

type statsIncarnationPool struct {
	mu        sync.Mutex
	checkouts []serverStatsHostIdentity
	removed   []int64
	clients   map[string]*testMockSSHClient
}

func newStatsIncarnationPool(a, b *testMockSSHClient) *statsIncarnationPool {
	return &statsIncarnationPool{clients: map[string]*testMockSSHClient{
		"192.0.2.10": a, "192.0.2.99": b,
	}}
}

func (p *statsIncarnationPool) Get(_ context.Context, row *models.Server) (ssh.SSHClient, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.checkouts = append(p.checkouts, serverStatsHostIdentity{host: row.Host, port: row.SSHPort, user: row.SSHUser})
	client := p.clients[row.Host]
	if client == nil {
		return nil, fmt.Errorf("unexpected fixture host %q", row.Host)
	}
	return client, nil
}

func (p *statsIncarnationPool) Remove(serverID int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.removed = append(p.removed, serverID)
}

func (p *statsIncarnationPool) hostCheckouts(host string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := 0
	for _, c := range p.checkouts {
		if c.host == host {
			n++
		}
	}
	return n
}

func (p *statsIncarnationPool) removedCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.removed)
}

func fixedStatsClient(cpu float64) *testMockSSHClient {
	return &testMockSSHClient{cmdFunc: func(context.Context, string) (string, string, int, error) {
		return statsOutput(cpu), "", 0, nil
	}}
}

func newIncarnationHarness(t *testing.T, cfg serverStatsCacheConfig, clock *statsTestClock) (*Handlers, *statsIncarnationPool, *testMockSSHClient, *testMockSSHClient, int64) {
	t.Helper()
	h, _, id := newStatsHarness(t, cfg, clock)
	oldClient := fixedStatsClient(11)
	nextClient := fixedStatsClient(77)
	p := newStatsIncarnationPool(oldClient, nextClient)
	h.sshPool = p
	return h, p, oldClient, nextClient, id
}

type statsClockPause struct {
	mu       sync.Mutex
	clock    *statsTestClock
	arm      int64
	enters   map[int64]chan struct{}
	releases map[int64]chan struct{}
}

func newPausableStatsClock(t *testing.T, start time.Time) (*statsTestClock, *statsClockPause) {
	t.Helper()
	clock := newStatsTestClock(start)
	p := &statsClockPause{clock: clock, enters: map[int64]chan struct{}{}, releases: map[int64]chan struct{}{}}
	t.Cleanup(func() { p.releaseAll() })
	return clock, p
}

func (p *statsClockPause) Now() time.Time {
	p.mu.Lock()
	slot := p.arm
	if slot != 0 {
		p.arm = 0
		ent, rel := p.enters[slot], p.releases[slot]
		p.mu.Unlock()
		close(ent)
		<-rel
		return p.clock.Now()
	}
	p.mu.Unlock()
	return p.clock.Now()
}

func (p *statsClockPause) Arm(slot int64) (entered <-chan struct{}, release func()) {
	ent := make(chan struct{})
	rel := make(chan struct{})
	p.mu.Lock()
	p.enters[slot] = ent
	p.releases[slot] = rel
	p.arm = slot
	p.mu.Unlock()
	var once sync.Once
	return ent, func() { once.Do(func() { close(rel) }) }
}

func (p *statsClockPause) releaseAll() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, ch := range p.releases {
		select {
		case <-ch:
		default:
			close(ch)
		}
	}
}

func installStatsHook(kind string) (entered <-chan struct{}, release func(), restore func()) {
	ent, rel := make(chan struct{}), make(chan struct{})
	var enterOnce, relOnce sync.Once
	prev := serverStatsTestHook
	serverStatsTestHook = func(k string, _ int64) {
		if k != kind {
			return
		}
		enterOnce.Do(func() {
			close(ent)
			<-rel
		})
	}
	release = func() { relOnce.Do(func() { close(rel) }) }
	restore = func() {
		relOnce.Do(func() { close(rel) })
		serverStatsTestHook = prev
	}
	return ent, release, restore
}

func waitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(5 * time.Second):
		t.Fatalf("fixture did not reach %s", what)
	}
}

func awaitStats(t *testing.T, ch <-chan statsHTTPResult) statsHTTPResult {
	t.Helper()
	select {
	case res := <-ch:
		return res
	case <-time.After(5 * time.Second):
		t.Fatal("stats request did not complete")
		return statsHTTPResult{}
	}
}

func startStats(t *testing.T, h *Handlers, id int64, query string) <-chan statsHTTPResult {
	t.Helper()
	done := make(chan statsHTTPResult, 1)
	go func() { done <- performStatsRequest(h, id, query, nil) }()
	return done
}

func doHostEdit(t *testing.T, h *Handlers, id int64, host string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(models.UpdateServerHostRequest{Host: host})
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/host", id), bytes.NewReader(body))
	rec := httptest.NewRecorder()
	setupFullServerRouter(h).ServeHTTP(rec, req)
	return rec
}

func asyncHostEdit(h *Handlers, id int64, host string) <-chan *httptest.ResponseRecorder {
	body, _ := json.Marshal(models.UpdateServerHostRequest{Host: host})
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/host", id), bytes.NewReader(body))
		rec := httptest.NewRecorder()
		setupFullServerRouter(h).ServeHTTP(rec, req)
		done <- rec
	}()
	return done
}

func awaitRec(t *testing.T, ch <-chan *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	select {
	case rec := <-ch:
		return rec
	case <-time.After(5 * time.Second):
		t.Fatal("writer request did not complete")
		return nil
	}
}

func statsFreshCPU(t *testing.T, res statsHTTPResult, cpu float64) {
	t.Helper()
	if res.code != http.StatusOK || res.body["status"] != models.ServerStatsStatusFresh || statsFloat(t, res.body, "cpu") != cpu {
		t.Fatalf("response = %d %s, want 200 fresh cpu %v", res.code, res.raw, cpu)
	}
}

func requireStatsRefused(t *testing.T, res statsHTTPResult, label string) {
	t.Helper()
	if res.code == http.StatusOK && res.body["status"] == models.ServerStatsStatusFresh {
		t.Fatalf("%s returned fresh metrics: %d %s", label, res.code, res.raw)
	}
	if _, hasCPU := res.body["cpu"]; hasCPU {
		t.Fatalf("%s returned a sample: %d %s", label, res.code, res.raw)
	}
}

func TestServerStatsIncarnation_R4PreAdmissionFence(t *testing.T) {
	clock, pauses := newPausableStatsClock(t, time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC))
	h, pool, _, _, id := newIncarnationHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second, now: pauses.Now}, clock)

	warm := performStatsRequest(h, id, "", nil)
	statsFreshCPU(t, warm, 11)
	if got := pool.hostCheckouts("192.0.2.10"); got != 1 {
		t.Fatalf("warm A checkouts = %d, want 1", got)
	}
	clock.Advance(31 * time.Second)

	oldEntered, releaseOld := pauses.Arm(1)
	old := startStats(t, h, id, "")
	waitSignal(t, oldEntered, "predecessor DB row read before admission")

	rec := doHostEdit(t, h, id, "192.0.2.99")
	if rec.Code != http.StatusOK {
		t.Fatalf("host edit = %d %s", rec.Code, rec.Body.String())
	}
	row, err := h.db.GetServer(context.Background(), id)
	if err != nil || row == nil || row.Host != "192.0.2.99" {
		t.Fatalf("committed row = %+v, %v; want B", row, err)
	}
	if pool.removedCount() != 1 {
		t.Fatalf("pool removals = %d, want 1", pool.removedCount())
	}

	nextEntered, releaseNext := pauses.Arm(2)
	next := startStats(t, h, id, "")
	waitSignal(t, nextEntered, "successor DB row read before admission")

	releaseOld()
	predecessor := awaitStats(t, old)
	requireStatsRefused(t, predecessor, "delayed predecessor")
	if got := pool.hostCheckouts("192.0.2.10"); got != 1 {
		t.Fatalf("predecessor admitted a new A checkout: %d", got)
	}

	releaseNext()
	successor := awaitStats(t, next)
	statsFreshCPU(t, successor, 77)
	if got := pool.hostCheckouts("192.0.2.99"); got != 1 {
		t.Fatalf("successor B checkouts = %d, want 1", got)
	}
	measured, _ := successor.body["measured_at"].(string)
	recovery := performStatsRequest(h, id, "", nil)
	statsFreshCPU(t, recovery, 77)
	if got, _ := recovery.body["measured_at"].(string); got != measured {
		t.Fatalf("following poll re-measured B: %q vs %q", got, measured)
	}
	if got := pool.hostCheckouts("192.0.2.99"); got != 1 {
		t.Fatalf("following poll opened another B checkout: %d", got)
	}
}

func TestServerStatsIncarnation_CommitBoundary(t *testing.T) {
	start := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	t.Run("poll while writer fence open is refused then B is measured", func(t *testing.T) {
		clock := newStatsTestClock(start)
		h, pool, _, _, id := newIncarnationHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
		warm := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, warm, 11)
		clock.Advance(31 * time.Second)

		entered, release, restore := installStatsHook("authority")
		defer restore()
		editDone := asyncHostEdit(h, id, "192.0.2.99")
		waitSignal(t, entered, "writer fence before SQLite write")

		row, err := h.db.GetServer(context.Background(), id)
		if err != nil || row == nil || row.Host != "192.0.2.10" {
			t.Fatalf("row while writer held = %+v, %v; want still A", row, err)
		}
		during := performStatsRequest(h, id, "", nil)
		requireStatsRefused(t, during, "poll while writer pending")
		if pool.hostCheckouts("192.0.2.10") != 1 || pool.hostCheckouts("192.0.2.99") != 0 {
			t.Fatalf("pending poll opened a checkout: A=%d B=%d", pool.hostCheckouts("192.0.2.10"), pool.hostCheckouts("192.0.2.99"))
		}

		release()
		rec := awaitRec(t, editDone)
		if rec.Code != http.StatusOK {
			t.Fatalf("host edit = %d %s", rec.Code, rec.Body.String())
		}
		row, _ = h.db.GetServer(context.Background(), id)
		if row == nil || row.Host != "192.0.2.99" {
			t.Fatalf("committed row = %+v; want B", row)
		}
		after := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, after, 77)
		if pool.hostCheckouts("192.0.2.99") != 1 {
			t.Fatalf("B checkouts = %d, want 1", pool.hostCheckouts("192.0.2.99"))
		}
	})

	t.Run("paused B observation shares another publication", func(t *testing.T) {
		clock, pauses := newPausableStatsClock(t, start)
		h, pool, _, _, id := newIncarnationHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second, now: pauses.Now}, clock)
		if rec := doHostEdit(t, h, id, "192.0.2.99"); rec.Code != http.StatusOK {
			t.Fatalf("host edit = %d %s", rec.Code, rec.Body.String())
		}

		entered, release := pauses.Arm(1)
		first := startStats(t, h, id, "")
		waitSignal(t, entered, "first B row read before admission")
		second := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, second, 77)
		if pool.hostCheckouts("192.0.2.99") != 1 {
			t.Fatalf("first B publication checkouts = %d, want 1", pool.hostCheckouts("192.0.2.99"))
		}
		release()
		resumed := awaitStats(t, first)
		statsFreshCPU(t, resumed, 77)
		if got, _ := resumed.body["measured_at"].(string); got != second.body["measured_at"] {
			t.Fatalf("paused B observation measured_at = %q, want shared %q", got, second.body["measured_at"])
		}
		if pool.hostCheckouts("192.0.2.99") != 1 {
			t.Fatalf("resumed B observation opened a second B checkout: %d", pool.hostCheckouts("192.0.2.99"))
		}
	})

	t.Run("failed forward write leaves A measurable", func(t *testing.T) {
		clock := newStatsTestClock(start)
		h, pool, _, _, id := newIncarnationHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
		warm := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, warm, 11)
		clock.Advance(31 * time.Second)

		entered, release, restore := installStatsHook("authority")
		defer restore()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			body, _ := json.Marshal(models.UpdateServerHostRequest{Host: "192.0.2.99"})
			req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/host", id), bytes.NewReader(body)).WithContext(ctx)
			rec := httptest.NewRecorder()
			setupFullServerRouter(h).ServeHTTP(rec, req)
			done <- rec
		}()
		waitSignal(t, entered, "writer fence before cancelled SQLite write")
		cancel()
		release()
		rec := awaitRec(t, done)
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("failed forward write = %d %s, want 500", rec.Code, rec.Body.String())
		}
		row, err := h.db.GetServer(context.Background(), id)
		if err != nil || row == nil || row.Host != "192.0.2.10" {
			t.Fatalf("row after failed write = %+v, %v; want A", row, err)
		}
		after := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, after, 11)
		if pool.hostCheckouts("192.0.2.10") != 2 {
			t.Fatalf("A checkouts after failed write = %d, want 2", pool.hostCheckouts("192.0.2.10"))
		}
		if pool.hostCheckouts("192.0.2.99") != 0 {
			t.Fatalf("failed write produced a B checkout: %d", pool.hostCheckouts("192.0.2.99"))
		}
	})

	t.Run("compensation B to A is a new incarnation", func(t *testing.T) {
		clock, pauses := newPausableStatsClock(t, start)
		h, pool, _, _, id := newIncarnationHarness(t, serverStatsCacheConfig{ttl: time.Minute, now: pauses.Now}, clock)
		ctx := context.Background()
		if err := h.db.UpdateServer(ctx, id, map[string]any{"protocols": map[string]any{
			"awg": map[string]any{"installed": true, "port": 51820, "public_key": "some-public-key"},
		}}); err != nil {
			t.Fatalf("set backend protocols: %v", err)
		}
		h.vpnSvc.SetProbeFunc(func(context.Context, string, string, string, string, string, any, any, int, int, time.Duration) (time.Duration, error) {
			return 10 * time.Millisecond, nil
		})
		if err := h.vpnSvc.EnableBackend(ctx, id); err != nil {
			t.Fatalf("enable backend: %v", err)
		}
		h.vpnSvc.SetSyncBackendForwarderHookForTest(func() error { return errors.New("simulated forwarder failure") })
		var vpnOnce sync.Once
		vpnEntered, vpnRelease := make(chan struct{}), make(chan struct{})
		h.vpnSvc.SetUpdateBackendServerHostPreLockHook(func() {
			vpnOnce.Do(func() { close(vpnEntered); <-vpnRelease })
		})

		warm := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, warm, 11)

		oldEntered, releaseOld := pauses.Arm(1)
		old := startStats(t, h, id, "")
		waitSignal(t, oldEntered, "old A row read before admission")

		editDone := asyncHostEdit(h, id, "192.0.2.99")
		waitSignal(t, vpnEntered, "VPN propagation after forward host commit")
		row, _ := h.db.GetServer(ctx, id)
		if row == nil || row.Host != "192.0.2.99" {
			t.Fatalf("row at compensation pause = %+v; want B committed", row)
		}
		duringB := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, duringB, 77)
		if pool.hostCheckouts("192.0.2.99") != 1 {
			t.Fatalf("B checkouts while committed = %d, want 1", pool.hostCheckouts("192.0.2.99"))
		}
		bEntered, releaseB := pauses.Arm(2)
		bPaused := startStats(t, h, id, "")
		waitSignal(t, bEntered, "B row read before compensation")

		close(vpnRelease)
		rec := awaitRec(t, editDone)
		if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "vpn_propagation_failed") {
			t.Fatalf("compensation edit = %d %s, want 500 vpn_propagation_failed", rec.Code, rec.Body.String())
		}
		row, _ = h.db.GetServer(ctx, id)
		if row == nil || row.Host != "192.0.2.10" {
			t.Fatalf("row after compensation = %+v; want restored A", row)
		}

		releaseOld()
		releaseB()
		oldRes := awaitStats(t, old)
		requireStatsRefused(t, oldRes, "old A observation after compensation")
		bRes := awaitStats(t, bPaused)
		requireStatsRefused(t, bRes, "B observation after compensation")
		if pool.hostCheckouts("192.0.2.10") != 1 || pool.hostCheckouts("192.0.2.99") != 1 {
			t.Fatalf("stale observations checked out: A=%d B=%d", pool.hostCheckouts("192.0.2.10"), pool.hostCheckouts("192.0.2.99"))
		}
		restored := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, restored, 11)
		if pool.hostCheckouts("192.0.2.10") != 2 {
			t.Fatalf("fresh restored A checkouts = %d, want 2", pool.hostCheckouts("192.0.2.10"))
		}
	})
}

func (p *statsIncarnationPool) addClient(host string, client *testMockSSHClient) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.clients[host] = client
}

func TestServerStatsIncarnation_AdjacentOrders(t *testing.T) {
	start := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()

	t.Run("queued behind semaphore old request never checks out A", func(t *testing.T) {
		clock := newStatsTestClock(start)
		h, pool, _, _, id := newIncarnationHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second, maxConcurrent: 1}, clock)
		blockStarted, blockRelease := make(chan struct{}), make(chan struct{})
		pool.addClient("192.0.2.20", &testMockSSHClient{cmdFunc: func(ctx context.Context, _ string) (string, string, int, error) {
			select {
			case blockStarted <- struct{}{}:
			default:
			}
			select {
			case <-blockRelease:
				return statsOutput(20), "", 0, nil
			case <-ctx.Done():
				return "", "", -1, ctx.Err()
			}
		}})
		otherID, err := h.db.CreateServer(ctx, &models.Server{Name: "blocker", Host: "192.0.2.20", SSHPort: 22, SSHUser: "root", SSHPass: "fixture-password"})
		if err != nil {
			t.Fatalf("create blocker: %v", err)
		}
		blocker := startStats(t, h, otherID, "")
		waitSignal(t, blockStarted, "blocker command holding semaphore")

		old := startStats(t, h, id, "")
		waitForCondition(t, 5*time.Second, func() bool {
			c := h.statsCache()
			c.mu.Lock()
			defer c.mu.Unlock()
			s := c.scopes[id]
			return s != nil && s.bound && s.identity.host == "192.0.2.10"
		})
		if rec := doHostEdit(t, h, id, "192.0.2.99"); rec.Code != http.StatusOK {
			t.Fatalf("host edit = %d %s", rec.Code, rec.Body.String())
		}
		close(blockRelease)
		_ = awaitStats(t, blocker)
		oldRes := awaitStats(t, old)
		requireStatsRefused(t, oldRes, "queued old A request")
		if pool.hostCheckouts("192.0.2.10") != 0 {
			t.Fatalf("queued old request checked out A: %d", pool.hostCheckouts("192.0.2.10"))
		}
		fresh := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, fresh, 77)
		if pool.hostCheckouts("192.0.2.99") != 1 {
			t.Fatalf("B checkouts = %d, want 1", pool.hostCheckouts("192.0.2.99"))
		}
	})

	t.Run("in-flight A finishes after edit without displacing B", func(t *testing.T) {
		clock := newStatsTestClock(start)
		h, pool, oldClient, _, id := newIncarnationHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
		started, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		oldClient.cmdFunc = func(ctx context.Context, _ string) (string, string, int, error) {
			once.Do(func() { close(started) })
			select {
			case <-release:
				return statsOutput(11), "", 0, nil
			case <-ctx.Done():
				return "", "", -1, ctx.Err()
			}
		}
		old := startStats(t, h, id, "")
		waitSignal(t, started, "running A command")
		if rec := doHostEdit(t, h, id, "192.0.2.99"); rec.Code != http.StatusOK {
			t.Fatalf("host edit = %d %s", rec.Code, rec.Body.String())
		}
		b := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, b, 77)
		bMeasured, _ := b.body["measured_at"].(string)
		close(release)
		oldRes := awaitStats(t, old)
		requireStatsRefused(t, oldRes, "running A after edit")
		if pool.hostCheckouts("192.0.2.10") != 1 || pool.hostCheckouts("192.0.2.99") != 1 {
			t.Fatalf("checkouts after in-flight A = A:%d B:%d", pool.hostCheckouts("192.0.2.10"), pool.hostCheckouts("192.0.2.99"))
		}
		again := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, again, 77)
		if got, _ := again.body["measured_at"].(string); got != bMeasured {
			t.Fatalf("B sample replaced by in-flight A: %q vs %q", got, bMeasured)
		}
		if pool.hostCheckouts("192.0.2.99") != 1 {
			t.Fatalf("B re-measured unexpectedly: %d", pool.hostCheckouts("192.0.2.99"))
		}
	})

	for _, mode := range []string{"hit", "refresh"} {
		t.Run("delayed "+mode+" handoff after edit returns no predecessor metrics", func(t *testing.T) {
			clock := newStatsTestClock(start)
			h, pool, _, _, id := newIncarnationHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
			if mode == "hit" {
				warm := performStatsRequest(h, id, "", nil)
				statsFreshCPU(t, warm, 11)
			}
			entered, release, restore := installStatsHook("response")
			defer restore()
			paused := startStats(t, h, id, "")
			waitSignal(t, entered, "response selection after "+mode)
			if rec := doHostEdit(t, h, id, "192.0.2.99"); rec.Code != http.StatusOK {
				t.Fatalf("host edit = %d %s", rec.Code, rec.Body.String())
			}
			release()
			res := awaitStats(t, paused)
			requireStatsRefused(t, res, "delayed "+mode+" after edit")
			if pool.hostCheckouts("192.0.2.10") != 1 {
				t.Fatalf("A checkouts = %d, want 1", pool.hostCheckouts("192.0.2.10"))
			}
			after := performStatsRequest(h, id, "", nil)
			statsFreshCPU(t, after, 77)
		})
	}

	t.Run("explicit refresh over transition refused and live isolation preserved", func(t *testing.T) {
		clock, pauses := newPausableStatsClock(t, start)
		h, pool, _, nextClient, id := newIncarnationHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second, now: pauses.Now}, clock)
		var nextMode atomic.Int32
		nextClient.cmdFunc = func(context.Context, string) (string, string, int, error) {
			if nextMode.Load() == 1 {
				return statsOutput(55), "", 0, nil
			}
			return statsOutput(77), "", 0, nil
		}
		warm := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, warm, 11)

		entered, release := pauses.Arm(1)
		explicit := startStats(t, h, id, "refresh=true")
		waitSignal(t, entered, "explicit A row read before admission")
		if rec := doHostEdit(t, h, id, "192.0.2.99"); rec.Code != http.StatusOK {
			t.Fatalf("host edit = %d %s", rec.Code, rec.Body.String())
		}
		release()
		stale := awaitStats(t, explicit)
		requireStatsRefused(t, stale, "explicit over host edit")
		if pool.hostCheckouts("192.0.2.10") != 1 {
			t.Fatalf("stale explicit checked out A: %d", pool.hostCheckouts("192.0.2.10"))
		}

		b := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, b, 77)
		bMeasured, _ := b.body["measured_at"].(string)
		nextMode.Store(1)
		live := performStatsRequest(h, id, "force=true", nil)
		statsFreshCPU(t, live, 55)
		if got := statsFloat(t, live.body, "ttl_seconds"); got != 0 {
			t.Fatalf("explicit ttl_seconds = %v, want 0", got)
		}
		if pool.hostCheckouts("192.0.2.99") != 2 {
			t.Fatalf("B checkouts = %d, want 2", pool.hostCheckouts("192.0.2.99"))
		}
		passiveAfter := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, passiveAfter, 77)
		if got, _ := passiveAfter.body["measured_at"].(string); got != bMeasured {
			t.Fatalf("explicit replaced passive sample: %q vs %q", got, bMeasured)
		}
		if pool.hostCheckouts("192.0.2.99") != 2 {
			t.Fatalf("passive after explicit re-measured B: %d", pool.hostCheckouts("192.0.2.99"))
		}
	})

	t.Run("delayed explicit response after edit refused", func(t *testing.T) {
		clock := newStatsTestClock(start)
		h, pool, _, _, id := newIncarnationHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
		entered, release, restore := installStatsHook("response")
		defer restore()
		paused := startStats(t, h, id, "refresh=1")
		waitSignal(t, entered, "explicit response selection")
		if rec := doHostEdit(t, h, id, "192.0.2.99"); rec.Code != http.StatusOK {
			t.Fatalf("host edit = %d %s", rec.Code, rec.Body.String())
		}
		release()
		res := awaitStats(t, paused)
		requireStatsRefused(t, res, "delayed explicit after edit")
		if pool.hostCheckouts("192.0.2.10") != 1 {
			t.Fatalf("explicit A checkouts = %d, want 1", pool.hostCheckouts("192.0.2.10"))
		}
		after := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, after, 77)
	})
}

func TestServerStatsIncarnation_ProviderAndDelete(t *testing.T) {
	start := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()

	t.Run("provider mark and clear join the fence", func(t *testing.T) {
		clock := newStatsTestClock(start)
		h, pool, _, _, id := newIncarnationHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
		warm := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, warm, 11)

		entered, release, restore := installStatsHook("authority")
		done := make(chan error, 1)
		go func() {
			done <- h.writeProviderAbsence(ctx, providerBackedServer{serverID: id}, false, "acct", clock.Now())
		}()
		waitSignal(t, entered, "provider mark fence")
		during := performStatsRequest(h, id, "", nil)
		requireStatsRefused(t, during, "poll while provider mark pending")
		if pool.hostCheckouts("192.0.2.10") != 1 {
			t.Fatalf("pending provider poll checked out A: %d", pool.hostCheckouts("192.0.2.10"))
		}
		release()
		if err := <-done; err != nil {
			t.Fatalf("provider mark: %v", err)
		}
		restore()

		absent := performStatsRequest(h, id, "", nil)
		if absent.code != http.StatusOK || absent.body["not_measured"] != true || absent.body["provider_absent"] != true || absent.body["status"] != models.ProviderAbsentStatus {
			t.Fatalf("provider-absent response = %d %s", absent.code, absent.raw)
		}
		if pool.hostCheckouts("192.0.2.10") != 1 {
			t.Fatalf("provider-absent poll checked out A: %d", pool.hostCheckouts("192.0.2.10"))
		}

		entered, release, restore = installStatsHook("authority")
		done = make(chan error, 1)
		go func() {
			done <- h.writeProviderAbsence(ctx, providerBackedServer{serverID: id, absentAt: "stored"}, true, "acct", clock.Now())
		}()
		waitSignal(t, entered, "provider clear fence")
		duringClear := performStatsRequest(h, id, "", nil)
		requireStatsRefused(t, duringClear, "poll while provider clear pending")
		release()
		if err := <-done; err != nil {
			t.Fatalf("provider clear: %v", err)
		}
		restore()

		cleared := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, cleared, 11)
		if pool.hostCheckouts("192.0.2.10") != 2 {
			t.Fatalf("A checkouts after clear = %d, want 2", pool.hostCheckouts("192.0.2.10"))
		}
	})

	t.Run("real delete fences old observation and same-id restore measures", func(t *testing.T) {
		clock, pauses := newPausableStatsClock(t, start)
		h, pool, _, _, id := newIncarnationHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second, now: pauses.Now}, clock)
		warm := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, warm, 11)

		entered, release := pauses.Arm(1)
		old := startStats(t, h, id, "")
		waitSignal(t, entered, "old row read before delete")

		req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/delete", id), nil)
		rec := httptest.NewRecorder()
		setupFullServerRouter(h).ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("delete = %d %s", rec.Code, rec.Body.String())
		}
		if row, err := h.db.GetServer(ctx, id); err != nil || row != nil {
			t.Fatalf("row after delete = %+v, %v; want absent", row, err)
		}
		release()
		oldRes := awaitStats(t, old)
		requireStatsRefused(t, oldRes, "pre-delete observation")
		if pool.hostCheckouts("192.0.2.10") != 1 {
			t.Fatalf("pre-delete observation checked out A: %d", pool.hostCheckouts("192.0.2.10"))
		}
		gone := performStatsRequest(h, id, "", nil)
		if gone.code != http.StatusNotFound {
			t.Fatalf("deleted stats = %d %s, want 404", gone.code, gone.raw)
		}
		if pool.hostCheckouts("192.0.2.10") != 1 {
			t.Fatalf("deleted row checkout: %d", pool.hostCheckouts("192.0.2.10"))
		}

		restoredID, err := h.db.CreateServer(ctx, &models.Server{ID: id, Name: "restored", Host: "192.0.2.99", SSHPort: 22, SSHUser: "root", SSHPass: "fixture-password"})
		if err != nil || restoredID != id {
			t.Fatalf("same-id restore = %d, %v; want %d", restoredID, err, id)
		}
		fresh := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, fresh, 77)
		if pool.hostCheckouts("192.0.2.99") != 1 {
			t.Fatalf("restored B checkouts = %d, want 1", pool.hostCheckouts("192.0.2.99"))
		}
	})
}

func TestServerStatsIncarnation_ZeroColdObservationReclaimed(t *testing.T) {
	start := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	ctx := context.Background()
	clock, pauses := newPausableStatsClock(t, start)
	h, pool, _, _, id := newIncarnationHarness(t, serverStatsCacheConfig{
		ttl: 30 * time.Second, maxEntries: 4, maxScopes: 4, now: pauses.Now,
	}, clock)

	entered, release := pauses.Arm(1)
	cold := startStats(t, h, id, "")
	waitSignal(t, entered, "cold A row read before admission")
	if rec := doHostEdit(t, h, id, "192.0.2.99"); rec.Code != http.StatusOK {
		t.Fatalf("host edit = %d %s", rec.Code, rec.Body.String())
	}
	for i := 0; i < 6; i++ {
		clock.Advance(time.Second)
		host := fmt.Sprintf("192.0.2.%d", 30+i)
		pool.addClient(host, fixedStatsClient(float64(50+i)))
		otherID, err := h.db.CreateServer(ctx, &models.Server{Name: fmt.Sprintf("scope-%d", i), Host: host, SSHPort: 22, SSHUser: "root", SSHPass: "fixture-password"})
		if err != nil {
			t.Fatalf("create scope server %d: %v", i, err)
		}
		if res := performStatsRequest(h, otherID, "", nil); res.code != http.StatusOK {
			t.Fatalf("scope server %d = %d %s", i, res.code, res.raw)
		}
	}
	c := h.statsCache()
	c.mu.Lock()
	reclaimed := c.scopes[id] == nil
	c.mu.Unlock()
	if !reclaimed {
		t.Fatal("retired scope for edited row was not reclaimed under the scope bound")
	}

	release()
	res := awaitStats(t, cold)
	requireStatsRefused(t, res, "cold observation through edit and reclaim")
	if pool.hostCheckouts("192.0.2.10") != 0 {
		t.Fatalf("cold observation checked out A: %d", pool.hostCheckouts("192.0.2.10"))
	}
	fresh := performStatsRequest(h, id, "", nil)
	statsFreshCPU(t, fresh, 77)
	if pool.hostCheckouts("192.0.2.99") != 1 {
		t.Fatalf("fresh B checkouts = %d, want 1", pool.hostCheckouts("192.0.2.99"))
	}
}

func TestServerStatsIncarnation_LateFailuresKeepB(t *testing.T) {
	start := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

	t.Run("delayed shared failure classification stays obsolete", func(t *testing.T) {
		clock := newStatsTestClock(start)
		h, pool, _, _, id := newIncarnationHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
		warm := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, warm, 11)
		oldObs := h.statsCache().observe(id)
		if rec := doHostEdit(t, h, id, "192.0.2.99"); rec.Code != http.StatusOK {
			t.Fatalf("host edit = %d %s", rec.Code, rec.Body.String())
		}
		b := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, b, 77)
		bMeasured, _ := b.body["measured_at"].(string)
		for _, kind := range []serverStatsFailureKind{serverStatsFailureProviderAbsent, serverStatsFailureHostKey} {
			rec := httptest.NewRecorder()
			h.writeServerStatsError(rec, id, oldObs, &serverStatsFetchError{kind: kind, err: errors.New("late shared failure")})
			if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), `"status":"unavailable"`) {
				t.Fatalf("obsolete failure kind %d = %d %s, want 502 unavailable", kind, rec.Code, rec.Body.String())
			}
			after := performStatsRequest(h, id, "", nil)
			statsFreshCPU(t, after, 77)
			if got, _ := after.body["measured_at"].(string); got != bMeasured {
				t.Fatalf("B measured_at changed to %q, want %q", got, bMeasured)
			}
			if pool.hostCheckouts("192.0.2.99") != 1 {
				t.Fatalf("B checkouts = %d, want 1", pool.hostCheckouts("192.0.2.99"))
			}
		}
	})

	t.Run("delayed worker failure cannot invalidate B", func(t *testing.T) {
		clock := newStatsTestClock(start)
		h, pool, oldClient, _, id := newIncarnationHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
		started, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		oldClient.cmdFunc = func(ctx context.Context, _ string) (string, string, int, error) {
			once.Do(func() { close(started) })
			select {
			case <-release:
				return "", "", -1, ssh.ErrProviderAbsent
			case <-ctx.Done():
				return "", "", -1, ctx.Err()
			}
		}
		old := startStats(t, h, id, "")
		waitSignal(t, started, "running failing A command")
		if rec := doHostEdit(t, h, id, "192.0.2.99"); rec.Code != http.StatusOK {
			t.Fatalf("host edit = %d %s", rec.Code, rec.Body.String())
		}
		b := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, b, 77)
		bMeasured, _ := b.body["measured_at"].(string)
		close(release)
		oldRes := awaitStats(t, old)
		if oldRes.code != http.StatusBadGateway || oldRes.body["status"] != models.ServerStatsStatusUnavailable {
			t.Fatalf("delayed worker failure = %d %s, want 502 unavailable", oldRes.code, oldRes.raw)
		}
		after := performStatsRequest(h, id, "", nil)
		statsFreshCPU(t, after, 77)
		if got, _ := after.body["measured_at"].(string); got != bMeasured {
			t.Fatalf("B measured_at = %q, want %q", got, bMeasured)
		}
		if pool.hostCheckouts("192.0.2.99") != 1 {
			t.Fatalf("B checkouts = %d, want 1", pool.hostCheckouts("192.0.2.99"))
		}
	})
}

func TestServerStatsIncarnation_ConcurrentWritersPairedFinish(t *testing.T) {
	start := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	clock := newStatsTestClock(start)
	h, pool, _, _, id := newIncarnationHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
	warm := performStatsRequest(h, id, "", nil)
	statsFreshCPU(t, warm, 11)

	var mu sync.Mutex
	enters := []chan struct{}{make(chan struct{}), make(chan struct{})}
	releases := []chan struct{}{make(chan struct{}), make(chan struct{})}
	count := 0
	prev := serverStatsTestHook
	t.Cleanup(func() {
		serverStatsTestHook = prev
		for _, ch := range releases {
			select {
			case <-ch:
			default:
				close(ch)
			}
		}
	})
	serverStatsTestHook = func(kind string, _ int64) {
		if kind != "authority" {
			return
		}
		mu.Lock()
		i := count
		count++
		mu.Unlock()
		if i < len(enters) {
			close(enters[i])
			<-releases[i]
		}
	}

	editDone := asyncHostEdit(h, id, "192.0.2.99")
	waitSignal(t, enters[0], "first writer fence")
	providerDone := make(chan error, 1)
	go func() {
		providerDone <- h.writeProviderAbsence(context.Background(), providerBackedServer{serverID: id}, false, "acct", clock.Now())
	}()
	waitSignal(t, enters[1], "second concurrent writer fence")

	close(releases[0])
	rec := awaitRec(t, editDone)
	if rec.Code != http.StatusOK {
		t.Fatalf("host edit = %d %s", rec.Code, rec.Body.String())
	}
	// The first writer finished, but the second writer still holds the fence:
	// the row must stay pending rather than being reopened by the paired finish.
	during := performStatsRequest(h, id, "", nil)
	requireStatsRefused(t, during, "poll while second writer still pending")
	if pool.hostCheckouts("192.0.2.99") != 0 {
		t.Fatalf("poll under remaining writer checked out B: %d", pool.hostCheckouts("192.0.2.99"))
	}

	close(releases[1])
	if err := <-providerDone; err != nil {
		t.Fatalf("provider mark: %v", err)
	}
	after := performStatsRequest(h, id, "", nil)
	if after.code != http.StatusOK || after.body["not_measured"] != true || after.body["provider_absent"] != true {
		t.Fatalf("after paired finish = %d %s, want provider not_measured", after.code, after.raw)
	}
	if pool.hostCheckouts("192.0.2.10") != 1 || pool.hostCheckouts("192.0.2.99") != 0 {
		t.Fatalf("checkouts after paired finish = A:%d B:%d", pool.hostCheckouts("192.0.2.10"), pool.hostCheckouts("192.0.2.99"))
	}
}
