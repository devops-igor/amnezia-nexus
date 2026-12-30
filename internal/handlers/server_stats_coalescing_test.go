package handlers

// Behavioral controls for passive per-host SSH server-stats coalescing (#1057).
//
// Each case drives the real handler and the real cache with a fake SSH client
// that counts every remote command, so the assertions are about observed
// command counts, response freshness states and waiter completion rather than
// cache internals.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

type statsTestClock struct {
	mu      sync.Mutex
	current time.Time
}

func newStatsTestClock(start time.Time) *statsTestClock {
	return &statsTestClock{current: start}
}

func (c *statsTestClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.current
}

func (c *statsTestClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.current = c.current.Add(d)
	c.mu.Unlock()
}

func statsOutput(cpu float64) string {
	return fmt.Sprintf("===CPU===\n%.1f\n===RAM===\n2097152 8388608\n===DISK===\n10485760 52428800\n===NET===\n100 200\n===UPTIME===\nup 1 day\n", cpu)
}

type statsHTTPResult struct {
	code int
	body map[string]any
	raw  string
}

func performStatsRequest(h *Handlers, serverID int64, query string, ctx context.Context) statsHTTPResult {
	if ctx == nil {
		ctx = context.Background()
	}
	url := fmt.Sprintf("/api/servers/%d/stats", serverID)
	if query != "" {
		url += "?" + query
	}
	req := httptest.NewRequest(http.MethodPost, url, nil).WithContext(ctx)
	route := chi.NewRouteContext()
	route.URLParams.Add("server_id", strconv.FormatInt(serverID, 10))
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, route))
	rec := httptest.NewRecorder()
	h.ServerStatsHandler(rec, req)
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return statsHTTPResult{code: rec.Code, body: body, raw: rec.Body.String()}
}

func newStatsHarness(t *testing.T, cfg serverStatsCacheConfig, clock *statsTestClock) (*Handlers, *testMockSSHClient, int64) {
	t.Helper()
	mock := &testMockSSHClient{}
	h, db, _ := setupTestHandlersWithMockSSH(t, mock)
	if cfg.ttl == 0 {
		cfg.ttl = time.Minute
	}
	if cfg.refreshTimeout == 0 {
		cfg.refreshTimeout = 5 * time.Second
	}
	if clock == nil {
		clock = newStatsTestClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	}
	if cfg.now == nil {
		cfg.now = clock.Now
	}
	h.statsCacheState = newServerStatsCache(cfg)
	_ = h.statsCache()
	id, err := db.CreateServer(context.Background(), &models.Server{
		Name:    "stats-server",
		Host:    "192.0.2.10",
		SSHPort: 22,
		SSHUser: "root",
		SSHPass: "fixture-password",
	})
	if err != nil {
		t.Fatalf("create stats server: %v", err)
	}
	return h, mock, id
}

func waitForCondition(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("condition not reached within %s", timeout)
}

func statsFloat(t *testing.T, body map[string]any, key string) float64 {
	t.Helper()
	v, ok := body[key].(float64)
	if !ok {
		t.Fatalf("response field %q is not a number: %v", key, body)
	}
	return v
}

func TestServerStatsCoalescing_ConcurrentPassiveRequestsUseOneSSH(t *testing.T) {
	clock := newStatsTestClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	h, mock, id := newStatsHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)

	release := make(chan struct{})
	arrived := make(chan struct{}, 8)
	var calls atomic.Int32
	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		if calls.Add(1) == 1 {
			arrived <- struct{}{}
		}
		select {
		case <-release:
			return statsOutput(15.5), "", 0, nil
		case <-ctx.Done():
			return "", "", -1, ctx.Err()
		}
	}

	const viewers = 8
	started := make(chan struct{}, viewers)
	results := make(chan statsHTTPResult, viewers)
	for i := 0; i < viewers; i++ {
		go func() {
			started <- struct{}{}
			results <- performStatsRequest(h, id, "", nil)
		}()
	}
	for i := 0; i < viewers; i++ {
		<-started
	}
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the first remote stats command did not start")
	}
	// Give the other viewers time to enter the shared wait before releasing.
	time.Sleep(150 * time.Millisecond)
	close(release)

	firstMeasured := ""
	for i := 0; i < viewers; i++ {
		res := <-results
		if res.code != http.StatusOK {
			t.Fatalf("viewer response = %d %s, want 200", res.code, res.raw)
		}
		if got := statsFloat(t, res.body, "cpu"); got != 15.5 {
			t.Errorf("viewer cpu = %v, want 15.5", got)
		}
		if res.body["status"] != models.ServerStatsStatusFresh || res.body["stale"] != false {
			t.Errorf("viewer freshness = status %v stale %v, want fresh/false", res.body["status"], res.body["stale"])
		}
		measured, _ := res.body["measured_at"].(string)
		if measured == "" {
			t.Errorf("fresh response has no measured_at: %v", res.body)
		}
		if firstMeasured == "" {
			firstMeasured = measured
		} else if measured != firstMeasured {
			t.Errorf("viewers shared different measured_at values: %q vs %q", firstMeasured, measured)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("concurrent same-host passive requests invoked SSH %d times, want 1", got)
	}

	// A warm passive read inside the window still opens no SSH session.
	warm := performStatsRequest(h, id, "", nil)
	if warm.code != http.StatusOK || warm.body["status"] != models.ServerStatsStatusFresh {
		t.Fatalf("warm passive response = %d %s, want 200 fresh", warm.code, warm.raw)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("warm passive read invoked SSH %d times total, want 1", got)
	}

	// Past the refresh window one new remote sample is taken, then shared.
	clock.Advance(31 * time.Second)
	next := performStatsRequest(h, id, "", nil)
	if next.code != http.StatusOK || next.body["status"] != models.ServerStatsStatusFresh {
		t.Fatalf("expired passive response = %d %s, want 200 fresh", next.code, next.raw)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("expired passive read invoked SSH %d times total, want 2", got)
	}
}

func TestServerStatsCoalescing_DifferentHostsBoundedParallel(t *testing.T) {
	clock := newStatsTestClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	h, mock, _ := newStatsHarness(t, serverStatsCacheConfig{
		ttl:           time.Minute,
		maxConcurrent: 2,
	}, clock)
	db := h.db
	const hosts = 4
	ids := make([]int64, hosts)
	for i := 0; i < hosts; i++ {
		id, err := db.CreateServer(context.Background(), &models.Server{
			Name:    fmt.Sprintf("host-%d", i),
			Host:    fmt.Sprintf("192.0.2.%d", 20+i),
			SSHPort: 22,
			SSHUser: "root",
			SSHPass: "fixture-password",
		})
		if err != nil {
			t.Fatalf("create host %d: %v", i, err)
		}
		ids[i] = id
	}

	release := make(chan struct{})
	var calls, active, maxActive atomic.Int32
	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		calls.Add(1)
		cur := active.Add(1)
		for {
			prev := maxActive.Load()
			if cur <= prev || maxActive.CompareAndSwap(prev, cur) {
				break
			}
		}
		select {
		case <-release:
			active.Add(-1)
			return statsOutput(20), "", 0, nil
		case <-ctx.Done():
			active.Add(-1)
			return "", "", -1, ctx.Err()
		}
	}

	results := make(chan statsHTTPResult, hosts)
	for _, id := range ids {
		go func(serverID int64) {
			results <- performStatsRequest(h, serverID, "", nil)
		}(id)
	}
	waitForCondition(t, 5*time.Second, func() bool { return active.Load() == 2 })
	time.Sleep(100 * time.Millisecond)
	if got := active.Load(); got != 2 {
		t.Fatalf("active different-host commands = %d, want 2 (bounded)", got)
	}
	if got := maxActive.Load(); got > 2 {
		t.Fatalf("max concurrent different-host commands = %d, want <= 2", got)
	}
	close(release)

	for i := 0; i < hosts; i++ {
		res := <-results
		if res.code != http.StatusOK || res.body["status"] != models.ServerStatsStatusFresh {
			t.Fatalf("host response = %d %s, want 200 fresh", res.code, res.raw)
		}
	}
	if got := calls.Load(); got != hosts {
		t.Errorf("different-host commands = %d, want %d", got, hosts)
	}
	if got := maxActive.Load(); got > 2 {
		t.Errorf("observed max concurrent commands = %d, want <= 2", got)
	}
}

func TestServerStatsCoalescing_SlowSSHTimesOutReleasesWaitersAndRecovers(t *testing.T) {
	clock := newStatsTestClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	h, mock, id := newStatsHarness(t, serverStatsCacheConfig{
		ttl:            time.Minute,
		refreshTimeout: 400 * time.Millisecond,
	}, clock)

	var calls atomic.Int32
	slow := func(ctx context.Context, cmd string) (string, string, int, error) {
		calls.Add(1)
		<-ctx.Done()
		return "", "", -1, ctx.Err()
	}
	mock.cmdFunc = slow

	const viewers = 3
	results := make(chan statsHTTPResult, viewers)
	for i := 0; i < viewers; i++ {
		go func() {
			results <- performStatsRequest(h, id, "", nil)
		}()
	}
	deadline := time.After(3 * time.Second)
	for i := 0; i < viewers; i++ {
		select {
		case res := <-results:
			if res.code != http.StatusBadGateway {
				t.Fatalf("timed-out stats response = %d %s, want 502", res.code, res.raw)
			}
			if res.body["error"] != "stats_failed" || res.body["status"] != models.ServerStatsStatusUnavailable {
				t.Errorf("timed-out response = %v, want stats_failed/unavailable", res.body)
			}
			for _, key := range []string{"cpu", "ram_used", "disk_used", "net_rx", "measured_at"} {
				if _, exists := res.body[key]; exists {
					t.Errorf("timed-out response carried %q: %v", key, res.body)
				}
			}
		case <-deadline:
			t.Fatal("waiters were not released after the remote SSH refresh timed out")
		}
	}
	if got := calls.Load(); got != 1 {
		t.Fatalf("concurrent slow requests invoked SSH %d times, want 1", got)
	}

	// The failed refresh is not cached: a later passive request recovers at once.
	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		calls.Add(1)
		return statsOutput(44.5), "", 0, nil
	}
	res := performStatsRequest(h, id, "", nil)
	if res.code != http.StatusOK || res.body["status"] != models.ServerStatsStatusFresh {
		t.Fatalf("recovery response = %d %s, want 200 fresh", res.code, res.raw)
	}
	if got := statsFloat(t, res.body, "cpu"); got != 44.5 {
		t.Errorf("recovery cpu = %v, want 44.5", got)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("recovery command count = %d, want 2", got)
	}
}

func TestServerStatsCoalescing_StaleAfterFailedMalformedRefreshThenRecovery(t *testing.T) {
	clock := newStatsTestClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	h, mock, id := newStatsHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)

	var calls atomic.Int32
	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		calls.Add(1)
		return statsOutput(12.5), "", 0, nil
	}
	cold := performStatsRequest(h, id, "", nil)
	if cold.code != http.StatusOK || cold.body["status"] != models.ServerStatsStatusFresh {
		t.Fatalf("cold response = %d %s, want 200 fresh", cold.code, cold.raw)
	}
	measured, _ := cold.body["measured_at"].(string)
	if measured == "" {
		t.Fatalf("cold response missing measured_at: %v", cold.body)
	}

	clock.Advance(31 * time.Second)
	// SSH succeeds but returns a malformed required payload: the retained
	// sample must stay with its original timestamp and be labeled stale.
	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		calls.Add(1)
		return "===CPU===\nnot-a-number\n===RAM===\n1 2\n", "", 0, nil
	}
	stale := performStatsRequest(h, id, "", nil)
	if stale.code != http.StatusOK {
		t.Fatalf("malformed refresh status = %d %s, want 200 stale", stale.code, stale.raw)
	}
	if stale.body["status"] != models.ServerStatsStatusStale || stale.body["stale"] != true {
		t.Errorf("malformed refresh freshness = status %v stale %v, want stale/true", stale.body["status"], stale.body["stale"])
	}
	if got := statsFloat(t, stale.body, "cpu"); got != 12.5 {
		t.Errorf("stale sample cpu = %v, want retained 12.5", got)
	}
	if got, _ := stale.body["measured_at"].(string); got != measured {
		t.Errorf("stale sample measured_at = %q, want retained %q", got, measured)
	}
	if got := statsFloat(t, stale.body, "age_seconds"); got < 30 {
		t.Errorf("stale sample age_seconds = %v, want >= 30", got)
	}
	if got := statsFloat(t, stale.body, "ttl_seconds"); got != 30 {
		t.Errorf("stale sample ttl_seconds = %v, want 30", got)
	}

	// An SSH command failure also keeps the retained sample stale, never fresh.
	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		calls.Add(1)
		return "", "connection dropped", 255, errors.New("ssh: connection dropped")
	}
	failed := performStatsRequest(h, id, "", nil)
	if failed.code != http.StatusOK || failed.body["status"] != models.ServerStatsStatusStale || failed.body["stale"] != true {
		t.Fatalf("failed refresh response = %d %s, want 200 stale", failed.code, failed.raw)
	}
	if got := statsFloat(t, failed.body, "cpu"); got != 12.5 {
		t.Errorf("stale after command failure cpu = %v, want 12.5", got)
	}

	// Recovery publishes a genuinely fresh sample with a new timestamp.
	clock.Advance(2 * time.Second)
	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		calls.Add(1)
		return statsOutput(37.5), "", 0, nil
	}
	recovered := performStatsRequest(h, id, "", nil)
	if recovered.code != http.StatusOK || recovered.body["status"] != models.ServerStatsStatusFresh || recovered.body["stale"] != false {
		t.Fatalf("recovered response = %d %s, want 200 fresh", recovered.code, recovered.raw)
	}
	if got := statsFloat(t, recovered.body, "cpu"); got != 37.5 {
		t.Errorf("recovered cpu = %v, want 37.5", got)
	}
	if got, _ := recovered.body["measured_at"].(string); got == "" || got == measured {
		t.Errorf("recovered measured_at = %q, want a new timestamp different from %q", got, measured)
	}
	if got := calls.Load(); got != 4 {
		t.Errorf("command count = %d, want 4", got)
	}

	// A cold malformed response reports unavailable and caches nothing.
	otherID, err := h.db.CreateServer(context.Background(), &models.Server{
		Name: "cold-malformed", Host: "192.0.2.77", SSHPort: 22, SSHUser: "root", SSHPass: "fixture-password",
	})
	if err != nil {
		t.Fatalf("create cold malformed server: %v", err)
	}
	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		return "===CPU===\nnot-a-number\n", "", 0, nil
	}
	bad := performStatsRequest(h, otherID, "", nil)
	if bad.code != http.StatusBadGateway || bad.body["status"] != models.ServerStatsStatusUnavailable {
		t.Fatalf("cold malformed response = %d %s, want 502 unavailable", bad.code, bad.raw)
	}
	if _, exists := bad.body["cpu"]; exists {
		t.Errorf("cold malformed response carried a sample: %v", bad.body)
	}
	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		return statsOutput(9.5), "", 0, nil
	}
	good := performStatsRequest(h, otherID, "", nil)
	if good.code != http.StatusOK || good.body["status"] != models.ServerStatsStatusFresh {
		t.Fatalf("cold malformed server did not recover: %d %s", good.code, good.raw)
	}
}

func TestServerStatsCoalescing_ExplicitRefreshBypassesCache(t *testing.T) {
	clock := newStatsTestClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	h, mock, id := newStatsHarness(t, serverStatsCacheConfig{ttl: time.Minute}, clock)

	var calls atomic.Int32
	mode := func(cpu float64) func(context.Context, string) (string, string, int, error) {
		return func(ctx context.Context, cmd string) (string, string, int, error) {
			calls.Add(1)
			return statsOutput(cpu), "", 0, nil
		}
	}
	mock.cmdFunc = mode(10)
	first := performStatsRequest(h, id, "", nil)
	if first.code != http.StatusOK || statsFloat(t, first.body, "cpu") != 10 {
		t.Fatalf("warm passive response = %d %s", first.code, first.raw)
	}
	firstMeasured, _ := first.body["measured_at"].(string)

	mock.cmdFunc = mode(20)
	cached := performStatsRequest(h, id, "", nil)
	if cached.code != http.StatusOK || statsFloat(t, cached.body, "cpu") != 10 {
		t.Fatalf("passive within TTL = %d %s, want cached cpu 10", cached.code, cached.raw)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("passive within TTL invoked SSH %d times, want 1", got)
	}

	explicit := performStatsRequest(h, id, "refresh=true", nil)
	if explicit.code != http.StatusOK || statsFloat(t, explicit.body, "cpu") != 20 {
		t.Fatalf("explicit refresh response = %d %s, want live cpu 20", explicit.code, explicit.raw)
	}
	if explicit.body["status"] != models.ServerStatsStatusFresh || explicit.body["stale"] != false {
		t.Errorf("explicit refresh freshness = %v/%v, want fresh/false", explicit.body["status"], explicit.body["stale"])
	}
	if got := statsFloat(t, explicit.body, "ttl_seconds"); got != 0 {
		t.Errorf("explicit refresh ttl_seconds = %v, want 0 (uncached)", got)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("explicit refresh command count = %d, want 2", got)
	}

	// The explicit result was not retained: the passive cache still serves its
	// original sample and timestamp.
	afterExplicit := performStatsRequest(h, id, "", nil)
	if afterExplicit.code != http.StatusOK || statsFloat(t, afterExplicit.body, "cpu") != 10 {
		t.Fatalf("passive after explicit = %d %s, want cached cpu 10", afterExplicit.code, afterExplicit.raw)
	}
	if got, _ := afterExplicit.body["measured_at"].(string); got != firstMeasured {
		t.Errorf("passive after explicit measured_at = %q, want %q", got, firstMeasured)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("passive after explicit invoked SSH; count = %d, want 2", got)
	}

	// A failed explicit refresh leaves the passive cache untouched and does not
	// poison it with failure state.
	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		calls.Add(1)
		return "", "failed", 1, errors.New("explicit live failed")
	}
	explicitFail := performStatsRequest(h, id, "force=true", nil)
	if explicitFail.code != http.StatusBadGateway || explicitFail.body["status"] != models.ServerStatsStatusUnavailable {
		t.Fatalf("failed explicit refresh = %d %s, want 502 unavailable", explicitFail.code, explicitFail.raw)
	}
	stillCached := performStatsRequest(h, id, "", nil)
	if stillCached.code != http.StatusOK || statsFloat(t, stillCached.body, "cpu") != 10 || stillCached.body["status"] != models.ServerStatsStatusFresh {
		t.Fatalf("passive after failed explicit = %d %s, want cached fresh cpu 10", stillCached.code, stillCached.raw)
	}
	if got := calls.Load(); got != 3 {
		t.Errorf("command count after failed explicit = %d, want 3", got)
	}

	// Explicit refresh is independent of an in-flight passive refresh.
	clock2 := newStatsTestClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	h2, mock2, id2 := newStatsHarness(t, serverStatsCacheConfig{ttl: time.Minute}, clock2)
	var calls2 atomic.Int32
	release := make(chan struct{})
	passiveArrived := make(chan struct{})
	mock2.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		if calls2.Add(1) == 1 {
			close(passiveArrived)
			select {
			case <-release:
				return statsOutput(1), "", 0, nil
			case <-ctx.Done():
				return "", "", -1, ctx.Err()
			}
		}
		return statsOutput(2), "", 0, nil
	}
	passiveDone := make(chan statsHTTPResult, 1)
	go func() { passiveDone <- performStatsRequest(h2, id2, "", nil) }()
	select {
	case <-passiveArrived:
	case <-time.After(5 * time.Second):
		t.Fatal("passive refresh did not start")
	}
	live := performStatsRequest(h2, id2, "refresh=1", nil)
	if live.code != http.StatusOK || statsFloat(t, live.body, "cpu") != 2 {
		t.Fatalf("explicit while passive in flight = %d %s, want cpu 2", live.code, live.raw)
	}
	close(release)
	passive := <-passiveDone
	if passive.code != http.StatusOK || statsFloat(t, passive.body, "cpu") != 1 {
		t.Fatalf("passive response = %d %s, want cpu 1", passive.code, passive.raw)
	}
	if got := calls2.Load(); got != 2 {
		t.Errorf("explicit did not run its own command; count = %d, want 2", got)
	}
}

func TestServerStatsCoalescing_HostUpdateInvalidatesAndFencesInFlight(t *testing.T) {
	clock := newStatsTestClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	h, mock, id := newStatsHarness(t, serverStatsCacheConfig{ttl: time.Minute}, clock)

	var calls atomic.Int32
	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		calls.Add(1)
		return statsOutput(10), "", 0, nil
	}
	warm := performStatsRequest(h, id, "", nil)
	if warm.code != http.StatusOK || statsFloat(t, warm.body, "cpu") != 10 {
		t.Fatalf("warm response = %d %s", warm.code, warm.raw)
	}

	updateHost := func(host string) {
		t.Helper()
		body, _ := json.Marshal(models.UpdateServerHostRequest{Host: host})
		req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/host", id), bytes.NewReader(body))
		rec := httptest.NewRecorder()
		setupFullServerRouter(h).ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("update host response = %d %s", rec.Code, rec.Body.String())
		}
	}
	updateHost("192.0.2.88")

	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		calls.Add(1)
		return statsOutput(88), "", 0, nil
	}
	afterUpdate := performStatsRequest(h, id, "", nil)
	if afterUpdate.code != http.StatusOK || statsFloat(t, afterUpdate.body, "cpu") != 88 {
		t.Fatalf("after host update response = %d %s, want new host sample cpu 88", afterUpdate.code, afterUpdate.raw)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("host update did not invalidate cache; command count = %d, want 2", got)
	}

	// In-flight predecessor: hold a refresh for the current host, update the host
	// while it is running, then let the predecessor succeed. It must not publish
	// into the new host scope or replace the new host's answer.
	h2, mock2, id2 := newStatsHarness(t, serverStatsCacheConfig{ttl: time.Minute}, clock)
	var calls2 atomic.Int32
	oldStarted := make(chan struct{})
	oldRelease := make(chan struct{})
	mock2.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		n := calls2.Add(1)
		if n == 1 {
			close(oldStarted)
			select {
			case <-oldRelease:
				return statsOutput(100), "", 0, nil
			case <-ctx.Done():
				return "", "", -1, ctx.Err()
			}
		}
		return statsOutput(200), "", 0, nil
	}
	oldDone := make(chan statsHTTPResult, 1)
	go func() { oldDone <- performStatsRequest(h2, id2, "", nil) }()
	select {
	case <-oldStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("predecessor refresh did not start")
	}
	body, _ := json.Marshal(models.UpdateServerHostRequest{Host: "192.0.2.99"})
	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/host", id2), bytes.NewReader(body))
	rec := httptest.NewRecorder()
	setupFullServerRouter(h2).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("concurrent host update response = %d %s", rec.Code, rec.Body.String())
	}
	newRes := performStatsRequest(h2, id2, "", nil)
	if newRes.code != http.StatusOK || statsFloat(t, newRes.body, "cpu") != 200 {
		t.Fatalf("new host response = %d %s, want cpu 200", newRes.code, newRes.raw)
	}
	close(oldRelease)
	oldRes := <-oldDone
	if oldRes.code != http.StatusBadGateway || oldRes.body["status"] != models.ServerStatsStatusUnavailable {
		t.Fatalf("retired predecessor response = %d %s, want 502 unavailable", oldRes.code, oldRes.raw)
	}
	again := performStatsRequest(h2, id2, "", nil)
	if again.code != http.StatusOK || statsFloat(t, again.body, "cpu") != 200 {
		t.Fatalf("cached new host after predecessor = %d %s, want cpu 200", again.code, again.raw)
	}
	if got := calls2.Load(); got != 2 {
		t.Errorf("predecessor publish disturbed new scope; command count = %d, want 2", got)
	}
}

func TestServerStatsCoalescing_ProviderAbsenceAndHostKeyPreserved(t *testing.T) {
	clock := newStatsTestClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	h, mock, id := newStatsHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)

	var calls atomic.Int32
	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		calls.Add(1)
		return statsOutput(11), "", 0, nil
	}
	warm := performStatsRequest(h, id, "", nil)
	if warm.code != http.StatusOK || statsFloat(t, warm.body, "cpu") != 11 {
		t.Fatalf("warm response = %d %s", warm.code, warm.raw)
	}

	// A provider-absent mark retires the cached sample and returns not measured
	// with no SSH command and no fabricated fields.
	if err := h.db.SetServerProviderAbsence(context.Background(), id, clock.Now(), ""); err != nil {
		t.Fatalf("mark provider absent: %v", err)
	}
	absent := performStatsRequest(h, id, "", nil)
	if absent.code != http.StatusOK || absent.body["not_measured"] != true || absent.body["provider_absent"] != true || absent.body["status"] != models.ProviderAbsentStatus {
		t.Fatalf("provider-absent response = %d %s", absent.code, absent.raw)
	}
	for _, key := range []string{"cpu", "ram_used", "disk_used", "net_rx", "measured_at", "stale"} {
		if _, exists := absent.body[key]; exists {
			t.Errorf("provider-absent response carried %q: %v", key, absent.body)
		}
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("provider-absent request invoked SSH; count = %d, want 1", got)
	}

	// Clearing the mark does not resurrect the pre-absence sample.
	if err := h.db.SetServerProviderAbsence(context.Background(), id, time.Time{}, ""); err != nil {
		t.Fatalf("clear provider absent: %v", err)
	}
	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		calls.Add(1)
		return statsOutput(22), "", 0, nil
	}
	cleared := performStatsRequest(h, id, "", nil)
	if cleared.code != http.StatusOK || cleared.body["status"] != models.ServerStatsStatusFresh || statsFloat(t, cleared.body, "cpu") != 22 {
		t.Fatalf("post-clear response = %d %s, want fresh cpu 22", cleared.code, cleared.raw)
	}

	// A pool checkout refusal is reported as not measured, and a warm sample is
	// discarded rather than served stale.
	h.sshPool = &testMockSSHPool{err: ssh.ErrProviderAbsent}
	clock.Advance(31 * time.Second)
	refused := performStatsRequest(h, id, "", nil)
	if refused.code != http.StatusOK || refused.body["not_measured"] != true || refused.body["provider_absent"] != true {
		t.Fatalf("pool provider-absent response = %d %s", refused.code, refused.raw)
	}
	if _, exists := refused.body["cpu"]; exists {
		t.Errorf("pool provider-absent response carried a sample: %v", refused.body)
	}

	// Host-key mismatch remains a failed connection with no fabricated sample and
	// retires the predecessor scope.
	h2, mock2, id2 := newStatsHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
	var calls2 atomic.Int32
	mock2.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		calls2.Add(1)
		return statsOutput(33), "", 0, nil
	}
	if res := performStatsRequest(h2, id2, "", nil); res.code != http.StatusOK {
		t.Fatalf("host-key warm response = %d %s", res.code, res.raw)
	}
	clock.Advance(31 * time.Second)
	h2.sshPool = &testMockSSHPool{err: &ssh.ErrHostKeyMismatch{ServerID: id2, Host: "192.0.2.10", Expected: "SHA256:old", Actual: "SHA256:new"}}
	mismatch := performStatsRequest(h2, id2, "", nil)
	if mismatch.code != http.StatusBadRequest || mismatch.body["error"] != "connection_failed" || mismatch.body["status"] != models.ServerStatsStatusUnavailable {
		t.Fatalf("host-key mismatch response = %d %s, want 400 connection_failed/unavailable", mismatch.code, mismatch.raw)
	}
	if _, exists := mismatch.body["cpu"]; exists {
		t.Errorf("host-key mismatch response carried a sample: %v", mismatch.body)
	}
	h2.sshPool = &testMockSSHPool{client: mock2}
	mock2.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		calls2.Add(1)
		return statsOutput(44), "", 0, nil
	}
	afterMismatch := performStatsRequest(h2, id2, "", nil)
	if afterMismatch.code != http.StatusOK || statsFloat(t, afterMismatch.body, "cpu") != 44 {
		t.Fatalf("post-mismatch response = %d %s, want fresh cpu 44", afterMismatch.code, afterMismatch.raw)
	}
	if got := calls2.Load(); got != 2 {
		t.Errorf("host-key mismatch did not retire old sample; command count = %d, want 2", got)
	}
}
