package handlers

// Regression controls for generation-aware invalidation and bounded retired
// scope metadata. The cache is keyed per server row; these cases drive the real
// cache and handler paths so ordering between an older observation and a newer
// host measurement is asserted on the observable command count and response.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func statsFetcherReturning(cpu float64, calls *atomic.Int32) serverStatsFetcher {
	return func(context.Context) (models.ServerStatsResponse, error) {
		calls.Add(1)
		return models.ServerStatsResponse{CPU: cpu}, nil
	}
}

func TestServerStatsCoalescing_OutdatedRequestCannotReplaceNewerMeasurement(t *testing.T) {
	clock := newStatsTestClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	c := newServerStatsCache(serverStatsCacheConfig{ttl: time.Minute, now: clock.Now})
	ctx := context.Background()
	id := int64(1)
	oldIdentity := serverStatsHostIdentity{host: "192.0.2.10", port: 22, user: "root"}
	newIdentity := serverStatsHostIdentity{host: "192.0.2.99", port: 22, user: "root"}

	var oldCalls, newCalls atomic.Int32
	if _, err := c.read(ctx, id, oldIdentity, c.observe(id), statsFetcherReturning(10, &oldCalls)); err != nil {
		t.Fatalf("initial measurement: %v", err)
	}

	// This request read the predecessor host row and is delayed before it
	// reaches the cache.
	delayedObservation := c.observe(id)

	// The host edit retires the predecessor scope and a newer request measures
	// the new host.
	c.mu.Lock()
	c.retireLocked(id, c.now())
	c.mu.Unlock()
	newRead, err := c.read(ctx, id, newIdentity, c.observe(id), statsFetcherReturning(55, &newCalls))
	if err != nil || newRead.sample.CPU != 55 {
		t.Fatalf("new host measurement = %+v, %v; want cpu 55", newRead.sample, err)
	}

	// The outdated request arrives after the newer measurement: it must not
	// adopt the predecessor identity, delete the newer sample, or measure the
	// old host again.
	if _, err := c.read(ctx, id, oldIdentity, delayedObservation, statsFetcherReturning(99, &oldCalls)); !errors.Is(err, errServerStatsInvalidated) {
		t.Fatalf("outdated request error = %v, want errServerStatsInvalidated", err)
	}
	if got := oldCalls.Load(); got != 1 {
		t.Errorf("outdated request issued a remote measurement; old fetch count = %d, want 1", got)
	}

	// The newer host measurement is still the retained answer.
	retained, err := c.read(ctx, id, newIdentity, c.observe(id), statsFetcherReturning(1, &newCalls))
	if err != nil || retained.sample.CPU != 55 {
		t.Fatalf("retained newer measurement = %+v, %v; want cached cpu 55", retained.sample, err)
	}
	if got := newCalls.Load(); got != 1 {
		t.Errorf("newer measurement was replaced; new fetch count = %d, want 1", got)
	}

	// A refresh that started before a retirement, for the same identity, must
	// not replace a newer measurement when its result arrives late.
	clock.Advance(2 * time.Minute)
	lateStarted := make(chan struct{})
	lateRelease := make(chan struct{})
	var lateCalls atomic.Int32
	lateFetch := func(context.Context) (models.ServerStatsResponse, error) {
		lateCalls.Add(1)
		close(lateStarted)
		<-lateRelease
		return models.ServerStatsResponse{CPU: 99}, nil
	}
	lateDone := make(chan error, 1)
	go func() {
		_, err := c.read(ctx, id, newIdentity, c.observe(id), lateFetch)
		lateDone <- err
	}()
	select {
	case <-lateStarted:
	case <-time.After(5 * time.Second):
		t.Fatal("predecessor refresh did not start")
	}
	c.mu.Lock()
	c.retireLocked(id, c.now())
	c.mu.Unlock()
	newerAfterRetire, err := c.read(ctx, id, newIdentity, c.observe(id), statsFetcherReturning(55, &newCalls))
	if err != nil || newerAfterRetire.sample.CPU != 55 {
		t.Fatalf("newer measurement after retire = %+v, %v; want cpu 55", newerAfterRetire.sample, err)
	}
	close(lateRelease)
	if err := <-lateDone; !errors.Is(err, errServerStatsInvalidated) {
		t.Fatalf("late predecessor refresh error = %v, want errServerStatsInvalidated", err)
	}
	if got := lateCalls.Load(); got != 1 {
		t.Errorf("late predecessor refresh count = %d, want 1", got)
	}
	retainedAfterLate, err := c.read(ctx, id, newIdentity, c.observe(id), statsFetcherReturning(1, &newCalls))
	if err != nil || retainedAfterLate.sample.CPU != 55 {
		t.Fatalf("newer measurement retained after late result = %+v, %v; want cached cpu 55", retainedAfterLate.sample, err)
	}
	if got := newCalls.Load(); got != 2 {
		t.Errorf("newer measurement was replaced by the late result; new fetch count = %d, want 2", got)
	}
}

func TestServerStatsCoalescing_DelayedSharedFailureCannotInvalidateNewerMeasurement(t *testing.T) {
	cases := []struct {
		name            string
		kind            serverStatsFailureKind
		wantCode        int
		wantNotMeasured bool
	}{
		{name: "provider_absent", kind: serverStatsFailureProviderAbsent, wantCode: http.StatusOK, wantNotMeasured: true},
		{name: "host_key", kind: serverStatsFailureHostKey, wantCode: http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clock := newStatsTestClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
			h, mock, id := newStatsHarness(t, serverStatsCacheConfig{ttl: 30 * time.Second}, clock)
			var calls atomic.Int32
			mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
				calls.Add(1)
				return statsOutput(10), "", 0, nil
			}
			warm := performStatsRequest(h, id, "", nil)
			if warm.code != http.StatusOK || statsFloat(t, warm.body, "cpu") != 10 {
				t.Fatalf("warm response = %d %s, want fresh cpu 10", warm.code, warm.raw)
			}

			// One waiter's observation predates a shared refresh failure whose
			// response is delivered late, after a newer measurement.
			failedObservation := h.statsCache().observe(id)
			clock.Advance(31 * time.Second)
			mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
				calls.Add(1)
				return statsOutput(55), "", 0, nil
			}
			newer := performStatsRequest(h, id, "", nil)
			if newer.code != http.StatusOK || newer.body["status"] != models.ServerStatsStatusFresh || statsFloat(t, newer.body, "cpu") != 55 {
				t.Fatalf("newer response = %d %s, want fresh cpu 55", newer.code, newer.raw)
			}
			newerMeasured, _ := newer.body["measured_at"].(string)

			rec := httptest.NewRecorder()
			h.writeServerStatsError(rec, id, failedObservation, &serverStatsFetchError{
				kind: tc.kind,
				err:  errors.New("delayed shared failure"),
			})
			if rec.Code != tc.wantCode {
				t.Fatalf("delayed failure response code = %d %s, want %d", rec.Code, rec.Body.String(), tc.wantCode)
			}
			if tc.wantNotMeasured && !strings.Contains(rec.Body.String(), `"not_measured":true`) {
				t.Errorf("delayed provider-absent response = %s, want not_measured", rec.Body.String())
			}

			// The newer host measurement must survive the delayed failure.
			after := performStatsRequest(h, id, "", nil)
			if after.code != http.StatusOK || after.body["status"] != models.ServerStatsStatusFresh || statsFloat(t, after.body, "cpu") != 55 {
				t.Fatalf("after delayed failure = %d %s, want cached fresh cpu 55", after.code, after.raw)
			}
			if got, _ := after.body["measured_at"].(string); got != newerMeasured {
				t.Errorf("after delayed failure measured_at = %q, want retained %q", got, newerMeasured)
			}
			if got := calls.Load(); got != 2 {
				t.Errorf("delayed failure invalidated the newer measurement; command count = %d, want 2", got)
			}

			// Negative control: the same conditional retirement applied to the
			// current observation still retires the sample.
			h.retireServerStatsIfGeneration(id, h.statsCache().observe(id))
			mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
				calls.Add(1)
				return statsOutput(66), "", 0, nil
			}
			refetched := performStatsRequest(h, id, "", nil)
			if refetched.code != http.StatusOK || statsFloat(t, refetched.body, "cpu") != 66 {
				t.Fatalf("after current-generation retirement = %d %s, want fresh cpu 66", refetched.code, refetched.raw)
			}
			if got := calls.Load(); got != 3 {
				t.Errorf("current-generation retirement did not force a refresh; command count = %d, want 3", got)
			}
		})
	}
}

func TestServerStatsCoalescing_OutdatedRefreshFailureCannotInvalidateNewerMeasurement(t *testing.T) {
	clock := newStatsTestClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	h, mock, id := newStatsHarness(t, serverStatsCacheConfig{ttl: time.Minute}, clock)
	var calls atomic.Int32
	started := make(chan struct{})
	release := make(chan struct{})
	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		if calls.Add(1) == 1 {
			close(started)
			select {
			case <-release:
				return "", "", -1, ssh.ErrProviderAbsent
			case <-ctx.Done():
				return "", "", -1, ctx.Err()
			}
		}
		return statsOutput(55), "", 0, nil
	}

	oldDone := make(chan statsHTTPResult, 1)
	go func() { oldDone <- performStatsRequest(h, id, "", nil) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("predecessor refresh did not start")
	}

	// The scope is retired while the predecessor refresh is in flight and a
	// newer measurement is published.
	h.invalidateServerStats(id)
	newer := performStatsRequest(h, id, "", nil)
	if newer.code != http.StatusOK || statsFloat(t, newer.body, "cpu") != 55 {
		t.Fatalf("newer response = %d %s, want fresh cpu 55", newer.code, newer.raw)
	}
	close(release)
	old := <-oldDone
	if old.code != http.StatusBadGateway || old.body["status"] != models.ServerStatsStatusUnavailable {
		t.Fatalf("retired predecessor response = %d %s, want 502 unavailable", old.code, old.raw)
	}

	// The predecessor's provider-absent failure must not clear the newer sample.
	retained := performStatsRequest(h, id, "", nil)
	if retained.code != http.StatusOK || retained.body["status"] != models.ServerStatsStatusFresh || statsFloat(t, retained.body, "cpu") != 55 {
		t.Fatalf("after predecessor failure = %d %s, want cached fresh cpu 55", retained.code, retained.raw)
	}
	if got := calls.Load(); got != 2 {
		t.Errorf("predecessor failure invalidated newer measurement; command count = %d, want 2", got)
	}
}

func TestServerStatsCoalescing_RetiredScopeMetadataIsBounded(t *testing.T) {
	clock := newStatsTestClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	h, mock, retainedID := newStatsHarness(t, serverStatsCacheConfig{
		ttl:        time.Hour,
		maxEntries: 4,
		maxScopes:  4,
	}, clock)
	var calls atomic.Int32
	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		calls.Add(1)
		return statsOutput(21), "", 0, nil
	}
	warm := performStatsRequest(h, retainedID, "", nil)
	if warm.code != http.StatusOK || statsFloat(t, warm.body, "cpu") != 21 {
		t.Fatalf("warm response = %d %s, want fresh cpu 21", warm.code, warm.raw)
	}

	cache := h.statsCache()
	for i := int64(1); i <= 200; i++ {
		h.invalidateServerStats(10_000 + i)
		clock.Advance(time.Second)
	}
	cache.mu.Lock()
	scopeCount := len(cache.scopes)
	cache.mu.Unlock()
	if scopeCount > 4 {
		t.Fatalf("retired scope metadata = %d, want <= 4", scopeCount)
	}

	// Retiring other rows never reclaimed the scope and sample of the live row.
	again := performStatsRequest(h, retainedID, "", nil)
	if again.code != http.StatusOK || again.body["status"] != models.ServerStatsStatusFresh || statsFloat(t, again.body, "cpu") != 21 {
		t.Fatalf("retained entry after scope reclaim = %d %s, want cached fresh cpu 21", again.code, again.raw)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("scope reclamation evicted a retained entry; command count = %d, want 1", got)
	}
}

func TestServerStatsCoalescing_ReclaimedScopeObservationIsRefused(t *testing.T) {
	clock := newStatsTestClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	c := newServerStatsCache(serverStatsCacheConfig{
		ttl:        time.Minute,
		maxEntries: 2,
		maxScopes:  2,
		now:        clock.Now,
	})
	ctx := context.Background()
	identity := func(id int64) serverStatsHostIdentity {
		return serverStatsHostIdentity{host: fmt.Sprintf("192.0.2.%d", id), port: 22, user: "root"}
	}
	var calls atomic.Int32
	if _, err := c.read(ctx, 1, identity(1), c.observe(1), statsFetcherReturning(1, &calls)); err != nil {
		t.Fatalf("seed scope 1: %v", err)
	}
	reclaimedObservation := c.observe(1)
	if reclaimedObservation.epoch == 0 {
		t.Fatal("seed scope 1 has no observation generation")
	}

	// Retire scope 1 so it has no retained entry, then push it out with newer
	// scopes that do hold entries.
	clock.Advance(time.Second)
	c.mu.Lock()
	c.retireLocked(1, c.now())
	c.mu.Unlock()
	clock.Advance(time.Second)
	if _, err := c.read(ctx, 2, identity(2), c.observe(2), statsFetcherReturning(2, &calls)); err != nil {
		t.Fatalf("seed scope 2: %v", err)
	}
	clock.Advance(time.Second)
	if _, err := c.read(ctx, 3, identity(3), c.observe(3), statsFetcherReturning(3, &calls)); err != nil {
		t.Fatalf("seed scope 3: %v", err)
	}
	c.mu.Lock()
	_, stillPresent := c.scopes[1]
	c.mu.Unlock()
	if stillPresent {
		t.Fatal("retired scope 1 was not reclaimed under the scope bound")
	}

	// An observation that names the reclaimed scope is refused rather than
	// matched to whatever scope exists now.
	var staleCalls atomic.Int32
	if _, err := c.read(ctx, 1, identity(1), reclaimedObservation, statsFetcherReturning(99, &staleCalls)); !errors.Is(err, errServerStatsInvalidated) {
		t.Fatalf("reclaimed-scope observation error = %v, want errServerStatsInvalidated", err)
	}
	if got := staleCalls.Load(); got != 0 {
		t.Errorf("reclaimed-scope observation triggered a fetch; count = %d, want 0", got)
	}

	// A fresh observation recreates the scope and measures normally.
	fresh, err := c.read(ctx, 1, identity(1), c.observe(1), statsFetcherReturning(44, &calls))
	if err != nil || fresh.sample.CPU != 44 {
		t.Fatalf("fresh request after reclaim = %+v, %v; want cpu 44", fresh.sample, err)
	}
}
