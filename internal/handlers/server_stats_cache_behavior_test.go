package handlers

// Additional cache-boundary controls: the bounded retained-entry table and the
// ordinary SSH connection-failure path remain correct alongside coalescing.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func TestServerStatsCoalescing_RetainedEntriesAreBounded(t *testing.T) {
	clock := newStatsTestClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	h, mock, firstID := newStatsHarness(t, serverStatsCacheConfig{
		ttl:        time.Minute,
		maxEntries: 2,
	}, clock)

	ids := []int64{firstID}
	for i := 0; i < 2; i++ {
		id, err := h.db.CreateServer(context.Background(), &models.Server{
			Name: fmt.Sprintf("bounded-%d", i), Host: fmt.Sprintf("192.0.2.%d", 170+i),
			SSHPort: 22, SSHUser: "root", SSHPass: "fixture-password",
		})
		if err != nil {
			t.Fatalf("create bounded server %d: %v", i, err)
		}
		ids = append(ids, id)
	}

	var calls atomic.Int32
	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		calls.Add(1)
		return statsOutput(5), "", 0, nil
	}
	for _, id := range ids {
		res := performStatsRequest(h, id, "", nil)
		if res.code != http.StatusOK || res.body["status"] != models.ServerStatsStatusFresh {
			t.Fatalf("bounded request %d = %d %s", id, res.code, res.raw)
		}
		clock.Advance(time.Second)
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("cold bounded command count = %d, want 3", got)
	}

	// The least recently used first entry was evicted, so it is measured again.
	if res := performStatsRequest(h, ids[0], "", nil); res.code != http.StatusOK {
		t.Fatalf("evicted server response = %d %s", res.code, res.raw)
	}
	if got := calls.Load(); got != 4 {
		t.Errorf("evicted server command count = %d, want 4", got)
	}
	// The most recent entry remains warm: no new command.
	if res := performStatsRequest(h, ids[2], "", nil); res.code != http.StatusOK {
		t.Fatalf("recent server response = %d %s", res.code, res.raw)
	}
	if got := calls.Load(); got != 4 {
		t.Errorf("recent warm server command count = %d, want 4", got)
	}
}

func TestServerStatsCoalescing_ConnectionFailureIsUnavailableThenRecovers(t *testing.T) {
	clock := newStatsTestClock(time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC))
	h, mock, id := newStatsHarness(t, serverStatsCacheConfig{ttl: time.Minute}, clock)
	h.sshPool = &testMockSSHPool{err: errors.New("ssh dial refused")}

	req := httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/stats", id), nil)
	route := chi.NewRouteContext()
	route.URLParams.Add("server_id", fmt.Sprint(id))
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, route))
	rec := httptest.NewRecorder()
	h.ServerStatsHandler(rec, req)
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode connection-failure response: %v", err)
	}
	if rec.Code != http.StatusBadRequest || body["error"] != "connection_failed" || body["status"] != models.ServerStatsStatusUnavailable {
		t.Fatalf("connection-failure response = %d %s, want 400 connection_failed/unavailable", rec.Code, rec.Body.String())
	}
	if _, ok := body["checked_at"].(string); !ok {
		t.Errorf("unavailable response missing checked_at: %v", body)
	}
	if _, exists := body["cpu"]; exists {
		t.Errorf("unavailable response carried a sample: %v", body)
	}

	var calls atomic.Int32
	mock.cmdFunc = func(ctx context.Context, cmd string) (string, string, int, error) {
		calls.Add(1)
		return statsOutput(19), "", 0, nil
	}
	h.sshPool = &testMockSSHPool{client: mock}
	recovered := performStatsRequest(h, id, "", nil)
	if recovered.code != http.StatusOK || recovered.body["status"] != models.ServerStatsStatusFresh || statsFloat(t, recovered.body, "cpu") != 19 {
		t.Fatalf("recovered response = %d %s, want 200 fresh cpu 19", recovered.code, recovered.raw)
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("recovery command count = %d, want 1", got)
	}
}
