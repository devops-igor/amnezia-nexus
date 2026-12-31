package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

type handlerSampleClock struct {
	mu sync.Mutex
	at time.Time
}

func (c *handlerSampleClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at
}

func (c *handlerSampleClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.at = c.at.Add(d)
	c.mu.Unlock()
}

func TestVPNHandlersShareOneStatusAndSessionSample(t *testing.T) {
	t.Setenv("VPN_PUBLIC_ENDPOINT", "203.0.113.9:51820")
	h, _, _ := setupTestHandlers(t)
	if h.vpnSvc == nil {
		t.Fatal("handler fixture has no VPN service")
	}
	clock := &handlerSampleClock{at: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	h.vpnSvc.ConfigureViewerSamplesForTest(vpn.ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         time.Minute,
		RequestTimeout: 5 * time.Second,
	})

	const viewers = 12
	start := make(chan struct{})
	var wg sync.WaitGroup
	type result struct {
		statusCode int
		version    string
		generation string
		age        string
		body       []byte
	}
	results := make([]result, viewers*2)
	errs := make(chan error, viewers*2)
	for i := 0; i < viewers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			for j, path := range []string{"/api/vpn/status", "/api/vpn/sessions"} {
				req := httptest.NewRequest(http.MethodGet, path, nil)
				rec := httptest.NewRecorder()
				if path == "/api/vpn/status" {
					h.VPNStatusHandler(rec, req)
				} else {
					h.VPNSessionsHandler(rec, req)
				}
				idx := i*2 + j
				results[idx] = result{
					statusCode: rec.Code,
					version:    rec.Header().Get("X-VPN-Sample-Version"),
					generation: rec.Header().Get("X-VPN-Sample-Generation"),
					age:        rec.Header().Get("X-VPN-Sample-Age-Ms"),
					body:       rec.Body.Bytes(),
				}
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	statusBuilds, sessionBuilds := h.vpnSvc.ViewerSampleBuildCountsForTest()
	if statusBuilds != 1 || sessionBuilds != 1 {
		t.Fatalf("HTTP concurrent viewers builds = status %d sessions %d, want 1/1", statusBuilds, sessionBuilds)
	}
	version := results[0].version
	if version == "" || version == "0" {
		t.Fatalf("missing/zero sample version header: %q", version)
	}
	for i, r := range results {
		if r.statusCode != http.StatusOK {
			t.Fatalf("request %d status = %d, body: %s", i, r.statusCode, r.body)
		}
		if r.version != version || r.generation != results[0].generation {
			t.Fatalf("request %d sample headers version=%q generation=%q, want %q/%q",
				i, r.version, r.generation, version, results[0].generation)
		}
		if r.age == "" {
			t.Fatalf("request %d missing sample age header", i)
		}
	}
	var statusPayload map[string]any
	if err := json.Unmarshal(results[0].body, &statusPayload); err != nil {
		t.Fatalf("decode status response: %v", err)
	}
	if statusPayload["status_schema_version"] == nil {
		t.Fatalf("status response lost schema contract: %s", results[0].body)
	}
	var sessionsPayload struct {
		Sessions []json.RawMessage `json:"sessions"`
	}
	if err := json.Unmarshal(results[1].body, &sessionsPayload); err != nil {
		t.Fatalf("decode sessions response: %v", err)
	}
	if sessionsPayload.Sessions == nil {
		t.Fatalf("sessions response lost sessions array contract: %s", results[1].body)
	}

	// Summary view is opt-in and still reports freshness; the default response
	// above kept its schema.
	req := httptest.NewRequest(http.MethodGet, "/api/vpn/status?view=summary", nil)
	rec := httptest.NewRecorder()
	h.VPNStatusHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("summary status = %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-VPN-Sample-Version") != version {
		t.Fatalf("summary version = %q, want shared %q", rec.Header().Get("X-VPN-Sample-Version"), version)
	}
	if statusBuilds, sessionBuilds = h.vpnSvc.ViewerSampleBuildCountsForTest(); statusBuilds != 1 || sessionBuilds != 1 {
		t.Fatalf("summary triggered rebuild: status %d sessions %d", statusBuilds, sessionBuilds)
	}

	// Cross the window: a new sample version is published once for the next wave.
	clock.Advance(2 * time.Minute)
	rec = httptest.NewRecorder()
	h.VPNStatusHandler(rec, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("post-window status = %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-VPN-Sample-Version"); got == version || got == "" {
		t.Fatalf("post-window version = %q, want new version != %q", got, version)
	}
}

func TestVPNHandlersFailureIsHonestAndNotCachedAsFresh(t *testing.T) {
	t.Setenv("VPN_PUBLIC_ENDPOINT", "203.0.113.9:51820")
	h, _, _ := setupTestHandlers(t)
	if h.vpnSvc == nil {
		t.Fatal("handler fixture has no VPN service")
	}
	clock := &handlerSampleClock{at: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	failing := false
	var mu sync.Mutex
	h.vpnSvc.ConfigureViewerSamplesForTest(vpn.ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         time.Minute,
		RequestTimeout: 100 * time.Millisecond,
		StatusHook: func(context.Context) error {
			mu.Lock()
			defer mu.Unlock()
			if failing {
				return context.DeadlineExceeded
			}
			return nil
		},
		SessionsHook: func(context.Context) error {
			return context.DeadlineExceeded
		},
	})

	// Build a valid first sample.
	rec := httptest.NewRecorder()
	h.VPNStatusHandler(rec, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("initial status = %d: %s", rec.Code, rec.Body.String())
	}
	firstVersion := rec.Header().Get("X-VPN-Sample-Version")
	if firstVersion == "" {
		t.Fatal("initial status missing sample version")
	}
	var firstBody vpn.Status
	if err := json.Unmarshal(rec.Body.Bytes(), &firstBody); err != nil {
		t.Fatalf("decode initial status: %v", err)
	}

	// Expire the sample and fail the refresh: status must render the unavailable
	// fallback, never the expired sample as fresh, and sessions must be 500.
	clock.Advance(2 * time.Minute)
	mu.Lock()
	failing = true
	mu.Unlock()
	rec = httptest.NewRecorder()
	h.VPNStatusHandler(rec, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("failed-refresh status fallback = %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-VPN-Sample-Version") != "" {
		t.Fatalf("failed refresh exposed sample version %q as fresh", rec.Header().Get("X-VPN-Sample-Version"))
	}
	var fallback vpn.Status
	if err := json.Unmarshal(rec.Body.Bytes(), &fallback); err != nil {
		t.Fatalf("decode fallback status: %v", err)
	}
	if fallback.ForwarderAvailable || fallback.EngineRunning || fallback.ConnectedSessions != 0 {
		t.Fatalf("failed refresh returned stale-looking status: %+v", fallback)
	}
	if fallback.SchemaVersion != vpn.VPNStatusSchemaVersion {
		t.Fatalf("fallback schema = %d, want %d", fallback.SchemaVersion, vpn.VPNStatusSchemaVersion)
	}
	rec = httptest.NewRecorder()
	h.VPNSessionsHandler(rec, httptest.NewRequest(http.MethodGet, "/api/vpn/sessions", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("failed-refresh sessions status = %d, want 500 (body: %s)", rec.Code, rec.Body.String())
	}
	if builds, sessionBuilds := h.vpnSvc.ViewerSampleBuildCountsForTest(); builds != 2 || sessionBuilds != 1 {
		t.Fatalf("failure builds = status %d sessions %d, want 2/1", builds, sessionBuilds)
	}
}
