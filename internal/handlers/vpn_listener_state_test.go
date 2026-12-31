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

// The status handler must separate a confirmed listener state from unavailable
// telemetry: the failed/timed-out snapshot fallback reports listener_state
// "unavailable", while a real sample from a stopped service reports "stopped".
// Neither may be presented as the other.
func TestVPNStatusHandlerListenerStateSeparatesUnavailableFromStopped(t *testing.T) {
	t.Setenv("VPN_PUBLIC_ENDPOINT", "203.0.113.9:51820")
	h, _, _ := setupTestHandlers(t)
	if h.vpnSvc == nil {
		t.Fatal("handler fixture has no VPN service")
	}
	clock := &handlerSampleClock{at: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	var mu sync.Mutex
	failing := false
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
	})

	decode := func(rec *httptest.ResponseRecorder) map[string]any {
		t.Helper()
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode status response: %v (%s)", err, rec.Body.String())
		}
		return body
	}

	// Control: a real sample from a service that is not running carries the
	// confirmed stopped state, with the legacy boolean kept for compatibility.
	rec := httptest.NewRecorder()
	h.VPNStatusHandler(rec, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-VPN-Sample-Version") == "" {
		t.Fatalf("control response did not come from a shared sample: %s", rec.Body.String())
	}
	control := decode(rec)
	if got := control["listener_state"]; got != "stopped" {
		t.Fatalf("control listener_state = %v, want stopped (body: %s)", got, rec.Body.String())
	}
	if got, ok := control["listener_running"].(bool); !ok || got {
		t.Fatalf("control listener_running = %v, want false bool (body: %s)", control["listener_running"], rec.Body.String())
	}

	// Unavailable: expire the sample and fail the refresh so the handler must
	// answer with its fallback. That fallback has no listener evidence at all.
	clock.Advance(2 * time.Minute)
	mu.Lock()
	failing = true
	mu.Unlock()
	rec = httptest.NewRecorder()
	h.VPNStatusHandler(rec, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("fallback status = %d: %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("X-VPN-Sample-Version") != "" {
		t.Fatalf("failed refresh exposed a sample version as fresh: %s", rec.Body.String())
	}
	fallback := decode(rec)
	if got := fallback["listener_state"]; got != "unavailable" {
		t.Fatalf("fallback listener_state = %v, want unavailable (body: %s)", got, rec.Body.String())
	}
	if got, ok := fallback["listener_running"].(bool); !ok || got {
		t.Fatalf("fallback listener_running = %v, want false bool (body: %s)", fallback["listener_running"], rec.Body.String())
	}
}
