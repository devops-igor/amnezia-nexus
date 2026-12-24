package handlers

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

// The overview handler must keep a known local listener and forwarder visible
// while optional public-address discovery is still pending.
func TestVPNStatusHandlerSlowEndpointDiscoveryKeepsKnownListenerRunning(t *testing.T) {
	for _, key := range []string{"VPN_PUBLIC_ENDPOINT", "PUBLIC_ENDPOINT", "PUBLIC_IP"} {
		t.Setenv(key, "")
	}
	h, _, _ := setupTestHandlers(t)
	svc := h.vpnSvc
	if svc == nil {
		t.Fatal("handler fixture has no VPN service")
	}
	ctx := t.Context()

	cfg, err := svc.GetConfig(ctx)
	if err != nil {
		t.Fatalf("GetConfig: %v", err)
	}
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("reserve free UDP port: %v", err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	if err := probe.Close(); err != nil {
		t.Fatalf("release reserved port: %v", err)
	}
	cfg.ListenPort = port
	cfg.PublicEndpoint = ""
	if err := svc.UpdateConfig(ctx, cfg); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = svc.Stop() })

	clock := &handlerSampleClock{at: time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)}
	svc.ConfigureViewerSamplesForTest(vpn.ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         time.Minute,
		RequestTimeout: 150 * time.Millisecond,
	})

	started := make(chan struct{})
	release := make(chan struct{})
	var startedOnce, releaseOnce sync.Once
	finish := func() { releaseOnce.Do(func() { close(release) }) }
	restoreDetector := vpn.SetPortalHostDetectorForTest(func(ctx context.Context) string {
		startedOnce.Do(func() { close(started) })
		select {
		case <-release:
			return "203.0.113.7"
		case <-ctx.Done():
			return ""
		}
	})
	t.Cleanup(func() {
		finish()
		deadline := time.Now().Add(3 * time.Second)
		for svc.PortalHostDetectionInFlightForTest() {
			if time.Now().After(deadline) {
				t.Error("portal host discovery flight did not finish before cleanup")
				break
			}
			time.Sleep(2 * time.Millisecond)
		}
		restoreDetector()
	})

	start := time.Now()
	rec := httptest.NewRecorder()
	h.VPNStatusHandler(rec, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))
	elapsed := time.Since(start)
	if rec.Code != http.StatusOK {
		t.Fatalf("status code = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if elapsed > time.Second {
		t.Fatalf("status handler took %s, expected bounded by the 150ms viewer wait", elapsed)
	}
	coldVersion := rec.Header().Get("X-VPN-Sample-Version")
	if coldVersion == "" {
		t.Fatalf("handler took the unavailable fallback instead of a shared sample: %s", rec.Body.String())
	}
	var cold map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &cold); err != nil {
		t.Fatalf("decode status response: %v", err)
	}
	if cold["listener_running"] != true || cold["engine_running"] != true {
		t.Fatalf("known running listener reported as not available: listener=%v engine=%v body=%s",
			cold["listener_running"], cold["engine_running"], rec.Body.String())
	}
	if cold["forwarder_available"] != true {
		t.Fatalf("known available forwarder reported unavailable: %s", rec.Body.String())
	}
	if ep, present := cold["public_endpoint"]; present && ep != "" {
		t.Fatalf("pending discovery fabricated public_endpoint=%v", ep)
	}
	// The bounded status response may legitimately finish before the detached
	// discovery worker is scheduled (admission is synchronous, invocation is
	// not). Observe the worker entering its held detector call with a bounded
	// wait instead of assuming it was already running; the detector stays
	// blocked until finish() below, so this proves status succeeded while
	// discovery was still unresolved.
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("slow discovery detector never started")
	}
	if svc.PortalHostDetectionInFlightForTest() != true {
		t.Fatal("discovery was not held while the cold status response was produced")
	}

	// Warm control: after discovery resolves, the next sample carries the
	// detected endpoint and still reports the running listener.
	finish()
	deadline := time.Now().Add(3 * time.Second)
	for svc.PortalHostDetectionInFlightForTest() {
		if time.Now().After(deadline) {
			t.Fatal("portal host discovery flight did not finish after release")
		}
		time.Sleep(2 * time.Millisecond)
	}
	clock.Advance(2 * time.Minute)
	rec = httptest.NewRecorder()
	h.VPNStatusHandler(rec, httptest.NewRequest(http.MethodGet, "/api/vpn/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("warm status code = %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-VPN-Sample-Version"); got == "" || got == coldVersion {
		t.Fatalf("warm sample version = %q, want fresh != %q", got, coldVersion)
	}
	var warm map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &warm); err != nil {
		t.Fatalf("decode warm status: %v", err)
	}
	wantEndpoint := net.JoinHostPort("203.0.113.7", strconv.Itoa(port))
	if warm["public_endpoint"] != wantEndpoint {
		t.Fatalf("warm public_endpoint = %v, want %q", warm["public_endpoint"], wantEndpoint)
	}
	if warm["listener_running"] != true || warm["forwarder_available"] != true {
		t.Fatalf("warm status lost known local state: %s", rec.Body.String())
	}
}
