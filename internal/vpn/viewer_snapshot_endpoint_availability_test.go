package vpn

import (
	"context"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// Endpoint availability regressions for bounded viewer status samples (#1056).
//
// Public-address discovery is an optional endpoint field while the browser
// viewer waits only its bounded status budget. A slow or unresolved discovery
// must never turn a known local listener/forwarder into an unavailable status
// response (which the handler turns into a false stopped-listener fallback).

// startViewerEndpointService starts a real service with the local listener
// engine running and no configured public endpoint, on a fresh loopback port.
// It returns the service, its listener port, and a fake viewer clock.
func startViewerEndpointServiceForTest(t *testing.T) (*Service, int, *viewerTestClock) {
	t.Helper()
	db := setupTestDB(t)
	svc, _, _, _, _ := setupTestVPNService(t, db)
	ctx := t.Context()

	cfg, err := svc.GetConfig(ctx)
	if err != nil {
		t.Fatalf("GetConfig: %v", err)
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("reserve free UDP port: %v", err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	if err := conn.Close(); err != nil {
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

	clock := newViewerTestClock()
	svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         viewerSampleWindow,
		RequestTimeout: 150 * time.Millisecond,
	})
	return svc, port, clock
}

// holdPortalHostDetector blocks optional public-address discovery until
// release is called, returning a fixed validated public address. It returns the
// explicit release hook (idempotent) and a channel closed when discovery was
// actually entered.
func holdPortalHostDetector(t *testing.T, ip string) (release func(), started <-chan struct{}, calls *atomic.Int32) {
	t.Helper()
	previous := externalIPDetector
	startedCh := make(chan struct{})
	releaseCh := make(chan struct{})
	var startedOnce, releaseOnce sync.Once
	count := &atomic.Int32{}
	externalIPDetector = func(ctx context.Context) string {
		count.Add(1)
		startedOnce.Do(func() { close(startedCh) })
		select {
		case <-releaseCh:
			return ip
		case <-ctx.Done():
			return ""
		}
	}
	release = func() { releaseOnce.Do(func() { close(releaseCh) }) }
	t.Cleanup(func() {
		release()
		externalIPDetector = previous
	})
	return release, startedCh, count
}

func waitPortalHostFlightIdle(t *testing.T, svc *Service) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for svc.PortalHostDetectionInFlightForTest() {
		if time.Now().After(deadline) {
			t.Fatal("portal host discovery flight did not finish after release")
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func clearPublicEndpointEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{"VPN_PUBLIC_ENDPOINT", "PUBLIC_ENDPOINT", "PUBLIC_IP"} {
		t.Setenv(key, "")
	}
}

func TestSharedStatusSlowEndpointDiscoveryKeepsKnownListenerAndForwarder(t *testing.T) {
	clearPublicEndpointEnv(t)
	svc, port, clock := startViewerEndpointServiceForTest(t)
	svc.forwarder.RegisterSession("endpoint-session", "endpoint-connection", "endpoint-peer", "10.100.0.99", 1)

	release, started, calls := holdPortalHostDetector(t, "203.0.113.7")
	defer release()

	start := time.Now()
	status, meta, _, err := svc.SharedStatus(t.Context())
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("SharedStatus under slow optional discovery: %v", err)
	}
	if elapsed > time.Second {
		t.Fatalf("SharedStatus took %s, expected bounded by the 150ms request timeout", elapsed)
	}
	if !status.ForwarderAvailable {
		t.Fatal("known local forwarder was reported unavailable while endpoint discovery was pending")
	}
	if !status.EngineRunning || !status.ListenerRunning {
		t.Fatalf("known local listener state was lost: engine=%v listener=%v",
			status.EngineRunning, status.ListenerRunning)
	}
	if status.PublicEndpoint != "" {
		t.Fatalf("unresolved discovery fabricated an endpoint %q", status.PublicEndpoint)
	}
	if len(status.AllRoutes) != 1 || status.AllRoutes[0].AssignedIP != "10.100.0.99" {
		t.Fatalf("known route diagnostics were lost with pending endpoint: %+v", status.AllRoutes)
	}
	if meta.Version == 0 {
		t.Fatal("successful bounded status sample has no version")
	}
	// Status is allowed to win the race against the detached discovery worker
	// (admission is synchronous, invocation is asynchronous), so observe the
	// worker actually entering its held detector call instead of assuming it
	// was already scheduled when SharedStatus returned. The detector cannot
	// finish until release is called below, so a bounded wait for its start
	// proves the status succeeded while discovery was still blocked.
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("slow discovery detector never started")
	}
	if !svc.PortalHostDetectionInFlightForTest() {
		t.Fatal("discovery flight was not still held while the bounded status was produced")
	}
	if calls.Load() != 1 {
		t.Fatalf("detector calls = %d, want 1 shared admission", calls.Load())
	}

	release()
	waitPortalHostFlightIdle(t, svc)

	// Direct control: the historical direct path still observes the resolved
	// endpoint and the same known local listener/forwarder state.
	direct, err := svc.GetStatus(t.Context())
	if err != nil {
		t.Fatalf("direct GetStatus after discovery resolved: %v", err)
	}
	wantEndpoint := net.JoinHostPort("203.0.113.7", strconv.Itoa(port))
	if direct.PublicEndpoint != wantEndpoint {
		t.Fatalf("direct status endpoint = %q, want %q", direct.PublicEndpoint, wantEndpoint)
	}
	if !direct.ForwarderAvailable || !direct.ListenerRunning {
		t.Fatalf("direct status lost known local state: forwarder=%v listener=%v",
			direct.ForwarderAvailable, direct.ListenerRunning)
	}

	// Warm shared control: the next window observes the resolved endpoint while
	// keeping the local state available.
	clock.Advance(viewerSampleWindow + time.Second)
	warm, warmMeta, _, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("warm SharedStatus: %v", err)
	}
	if warm.PublicEndpoint != wantEndpoint {
		t.Fatalf("warm shared endpoint = %q, want %q", warm.PublicEndpoint, wantEndpoint)
	}
	if !warm.ForwarderAvailable || !warm.ListenerRunning {
		t.Fatalf("warm shared status lost known local state: forwarder=%v listener=%v",
			warm.ForwarderAvailable, warm.ListenerRunning)
	}
	if warmMeta.Version == meta.Version {
		t.Fatalf("warm shared status reused version %d instead of a fresh window", warmMeta.Version)
	}
}

func TestSharedStatusResolvedDiscoveryFailureKeepsKnownStateWithFallback(t *testing.T) {
	clearPublicEndpointEnv(t)
	svc, port, clock := startViewerEndpointServiceForTest(t)

	previous := externalIPDetector
	externalIPDetector = func(context.Context) string { return "" }
	t.Cleanup(func() { externalIPDetector = previous })

	// First bounded sample admits discovery; it reports no endpoint yet while
	// the answer is unknown.
	first, _, _, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("cold SharedStatus: %v", err)
	}
	if !first.ForwarderAvailable || !first.ListenerRunning {
		t.Fatalf("cold status lost known local state: forwarder=%v listener=%v",
			first.ForwarderAvailable, first.ListenerRunning)
	}
	if first.PublicEndpoint != "" && first.PublicEndpoint != "127.0.0.1:"+strconv.Itoa(port) {
		t.Fatalf("cold status endpoint = %q, want pending or documented fallback", first.PublicEndpoint)
	}
	waitPortalHostFlightIdle(t, svc)

	// Once detection concluded failure, the next window reports the documented
	// loopback fallback rather than an invented address, still with local state.
	clock.Advance(viewerSampleWindow + time.Second)
	warm, _, _, err := svc.SharedStatus(t.Context())
	if err != nil {
		t.Fatalf("warm SharedStatus after failed discovery: %v", err)
	}
	if want := "127.0.0.1:" + strconv.Itoa(port); warm.PublicEndpoint != want {
		t.Fatalf("failed discovery endpoint = %q, want documented fallback %q", warm.PublicEndpoint, want)
	}
	if !warm.ForwarderAvailable || !warm.ListenerRunning {
		t.Fatalf("warm status lost known local state: forwarder=%v listener=%v",
			warm.ForwarderAvailable, warm.ListenerRunning)
	}
}

func TestSharedStatusConfiguredAndEnvEndpointPrecedenceStayImmediate(t *testing.T) {
	for _, tc := range []struct {
		name       string
		configured string
		env        string
		want       string
	}{
		{name: "configured_wins_over_environment", configured: "vpn.example.net:443", env: "198.51.100.9:443", want: "vpn.example.net:443"},
		{name: "environment_when_unconfigured", env: "198.51.100.9:443", want: "198.51.100.9:443"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clearPublicEndpointEnv(t)
			if tc.env != "" {
				t.Setenv("VPN_PUBLIC_ENDPOINT", tc.env)
			}
			db := setupTestDB(t)
			svc, _, _, _, _ := setupTestVPNService(t, db, func(cfg *models.VPNConfig) {
				cfg.PublicEndpoint = tc.configured
			})
			clock := newViewerTestClock()
			svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
				Now:            clock.Now,
				Window:         viewerSampleWindow,
				RequestTimeout: 150 * time.Millisecond,
			})
			_, _, calls := holdPortalHostDetector(t, "203.0.113.7")

			status, _, _, err := svc.SharedStatus(t.Context())
			if err != nil {
				t.Fatalf("SharedStatus with explicit endpoint: %v", err)
			}
			if status.PublicEndpoint != tc.want {
				t.Fatalf("endpoint = %q, want %q", status.PublicEndpoint, tc.want)
			}
			if !status.ForwarderAvailable {
				t.Fatal("from known local forwarder missing available state")
			}
			if calls.Load() != 0 {
				t.Fatalf("explicit endpoint invoked discovery %d times", calls.Load())
			}
		})
	}
}
