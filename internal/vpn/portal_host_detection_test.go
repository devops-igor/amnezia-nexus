package vpn

// Issue #354: portal host detection is shared and bounded. These tests cover
// the endpoint precedence contract, the single-flight join, the bounded
// negative cache, and the panic path that must never leave the discovery state
// permanently in flight.

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// Issue #354: endpoint precedence must remain configured -> environment ->
// detected public address -> documented fallback while detection itself becomes
// shared and bounded.
func TestResolveClientEndpointPrecedence(t *testing.T) {
	cases := []struct {
		name       string
		configured string
		env        string
		detected   string
		want       string
		wantDetect int32
	}{
		{"configured wins over environment and detection", "vpn.example.com:443", "198.51.100.9", "203.0.113.7", "vpn.example.com:443", 0},
		{"environment wins over detection", "", "198.51.100.9", "203.0.113.7", "198.51.100.9:51820", 0},
		{"detected public address", "", "", "203.0.113.7", "203.0.113.7:51820", 1},
		{"documented fallback", "", "", "", "127.0.0.1:51820", 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc, err := NewVPNService(setupTestDB(t), nil)
			if err != nil {
				t.Fatalf("NewVPNService failed: %v", err)
			}
			t.Setenv("VPN_PUBLIC_ENDPOINT", "")
			t.Setenv("PUBLIC_ENDPOINT", "")
			t.Setenv("PUBLIC_IP", "")
			if tc.env != "" {
				t.Setenv("VPN_PUBLIC_ENDPOINT", tc.env)
			}

			var detections atomic.Int32
			origDetector := externalIPDetector
			origDial := outboundDial
			defer func() {
				externalIPDetector = origDetector
				outboundDial = origDial
			}()
			externalIPDetector = func(context.Context) string {
				detections.Add(1)
				return tc.detected
			}
			outboundDial = func(string, string, time.Duration) (net.Conn, error) {
				return nil, errors.New("no route")
			}

			cfg := &models.VPNConfig{ListenPort: 51820, PublicEndpoint: tc.configured}
			if got := resolveClientEndpointInternal(context.Background(), svc, cfg, 51820); got != tc.want {
				t.Fatalf("endpoint = %q, want %q", got, tc.want)
			}
			if n := detections.Load(); n != tc.wantDetect {
				t.Fatalf("detector calls = %d, want %d", n, tc.wantDetect)
			}
		})
	}
}

// Issue #354: N concurrent status-path resolves against a failing detector must
// trigger one detection, not N. The detector is injected and blocks on a channel
// until every follower has joined the leader's flight, so no sleep decides the
// schedule.
func TestDetectPortalHostIP_ConcurrentFailuresShareOneDetection(t *testing.T) {
	const callers = 8

	svc, err := NewVPNService(setupTestDB(t), nil)
	if err != nil {
		t.Fatalf("NewVPNService failed: %v", err)
	}

	var detections atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	var enteredOnce, releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })

	origDetector := externalIPDetector
	origDial := outboundDial
	defer func() {
		externalIPDetector = origDetector
		outboundDial = origDial
	}()
	externalIPDetector = func(context.Context) string {
		detections.Add(1)
		enteredOnce.Do(func() { close(entered) })
		<-release
		return ""
	}
	outboundDial = func(string, string, time.Duration) (net.Conn, error) {
		return nil, errors.New("no route")
	}

	allParked := make(chan struct{})
	var parked atomic.Int32
	defer svc.SetPortalHostDetectionWaitHookForTest(func(startsFlight bool) {
		if startsFlight {
			return // the caller that admitted the flight is a waiter too, not a joiner
		}
		if parked.Add(1) == callers-1 {
			close(allParked)
		}
	})()

	results := make([]string, callers)
	var wg sync.WaitGroup
	wg.Add(callers)
	for i := 0; i < callers; i++ {
		go func(i int) {
			defer wg.Done()
			results[i], _ = svc.detectPortalHostIP(context.Background())
		}(i)
	}

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no portal host detection was started")
	}
	// Every other caller must join the leader's flight instead of launching its
	// own detection. Wait until they have all joined, then release.
	select {
	case <-allParked:
	case <-time.After(5 * time.Second):
		t.Fatalf("only %d of %d concurrent callers joined the in-flight detection (%d detections started)",
			parked.Load(), callers-1, detections.Load())
	}
	releaseOnce.Do(func() { close(release) })
	wg.Wait()

	if n := detections.Load(); n != 1 {
		t.Fatalf("%d concurrent callers with a failing detector must trigger exactly 1 detection, got %d", callers, n)
	}
	for i, got := range results {
		if got != "" {
			t.Fatalf("caller %d: a failing detection must resolve to \"\", got %q", i, got)
		}
	}
	// The failure is remembered briefly, so a poll arriving after the wave is
	// served from the negative cache without launching another detection.
	if got, _ := svc.detectPortalHostIP(context.Background()); got != "" {
		t.Fatalf("poll after the failed wave: want \"\", got %q", got)
	}
	if n := detections.Load(); n != 1 {
		t.Fatalf("poll inside the negative window must not launch detection, got %d detections", n)
	}
}

// A recovered network must be noticed: a later successful detection replaces the
// negative window and becomes the positive cache.
func TestDetectPortalHostIP_PositiveResultClearsNegativeWindow(t *testing.T) {
	svc, err := NewVPNService(setupTestDB(t), nil)
	if err != nil {
		t.Fatalf("NewVPNService failed: %v", err)
	}

	var detections atomic.Int32
	origDetector := externalIPDetector
	origDial := outboundDial
	defer func() {
		externalIPDetector = origDetector
		outboundDial = origDial
	}()
	externalIPDetector = func(context.Context) string {
		if detections.Add(1) == 1 {
			return "" // first attempt: network still down
		}
		return "203.0.113.7"
	}
	outboundDial = func(string, string, time.Duration) (net.Conn, error) {
		return nil, errors.New("no route")
	}

	ctx := context.Background()
	if got, src := svc.detectPortalHostIP(ctx); got != "" || src != endpointSourceFallback {
		t.Fatalf("first attempt: want the documented fallback, got %q from %q", got, src)
	}
	if cached := svc.CachedPortalHostIPForTest(); cached != "" {
		t.Fatalf("failed detection must not be positively cached, got %q", cached)
	}

	svc.ExpirePortalHostIPNegativeCacheForTest()
	if got, src := svc.detectPortalHostIP(ctx); got != "203.0.113.7" || src != endpointSourceIPService {
		t.Fatalf("recovered detection: want 203.0.113.7 from %q, got %q from %q", endpointSourceIPService, got, src)
	}
	if cached := svc.CachedPortalHostIPForTest(); cached != "203.0.113.7" {
		t.Fatalf("recovered detection must be cached, got %q", cached)
	}
	if got, _ := svc.detectPortalHostIP(ctx); got != "203.0.113.7" {
		t.Fatalf("cached detection: want 203.0.113.7, got %q", got)
	}
	if n := detections.Load(); n != 2 {
		t.Fatalf("want exactly 2 detections (failure + recovery), got %d", n)
	}
}

// A panic inside detection must be recovered by the flight's own goroutine, still
// publish the failure and close the flight. Otherwise the process dies, or a
// released flight leaves every later status poll parked on a result nobody will
// produce.
func TestDetectPortalHostIP_PanickingDetectorReleasesFollower(t *testing.T) {
	svc, err := NewVPNService(setupTestDB(t), nil)
	if err != nil {
		t.Fatalf("NewVPNService failed: %v", err)
	}

	var detections atomic.Int32
	entered := make(chan struct{})
	release := make(chan struct{})
	var enteredOnce, releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })

	origDetector := externalIPDetector
	origDial := outboundDial
	defer func() {
		externalIPDetector = origDetector
		outboundDial = origDial
	}()
	externalIPDetector = func(context.Context) string {
		detections.Add(1)
		enteredOnce.Do(func() { close(entered) })
		<-release
		panic("detector exploded")
	}
	outboundDial = func(string, string, time.Duration) (net.Conn, error) {
		return nil, errors.New("no route")
	}

	parked := make(chan struct{})
	var parkedOnce sync.Once
	defer svc.SetPortalHostDetectionWaitHookForTest(func(startsFlight bool) {
		if startsFlight {
			return // the caller that admitted the flight is a waiter too, not a joiner
		}
		parkedOnce.Do(func() { close(parked) })
	})()

	leaderDone := make(chan struct{})
	go func() {
		defer func() {
			_ = recover() // safety net: the flight recovers the panic, not this caller
			close(leaderDone)
		}()
		_, _ = svc.detectPortalHostIP(context.Background())
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no portal host detection was started")
	}

	followerResult := make(chan string, 1)
	go func() {
		ip, _ := svc.detectPortalHostIP(context.Background())
		followerResult <- ip
	}()

	select {
	case <-parked:
	case <-time.After(5 * time.Second):
		t.Fatal("the concurrent caller did not join the in-flight detection")
	}
	releaseOnce.Do(func() { close(release) })

	select {
	case <-leaderDone:
	case <-time.After(5 * time.Second):
		t.Fatal("leader never finished after the detector panicked")
	}
	select {
	case got := <-followerResult:
		if got != "" {
			t.Fatalf("follower of a panicking detection must resolve to \"\", got %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("follower stayed parked after the leader panicked (flight was not closed)")
	}

	// The failure is recorded, so the next resolve neither parks nor detects.
	if got, _ := svc.detectPortalHostIP(context.Background()); got != "" {
		t.Fatalf("post-panic resolve: want \"\", got %q", got)
	}
	if n := detections.Load(); n != 1 {
		t.Fatalf("post-panic resolve must not launch detection, got %d detections", n)
	}
}
