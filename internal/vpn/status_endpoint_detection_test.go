package vpn

// Issue #354: GET /api/vpn/status must not hold Service.mu across external
// portal host detection. Detection can block on public HTTP for many seconds,
// and the upstream ingress path admits new backend sessions under s.mu.Lock(),
// so a slow status request must never delay client traffic.
//
// The write-lock probe below is SetAWGStatusProvider: a real production mutator
// (the router and handler wiring call it before Start). Full ingress admission
// needs durable preconditions of its own (authenticated peer, live connection,
// healthy backend), so using it here would add unrelated blocking surface to
// what is purely a lock-ownership oracle.

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestGetStatusDoesNotHoldServiceLockDuringDetection(t *testing.T) {
	svc, err := NewVPNService(setupTestDB(t), nil)
	if err != nil {
		t.Fatalf("NewVPNService failed: %v", err)
	}
	t.Setenv("VPN_PUBLIC_ENDPOINT", "")
	t.Setenv("PUBLIC_ENDPOINT", "")
	t.Setenv("PUBLIC_IP", "")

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
		enteredOnce.Do(func() { close(entered) })
		<-release
		return "203.0.113.7"
	}
	outboundDial = func(string, string, time.Duration) (net.Conn, error) {
		return nil, errors.New("no route")
	}

	type statusResult struct {
		status *Status
		err    error
	}
	statusCh := make(chan statusResult, 1)
	go func() {
		st, err := svc.GetStatus(context.Background())
		statusCh <- statusResult{status: st, err: err}
	}()

	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("status request never reached public IP detection")
	}

	// The detector is blocked inside GetStatus. A production mutator that needs
	// the write lock must still make progress: had the status request kept
	// Service.mu held (read or escalated write), this would wait behind it.
	writeDone := make(chan struct{})
	go func() {
		svc.SetAWGStatusProvider(nil)
		close(writeDone)
	}()
	select {
	case <-writeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("a write-lock operation was blocked while the status request was in endpoint detection")
	}

	releaseOnce.Do(func() { close(release) })

	select {
	case got := <-statusCh:
		if got.err != nil {
			t.Fatalf("GetStatus failed: %v", got.err)
		}
		if got.status.PublicEndpoint != "203.0.113.7:51820" {
			t.Fatalf("status public endpoint = %q, want the detected 203.0.113.7:51820", got.status.PublicEndpoint)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("status request did not finish after detection was released")
	}
}

// Repeated failed status polls must not each launch the expensive detection
// chain (issue #354 acceptance 3), observed at the status boundary rather than
// at the detection helper.
func TestGetStatusRepeatedFailedPollsShareOneDetection(t *testing.T) {
	svc, err := NewVPNService(setupTestDB(t), nil)
	if err != nil {
		t.Fatalf("NewVPNService failed: %v", err)
	}
	t.Setenv("VPN_PUBLIC_ENDPOINT", "")
	t.Setenv("PUBLIC_ENDPOINT", "")
	t.Setenv("PUBLIC_IP", "")

	var detections atomic.Int32
	origDetector := externalIPDetector
	origDial := outboundDial
	defer func() {
		externalIPDetector = origDetector
		outboundDial = origDial
	}()
	externalIPDetector = func(context.Context) string {
		detections.Add(1)
		return "" // empty/no public egress: detection fails
	}
	outboundDial = func(string, string, time.Duration) (net.Conn, error) {
		return nil, errors.New("no route")
	}

	ctx := context.Background()
	for i := 1; i <= 5; i++ {
		status, err := svc.GetStatus(ctx)
		if err != nil {
			t.Fatalf("status %d failed: %v", i, err)
		}
		if status.PublicEndpoint != "127.0.0.1:51820" {
			t.Fatalf("status %d public endpoint = %q, want the documented fallback", i, status.PublicEndpoint)
		}
	}
	if n := detections.Load(); n != 1 {
		t.Fatalf("5 failed status polls must trigger 1 detection inside the negative window, got %d", n)
	}

	// The bound is short, not permanent: once it ends, detection is retried and
	// that recovered result reaches the status response.
	svc.ExpirePortalHostIPNegativeCacheForTest()
	externalIPDetector = func(context.Context) string {
		detections.Add(1)
		return "203.0.113.7"
	}
	status, err := svc.GetStatus(ctx)
	if err != nil {
		t.Fatalf("post-window status failed: %v", err)
	}
	if status.PublicEndpoint != "203.0.113.7:51820" {
		t.Fatalf("post-window public endpoint = %q, want the recovered 203.0.113.7:51820", status.PublicEndpoint)
	}
	if n := detections.Load(); n != 2 {
		t.Fatalf("post-window poll must retry detection once, got %d detections", n)
	}
}
