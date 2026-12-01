package vpn

// Issue #354 review finding: the shared public-address detection is shared state,
// so it must not inherit any single caller's cancellation, and its admission step
// must be atomic with the cache lookup. These tests pin the three consequences:
// a cancelled leader still answers the callers that joined it, two racing callers
// start exactly one detection, and a caller that gives up leaves no flight open.

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// cancelledLeaderFixture wires a Service whose injected detector blocks until
// released, so a test can cancel a caller in the middle of a shared detection.
type cancelledLeaderFixture struct {
	svc         *Service
	entered     chan struct{}
	release     chan struct{}
	releaseOnce *sync.Once
	detections  *atomic.Int32
	// detectorSaw reports the context error the detector observed, i.e. whether
	// the shared detection ran under a live context of its own.
	detectorSaw chan error
}

func newCancelledLeaderFixture(t *testing.T, detected string) *cancelledLeaderFixture {
	t.Helper()
	svc, err := NewVPNService(setupTestDB(t), nil)
	if err != nil {
		t.Fatalf("NewVPNService failed: %v", err)
	}
	f := &cancelledLeaderFixture{
		svc:         svc,
		entered:     make(chan struct{}),
		release:     make(chan struct{}),
		releaseOnce: &sync.Once{},
		detections:  &atomic.Int32{},
		detectorSaw: make(chan error, 1),
	}
	var enteredOnce sync.Once
	t.Cleanup(f.releaseDetection)

	origDetector := externalIPDetector
	origDial := outboundDial
	t.Cleanup(func() {
		externalIPDetector = origDetector
		outboundDial = origDial
	})
	// Like the real detector (HTTP requests built from the context), this one
	// aborts when the context it is given is cancelled.
	externalIPDetector = func(ctx context.Context) string {
		f.detections.Add(1)
		enteredOnce.Do(func() { close(f.entered) })
		select {
		case <-f.release:
		case <-ctx.Done():
		}
		f.detectorSaw <- ctx.Err()
		if ctx.Err() != nil {
			return ""
		}
		return detected
	}
	outboundDial = func(string, string, time.Duration) (net.Conn, error) {
		return nil, errors.New("no route")
	}
	return f
}

// waitEntered blocks until the injected detector is running.
func (f *cancelledLeaderFixture) waitEntered(t *testing.T) {
	t.Helper()
	select {
	case <-f.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("no portal host detection was started")
	}
}

// releaseDetection lets the blocked detector finish.
func (f *cancelledLeaderFixture) releaseDetection() {
	f.releaseOnce.Do(func() { close(f.release) })
}

// joinFlight starts a second caller and waits until it has joined the in-flight
// detection, so the join is proven rather than assumed.
func (f *cancelledLeaderFixture) joinFlight(t *testing.T, ctx context.Context) <-chan string {
	t.Helper()
	parked := make(chan struct{})
	var parkedOnce sync.Once
	restore := f.svc.SetPortalHostDetectionWaitHookForTest(func(startsFlight bool) {
		if startsFlight {
			return // the caller that admitted the flight is a waiter too, not a joiner
		}
		parkedOnce.Do(func() { close(parked) })
	})
	t.Cleanup(restore)

	result := make(chan string, 1)
	go func() {
		ip, _ := f.svc.detectPortalHostIP(ctx)
		result <- ip
	}()
	select {
	case <-parked:
	case <-time.After(5 * time.Second):
		t.Fatal("the concurrent caller did not join the in-flight detection")
	}
	return result
}

// promptCallerReturn bounds how long a cancelled caller may take to stop waiting.
// The injected detector is blocked indefinitely and the flight's own budget is
// 20 s, so returning inside this bound proves the wait ended by cancellation and
// not by the detection completing.
const promptCallerReturn = 2 * time.Second

// Issue #354 review finding #354-R2-01: the caller that starts a detection is a
// waiter too. Cancelling its request must end that wait promptly and must not
// abort the flight, so a follower — here an unrelated configuration request —
// still receives the detected address.
func TestDetectPortalHostIP_CancelledLeaderReturnsPromptlyAndFollowerStillAnswered(t *testing.T) {
	f := newCancelledLeaderFixture(t, "203.0.113.7")

	type leaderOutcome struct {
		ip     string
		source string
		took   time.Duration
	}

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	defer cancelLeader()
	leaderResult := make(chan leaderOutcome, 1)
	go func() {
		began := time.Now()
		ip, source := f.svc.detectPortalHostIP(leaderCtx)
		leaderResult <- leaderOutcome{ip: ip, source: source, took: time.Since(began)}
	}()
	f.waitEntered(t)

	followerResult := f.joinFlight(t, context.Background())

	// The administrator closes the status page while detection is still running.
	cancelLeader()

	select {
	case got := <-leaderResult:
		if got.ip != "" || got.source != endpointSourceFallback {
			t.Fatalf("a cancelled caller must not fabricate a result, got ip=%q source=%q", got.ip, got.source)
		}
		if got.took > promptCallerReturn {
			t.Fatalf("a cancelled caller waited %s for work it can no longer use (bound %s)", got.took, promptCallerReturn)
		}
	case <-time.After(promptCallerReturn):
		t.Fatal("cancelling the leader did not end its wait: it is trapped in the detection it started")
	}
	// The flight the cancelled caller started is still running for the follower.
	if !f.svc.PortalHostDetectionInFlightForTest() {
		t.Fatal("cancelling the leader aborted its flight")
	}

	f.releaseDetection()

	select {
	case err := <-f.detectorSaw:
		if err != nil {
			t.Fatalf("the shared detection inherited a caller's cancellation (detector context error = %v)", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the detector never reported the context it ran under")
	}
	select {
	case got := <-followerResult:
		if got != "203.0.113.7" {
			t.Fatalf("follower of a cancelled leader must still receive the detected address, got %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("follower never received a result")
	}

	if cached := f.svc.CachedPortalHostIPForTest(); cached != "203.0.113.7" {
		t.Fatalf("a cancelled caller must not suppress the detected address, cache = %q", cached)
	}
	if f.svc.PortalHostDetectionInFlightForTest() {
		t.Fatal("a completed flight is still registered")
	}
	if n := f.detections.Load(); n != 1 {
		t.Fatalf("one shared detection expected, got %d", n)
	}
}

// Issue #354 review: the cache lookup, the negative window and the flight
// admission are one critical section, so a racing pair starts exactly one
// detection for an unanswered question, and a later wave on the filled cache
// starts none. The detector here answers immediately: the assertion is about the
// admission decision, not about detector scheduling.
func TestDetectPortalHostIP_RacingCallersStartOneDetection(t *testing.T) {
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
		detections.Add(1)
		return "203.0.113.7"
	}
	outboundDial = func(string, string, time.Duration) (net.Conn, error) {
		return nil, errors.New("no route")
	}

	const racers = 2
	start := make(chan struct{})
	results := make([]string, racers)
	var wg sync.WaitGroup
	wg.Add(racers)
	for i := 0; i < racers; i++ {
		go func(i int) {
			defer wg.Done()
			<-start
			results[i], _ = svc.detectPortalHostIP(context.Background())
		}(i)
	}
	close(start)
	wg.Wait()

	if n := detections.Load(); n != 1 {
		t.Fatalf("%d racing callers must start exactly 1 detection, got %d", racers, n)
	}
	for i, got := range results {
		if got != "203.0.113.7" {
			t.Fatalf("racer %d got %q, want the detected address", i, got)
		}
	}

	// The cache now answers the question: a later wave must start no detection
	// at all, which is what makes a stale "empty" read around admission
	// impossible to turn into a second flight.
	var later sync.WaitGroup
	later.Add(8)
	for i := 0; i < 8; i++ {
		go func() {
			defer later.Done()
			if got, _ := svc.detectPortalHostIP(context.Background()); got != "203.0.113.7" {
				t.Errorf("cache hit returned %q, want the detected address", got)
			}
		}()
	}
	later.Wait()
	if n := detections.Load(); n != 1 {
		t.Fatalf("a populated cache must not start another detection, got %d detections", n)
	}
	if svc.PortalHostDetectionInFlightForTest() {
		t.Fatal("a completed detection left a flight open")
	}
}

// Issue #354 review: a caller that gives up publishes nothing and leaves the
// flight to its leader; once the leader finishes, no flight remains registered.
func TestDetectPortalHostIP_CancelledFollowerLeavesNoOpenFlight(t *testing.T) {
	f := newCancelledLeaderFixture(t, "203.0.113.7")

	leaderResult := make(chan string, 1)
	go func() {
		ip, _ := f.svc.detectPortalHostIP(context.Background())
		leaderResult <- ip
	}()
	f.waitEntered(t)

	followerCtx, cancelFollower := context.WithCancel(context.Background())
	followerResult := f.joinFlight(t, followerCtx)

	// The follower's own request ends while the leader is still detecting.
	cancelFollower()
	select {
	case got := <-followerResult:
		if got != "" {
			t.Fatalf("a cancelled caller must not receive a fabricated result, got %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a cancelled caller did not stop waiting")
	}
	// The flight still belongs to the leader: the cancelled caller neither
	// closed it nor pretended to have its result.
	if !f.svc.PortalHostDetectionInFlightForTest() {
		t.Fatal("cancelling a follower closed the leader's flight")
	}

	f.releaseDetection()
	select {
	case got := <-leaderResult:
		if got != "203.0.113.7" {
			t.Fatalf("leader got %q, want the detected address", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("leader never finished")
	}

	if f.svc.PortalHostDetectionInFlightForTest() {
		t.Fatal("a completed detection left a flight open")
	}
	if cached := f.svc.CachedPortalHostIPForTest(); cached != "203.0.113.7" {
		t.Fatalf("the leader's result must reach the positive cache, got %q", cached)
	}
	if n := f.detections.Load(); n != 1 {
		t.Fatalf("one detection expected, got %d", n)
	}
}
