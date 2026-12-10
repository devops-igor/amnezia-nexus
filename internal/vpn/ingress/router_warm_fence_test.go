package ingress

// Issue #408 F408-04: a same-address publication must not overtake a warm
// dispatch that already passed the provenance decision.
//
// The earlier warm oracle finished the first dispatch before publishing, so it
// could not distinguish the shared admission fence from a sequential check. This
// one parks a REAL warm dispatch inside the forwarder's submission — after the
// fence decision, before the enqueue and the liveness refresh — and proves the
// PRODUCTION fenced publication for that address cannot commit until the
// dispatch has produced all of its effects. Dropping the fence from
// ReplaceFenced makes this test fail: the publication would commit first and the
// pending enqueue would then land under the successor's incarnation. Calling the
// plain Replace path instead would prove nothing about the publisher the
// reconciler actually uses, which is why it is not used here.

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/virtualtun"
)

// gatedRegistrar parks the first warm submission inside the real forwarder
// call and then delegates to it, so the parked work is the production path.
type gatedRegistrar struct {
	routeRegistrar
	entered chan struct{}
	gate    chan struct{}
	once    sync.Once
}

func (g *gatedRegistrar) RouteClientToBackendExact(peerKey, sessionID, connectionID, assignedIP string, backendTunnelID int64, packet []byte) error {
	g.once.Do(func() { close(g.entered) })
	<-g.gate
	return g.routeRegistrar.RouteClientToBackendExact(peerKey, sessionID, connectionID, assignedIP, backendTunnelID, packet)
}

func TestSameAddressPublicationCannotOvertakeAWarmDispatch(t *testing.T) {
	const assignedIP = "10.40.0.2"
	ip := netip.MustParseAddr(assignedIP)
	_, resolver, admission, fwd := fixture(t, testPeer1, assignedIP)
	live := &countingLiveness{}
	router := NewRouter(resolver, admission, fwd, live)
	queue, ok := fwd.GetBackendPacketChannel(42)
	if !ok {
		t.Fatal("backend queue missing")
	}

	// Warm the route under the first incarnation.
	if err := router.HandlePacket(outbound(router, buildPacket(t, ip, 70))); err != nil {
		t.Fatalf("warm packet: %v", err)
	}
	_, tokenA, ok := resolver.Authorize(ip)
	if !ok {
		t.Fatal("fixture did not authorize the address")
	}
	select {
	case <-queue:
	case <-time.After(2 * time.Second):
		t.Fatal("the warming packet never reached the backend")
	}

	gated := &gatedRegistrar{routeRegistrar: fwd, entered: make(chan struct{}), gate: make(chan struct{})}
	router.forwarder = gated
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(gated.gate) }) }
	defer release()

	// Park a warm dispatch: the memoized route matches the current
	// incarnation, so the packet goes straight to submission, which is what
	// holds the address fence.
	warm := buildPacket(t, ip, 71)
	handled := make(chan error, 1)
	go func() {
		handled <- router.HandlePacket(virtualtun.OutboundPacket{Payload: warm, Token: tokenA, Stamped: true})
	}()
	select {
	case <-gated.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the warm dispatch never reached the submission seam")
	}

	// A same-address publication must not commit while the dispatch that
	// passed the fence still owes its enqueue and liveness refresh. This goes
	// through the PRODUCTION fenced publisher (ReplaceFenced + commit), not
	// the plain Replace path (issue #408 F408-04): the swap is the
	// continuation of the decision inside the fences, so a defect that
	// released the exclusion before the swap would show up here.
	published := make(chan error, 1)
	go func() {
		published <- resolver.ReplaceFenced([]PeerOwnership{{
			PeerPublicKey: testPeer1, ConnectionID: "conn-1", UserID: "user-2", IP: ip,
		}}, func(commit func(Publication) error) error {
			return commit(Publication{Selected: []int{0}})
		})
	}()
	select {
	case err := <-published:
		t.Fatalf("publication for the address committed while a warm dispatch was in flight: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if owner, _, tracked := resolver.Authorize(ip); !tracked || owner.UserID != "user-1" {
		t.Fatalf("the address changed before the in-flight dispatch finished: tracked=%v owner=%+v", tracked, owner)
	}

	// Release the dispatch: it enqueues and refreshes liveness, and only then
	// does the publication commit.
	release()
	select {
	case err := <-handled:
		if err != nil {
			t.Fatalf("the in-flight warm dispatch failed: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the parked warm dispatch never completed")
	}
	select {
	case work := <-queue:
		if string(work.Bytes()) != string(warm) {
			t.Fatal("the in-flight dispatch enqueued a different packet")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the in-flight dispatch never reached the backend queue")
	}
	if got := live.touches.Load(); got != 2 {
		t.Fatalf("liveness refreshes = %d, want 2 (warming + in-flight dispatch)", got)
	}
	select {
	case err := <-published:
		if err != nil {
			t.Fatalf("publication failed after the dispatch finished: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("publication never committed after the dispatch finished")
	}
	_, tokenB, ok := resolver.Authorize(ip)
	if !ok || tokenB == tokenA {
		t.Fatalf("publication did not mint a new incarnation: ok=%v a=%d b=%d", ok, tokenA, tokenB)
	}

	// The retired incarnation is refused on the still-warm route: no enqueue,
	// no liveness refresh, exactly one stale classification.
	if err := router.HandlePacket(virtualtun.OutboundPacket{Payload: buildPacket(t, ip, 72), Token: tokenA, Stamped: true}); !errors.Is(err, ErrDropStaleOwnership) {
		t.Fatalf("post-publication stale packet = %v, want ErrDropStaleOwnership", err)
	}
	select {
	case work := <-queue:
		t.Fatalf("the stale packet used the warm successor route: %x", work.Bytes())
	case <-time.After(100 * time.Millisecond):
	}
	if got := live.touches.Load(); got != 2 {
		t.Fatalf("the stale packet refreshed liveness: %d touches, want 2", got)
	}
	if got := router.StatsSnapshot().StaleOwnershipDrops; got != 1 {
		t.Fatalf("StaleOwnershipDrops = %d, want 1", got)
	}

	// The current incarnation dispatches on the same warm route.
	if err := router.HandlePacket(outbound(router, buildPacket(t, ip, 73))); err != nil {
		t.Fatalf("current-incarnation warm packet: %v", err)
	}
	select {
	case <-queue:
	case <-time.After(5 * time.Second):
		t.Fatal("the current incarnation never reached the backend")
	}
}
