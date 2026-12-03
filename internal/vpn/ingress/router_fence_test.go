package ingress

// Issue #408 F408-01: withdrawal must be SYNCHRONISED with admission and
// dispatch, not merely ordered before it. The old design deleted the
// resolver record and left an admission that had already read the token free
// to finish creating a session, registering a route, enqueueing, charging and
// refreshing liveness afterwards. These oracles drive the shared
// admission/operation fence through the real seams:
//
//   - an admission that entered the fence before a withdrawal COMPLETES its
//     effects before the withdrawal commits (nothing is lost, nothing is
//     overtaken), and the withdrawal cannot return while it is in flight;
//   - an admission that starts after the withdrawal gets ZERO effects — no
//     admission call, no session, no backend packet, no liveness refresh —
//     and is classified as the one stale-ownership loss;
//   - an unaffected owner's admission is not blocked behind that withdrawal.

import (
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/virtualtun"
)

// gatedAdmission is an admission that parks inside the callback until the test
// opens its gate, which is the in-process barrier the F408-01 correction asks
// for: it holds the exact seam (EnsureSession) between the fence decision and
// the session/route effects.
type gatedAdmission struct {
	entered chan struct{}
	gate    chan struct{}
	once    sync.Once
	// calls counts entries; completed counts callbacks that returned.
	calls     atomic.Int64
	completed atomic.Int64
	byPeer    sync.Map // peer key -> *fakeSession
}

func newGatedAdmission() *gatedAdmission {
	return &gatedAdmission{entered: make(chan struct{}), gate: make(chan struct{})}
}

func (a *gatedAdmission) EnsureSession(o PeerOwnership) (SessionHandle, BackendHandle, error) {
	a.calls.Add(1)
	a.once.Do(func() { close(a.entered) })
	<-a.gate
	sess := &fakeSession{id: "sess-" + o.PeerPublicKey, assignedIP: o.IP.String()}
	a.byPeer.Store(o.PeerPublicKey, sess)
	a.completed.Add(1)
	return sess, &fakeBackend{id: 42}, nil
}

// open releases every parked admission.
func (a *gatedAdmission) open() {
	select {
	case <-a.gate:
	default:
		close(a.gate)
	}
}

func TestWithdrawalCannotCommitWhileAnAdmissionIsInFlight(t *testing.T) {
	const peer = testPeer1
	const assignedIP = "10.40.0.2"
	ip := netip.MustParseAddr(assignedIP)

	r := NewResolver()
	if err := r.Update(PeerOwnership{PeerPublicKey: peer, ConnectionID: "conn-1", UserID: "user-1", IP: ip}); err != nil {
		t.Fatalf("seed resolver: %v", err)
	}
	admission := newGatedAdmission()
	live := &countingLiveness{}
	fwd := forwarder.NewForwarder(nil, "10.40.0.0/24")
	fwd.AttachBackendDevice(42, nopDevice{})
	router := NewRouter(r, admission, fwd, live)
	defer admission.open()

	_, tokenA, ok := r.Authorize(ip)
	if !ok {
		t.Fatal("fixture did not authorize the address")
	}
	pkt := buildPacket(t, ip, 40)
	envelope := virtualtun.OutboundPacket{Payload: pkt, Token: tokenA, Stamped: true}

	handled := make(chan error, 1)
	go func() { handled <- router.HandlePacket(envelope) }()
	<-admission.entered

	// The packet is inside the fence's admission. A withdrawal for the same
	// address must NOT be able to commit (and so must not return) while that
	// work is unfinished: otherwise its session, route and charge could land
	// after the address closed.
	withdrawn := make(chan struct{})
	go func() {
		r.Update(PeerOwnership{PeerPublicKey: peer, ConnectionID: "conn-1", UserID: "user-2", IP: ip})
		close(withdrawn)
	}()
	select {
	case <-withdrawn:
		t.Fatal("withdrawal committed while an admission that passed the fence was still in flight")
	case <-time.After(100 * time.Millisecond):
	}
	if _, tracked := r.Lookup(ip); !tracked {
		t.Fatal("the address closed before the in-flight admission finished")
	}

	// Open the gate: the admitted packet completes its effects, and only then
	// does the withdrawal commit.
	admission.open()
	if err := <-handled; err != nil {
		t.Fatalf("the packet that entered before the withdrawal failed: %v", err)
	}
	if got := admission.completed.Load(); got != 1 {
		t.Fatalf("admission completions = %d, want 1", got)
	}
	select {
	case <-withdrawn:
	case <-time.After(2 * time.Second):
		t.Fatal("withdrawal never committed after the in-flight admission finished")
	}
	if owner, _, tracked := r.Authorize(ip); !tracked || owner.UserID != "user-2" {
		t.Fatalf("withdrawal did not commit: tracked=%v owner=%+v", tracked, owner)
	}
	// The effects belong to the packet that entered first: one refresh, one
	// backend packet, no stale classification.
	if got := live.touches.Load(); got != 1 {
		t.Fatalf("in-flight packet produced %d liveness refreshes, want 1", got)
	}
	queue, ok := fwd.GetBackendPacketChannel(42)
	if !ok {
		t.Fatal("backend queue missing")
	}
	select {
	case work := <-queue:
		if string(work.Bytes()) != string(pkt) {
			t.Fatal("backend received a different packet")
		}
	default:
		t.Fatal("the in-flight packet never reached the backend")
	}
	if got := router.StatsSnapshot().StaleOwnershipDrops; got != 0 {
		t.Fatalf("StaleOwnershipDrops = %d, want 0 for work committed before withdrawal", got)
	}

	// A packet that starts AFTER the withdrawal gets zero effects: it fails
	// the fence before admission, so no session, no backend packet, no
	// liveness refresh and exactly one stale classification.
	late := buildPacket(t, ip, 41)
	lateEnvelope := virtualtun.OutboundPacket{Payload: late, Token: tokenA, Stamped: true}
	if err := router.HandlePacket(lateEnvelope); !errors.Is(err, ErrDropStaleOwnership) {
		t.Fatalf("post-withdrawal stale packet = %v, want ErrDropStaleOwnership", err)
	}
	if got := admission.calls.Load(); got != 1 {
		t.Fatalf("admission ran %d times, want 1 (the stale packet must not be admitted)", got)
	}
	if got := live.touches.Load(); got != 1 {
		t.Fatalf("liveness refreshed by a stale packet: %d touches, want 1", got)
	}
	select {
	case work := <-queue:
		t.Fatalf("the stale packet reached the backend: %x", work.Bytes())
	default:
	}
	if got := router.StatsSnapshot().StaleOwnershipDrops; got != 1 {
		t.Fatalf("StaleOwnershipDrops = %d, want exactly 1", got)
	}
}

// TestPublicationWaitsForWarmDispatchAndRetiresTheOldStamp drives the WARM
// path: the successor already has a live session and route, so the stale
// packet would find a usable route if the fence only checked ownership
// identity. It must instead be refused before that route is touched, while a
// packet under the republished incarnation still dispatches.
func TestPublicationWaitsForWarmDispatchAndRetiresTheOldStamp(t *testing.T) {
	const assignedIP = "10.40.0.2"
	ip := netip.MustParseAddr(assignedIP)
	router, resolver, admission, fwd := fixture(t, testPeer1, assignedIP)
	live := &countingLiveness{}
	// The firewall this test installs is the one production has: accepted
	// traffic refreshes liveness, drops never do. Rebuild the router with a
	// counter so the warm path's refresh is observable.
	router = NewRouter(resolver, admission, fwd, live)

	// Warm the route under the first incarnation.
	if err := router.HandlePacket(outbound(router, buildPacket(t, ip, 50))); err != nil {
		t.Fatalf("warm packet: %v", err)
	}
	_, tokenA, ok := resolver.Authorize(ip)
	if !ok {
		t.Fatal("fixture did not authorize the address")
	}
	if got := live.touches.Load(); got != 1 {
		t.Fatalf("warm packet produced %d liveness refreshes, want 1", got)
	}

	// Same key and address, new user: a new incarnation under the same route
	// tuple, which is the case a key/IP comparison cannot see.
	if err := resolver.Update(PeerOwnership{PeerPublicKey: testPeer1, ConnectionID: "conn-1", UserID: "user-2", IP: ip}); err != nil {
		t.Fatalf("republish: %v", err)
	}
	_, tokenB, ok := resolver.Authorize(ip)
	if !ok || tokenB == tokenA {
		t.Fatalf("republish did not mint a new incarnation: ok=%v a=%d b=%d", ok, tokenA, tokenB)
	}

	queue, ok := fwd.GetBackendPacketChannel(42)
	if !ok {
		t.Fatal("backend queue missing")
	}
	// Drain the warm packet so the next read is unambiguous.
	select {
	case <-queue:
	case <-time.After(time.Second):
		t.Fatal("warm packet never reached the backend")
	}

	warm := buildPacket(t, ip, 51)
	if err := router.HandlePacket(virtualtun.OutboundPacket{Payload: warm, Token: tokenA, Stamped: true}); !errors.Is(err, ErrDropStaleOwnership) {
		t.Fatalf("stale packet against a warm successor route = %v, want ErrDropStaleOwnership", err)
	}
	if got := admission.calls(testPeer1); got != 1 {
		t.Fatalf("the stale warm packet re-ran admission (%d calls, want 1)", got)
	}
	select {
	case work := <-queue:
		t.Fatalf("the stale packet used the warm successor route: %x", work.Bytes())
	case <-time.After(100 * time.Millisecond):
	}

	// The republished incarnation still dispatches on the same warm route.
	if err := router.HandlePacket(virtualtun.OutboundPacket{Payload: buildPacket(t, ip, 52), Token: tokenB, Stamped: true}); err != nil {
		t.Fatalf("current-incarnation warm packet: %v", err)
	}
	select {
	case <-queue:
	case <-time.After(2 * time.Second):
		t.Fatal("the current incarnation never reached the backend")
	}
}

// TestWithdrawalOfOneAddressDoesNotBlockAnother proves the fence is per
// address: an admission parked on address X must not stop a withdrawal or an
// admission for address Y (A6, "do not block unaffected peers").
func TestWithdrawalOfOneAddressDoesNotBlockAnother(t *testing.T) {
	const peerA, peerB = testPeer1, testPeer2
	ipA := netip.MustParseAddr("10.40.0.2")
	ipB := netip.MustParseAddr("10.40.0.3")

	r := NewResolver()
	for _, o := range []PeerOwnership{
		{PeerPublicKey: peerA, ConnectionID: "conn-a", UserID: "user-a", IP: ipA},
		{PeerPublicKey: peerB, ConnectionID: "conn-b", UserID: "user-b", IP: ipB},
	} {
		if err := r.Update(o); err != nil {
			t.Fatalf("seed resolver: %v", err)
		}
	}
	admission := newGatedAdmission()
	fwd := forwarder.NewForwarder(nil, "10.40.0.0/24")
	fwd.AttachBackendDevice(42, nopDevice{})
	router := NewRouter(r, admission, fwd, nil)
	defer admission.open()

	pktA := buildPacket(t, ipA, 60)
	handled := make(chan error, 1)
	go func() { handled <- router.HandlePacket(outbound(router, pktA)) }()
	<-admission.entered

	// Address B is independent: its withdrawal commits immediately.
	done := make(chan struct{})
	go func() {
		r.Update(PeerOwnership{PeerPublicKey: peerB, ConnectionID: "conn-b", UserID: "user-b2", IP: ipB})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a transition on one address was blocked behind another address's in-flight admission")
	}
	if owner, _, tracked := r.Authorize(ipB); !tracked || owner.UserID != "user-b2" {
		t.Fatalf("unaffected address did not commit: tracked=%v owner=%+v", tracked, owner)
	}

	admission.open()
	if err := <-handled; err != nil {
		t.Fatalf("parked admission: %v", err)
	}
}
