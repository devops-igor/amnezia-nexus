package vpn

// Issue #408 F408-05: a peer-local failure must not withhold an independently
// verified owner.
//
// Two independent cases are driven through the real reconciler:
//
//   - a recurring removal failure for ONE peer must not stop another peer from
//     forwarding traffic while that failing transition is actually in progress
//     (the removal is parked on a barrier), nor on repeated passes;
//   - after a failed durable read closed every address, the SAME peer-local
//     fault must not prevent an otherwise unchanged peer from recovering.
//
// Both were fatal in the reviewed code, where publication was all-or-nothing on
// the pass's error list.

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
)

// faultyRemovalDevice fails (and optionally parks) the removal of one peer,
// passing every other device operation through to the real portal.
type faultyRemovalDevice struct {
	real  portalPeerDevice
	fault string

	entered chan struct{}
	gate    chan struct{}
	once    sync.Once
}

func newFaultyRemovalDevice(real portalPeerDevice, fault string) *faultyRemovalDevice {
	return &faultyRemovalDevice{real: real, fault: fault, entered: make(chan struct{}), gate: make(chan struct{})}
}

func (d *faultyRemovalDevice) Status() (clientawg.Status, error) { return d.real.Status() }

func (d *faultyRemovalDevice) AddPeer(peer clientawg.Peer) error { return d.real.AddPeer(peer) }

func (d *faultyRemovalDevice) RemovePeer(key string) error {
	if key != d.fault {
		return d.real.RemovePeer(key)
	}
	d.once.Do(func() { close(d.entered) })
	if d.gate != nil {
		<-d.gate
	}
	return errors.New("injected peer-local removal failure")
}

// TestPeerLocalFaultDoesNotWithholdIndependentPublication proves that a peer
// whose handoff removal is stuck on a barrier does not stop another peer from
// forwarding, and that a peer this pass installed and verified is published even
// while the faulty peer's transition fails on repeated passes.
func TestPeerLocalFaultDoesNotWithholdIndependentPublication(t *testing.T) {
	ctx := t.Context()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	changed, _ := newEnginePeer(t, svc, db, "peer-isolation-changed")
	control, _ := newEnginePeer(t, svc, db, "peer-isolation-control")
	ipChanged := netip.MustParseAddr(changed.assignedIP)
	ipControl := netip.MustParseAddr(control.assignedIP)
	engine := startEngine(t, svc, "peer-isolation-portal", []clientawg.Peer{
		{PublicKey: changed.publicKey, AllowedIP: netip.PrefixFrom(ipChanged, 32)},
		{PublicKey: control.publicKey, AllowedIP: netip.PrefixFrom(ipControl, 32)},
	})
	detachPeerNotificationsForTest(t, engine)

	// A live session and route for the healthy peer, so its progress is a real
	// backend sink write and not just a resolver read.
	sess := admitThroughRouter(t, svc, engine, ipControl, 0x40850001)
	queue, ok := svc.forwarder.GetBackendPacketChannel(sess.BackendTunnelID)
	if !ok {
		t.Fatalf("backend %d queue missing", sess.BackendTunnelID)
	}

	_, tokenChanged0, ok := engine.Resolver().Authorize(ipChanged)
	if !ok {
		t.Fatal("fixture did not publish the changed peer")
	}
	_, tokenControl0, ok := engine.Resolver().Authorize(ipControl)
	if !ok {
		t.Fatal("fixture did not publish the control peer")
	}

	// A third peer, durable but not yet installed or published: the pass under
	// test must publish it even though the changed peer's transition fails.
	added, _ := newEnginePeer(t, svc, db, "peer-isolation-added")
	ipAdded := netip.MustParseAddr(added.assignedIP)
	if _, _, tracked := engine.Resolver().Authorize(ipAdded); tracked {
		t.Fatal("the added peer was published before the pass under test")
	}

	// Same principal, replaced connection: a permitted handoff that owes a
	// removal of the predecessor's upstream peer.
	conn := portalConnOf(t, db, changed.publicKey)
	newConnID := replacePortalConnectionID(t, db, conn)

	dev := newFaultyRemovalDevice(engine.Portal(), changed.publicKey)
	engine.peerSync.setPortalDeviceForTest(dev)
	t.Cleanup(func() { engine.peerSync.setPortalDeviceForTest(dev.real) })

	result := make(chan error, 1)
	go func() { result <- engine.peerSync.reconcileNow(ctx) }()
	select {
	case <-dev.entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the failing peer's removal was never attempted")
	}

	// The faulty peer's transition is ACTIVE right now. The healthy peer must
	// still be authorized under its own incarnation and forward to its sink.
	if _, got, tracked := engine.Resolver().Authorize(ipControl); !tracked || got != tokenControl0 {
		t.Fatalf("the healthy peer was withheld during another peer's failing transition: tracked=%v token=%d want %d", tracked, got, tokenControl0)
	}
	during := engineUDPPacket(ipControl, netip.MustParseAddr("198.51.100.7"), 0x40850002)
	if err := engine.Router().HandlePacket(outbound(engine, during)); err != nil {
		t.Fatalf("the healthy peer stopped forwarding during another peer's failing transition: %v", err)
	}
	awaitEngineBackendPacket(t, queue, during)

	close(dev.gate)
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("reconcile reported success although a handoff removal failed")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the pass never returned")
	}

	if owner, _, tracked := engine.Resolver().Authorize(ipChanged); tracked {
		t.Fatalf("the failed handoff was published anyway: %+v", owner)
	}
	if _, got, tracked := engine.Resolver().Authorize(ipControl); !tracked || got != tokenControl0 {
		t.Fatalf("the healthy peer lost or churned its authorization: tracked=%v token=%d want %d", tracked, got, tokenControl0)
	}
	// The independently installed peer was verified by this same pass, so the
	// failing peer must not withhold its authorization.
	if owner, _, tracked := engine.Resolver().Authorize(ipAdded); !tracked || owner.PeerPublicKey != added.publicKey {
		t.Fatalf("an independently installed peer was withheld by another peer's failure: tracked=%v owner=%+v", tracked, owner)
	}
	addedSess := admitThroughRouter(t, svc, engine, ipAdded, 0x40850004)
	addedQueue, ok := svc.forwarder.GetBackendPacketChannel(addedSess.BackendTunnelID)
	if !ok {
		t.Fatalf("backend %d queue missing", addedSess.BackendTunnelID)
	}
	addedPkt := engineUDPPacket(ipAdded, netip.MustParseAddr("198.51.100.7"), 0x40850005)
	if err := engine.Router().HandlePacket(outbound(engine, addedPkt)); err != nil {
		t.Fatalf("the independently published peer does not forward: %v", err)
	}
	awaitEngineBackendPacket(t, addedQueue, addedPkt)

	// A second pass with the same fault still active: both healthy peers keep
	// their authorization and forwarding, the faulty one stays closed.
	if err := engine.peerSync.reconcileNow(ctx); err == nil {
		t.Fatal("a repeated pass reported success while the peer-local fault persisted")
	}
	if _, got, tracked := engine.Resolver().Authorize(ipControl); !tracked || got != tokenControl0 {
		t.Fatalf("the repeated pass withheld the healthy peer: tracked=%v token=%d want %d", tracked, got, tokenControl0)
	}
	if _, _, tracked := engine.Resolver().Authorize(ipAdded); !tracked {
		t.Fatal("the repeated pass withdrew the independently installed peer")
	}
	repeat := engineUDPPacket(ipControl, netip.MustParseAddr("198.51.100.7"), 0x40850003)
	if err := engine.Router().HandlePacket(outbound(engine, repeat)); err != nil {
		t.Fatalf("the healthy peer stopped forwarding on a repeated failing pass: %v", err)
	}
	awaitEngineBackendPacket(t, queue, repeat)

	// The fault clears: the handoff completes and the healthy peers keep their
	// incarnations.
	engine.peerSync.setPortalDeviceForTest(dev.real)
	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("recovery pass: %v", err)
	}
	owner, tokenChanged1, tracked := engine.Resolver().Authorize(ipChanged)
	if !tracked || owner.ConnectionID != newConnID || tokenChanged1 == tokenChanged0 {
		t.Fatalf("recovery did not publish the replaced connection: tracked=%v owner=%+v token=%d (was %d)", tracked, owner, tokenChanged1, tokenChanged0)
	}
	if _, got, tracked := engine.Resolver().Authorize(ipControl); !tracked || got != tokenControl0 {
		t.Fatalf("recovery churned the healthy peer: tracked=%v token=%d want %d", tracked, got, tokenControl0)
	}
}

// TestPeerLocalFaultDoesNotBlockRecoveryAfterFailedDurableRead proves the
// recovery half: after an unreadable desired set closed every address, one
// peer's persistent removal failure must not prevent an unchanged peer from
// being re-authorized once durable intent is readable again.
func TestPeerLocalFaultDoesNotBlockRecoveryAfterFailedDurableRead(t *testing.T) {
	ctx := t.Context()
	svc, engine, changed, control := startTwoPeerEngine(t, "peer-isolation-recovery")
	db := svc.db
	ipChanged := netip.MustParseAddr(changed.assignedIP)
	ipControl := netip.MustParseAddr(control.assignedIP)

	sess := admitThroughRouter(t, svc, engine, ipControl, 0x40851001)
	queue, ok := svc.forwarder.GetBackendPacketChannel(sess.BackendTunnelID)
	if !ok {
		t.Fatalf("backend %d queue missing", sess.BackendTunnelID)
	}

	conn := portalConnOf(t, db, changed.publicKey)
	newConnID := replacePortalConnectionID(t, db, conn)
	dev := newFaultyRemovalDevice(engine.Portal(), changed.publicKey)
	// This case is about a PERSISTENT fault, not a parked transition: fail
	// immediately on every pass instead of blocking.
	dev.gate = nil
	engine.peerSync.setPortalDeviceForTest(dev)
	engine.peerSync.setDesiredReaderForTest(nil)

	// Pass 1: durable intent is unreadable. Everything closes, evidence is
	// retained, and nothing is edited on the device.
	reader := &countingDesiredReader{real: engine.peerSync.desired}
	reader.fail.Store(true)
	engine.peerSync.setDesiredReaderForTest(reader.read)
	if err := engine.peerSync.reconcileNow(ctx); err == nil {
		t.Fatal("reconcile reported success with an unreadable durable state")
	}
	for _, ip := range []netip.Addr{ipChanged, ipControl} {
		if _, _, tracked := engine.Resolver().Authorize(ip); tracked {
			t.Fatalf("%s stayed authorized after the failed durable read", ip)
		}
	}

	// Pass 2: reads recover, but the same peer-local removal fault persists.
	// The unchanged peer must be re-authorized and usable anyway.
	reader.fail.Store(false)
	if err := engine.peerSync.reconcileNow(ctx); err == nil {
		t.Fatal("reconcile reported success while the peer-local fault persisted")
	}
	owner, _, tracked := engine.Resolver().Authorize(ipControl)
	if !tracked || owner.PeerPublicKey != control.publicKey {
		t.Fatalf("the unchanged peer did not recover behind another peer's fault: tracked=%v owner=%+v", tracked, owner)
	}
	if _, _, tracked := engine.Resolver().Authorize(ipChanged); tracked {
		t.Fatal("the peer whose removal keeps failing was published")
	}
	pkt := engineUDPPacket(ipControl, netip.MustParseAddr("198.51.100.7"), 0x40851002)
	if err := engine.Router().HandlePacket(outbound(engine, pkt)); err != nil {
		t.Fatalf("the recovered peer does not forward: %v", err)
	}
	awaitEngineBackendPacket(t, queue, pkt)

	// Pass 3 with the fault still active: the recovery is stable, not a
	// one-pass artifact.
	if err := engine.peerSync.reconcileNow(ctx); err == nil {
		t.Fatal("a repeated failing pass reported success")
	}
	if _, _, tracked := engine.Resolver().Authorize(ipControl); !tracked {
		t.Fatal("the recovered peer was withdrawn again on a repeated failing pass")
	}

	// The fault clears: the handoff completes.
	engine.peerSync.setPortalDeviceForTest(dev.real)
	engine.peerSync.setDesiredReaderForTest(nil)
	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("recovery pass: %v", err)
	}
	if owner, _, tracked := engine.Resolver().Authorize(ipChanged); !tracked || owner.ConnectionID != newConnID {
		t.Fatalf("the handoff never completed: tracked=%v owner=%+v", tracked, owner)
	}
}
