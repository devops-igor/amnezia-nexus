package vpn

// Regression coverage for issue #408, D4/A7: an ownership transition that
// cannot quiesce the old writer leaves the affected address CLOSED, and the
// obligation survives the failed pass. Without the remembered obligation the
// next pass sees "no previous owner" (the withdrawal already erased it) and
// classifies the still-running old writer as STABLE — after which publishing
// would authorize that writer's plaintext as the new owner.

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/ingress"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/virtualtun"
)

// removeFailDevice injects a bounded number of RemovePeer failures for one key
// and records every peer edit, so a test can assert both the failure path and
// the exact edit sequence that follows it.
type removeFailDevice struct {
	real    portalPeerDevice
	mu      sync.Mutex
	failKey string
	fails   int
	added   []string
	removed []string
	edits   []string
}

func (d *removeFailDevice) Status() (clientawg.Status, error) { return d.real.Status() }

func (d *removeFailDevice) AddPeer(peer clientawg.Peer) error {
	d.mu.Lock()
	d.added = append(d.added, peer.PublicKey)
	d.edits = append(d.edits, "add:"+peer.PublicKey)
	d.mu.Unlock()
	return d.real.AddPeer(peer)
}

func (d *removeFailDevice) RemovePeer(key string) error {
	d.mu.Lock()
	if key == d.failKey && d.fails > 0 {
		d.fails--
		d.edits = append(d.edits, "remove-failed:"+key)
		d.mu.Unlock()
		return errors.New("injected upstream removal failure")
	}
	d.removed = append(d.removed, key)
	d.edits = append(d.edits, "remove:"+key)
	d.mu.Unlock()
	return d.real.RemovePeer(key)
}

func (d *removeFailDevice) sequence() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]string(nil), d.edits...)
}

func (d *removeFailDevice) addCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.added)
}

// A7/D4: a failed removal keeps the address closed through the failed pass and
// through the retry, and the retry is what finally publishes a FRESH
// incarnation — the retired token is never resurrected.
func TestHandoffRemovalFailureKeepsAddressClosedUntilRecovery(t *testing.T) {
	ctx := t.Context()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "handoff-remove-fail")
	ip := netip.MustParseAddr(peer.assignedIP)
	engine := startEngine(t, svc, "handoff-remove-fail-portal", []clientawg.Peer{
		{PublicKey: peer.publicKey, AllowedIP: netip.PrefixFrom(ip, 32)},
	})
	conn := portalConnOf(t, db, peer.publicKey)

	_, oldToken, ok := engine.Resolver().Authorize(ip)
	if !ok {
		t.Fatalf("no authorization incarnation published for %s", ip)
	}

	// Same-key, same-address, same-principal ownership handoff (the connection
	// row is replaced, which is exactly the writer-barrier case the credential
	// policy still authorizes; a move to a DIFFERENT user is refused instead).
	newConnID := replacePortalConnectionID(t, db, conn)

	dev := &removeFailDevice{real: engine.Portal(), failKey: peer.publicKey, fails: 1}
	engine.peerSync.setPortalDeviceForTest(dev)

	// Pass 1: the removal fails. Nothing may be published.
	if err := engine.peerSync.reconcileNow(ctx); err == nil {
		t.Fatal("reconcile reported success although the old writer could not be removed")
	}
	if owner, _, tracked := engine.Resolver().Authorize(ip); tracked {
		t.Fatalf("the affected address stayed authorized after a failed handoff: %+v", owner)
	}
	if got := engine.Portal().Stats(); got.OutboundDepth != 0 {
		t.Fatalf("unexpected queue state: %+v", got)
	}
	if !engine.peerSync.quiescePending(peer.publicKey) {
		t.Fatal("the failed handoff was forgotten, so a later pass could treat the old writer as stable")
	}
	if got := dev.addCount(); got != 0 {
		t.Fatalf("the replacement was installed beside the unquiesced old writer (%d adds)", got)
	}
	status, err := engine.Portal().Status()
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if len(status.Peers) != 1 {
		t.Fatalf("the old writer is unexpectedly gone: %d peers", len(status.Peers))
	}

	// Pass 2: the removal succeeds. The handoff completes and publishes a
	// fresh incarnation.
	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("recovery pass: %v", err)
	}
	owner, newToken, ok := engine.Resolver().Authorize(ip)
	if !ok || owner.ConnectionID != newConnID {
		t.Fatalf("recovery did not publish the replaced connection: ok=%v owner=%+v", ok, owner)
	}
	if newToken == oldToken {
		t.Fatalf("recovery resurrected the retired incarnation (%d)", newToken)
	}
	if engine.peerSync.quiescePending(peer.publicKey) {
		t.Fatal("the discharged handoff is still recorded as pending")
	}
	if edits := dev.sequence(); len(edits) != 3 ||
		edits[0] != "remove-failed:"+peer.publicKey ||
		edits[1] != "remove:"+peer.publicKey ||
		edits[2] != "add:"+peer.publicKey {
		t.Fatalf("handoff edit sequence = %v, want failed removal, removal, re-add", edits)
	}
	status, err = engine.Portal().Status()
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if len(status.Peers) != 1 || status.Peers[0].AllowedIP != netip.PrefixFrom(ip, 32) {
		t.Fatalf("replacement peer state = %+v", status.Peers)
	}

	// The retired stamp stays invalid after recovery, and a current one is
	// admitted — the fence is not merely "the first packet after a
	// transition".
	stale := engineUDPPacket(ip, netip.MustParseAddr("198.51.100.7"), 0x40800001)
	if err := engine.Router().HandlePacket(virtualtun.OutboundPacket{Payload: stale, Token: oldToken, Stamped: true}); !errors.Is(err, ingress.ErrDropStaleOwnership) {
		t.Fatalf("retired stamp after recovery = %v, want ErrDropStaleOwnership", err)
	}
	if _, admitted := svc.sessionMgr.GetSessionSnapshotByPeer(peer.publicKey); admitted {
		t.Fatal("the retired stamp created a routing session")
	}
	fresh := engineUDPPacket(ip, netip.MustParseAddr("198.51.100.7"), 0x40800002)
	if err := engine.Router().HandlePacket(outbound(engine, fresh)); err != nil {
		t.Fatalf("current-incarnation packet after recovery: %v", err)
	}
	sess, admitted := svc.sessionMgr.GetSessionSnapshotByPeer(peer.publicKey)
	if !admitted || sess.UserID != conn.UserID {
		t.Fatalf("recovery did not admit the current principal: admitted=%v sess=%+v", admitted, sess)
	}
}

// A6: a transition on ONE peer must not disturb another. The independent peer
// keeps its authorization incarnation, its upstream peer entry, its routing
// session and its forwarding path while the other peer's handoff runs.
func TestHandoffLeavesUnaffectedPeerAuthorizationAndSessionIntact(t *testing.T) {
	ctx := t.Context()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	a, _ := newEnginePeer(t, svc, db, "unaffected-a")
	b, _ := newEnginePeer(t, svc, db, "unaffected-b")
	ipA := netip.MustParseAddr(a.assignedIP)
	ipB := netip.MustParseAddr(b.assignedIP)
	engine := startEngine(t, svc, "unaffected-portal", []clientawg.Peer{
		{PublicKey: a.publicKey, AllowedIP: netip.PrefixFrom(ipA, 32)},
		{PublicKey: b.publicKey, AllowedIP: netip.PrefixFrom(ipB, 32)},
	})

	admitThroughRouter(t, svc, engine, ipA, 0x40810001)
	sessB := admitThroughRouter(t, svc, engine, ipB, 0x40810002)
	_, tokenA, okA := engine.Resolver().Authorize(ipA)
	_, tokenB, okB := engine.Resolver().Authorize(ipB)
	if !okA || !okB {
		t.Fatal("fixture did not publish both peers")
	}

	connA := portalConnOf(t, db, a.publicKey)
	// Same-principal ownership handoff (connection row replaced): a transition
	// that keeps the writer barrier. A move to a different user would be
	// refused by the credential policy and is covered separately.
	newConnA := replacePortalConnectionID(t, db, connA)

	dev := &countingDevice{real: engine.Portal()}
	engine.peerSync.setPortalDeviceForTest(dev)
	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	added, removed := dev.churn()
	for _, key := range append(append([]string(nil), added...), removed...) {
		if key == b.publicKey {
			t.Fatalf("the unaffected peer was churned: added=%v removed=%v", added, removed)
		}
	}
	if _, gotB, _ := engine.Resolver().Authorize(ipB); gotB != tokenB {
		t.Fatalf("the unaffected peer's incarnation changed: %d -> %d", tokenB, gotB)
	}
	if _, gotA, tracked := engine.Resolver().Authorize(ipA); !tracked || gotA == tokenA {
		t.Fatalf("the transitioning peer did not get a fresh incarnation: tracked=%v token=%d", tracked, gotA)
	}
	if owner, _, _ := engine.Resolver().Authorize(ipA); owner.ConnectionID != newConnA {
		t.Fatalf("the transitioning peer published the wrong connection: %+v", owner)
	}
	if snap, ok := svc.sessionMgr.GetSessionSnapshotByPeer(b.publicKey); !ok || snap.ID != sessB.ID {
		t.Fatalf("the unaffected peer's routing session changed: ok=%v sess=%+v", ok, snap)
	}
	// The unaffected peer still forwards on its own stamp and session.
	pktB := engineUDPPacket(ipB, netip.MustParseAddr("198.51.100.7"), 0x40810003)
	if err := engine.Router().HandlePacket(outbound(engine, pktB)); err != nil {
		t.Fatalf("the unaffected peer stopped forwarding: %v", err)
	}
	if got := engine.Router().StatsSnapshot().StaleOwnershipDrops; got != 0 {
		t.Fatalf("the unaffected peer's traffic was classified stale (%d)", got)
	}
}

// A7/D4: a failed STATUS read (the upstream peer set is unknown) still leaves
// every withdrawn address closed and never publishes an unverified owner. This
// complements the removal-failure case: both failure modes must keep the
// address unauthorized rather than reverting to the last-known owner.
func TestReconcileStatusFailureKeepsWithdrawnAddressClosed(t *testing.T) {
	ctx := context.Background()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "status-fail-closed")
	ip := netip.MustParseAddr(peer.assignedIP)
	engine := startEngine(t, svc, "status-fail-closed-portal", []clientawg.Peer{
		{PublicKey: peer.publicKey, AllowedIP: netip.PrefixFrom(ip, 32)},
	})
	conn := portalConnOf(t, db, peer.publicKey)
	if _, _, ok := engine.Resolver().Authorize(ip); !ok {
		t.Fatalf("no authorization published for %s", ip)
	}

	// Disable the connection durably, then fail the status read.
	if ok, err := db.UpdateConnection(ctx, conn.ID, map[string]any{"client_params": map[string]any{"assigned_ip": peer.assignedIP, "disabled": true}}); !ok || err != nil {
		t.Fatalf("disable connection: ok=%v err=%v", ok, err)
	}
	engine.peerSync.setPortalDeviceForTest(statusFailDevice{real: engine.Portal()})
	if err := engine.peerSync.reconcileNow(ctx); err == nil {
		t.Fatal("reconcile reported success with an unreadable upstream device")
	}
	if owner, _, tracked := engine.Resolver().Authorize(ip); tracked {
		t.Fatalf("a status failure kept a no-longer-eligible peer authorized: %+v", owner)
	}
}
