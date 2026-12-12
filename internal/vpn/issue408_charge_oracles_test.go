package vpn

// Issue #408 F408-04: the charge/liveness oracles the previous round did not
// have. The stale-ownership drop must leave NO trace — not in the in-memory
// (buffered) accounting, not in the durable accounting after a flush, not in
// the session's LastSeen, and not on the wire — on the COLD path and on the
// WARM path where the successor already has a live session and route. A valid
// packet under the current incarnation must produce all four, so the drop is
// provenance and not a blanket refusal.

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/ingress"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/virtualtun"
)

// sessionCharges reads the buffered (not yet flushed) Rx the accountant holds
// for one session, which is the pending-accounting readback.
func sessionCharges(t *testing.T, svc *Service, sessionID string) int64 {
	t.Helper()
	rx, _ := svc.accountant.GetSessionTraffic(sessionID)
	return rx
}

func TestStaleOwnershipDropHasNoChargeLivenessOrWireEffect(t *testing.T) {
	ctx := t.Context()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "charge-oracle")
	ip := netip.MustParseAddr(peer.assignedIP)
	engine := startEngine(t, svc, "charge-oracle-portal", []clientawg.Peer{
		{PublicKey: peer.publicKey, AllowedIP: netip.PrefixFrom(ip, 32)},
	})
	detachPeerNotificationsForTest(t, engine)

	// COLD dispatch: the first packet admits the peer and is the valid control.
	cold := engineUDPPacket(ip, netip.MustParseAddr("198.51.100.7"), 0x40840001)
	if err := engine.Router().HandlePacket(outbound(engine, cold)); err != nil {
		t.Fatalf("cold admission: %v", err)
	}
	coldSess, ok := svc.sessionMgr.GetSessionSnapshotByPeer(peer.publicKey)
	if !ok {
		t.Fatal("cold dispatch did not create a routing session")
	}
	coldRx := sessionCharges(t, svc, coldSess.ID)
	if coldRx != int64(len(cold)) {
		t.Fatalf("cold packet buffered %d Rx bytes, want %d", coldRx, len(cold))
	}
	// Drain the cold packet from the backend queue so the wire assertions below
	// are unambiguous.
	coldQueue, ok := svc.forwarder.GetBackendPacketChannel(coldSess.BackendTunnelID)
	if !ok {
		t.Fatalf("backend %d queue missing", coldSess.BackendTunnelID)
	}
	awaitEngineBackendPacket(t, coldQueue, cold)

	// The ownership transition retires the cold incarnation. Same principal,
	// replaced connection row: the credential policy still authorizes it.
	_, oldToken, ok := engine.Resolver().Authorize(ip)
	if !ok {
		t.Fatal("fixture did not publish the peer")
	}
	conn := portalConnOf(t, db, peer.publicKey)
	newConnID := replacePortalConnectionID(t, db, conn)
	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("reconcile after the connection replacement: %v", err)
	}
	_, newToken, ok := engine.Resolver().Authorize(ip)
	if !ok || newToken == oldToken {
		t.Fatalf("transition did not mint a fresh incarnation: ok=%v old=%d new=%d", ok, oldToken, newToken)
	}

	// WARM dispatch: the successor already has a session and a live route, so
	// a stale packet would find a usable route if the fence only compared
	// keys and addresses.
	warm := engineUDPPacket(ip, netip.MustParseAddr("198.51.100.7"), 0x40840002)
	if err := engine.Router().HandlePacket(outbound(engine, warm)); err != nil {
		t.Fatalf("warm packet: %v", err)
	}
	warmSess, ok := svc.sessionMgr.GetSessionSnapshotByPeer(peer.publicKey)
	if !ok {
		t.Fatal("warm dispatch did not create a routing session")
	}
	queue, ok := svc.forwarder.GetBackendPacketChannel(warmSess.BackendTunnelID)
	if !ok {
		t.Fatalf("backend %d queue missing", warmSess.BackendTunnelID)
	}
	select {
	case work := <-queue:
		if string(work.Bytes()) != string(warm) {
			t.Fatal("the warm packet was rewritten on its way to the backend")
		}
	case <-time.After(engineHandshakeTimeout):
		t.Fatal("the warm packet never reached the backend")
	}

	lastSeen := warmSess.LastSeen
	warmSessionRx := sessionCharges(t, svc, warmSess.ID)
	warmConnRx, _ := svc.accountant.GetConnectionTraffic(newConnID)
	if warmSessionRx <= coldRx/2 || warmConnRx != int64(len(warm)) {
		// coldSess was closed by the handoff; its buffered counter stays.
		t.Fatalf("warm packet was not charged: session=%d conn=%d (want %d)", warmSessionRx, warmConnRx, len(warm))
	}
	beforeDrops := engine.Router().StatsSnapshot().StaleOwnershipDrops

	// Open the liveness throttle so a refresh WOULD reach the SessionManager
	// if the stale packet were accepted; this makes the LastSeen assertion
	// discriminating rather than vacuous.
	engine.liveness.Forget(peer.publicKey)

	// The STALE packet: admitted under the retired incarnation, consumed after
	// the successor was published.
	stale := engineUDPPacket(ip, netip.MustParseAddr("198.51.100.7"), 0x40840003)
	err := engine.Router().HandlePacket(virtualtun.OutboundPacket{Payload: stale, Token: oldToken, Stamped: true})
	if !errors.Is(err, ingress.ErrDropStaleOwnership) {
		t.Fatalf("stale packet = %v, want ErrDropStaleOwnership", err)
	}
	// No liveness refresh.
	after, ok := svc.sessionMgr.GetSessionSnapshotByPeer(peer.publicKey)
	if !ok {
		t.Fatal("the stale packet destroyed the successor's session")
	}
	if !after.LastSeen.Equal(lastSeen) {
		t.Fatalf("the stale packet refreshed LastSeen: %s -> %s", lastSeen, after.LastSeen)
	}
	if after.ID != warmSess.ID {
		t.Fatalf("the stale packet replaced the successor's session: %s -> %s", warmSess.ID, after.ID)
	}
	// No pending charge, on the session or on the connection.
	if got := sessionCharges(t, svc, after.ID); got != warmSessionRx {
		t.Fatalf("the stale packet buffered Rx: %d -> %d", warmSessionRx, got)
	}
	if got, _ := svc.accountant.GetConnectionTraffic(newConnID); got != warmConnRx {
		t.Fatalf("the stale packet buffered connection Rx: %d -> %d", warmConnRx, got)
	}
	// No wire effect.
	select {
	case work := <-queue:
		t.Fatalf("the stale packet reached the backend: %x", work.Bytes())
	case <-time.After(100 * time.Millisecond):
	}
	if got := engine.Router().StatsSnapshot().StaleOwnershipDrops; got != beforeDrops+1 {
		t.Fatalf("StaleOwnershipDrops = %d, want exactly one more than %d", got, beforeDrops)
	}

	// Durable readback: flushing writes exactly the two accepted packets and
	// nothing for the stale one.
	if err := svc.accountant.Flush(ctx); err != nil {
		t.Fatalf("flush accounting: %v", err)
	}
	durableConn, err := db.GetConnection(ctx, newConnID)
	if err != nil || durableConn == nil {
		t.Fatalf("durable connection readback: %v", err)
	}
	if durableConn.TrafficTotalRx != int64(len(warm)) {
		t.Fatalf("durable connection Rx = %d, want %d (the warm packet only)", durableConn.TrafficTotalRx, len(warm))
	}
	user, err := db.GetUser(ctx, durableConn.UserID)
	if err != nil || user == nil {
		t.Fatalf("durable user readback: %v", err)
	}
	if user.TrafficUsed != int64(len(warm)) {
		t.Fatalf("durable user usage = %d, want %d (no charge for the stale packet)", user.TrafficUsed, len(warm))
	}
	// The flush drained the buffered counters, which is the pending/direct
	// readback pairing: everything buffered was written once and nothing more.
	if got := sessionCharges(t, svc, warmSess.ID); got != 0 {
		t.Fatalf("buffered session Rx after flush = %d, want 0", got)
	}

	// The valid control refreshes liveness through the same seam.
	engine.liveness.Forget(peer.publicKey)
	valid := engineUDPPacket(ip, netip.MustParseAddr("198.51.100.7"), 0x40840004)
	if err := engine.Router().HandlePacket(outbound(engine, valid)); err != nil {
		t.Fatalf("current-incarnation packet: %v", err)
	}
	final, ok := svc.sessionMgr.GetSessionSnapshotByPeer(peer.publicKey)
	if !ok {
		t.Fatal("the valid packet lost the successor's session")
	}
	if !final.LastSeen.After(lastSeen) {
		t.Fatalf("the valid packet did not refresh LastSeen: %s (was %s)", final.LastSeen, lastSeen)
	}
	if got := sessionCharges(t, svc, final.ID); got != int64(len(valid)) {
		t.Fatalf("the valid packet buffered Rx = %d, want %d", got, len(valid))
	}
}
