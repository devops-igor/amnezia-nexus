package vpn

// Issue #408 D6/A9 (with A1, A2, A4, A5): the discriminating regression. A
// packet that a REAL upstream client engine authenticated, encrypted and
// delivered into the PRODUCTION portal queue before an ownership handoff must
// be dropped as stale afterwards — never admitted, never routed and never
// charged to the replacement — while a packet from the replacement identity
// still reaches the backend.
//
// The portal's receive loop is not running while the transition happens, so
// the packet is genuinely QUEUED across it, which is the condition the issue
// describes and the one a direct router injection cannot reproduce.

import (
	"net/netip"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
)

func TestQueuedPacketFromBeforeHandoffIsDroppedAsStale(t *testing.T) {
	ctx := t.Context()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, saved := newEnginePeer(t, svc, db, "provenance-a")
	ip := netip.MustParseAddr(peer.assignedIP)

	engine := constructEngine(t, svc, "provenance-portal", []clientawg.Peer{
		{PublicKey: peer.publicKey, AllowedIP: netip.PrefixFrom(ip, 32)},
	})
	// A1/A2: the production portal is the standard upstream device plus the
	// write-boundary stamper; without the stamper nothing could be admitted.
	if !engine.Portal().HasOutboundAuthorizer() {
		t.Fatal("the production portal device has no outbound authorization stamper")
	}

	// A real client: handshake, encryption, and a plaintext datagram the
	// upstream engine authenticates as this peer before writing it into the
	// portal queue.
	stale := engineUDPPacket(ip, netip.MustParseAddr("198.51.100.7"), 0x40800010)
	uc := startEngineUpstreamClient(t, saved, "provenance-client")
	stopPump := pumpEnginePacketUntil(t, uc, stale, func() bool {
		return engine.Portal().Stats().OutboundDepth >= 1
	})
	waitForCondition(t, engineHandshakeTimeout, func() bool {
		return engine.Portal().Stats().OutboundDepth >= 1
	}, "the upstream-authenticated packet never reached the portal queue")
	stopPump()

	// Nothing has consumed it: ingress is not running, so there is no session
	// and therefore no attribution yet.
	if _, ok := svc.sessionMgr.GetSessionSnapshotByPeer(peer.publicKey); ok {
		t.Fatal("ingress consumed the queued packet before the ownership transition")
	}
	queued := uint64(engine.Portal().Stats().OutboundDepth)
	_, oldToken, ok := engine.Resolver().Authorize(ip)
	if !ok {
		t.Fatalf("no authorization incarnation published for %s", ip)
	}

	// The durable ownership handoff: same peer key, same address, and the same
	// principal, with the connection row replaced (a connection reopen). The
	// credential is NOT transferred to another user here — a cross-principal
	// move is refused outright (see the rotation control below) — but the
	// address still moves to a new authorization incarnation, so the queued
	// packet must not survive it.
	conn := portalConnOf(t, db, peer.publicKey)
	newConnID := replacePortalConnectionID(t, db, conn)
	// The REAL transition wiring (withdraw -> remove/join -> re-add ->
	// verify -> publish), not a test-double.
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("reconcile after handoff: %v", err)
	}
	owner, newToken, ok := engine.Resolver().Authorize(ip)
	if !ok || owner.ConnectionID != newConnID || newToken == oldToken {
		t.Fatalf("handoff published ok=%v owner=%+v token=%d (old %d)", ok, owner, newToken, oldToken)
	}

	// Now let ingress consume the queue: every packet that was accepted
	// before the handoff must be refused.
	if err := engine.Start(); err != nil {
		t.Fatalf("engine start: %v", err)
	}
	waitForCondition(t, engineHandshakeTimeout, func() bool {
		return engine.Router().StatsSnapshot().StaleOwnershipDrops >= queued
	}, "the queued pre-handoff packet was not dropped as stale")

	stats := engine.Router().StatsSnapshot()
	if stats.StaleOwnershipDrops != queued {
		t.Fatalf("StaleOwnershipDrops = %d, want exactly %d (one per queued pre-handoff packet)", stats.StaleOwnershipDrops, queued)
	}
	if stats.AdmittedSessions != 0 {
		t.Fatalf("the stale packet was admitted (%d admissions)", stats.AdmittedSessions)
	}
	if stats.UnmappedSourceIPDrops != 0 || stats.OwnershipMismatchDrops != 0 || stats.AdmissionRejectedDrops != 0 {
		t.Fatalf("the stale packet was classified as another reason: %+v", stats)
	}
	// A4: no session for the replacement, no downstream packet, no charge.
	if sess, ok := svc.sessionMgr.GetSessionSnapshotByPeer(peer.publicKey); ok {
		t.Fatalf("the stale packet created or used a routing session: %+v", sess)
	}
	assertNoPeerPacket(t, svc, stale)

	// A5/A4 positive control: a packet from the CURRENT incarnation of the
	// same key and address is admitted to the replacement and reaches the
	// backend, so the drop above is provenance and not a blanket refusal.
	fresh := engineUDPPacket(ip, netip.MustParseAddr("198.51.100.7"), 0x40800011)
	uc.inject(t, fresh)
	stopPump = pumpEnginePacketUntil(t, uc, fresh, nil)
	sess, ok := waitForSession(t, svc, peer.publicKey)
	if !ok {
		t.Fatal("the replacement identity was never admitted")
	}
	if sess.UserID != owner.UserID {
		t.Fatalf("session attributed to %s, want the published owner %s", sess.UserID, owner.UserID)
	}
	queue, ok := svc.forwarder.GetBackendPacketChannel(sess.BackendTunnelID)
	if !ok {
		t.Fatalf("backend %d queue missing", sess.BackendTunnelID)
	}
	awaitEngineBackendPacket(t, queue, fresh)
	stopPump()

	if got := engine.Router().StatsSnapshot().StaleOwnershipDrops; got != queued {
		t.Fatalf("the replacement's valid traffic changed the stale counter: %d, want %d", got, queued)
	}
}

// waitForCondition blocks until cond holds or the bound elapses.
func waitForCondition(t *testing.T, bound time.Duration, cond func() bool, message string) {
	t.Helper()
	deadline := time.Now().Add(bound)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !cond() {
		t.Fatal(message)
	}
}

// assertNoPeerPacket fails when any attached backend queue holds the packet.
func assertNoPeerPacket(t *testing.T, svc *Service, packet []byte) {
	t.Helper()
	for _, tun := range svc.pool.ListTunnels() {
		queue, ok := svc.forwarder.GetBackendPacketChannel(tun.ID)
		if !ok {
			continue
		}
		for {
			select {
			case work := <-queue:
				if string(work.Bytes()) == string(packet) {
					t.Fatalf("the stale packet reached backend %d", tun.ID)
				}
			default:
				goto nextTunnel
			}
		}
	nextTunnel:
	}
}
