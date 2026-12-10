package vpn

// Issue #408 requirement 4 (and F408-09): the upstream-authenticated queue
// regression for a SAME-IP reassignment between DIFFERENT users with DIFFERENT
// credentials.
//
// A packet that a real upstream client engine authenticated, encrypted and
// delivered into the production portal queue before the address changed
// principals must be dropped as stale afterwards — never admitted, never routed
// and never charged to the successor — while the successor's own
// upstream-authenticated traffic still reaches the backend. Unlike the
// same-credential handoff case (issue408_provenance_e2e_test.go), the
// predecessor and successor here are different users holding different private
// keys for the same leased address, which is the reassignment the issue
// describes.

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
)

func TestQueuedPredecessorPacketIsDroppedAcrossACrossUserReassignment(t *testing.T) {
	ctx := t.Context()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	predecessor, savedA := newEnginePeer(t, svc, db, "crossuser-predecessor")
	ip := netip.MustParseAddr(predecessor.assignedIP)

	engine := constructEngine(t, svc, "crossuser-portal", []clientawg.Peer{
		{PublicKey: predecessor.publicKey, AllowedIP: netip.PrefixFrom(ip, 32)},
	})
	detachPeerNotificationsForTest(t, engine)

	// Ingress is NOT running, so the predecessor's packet is genuinely queued
	// across the ownership transition.
	stale := engineUDPPacket(ip, netip.MustParseAddr("198.51.100.7"), 0x408B0001)
	ucA := startEngineUpstreamClient(t, savedA, "crossuser-predecessor-client")
	stopPump := pumpEnginePacketUntil(t, ucA, stale, func() bool {
		return engine.Portal().Stats().OutboundDepth >= 1
	})
	waitForCondition(t, engineHandshakeTimeout, func() bool {
		return engine.Portal().Stats().OutboundDepth >= 1
	}, "the predecessor's upstream-authenticated packet never reached the portal queue")
	stopPump()
	queued := uint64(engine.Portal().Stats().OutboundDepth)
	if _, ok := svc.sessionMgr.GetSessionSnapshotByPeer(predecessor.publicKey); ok {
		t.Fatal("ingress consumed the queued packet before the ownership transition")
	}

	// The durable move: the lease keeps its address but moves to a different
	// user holding a different credential, and the predecessor's row is
	// retired.
	successorUser, err := db.CreateUser(ctx, &models.User{Username: "crossuser-successor", Role: "user", Enabled: true})
	if err != nil {
		t.Fatalf("create successor user: %v", err)
	}
	successorPriv, successorPub := engineKeys(t)
	if _, err := db.CreateConnection(ctx, &models.UserConnection{
		UserID:       successorUser,
		ServerID:     0,
		Protocol:     "awg",
		ClientID:     successorPub,
		Name:         "crossuser successor",
		ClientParams: map[string]any{"assigned_ip": predecessor.assignedIP},
	}); err != nil {
		t.Fatalf("create successor connection: %v", err)
	}
	setPortalConnectionDisabled(t, db, portalConnOf(t, db, predecessor.publicKey), true)

	// The real transition wiring: withdraw, remove/join, re-add, verify,
	// publish.
	if err := engine.ReconcilePeers(ctx); err != nil {
		t.Fatalf("reconcile across the cross-user reassignment: %v", err)
	}
	owner, _, published := engine.Resolver().Authorize(ip)
	if !published || owner.PeerPublicKey != successorPub || owner.UserID != successorUser {
		t.Fatalf("the address was not re-authorized for the successor: published=%v owner=%+v", published, owner)
	}
	if retired, tracked := engine.Resolver().PeekOwnership(predecessor.publicKey); tracked {
		t.Fatalf("the predecessor's credential is still authorized: %+v", retired)
	}

	// Now let ingress consume the queue. The predecessor's packet was accepted
	// under the retired incarnation, so it is dropped before any effect.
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
		t.Fatalf("the stale predecessor packet was admitted (%d admissions)", stats.AdmittedSessions)
	}
	if stats.UnmappedSourceIPDrops != 0 || stats.OwnershipMismatchDrops != 0 || stats.AdmissionRejectedDrops != 0 {
		t.Fatalf("the stale packet was classified as another reason: %+v", stats)
	}
	// Nothing was routed or charged to the successor by the predecessor's
	// packet: no session exists for either identity and no backend queue holds
	// the bytes.
	for _, key := range []string{predecessor.publicKey, successorPub} {
		if sess, ok := svc.sessionMgr.GetSessionSnapshotByPeer(key); ok {
			t.Fatalf("the stale packet created or used a routing session: %+v", sess)
		}
	}
	assertNoPeerPacket(t, svc, stale)

	// Positive control: the successor's OWN upstream-authenticated traffic is
	// admitted for the successor and reaches the backend, so the drop above is
	// provenance and not a blanket refusal. Its client config is the rendered
	// portal config for the same lease with the successor's keypair.
	savedB := strings.Replace(savedA, predecessor.privateKey, successorPriv, 1)
	if savedB == savedA {
		t.Fatal("fixture did not substitute the successor's keypair into the rendered config")
	}
	ucB := startEngineUpstreamClient(t, savedB, "crossuser-successor-client")
	fresh := engineUDPPacket(ip, netip.MustParseAddr("198.51.100.7"), 0x408B0002)
	ucB.inject(t, fresh)
	stopPumpB := pumpEnginePacketUntil(t, ucB, fresh, nil)
	sess, ok := waitForSession(t, svc, successorPub)
	if !ok {
		t.Fatal("the successor's credential was never admitted")
	}
	if sess.UserID != successorUser {
		t.Fatalf("session attributed to %s, want the successor %s", sess.UserID, successorUser)
	}
	queue, ok := svc.forwarder.GetBackendPacketChannel(sess.BackendTunnelID)
	if !ok {
		t.Fatalf("backend %d queue missing", sess.BackendTunnelID)
	}
	awaitEngineBackendPacket(t, queue, fresh)
	stopPumpB()

	if got := engine.Router().StatsSnapshot().StaleOwnershipDrops; got != queued {
		t.Fatalf("the successor's valid traffic changed the stale counter: %d, want %d", got, queued)
	}
}
