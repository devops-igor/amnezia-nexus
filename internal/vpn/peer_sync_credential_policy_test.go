package vpn

// Issue #408 credential policy: the authorized successor control for the
// cross-principal refusal. Rotation — a different peer key at the same lease —
// is what buys access; re-adding the retained credential does not.

import (
	"net/netip"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
)

// TestPeerSyncRotatedCredentialIsAuthorizedForTheNewPrincipal is the
// genuinely authorized successor control for the refusal above: the same
// address, reassigned to the same new user, is admitted once the client
// credential is ROTATED — a different peer key at the same lease. The retired
// credential stays unauthorized, so rotation is what buys access, not a
// re-add of the old key.
func TestPeerSyncRotatedCredentialIsAuthorizedForTheNewPrincipal(t *testing.T) {
	ctx := t.Context()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _, oldUser, connID := createPeerForUser(t, svc, db, "rotate-source")
	ip := netip.MustParseAddr(peer.assignedIP)
	engine := startEngine(t, svc, "rotate-portal", []clientawg.Peer{
		{PublicKey: peer.publicKey, AllowedIP: netip.PrefixFrom(ip, 32)},
	})
	if err := engine.stopPeerSyncWorker(); err != nil {
		t.Fatalf("stop notify worker: %v", err)
	}

	// The durable move: user B takes the lease, the old credential is retired
	// and a NEW key is issued for the same assigned address.
	newUser, err := db.CreateUser(ctx, &models.User{Username: "rotate-target", Role: "user", Enabled: true})
	if err != nil {
		t.Fatalf("create target user: %v", err)
	}
	_, newKey := engineKeys(t)
	if _, err := db.CreateConnection(ctx, &models.UserConnection{
		UserID:       newUser,
		ServerID:     0,
		Protocol:     "awg",
		ClientID:     newKey,
		Name:         "rotated credential",
		ClientParams: map[string]any{"assigned_ip": peer.assignedIP},
	}); err != nil {
		t.Fatalf("create rotated connection: %v", err)
	}
	// Retire the old credential's durable claim on the address so exactly one
	// peer is desired for it.
	if ok, err := db.UpdateConnection(ctx, connID, map[string]any{"client_params": map[string]any{
		"assigned_ip": peer.assignedIP, "disabled": true,
	}}); !ok || err != nil {
		t.Fatalf("retire old connection: ok=%v err=%v", ok, err)
	}

	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("reconcile after rotation: %v", err)
	}
	owner, token, ok := engine.Resolver().Authorize(ip)
	if !ok || owner.PeerPublicKey != newKey || owner.UserID != newUser {
		t.Fatalf("rotated credential was not authorized: ok=%v owner=%+v", ok, owner)
	}
	if token == 0 {
		t.Fatal("rotated credential published without an incarnation")
	}
	if prev, tracked := engine.Resolver().PeekOwnership(peer.publicKey); tracked {
		t.Fatalf("the retired credential is still authorized: %+v", prev)
	}
	// The rotated peer's packet is admitted for the new principal. The lookup
	// is by the ROTATED key: the retired connection row still names the same
	// lease, so an address-keyed lookup could resolve the old key.
	rotated := engineUDPPacket(ip, netip.MustParseAddr("198.51.100.7"), 0x40830001)
	if err := engine.Router().HandlePacket(outbound(engine, rotated)); err != nil {
		t.Fatalf("rotated credential packet: %v", err)
	}
	sess, ok := svc.sessionMgr.GetSessionSnapshotByPeer(newKey)
	if !ok || sess.UserID != newUser {
		t.Fatalf("rotated credential was not admitted for its principal: ok=%v sess=%+v", ok, sess)
	}
	_ = oldUser
}
