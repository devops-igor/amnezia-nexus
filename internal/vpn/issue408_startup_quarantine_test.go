package vpn

// Issue #408: one durably refused peer credential must not prevent the
// panel from starting.
//
// The reconciler publishes every verified peer per pass and then reports the
// refusal for the one conflicting credential. On a FRESH constructor that
// refusal used to be folded into a general failure list, and NewIngressEngine
// closed the portal on any initial-pass error — so a single quarantined peer
// took down startup for everyone. These tests construct the engine from durable
// state only (no live restart), prove the verified peer is served while the
// refused credential stays closed and visible, and keep a genuine
// authority-read failure control that must still abort.
//
// Every symbol used here exists on the pre-fix head, so the identical file runs
// against it and fails at the startup assertion.

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
)

// constructStartupEngine performs the production construction with the service
// pool wired, returning the constructor's error instead of failing the test, so
// a caller can assert on startup success or refusal.
func constructStartupEngine(t *testing.T, svc *Service, name string, peers []clientawg.Peer) (*IngressEngine, error) {
	t.Helper()
	ctx := t.Context()
	if err := svc.pool.SyncFromDB(ctx); err != nil {
		t.Fatalf("sync pool: %v", err)
	}
	for _, tun := range svc.pool.ListTunnels() {
		svc.forwarder.AttachBackendDevice(tun.ID, nil)
	}
	return svc.NewIngressEngine(ctx, name, peers)
}

func TestIngressEngineStartupQuarantinesARefusedPeerAndServesVerifiedPeers(t *testing.T) {
	t.Run("startup_proceeds_with_one_recorded_conflict_and_one_valid_peer", func(t *testing.T) {
		ctx := t.Context()
		db := setupTestDB(t)
		svc := newIngressEngineService(t, db)

		// One credential that will be durably refused for its new owner, and
		// one independent valid peer that must keep being served.
		conflictPeer, _, _, conflictConnID := createPeerForUser(t, svc, db, "quarantine-conflict")
		validPeer, _, validOwner, _ := createPeerForUser(t, svc, db, "quarantine-valid")
		conflictIP := netip.MustParseAddr(conflictPeer.assignedIP)
		validIP := netip.MustParseAddr(validPeer.assignedIP)

		// An initial lifecycle authorizes both credentials, which is the instant
		// their principals become durable facts.
		first, err := constructStartupEngine(t, svc, "quarantine-first", []clientawg.Peer{
			{PublicKey: conflictPeer.publicKey, AllowedIP: netip.PrefixFrom(conflictIP, 32)},
			{PublicKey: validPeer.publicKey, AllowedIP: netip.PrefixFrom(validIP, 32)},
		})
		if err != nil {
			t.Fatalf("initial construction: %v", err)
		}
		if err := first.Stop(); err != nil && err != ErrIngressEngineNotStarted {
			t.Fatalf("stop initial engine: %v", err)
		}

		// The durable conflict: the conflict row now belongs to another user,
		// while its persisted credential (issued to owner A) stays.
		target, err := db.CreateUser(ctx, &models.User{Username: "quarantine-target", Role: "user", Enabled: true})
		if err != nil {
			t.Fatalf("create target user: %v", err)
		}
		if ok, err := db.UpdateConnection(ctx, conflictConnID, map[string]any{"user_id": target}); !ok || err != nil {
			t.Fatalf("durable reassignment: ok=%v err=%v", ok, err)
		}

		// A FRESH constructor over that durable state: it must start, serve the
		// verified peer, and keep the refused credential closed and visible.
		engine, err := constructStartupEngine(t, svc, "quarantine-restart", nil)
		if err != nil {
			t.Fatalf("startup aborted although only one known peer credential was refused: %v", err)
		}
		t.Cleanup(func() { _ = engine.Stop() })

		if status := engine.PeerSyncStatus(); !strings.Contains(status.LastError, "refusing to re-authorize") {
			t.Fatalf("the quarantine is not visible in the pass status: last_error=%q", status.LastError)
		}
		owner, tracked := engine.Resolver().Lookup(validIP)
		if !tracked || owner.UserID != validOwner || owner.PeerPublicKey != validPeer.publicKey {
			t.Fatalf("the verified peer was not served at startup: tracked=%v owner=%+v", tracked, owner)
		}
		if owner, tracked := engine.Resolver().Lookup(conflictIP); tracked {
			t.Fatalf("the quarantined peer's address was authorized: %+v", owner)
		}

		device, err := engine.Portal().Status()
		if err != nil {
			t.Fatalf("read upstream peers: %v", err)
		}
		upstream := make(map[string]bool, len(device.Peers))
		for _, peer := range device.Peers {
			upstream[peer.PublicKey] = true
		}
		if !upstream[validPeer.publicKey] {
			t.Fatal("the verified peer is not installed upstream after startup")
		}
		if upstream[conflictPeer.publicKey] {
			t.Fatal("the refused credential is still installed upstream after startup")
		}
	})

	t.Run("a_genuine_authority_read_failure_still_aborts", func(t *testing.T) {
		// CONTROL: the quarantine distinction must not swallow an unreadable
		// authority store. Without it the pass cannot tell a new credential from
		// a transferred one, so startup must fail closed.
		ctx := t.Context()
		db := setupTestDB(t)
		svc := newIngressEngineService(t, db)
		peer, _, _, _ := createPeerForUser(t, svc, db, "authority-fail")
		ip := netip.MustParseAddr(peer.assignedIP)

		if _, err := db.ExecContext(ctx, "DROP TABLE peer_credential_principals"); err != nil {
			t.Fatalf("remove authority store: %v", err)
		}
		engine, err := constructStartupEngine(t, svc, "authority-fail-portal", []clientawg.Peer{
			{PublicKey: peer.publicKey, AllowedIP: netip.PrefixFrom(ip, 32)},
		})
		if err == nil {
			_ = engine.Stop()
			t.Fatal("startup proceeded although the durable authority store could not be read")
		}
		if !strings.Contains(err.Error(), "credential principal") {
			t.Fatalf("startup failed for an unexpected reason: %v", err)
		}
	})
}
