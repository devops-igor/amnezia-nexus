package vpn

// Issue #408 F408-06: a credential's principal history outlives the teardown
// evidence that used to be the only record of it.
//
// The defect these tests drive is a completed inactive period: principal A is
// authorized, the peer is disabled and removed upstream, the follow-up passes
// settle the in-memory predecessor evidence, and only THEN is the same
// credential reassigned to principal B. Re-adding a key separates queued work;
// it does not revoke a private key A still holds, so the transfer must still be
// refused — while a same-principal reopening, which is a legitimate return of
// the same client, must still be authorized.
//
// Everything asserted here is reachable on the pre-fix head as well (refusal
// error, resolver publication, upstream edits, dropped packets), so the
// identical file runs on both revisions and its failure names the defect rather
// than a missing symbol.

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/ingress"
)

// setPortalConnectionDisabled flips the durable disabled flag of a portal
// connection, preserving its other client_params (the assigned_ip lease among
// them). Callers pass a freshly read connection so the map is current.
func setPortalConnectionDisabled(t *testing.T, db *database.DB, conn models.UserConnection, disabled bool) {
	t.Helper()
	params := make(map[string]any, len(conn.ClientParams))
	for k, v := range conn.ClientParams {
		params[k] = v
	}
	if disabled {
		params["disabled"] = true
	} else {
		delete(params, "disabled")
	}
	if ok, err := db.UpdateConnection(t.Context(), conn.ID, map[string]any{"client_params": params}); !ok || err != nil {
		t.Fatalf("set connection disabled=%v: ok=%v err=%v", disabled, ok, err)
	}
}

// assertPeerRemovedUpstream fails while the device still holds the key.
func assertPeerRemovedUpstream(t *testing.T, device portalPeerDevice, peerKey string) {
	t.Helper()
	status, err := device.Status()
	if err != nil {
		t.Fatalf("read upstream peer set: %v", err)
	}
	for _, live := range status.Peers {
		if live.PublicKey == peerKey {
			t.Fatalf("the peer is still present upstream: %+v", live)
		}
	}
}

func TestPeerSyncCredentialPrincipalHistorySurvivesTeardown(t *testing.T) {
	t.Run("refuses_reassignment_after_the_inactive_period", func(t *testing.T) {
		ctx := t.Context()
		db := setupTestDB(t)
		svc := newIngressEngineService(t, db)
		peer, _, ownerA, connID := createPeerForUser(t, svc, db, "history-source")
		ip := netip.MustParseAddr(peer.assignedIP)
		engine := startEngine(t, svc, "history-portal", []clientawg.Peer{
			{PublicKey: peer.publicKey, AllowedIP: netip.PrefixFrom(ip, 32)},
		})
		detachPeerNotificationsForTest(t, engine)

		// The credential is authorized for A, which is the instant its
		// principal becomes knowable.
		if err := engine.peerSync.reconcileNow(ctx); err != nil {
			t.Fatalf("authorizing pass: %v", err)
		}
		if owner, tracked := engine.Resolver().Lookup(ip); !tracked || owner.UserID != ownerA {
			t.Fatalf("fixture did not authorize the credential for its principal: tracked=%v owner=%+v", tracked, owner)
		}

		// Disable and remove the peer, then let the following passes finish.
		// That is the completed inactive period: the peer is gone upstream and
		// the temporary teardown evidence has been settled.
		setPortalConnectionDisabled(t, db, portalConnOf(t, db, peer.publicKey), true)
		if err := engine.peerSync.reconcileNow(ctx); err != nil {
			t.Fatalf("disable pass: %v", err)
		}
		if err := engine.peerSync.reconcileNow(ctx); err != nil {
			t.Fatalf("settle pass: %v", err)
		}
		if owner, tracked := engine.Resolver().Lookup(ip); tracked {
			t.Fatalf("the disabled peer is still authorized: %+v", owner)
		}
		if prev, ok := engine.peerSync.retainedOwners[peer.publicKey]; ok {
			t.Fatalf("fixture did not reach the described state: teardown evidence survived: %+v", prev)
		}
		assertPeerRemovedUpstream(t, engine.Portal(), peer.publicKey)

		// Reassign the SAME credential to a different principal.
		userB, err := db.CreateUser(ctx, &models.User{Username: "history-target", Role: "user", Enabled: true})
		if err != nil {
			t.Fatalf("create target user: %v", err)
		}
		if ok, err := db.UpdateConnection(ctx, connID, map[string]any{"user_id": userB}); !ok || err != nil {
			t.Fatalf("durable reassignment: ok=%v err=%v", ok, err)
		}
		setPortalConnectionDisabled(t, db, portalConnOf(t, db, peer.publicKey), false)

		counter := &countingDevice{real: engine.Portal()}
		engine.peerSync.setPortalDeviceForTest(counter)
		refusal := engine.peerSync.reconcileNow(ctx)
		if refusal == nil {
			t.Fatal("reconcile authorized a credential whose previous principal still holds it")
		}
		if !strings.Contains(refusal.Error(), "refusing to re-authorize") {
			t.Fatalf("refusal error = %v, want the credential-reuse refusal", refusal)
		}
		if added, _ := counter.churn(); len(added) != 0 {
			t.Fatalf("the transferred credential was installed upstream: %v", added)
		}
		if owner, tracked := engine.Resolver().Lookup(ip); tracked {
			t.Fatalf("the transferred credential was published for its new principal: %+v", owner)
		}
		if sess, ok := svc.sessionMgr.GetSessionSnapshotByPeer(peer.publicKey); ok {
			t.Fatalf("the refused credential created a routing session: %+v", sess)
		}
		replayed := engineUDPPacket(ip, netip.MustParseAddr("198.51.100.7"), 0x408A0001)
		if err := engine.Router().HandlePacket(outbound(engine, replayed)); !errors.Is(err, ingress.ErrDropUnmapped) {
			t.Fatalf("a packet from the refused credential was not dropped as unmapped: %v", err)
		}
		// A later pass keeps refusing: the history is not consumed once.
		if err := engine.peerSync.reconcileNow(ctx); err == nil {
			t.Fatal("a later pass stopped refusing the transferred credential")
		}
	})

	t.Run("allows_same_principal_reopening", func(t *testing.T) {
		ctx := t.Context()
		db := setupTestDB(t)
		svc := newIngressEngineService(t, db)
		peer, _, owner, _ := createPeerForUser(t, svc, db, "reopen-source")
		ip := netip.MustParseAddr(peer.assignedIP)
		engine := startEngine(t, svc, "reopen-portal", []clientawg.Peer{
			{PublicKey: peer.publicKey, AllowedIP: netip.PrefixFrom(ip, 32)},
		})
		detachPeerNotificationsForTest(t, engine)

		if err := engine.peerSync.reconcileNow(ctx); err != nil {
			t.Fatalf("authorizing pass: %v", err)
		}

		// The same inactive period: disabled, removed upstream, evidence
		// settled, and the principal history left as the only record.
		setPortalConnectionDisabled(t, db, portalConnOf(t, db, peer.publicKey), true)
		if err := engine.peerSync.reconcileNow(ctx); err != nil {
			t.Fatalf("disable pass: %v", err)
		}
		if err := engine.peerSync.reconcileNow(ctx); err != nil {
			t.Fatalf("settle pass: %v", err)
		}
		if _, ok := engine.peerSync.retainedOwners[peer.publicKey]; ok {
			t.Fatal("fixture did not settle the teardown evidence")
		}

		// The SAME principal reopens the very same credential (a reissued
		// connection row under the same user). This must not be refused: the
		// key never left the person it was issued to.
		replacePortalConnectionID(t, db, portalConnOf(t, db, peer.publicKey))
		setPortalConnectionDisabled(t, db, portalConnOf(t, db, peer.publicKey), false)
		if err := engine.peerSync.reconcileNow(ctx); err != nil {
			t.Fatalf("same-principal reopening was refused: %v", err)
		}
		published, tracked := engine.Resolver().Lookup(ip)
		if !tracked || published.PeerPublicKey != peer.publicKey || published.UserID != owner {
			t.Fatalf("reopening did not re-authorize the credential for its principal: tracked=%v owner=%+v", tracked, published)
		}
	})
}
