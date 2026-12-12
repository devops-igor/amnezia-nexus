package vpn

// Issue #408 F408-06: what the durable credential-principal record actually
// holds, and what it refuses to become.
//
// These assertions read the new durable record directly, so this file only
// builds on the tree that introduces it. The behaviour it protects — a
// credential released by one principal is never re-authorized for another —
// is driven by issue408_credential_history_test.go through pre-existing
// observables, and that file is the one replayable against the pre-fix head.

import (
	"net/netip"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
)

// credentialBinding reads the durable principal recorded for one credential.
func credentialBinding(t *testing.T, db *database.DB, peerKey string) (string, bool) {
	t.Helper()
	bindings, err := db.GetPeerCredentialPrincipals(t.Context())
	if err != nil {
		t.Fatalf("read credential principals: %v", err)
	}
	userID, ok := bindings[peerKey]
	return userID, ok
}

// TestPeerCredentialPrincipalRecordSurvivesTeardownAndStaysWriteOnce proves the
// record's own contract: it is written when the credential is first authorized,
// it is still there after the peer, session and connection rows are gone, and
// a later attempt to authorize the same credential for another principal can
// neither replace the binding nor authorize the transfer.
func TestPeerCredentialPrincipalRecordSurvivesTeardownAndStaysWriteOnce(t *testing.T) {
	ctx := t.Context()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _, ownerA, connID := createPeerForUser(t, svc, db, "record-source")
	ip := netip.MustParseAddr(peer.assignedIP)
	engine := startEngine(t, svc, "record-portal", []clientawg.Peer{
		{PublicKey: peer.publicKey, AllowedIP: netip.PrefixFrom(ip, 32)},
	})
	detachPeerNotificationsForTest(t, engine)

	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("authorizing pass: %v", err)
	}
	if got, ok := credentialBinding(t, db, peer.publicKey); !ok || got != ownerA {
		t.Fatalf("recorded credential principal = %q (recorded=%v), want the authorizing principal %q", got, ok, ownerA)
	}

	// Teardown removes the peer, its routing session and (here) the connection
	// row itself. None of that may remove the credential's principal.
	setPortalConnectionDisabled(t, db, portalConnOf(t, db, peer.publicKey), true)
	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("disable pass: %v", err)
	}
	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("settle pass: %v", err)
	}
	if got, ok := credentialBinding(t, db, peer.publicKey); !ok || got != ownerA {
		t.Fatalf("the credential's principal did not survive teardown: %q (recorded=%v)", got, ok)
	}

	// Reassign the same credential to a different principal: the durable row
	// keeps naming the first principal, and the transfer is refused.
	userB, err := db.CreateUser(ctx, &models.User{Username: "record-target", Role: "user", Enabled: true})
	if err != nil {
		t.Fatalf("create target user: %v", err)
	}
	if ok, err := db.UpdateConnection(ctx, connID, map[string]any{"user_id": userB}); !ok || err != nil {
		t.Fatalf("durable reassignment: ok=%v err=%v", ok, err)
	}
	setPortalConnectionDisabled(t, db, portalConnOf(t, db, peer.publicKey), false)
	if err := engine.peerSync.reconcileNow(ctx); err == nil {
		t.Fatal("reconcile authorized a credential whose previous principal still holds it")
	}
	if got, ok := credentialBinding(t, db, peer.publicKey); !ok || got != ownerA {
		t.Fatalf("the durable binding was rewritten by the refused transfer: %q (recorded=%v)", got, ok)
	}

	// The record is write-once even when asked directly, so no caller can
	// launder a binding by recording it again.
	if err := db.RecordPeerCredentialPrincipals(ctx, map[string]string{peer.publicKey: userB}); err != nil {
		t.Fatalf("repeat recording: %v", err)
	}
	if got, ok := credentialBinding(t, db, peer.publicKey); !ok || got != ownerA {
		t.Fatalf("recording again replaced the first binding: %q (recorded=%v)", got, ok)
	}
}
