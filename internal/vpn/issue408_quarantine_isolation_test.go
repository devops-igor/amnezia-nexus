package vpn

// Issue #408 F408-06C: a quarantined credential must not fail the
// acknowledgement of an unrelated, independently verified change.
//
// The refusal itself is correct and stays: a credential this installation
// issued to one principal is never republished for another, its address stays
// closed, and the pass-level status keeps naming the refusal. What must not
// happen is that the SAME settled refusal is recorded as the outcome of a
// different caller's change: an unrelated portal connection is saved, verified
// and published, so its caller must be told that it succeeded.
//
// Every symbol here exists on the pre-fix head, so the identical file runs
// against it and fails on the acknowledgement assertion rather than on a
// missing symbol.

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
)

// stageQuarantinedPeer leaves durable state in which one connection row has
// moved to a different principal while the credential issued to the previous
// one stays on it, and returns that peer, its address, its connection id and
// the principal it is refused FOR.
//
// The principal is recorded at issuance (the renderer writes it before the
// configuration can be returned), so no pass is needed to establish it: the
// transfer alone makes the credential unpublishable.
func stageQuarantinedPeer(t *testing.T, svc *Service, db *database.DB, username string) (enginePeer, netip.Addr, string, string) {
	t.Helper()
	ctx := t.Context()
	peer, _, _, connID := createPeerForUser(t, svc, db, username)
	refusedFor := issueForeignPrincipalTarget(t, svc, username+"-transferee")
	if ok, err := db.UpdateConnection(ctx, connID, map[string]any{"user_id": refusedFor}); !ok || err != nil {
		t.Fatalf("durable reassignment of %s: ok=%v err=%v", username, ok, err)
	}
	return peer, netip.MustParseAddr(peer.assignedIP), connID, refusedFor
}

func TestQuarantineDoesNotFailAnIndependentChangeAcknowledgement(t *testing.T) {
	ctx := t.Context()

	t.Run("an_independent_verified_change_reports_success_while_a_quarantine_stands", func(t *testing.T) {
		db := setupTestDB(t)
		svc := newIngressEngineService(t, db)
		conflict, conflictIP, _, refusedFor := stageQuarantinedPeer(t, svc, db, "isolation-conflict")

		// The refusal must be the durable record's decision, not leftover
		// in-memory evidence, or the fixture would prove the wrong mechanism.
		recorded, known, err := db.GetPeerCredentialPrincipal(ctx, conflict.publicKey)
		if err != nil || !known || recorded == refusedFor {
			t.Fatalf("fixture needs the credential durably bound to its ISSUER: known=%v recorded==transferee=%v err=%v",
				known, recorded == refusedFor, err)
		}

		// A fresh constructor over that durable state starts (F408-06B) and
		// takes the refusal into its standing quarantine ledger.
		engine, err := constructStartupEngine(t, svc, "isolation-restart", nil)
		if err != nil {
			t.Fatalf("startup aborted although only one known credential was refused: %v", err)
		}
		t.Cleanup(func() { _ = engine.Stop() })
		if status := engine.PeerSyncStatus(); !strings.Contains(status.LastError, "refusing to re-authorize") {
			t.Fatalf("the quarantine is not visible in the pass status: last_error=%q", status.LastError)
		}

		// WITNESS: a legitimate, independent portal connection, committed
		// while the quarantine stands, carrying its own operation scope.
		createCtx, independentScope := db.BeginPeerRuntimeChange(ctx)
		defer independentScope.Release()
		independent, _ := newEnginePeerWithContext(t, createCtx, svc, db, "isolation-independent")
		independentIP := netip.MustParseAddr(independent.assignedIP)
		independentOwner := portalConnOf(t, db, independent.publicKey).UserID

		// The acknowledgement of THAT change must report its actual outcome.
		if ack := independentScope.Await(ctx); ack != nil {
			t.Fatalf("an independently verified change was reported as failed because a DIFFERENT row is quarantined: %v", ack)
		}

		// ...and the change really did converge, so the acknowledgement is
		// truthful rather than merely quiet.
		owner, tracked := engine.Resolver().Lookup(independentIP)
		if !tracked || owner.UserID != independentOwner || owner.PeerPublicKey != independent.publicKey {
			t.Fatalf("the independent peer was not published: tracked=%v owner=%+v", tracked, owner)
		}
		if owner, tracked := engine.Resolver().Lookup(conflictIP); tracked {
			t.Fatalf("the quarantined peer's address was authorized: %+v", owner)
		}
		device, err := engine.Portal().Status()
		if err != nil {
			t.Fatalf("read upstream peers: %v", err)
		}
		if len(device.Peers) != 1 || device.Peers[0].PublicKey != independent.publicKey {
			t.Fatalf("upstream does not hold exactly the independent peer: %+v", device.Peers)
		}
		// The quarantine keeps its own row denied and visible.
		if status := engine.PeerSyncStatus(); !strings.Contains(status.LastError, "refusing to re-authorize") {
			t.Fatalf("the quarantine stopped being visible: last_error=%q", status.LastError)
		}
	})

	t.Run("a_new_transfer_is_still_reported_to_its_caller", func(t *testing.T) {
		// CONTROL, target direction: the change that MAKES a credential
		// unpublishable is exactly the change whose caller must be told. The
		// isolation above must not become an unconditional success for
		// quarantines.
		db := setupTestDB(t)
		svc := newIngressEngineService(t, db)
		peer, _, _, connID := createPeerForUser(t, svc, db, "isolation-live")
		peerIP := netip.MustParseAddr(peer.assignedIP)
		engine, err := constructStartupEngine(t, svc, "isolation-live-portal", []clientawg.Peer{
			{PublicKey: peer.publicKey, AllowedIP: netip.PrefixFrom(peerIP, 32)},
		})
		if err != nil {
			t.Fatalf("construction: %v", err)
		}
		t.Cleanup(func() { _ = engine.Stop() })
		if !syncHasPeer(t, engine, peer.publicKey, peer.assignedIP) {
			t.Fatal("construction did not install the durable peer")
		}

		transferTo := issueForeignPrincipalTarget(t, svc, "isolation-second-target")
		transferCtx, transfer := db.BeginPeerRuntimeChange(ctx)
		defer transfer.Release()
		if ok, err := db.UpdateConnection(transferCtx, connID, map[string]any{"user_id": transferTo}); !ok || err != nil {
			t.Fatalf("durable reassignment: ok=%v err=%v", ok, err)
		}
		ack := transfer.Await(ctx)
		if ack == nil {
			t.Fatal("a transfer that newly quarantined a credential was acknowledged as success")
		}
		if !errors.Is(ack, database.ErrPeerRuntimeSync) {
			t.Fatalf("a new refusal was reported as something else: %v", ack)
		}
		// The refusal reason is diagnostic detail: the caller sees the redacted
		// envelope above, and the operator sees the reason in the pass status.
		if status := engine.PeerSyncStatus(); !strings.Contains(status.LastError, "refusing to re-authorize") {
			t.Fatalf("the new refusal is not named in the pass status: last_error=%q", status.LastError)
		}
		if owner, tracked := engine.Resolver().Lookup(peerIP); tracked {
			t.Fatalf("the refused credential was published for the new principal: %+v", owner)
		}

		// The SAME quarantine, now standing, no longer fails an unrelated
		// change — the other direction of the same rule, in one sequence.
		createCtx, independentScope := db.BeginPeerRuntimeChange(ctx)
		defer independentScope.Release()
		independent, _ := newEnginePeerWithContext(t, createCtx, svc, db, "isolation-live-independent")
		independentIP := netip.MustParseAddr(independent.assignedIP)
		if ack := independentScope.Await(ctx); ack != nil {
			t.Fatalf("the standing quarantine still failed an unrelated change: %v", ack)
		}
		if _, tracked := engine.Resolver().Lookup(independentIP); !tracked {
			t.Fatal("the unrelated independent change was not published")
		}
	})

	t.Run("a_genuine_enforcement_failure_still_fails_closed", func(t *testing.T) {
		// CONTROL, failure direction: only a settled per-row refusal is
		// scoped out of the acknowledgement. A real enforcement failure is
		// reported to the caller and retried until it succeeds.
		db := setupTestDB(t)
		svc := newIngressEngineService(t, db)
		createPeerForUser(t, svc, db, "genuine-control")
		engine, err := constructStartupEngine(t, svc, "genuine-control-portal", nil)
		if err != nil {
			t.Fatalf("construction: %v", err)
		}
		t.Cleanup(func() { _ = engine.Stop() })

		engine.peerSync.setDesiredReaderForTest(func(context.Context) (map[string]desiredPeer, int, error) {
			return nil, 0, errors.New("injected durable read failure")
		})
		failCtx, failing := db.BeginPeerRuntimeChange(ctx)
		defer failing.Release()
		newEnginePeerWithContext(t, failCtx, svc, db, "genuine-control-later")
		ack := failing.Await(ctx)
		if ack == nil {
			t.Fatal("a real enforcement failure was reported as success")
		}
		if !errors.Is(ack, database.ErrPeerRuntimeSync) {
			t.Fatalf("a real enforcement failure lost its caller-visible envelope: %v", ack)
		}

		// BOUNDED RETRY AFTER RECOVERY: the failure is not sticky.
		engine.peerSync.setDesiredReaderForTest(nil)
		recoverCtx, recoveredScope := db.BeginPeerRuntimeChange(ctx)
		defer recoveredScope.Release()
		recovered, _ := newEnginePeerWithContext(t, recoverCtx, svc, db, "genuine-control-recovered")
		if ack := recoveredScope.Await(ctx); ack != nil {
			t.Fatalf("the next acknowledgement after recovery still failed: %v", ack)
		}
		if _, tracked := engine.Resolver().Lookup(netip.MustParseAddr(recovered.assignedIP)); !tracked {
			t.Fatal("the change committed after recovery was not published")
		}
	})
}
