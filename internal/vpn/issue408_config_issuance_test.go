package vpn

// Issue #408: the durable credential principal must be enforced at the
// ordinary config-issuance boundary, not only in the reconciler and the
// dataplane.
//
// The defect is a same-row transfer: the connection row's owner changes while
// its persisted client_params (and therefore its private key) stay. The
// dataplane refuses the credential for the new owner, but the config renderer
// only compared the CURRENT row owner and re-used the stored private key — so
// the successor was handed the predecessor's key. These tests drive the real
// public-service retrieval paths; every symbol they use exists on the pre-fix
// head, so the identical file runs against it and fails on the assertion rather
// than on a missing symbol.

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
)

// issueForeignPrincipalTarget creates a second user to whom a connection row is
// durably transferred.
func issueForeignPrincipalTarget(t *testing.T, svc *Service, username string) string {
	t.Helper()
	userID, err := svc.db.CreateUser(t.Context(), &models.User{Username: username, Role: "user", Enabled: true})
	if err != nil {
		t.Fatalf("create target user %s: %v", username, err)
	}
	return userID
}

func TestPortalConfigRefusesCredentialBoundToAnotherPrincipal(t *testing.T) {
	t.Run("refuses_predecessor_key_after_durable_transfer", func(t *testing.T) {
		ctx := t.Context()
		db := setupTestDB(t)
		svc := newIngressEngineService(t, db)
		peer, saved, ownerA, connID := createPeerForUser(t, svc, db, "issue-source")
		ip := netip.MustParseAddr(peer.assignedIP)

		engine := constructEngine(t, svc, "issue-portal", []clientawg.Peer{
			{PublicKey: peer.publicKey, AllowedIP: netip.PrefixFrom(ip, 32)},
		})
		detachPeerNotificationsForTest(t, engine)
		predecessorKey := configField(t, saved, "PrivateKey")

		// POSITIVE: the credential's own principal still gets exactly the key
		// that was issued to it — the refusal must not deny the owner.
		cfg, _, err := svc.GenerateClientConfigForConnection(ctx, ownerA, connID)
		if err != nil {
			t.Fatalf("same-principal retrieval was denied: %v", err)
		}
		if got := configField(t, cfg, "PrivateKey"); got != predecessorKey {
			t.Fatalf("same-principal retrieval returned a different key %q", got)
		}
		if _, _, err := svc.GenerateClientConfig(ctx, ownerA); err != nil {
			t.Fatalf("same-principal auto retrieval was denied: %v", err)
		}

		// The durable same-row transfer: ONLY the owner changes; the persisted
		// client_params and its private key stay behind.
		target := issueForeignPrincipalTarget(t, svc, "issue-target")
		if ok, err := db.UpdateConnection(ctx, connID, map[string]any{"user_id": target}); !ok || err != nil {
			t.Fatalf("durable reassignment: ok=%v err=%v", ok, err)
		}

		// The reconciler refuses to publish the credential for the new owner...
		if err := engine.peerSync.reconcileNow(ctx); err == nil || !strings.Contains(err.Error(), "refusing to re-authorize") {
			t.Fatalf("reconciler did not record the refusal: %v", err)
		}

		// ...and the config consumer must not release the predecessor's key to
		// the new owner on either retrieval path.
		cfg, _, err = svc.GenerateClientConfigForConnection(ctx, target, connID)
		if err == nil {
			t.Fatalf("explicit retrieval for the transferred row succeeded; a refused binding rendered a config (%d bytes)", len(cfg))
		}
		if !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("refusal error = %v, want ErrAccessDenied", err)
		}
		if cfg != "" {
			t.Fatalf("a refused binding returned configuration text %q", cfg)
		}
		if strings.Contains(cfg, predecessorKey) {
			t.Fatal("a refused binding rendered the predecessor's private key")
		}
		if _, _, autoErr := svc.GenerateClientConfig(ctx, target); autoErr == nil {
			t.Fatal("auto retrieval for the transferred row succeeded; a refused binding rendered a config")
		}
	})

	t.Run("refuses_a_transfer_no_pass_has_seen", func(t *testing.T) {
		// The credential is issued by the normal issuance path but NO reconciler
		// has ever observed it, so the in-memory evidence cannot help: only the
		// principal recorded at issuance can refuse this transfer.
		ctx := t.Context()
		db := setupTestDB(t)
		svc := newIngressEngineService(t, db)
		_, _, _, connID := createPeerForUser(t, svc, db, "unseen-source")

		target := issueForeignPrincipalTarget(t, svc, "unseen-target")
		if ok, err := db.UpdateConnection(ctx, connID, map[string]any{"user_id": target}); !ok || err != nil {
			t.Fatalf("durable reassignment: ok=%v err=%v", ok, err)
		}

		cfg, _, err := svc.GenerateClientConfigForConnection(ctx, target, connID)
		if err == nil {
			t.Fatalf("a transfer of a credential this build issued but no pass has seen was served to the new owner (%d bytes)", len(cfg))
		}
		if !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("refusal error = %v, want ErrAccessDenied", err)
		}
		if cfg != "" {
			t.Fatalf("a refused binding returned configuration text: %q", cfg)
		}
	})

	t.Run("serves_a_properly_rotated_successor", func(t *testing.T) {
		// The positive counterpart: a NEW credential issued for the new owner on
		// the same row is served, and it is not the predecessor's key.
		ctx := t.Context()
		db := setupTestDB(t)
		svc := newIngressEngineService(t, db)
		peer, saved, _, connID := createPeerForUser(t, svc, db, "rotate-issue-source")
		predecessorKey := configField(t, saved, "PrivateKey")

		target := issueForeignPrincipalTarget(t, svc, "rotate-issue-target")
		if ok, err := db.UpdateConnection(ctx, connID, map[string]any{"user_id": target}); !ok || err != nil {
			t.Fatalf("durable reassignment: ok=%v err=%v", ok, err)
		}
		// Rotate: clear the persisted credential and request regeneration, so
		// issuance mints a fresh credential for the requesting owner and the
		// address manager can release and reallocate the lease for it.
		if ok, err := db.UpdateConnection(ctx, connID, map[string]any{
			"client_id": "",
			"client_params": map[string]any{
				"assigned_ip":                  peer.assignedIP,
				"config_regeneration_required": true,
			},
		}); !ok || err != nil {
			t.Fatalf("rotate persisted credential: ok=%v err=%v", ok, err)
		}

		cfg, _, err := svc.GenerateClientConfigForConnection(ctx, target, connID)
		if err != nil {
			t.Fatalf("rotated successor retrieval: %v", err)
		}
		got := configField(t, cfg, "PrivateKey")
		if got == predecessorKey {
			t.Fatal("the rotated successor was served the predecessor's private key")
		}
		if got == "" {
			t.Fatal("the rotated successor config carries no private key")
		}
	})
}
