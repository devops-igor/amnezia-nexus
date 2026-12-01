package vpn

// Issue #366 recovery proof: when the legacy probe-key backfill in
// Pool.SyncFromDB cannot persist the generated key, startup continues with the
// key kept in memory and EnsureBackendProbeKeys (the startup migration that
// runs right after SyncFromDB) persists it, so storage catches up with memory
// without a restart.

import (
	"context"
	"fmt"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/tunnel"
)

func TestEnsureBackendProbeKeysPersistsProbeKeyAfterBackfillFailure(t *testing.T) {
	db := setupTestDB(t)
	ctx := context.Background()
	svc, _, _, _, _ := setupTestVPNService(t, db)

	// Drop the fixture's placeholder backends: their private keys are not real
	// Curve25519 keys, so leave only the legacy row this test asserts on.
	seeded, err := db.GetBackendTunnels(ctx)
	if err != nil {
		t.Fatalf("GetBackendTunnels: %v", err)
	}
	for i := range seeded {
		if err := db.DeleteBackendTunnelAndReleaseEnrollment(ctx, seeded[i].ID, seeded[i].ServerID); err != nil {
			t.Fatalf("remove seeded backend tunnel %d: %v", seeded[i].ID, err)
		}
	}

	srvID, err := db.CreateServer(ctx, &models.Server{Name: "legacy-probe-recovery", Host: "198.51.100.93"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	_, dataPriv, err := tunnel.GenerateCurve25519KeyPair()
	if err != nil {
		t.Fatalf("generate data keypair: %v", err)
	}
	tunnelID, err := db.CreateBackendTunnel(ctx, &models.BackendTunnel{
		ServerID:      srvID,
		InterfaceName: fmt.Sprintf("awg-be-%d", srvID),
		PublicKey:     "backend-server-pubkey",
		PrivateKey:    dataPriv,
		Endpoint:      "198.51.100.93:51820",
		Enabled:       true,
		Status:        models.TunnelStatusActive,
		Protocol:      models.ProtocolAWG,
	})
	if err != nil {
		t.Fatalf("create legacy backend tunnel: %v", err)
	}

	svc.SetAWGStatusProvider(&testPeerAdderMock{})

	// 1. The backfill persist fails: startup continues and memory keeps the key.
	if _, err := db.SQLDB().ExecContext(ctx, "PRAGMA query_only = ON;"); err != nil {
		t.Fatalf("freeze writes: %v", err)
	}
	if err := svc.pool.SyncFromDB(ctx); err != nil {
		t.Fatalf("SyncFromDB must not abort startup on a probe-key persist failure: %v", err)
	}
	if _, err := db.SQLDB().ExecContext(ctx, "PRAGMA query_only = OFF;"); err != nil {
		t.Fatalf("thaw writes: %v", err)
	}

	memTun, err := svc.pool.GetTunnelByID(tunnelID)
	if err != nil {
		t.Fatalf("GetTunnelByID: %v", err)
	}
	if memTun.ProbePrivateKey == "" {
		t.Fatal("in-memory probe key was dropped on persist failure")
	}
	staleRow, err := db.GetBackendTunnel(ctx, tunnelID)
	if err != nil {
		t.Fatalf("GetBackendTunnel: %v", err)
	}
	if staleRow.ProbePrivateKey != "" {
		t.Fatalf("expected the backfill persist to have failed, but storage holds a probe key")
	}

	// 2. The startup migration retries the persist; storage then matches memory.
	svc.EnsureBackendProbeKeys(ctx)

	recovered, err := db.GetBackendTunnel(ctx, tunnelID)
	if err != nil {
		t.Fatalf("GetBackendTunnel after recovery: %v", err)
	}
	if recovered.ProbePrivateKey == "" {
		t.Fatal("EnsureBackendProbeKeys did not persist the in-memory probe key")
	}
	if recovered.ProbePrivateKey != memTun.ProbePrivateKey {
		t.Fatalf("storage probe key does not match memory: db=%q memory=%q",
			recovered.ProbePrivateKey, memTun.ProbePrivateKey)
	}
}
