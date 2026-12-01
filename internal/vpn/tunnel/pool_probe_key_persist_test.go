package tunnel

// Issue #366: the legacy probe-key backfill in SyncFromDB must not silently
// ignore a persistence failure. These tests pin:
//  1. a failed backfill persist is logged with tunnel and server context and
//     does not abort startup, while the generated key stays in memory because
//     the health prober needs it,
//  2. a row that is missing from storage reports UpdateBackendTunnel's
//     "not found" error (the stricter enable path from #346/#363) instead of
//     behaving like a successful no-op,
//  3. a key-generation failure is reported to the caller too.

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// setSQLiteQueryOnly toggles sqlite's query_only pragma on the single pooled
// connection: reads keep working while every write fails immediately, which is
// a deterministic stand-in for a storage-side persist failure (no sleeps, no
// blocked lock waits).
func setSQLiteQueryOnly(t *testing.T, db *database.DB, on bool) {
	t.Helper()
	stmt := "PRAGMA query_only = OFF;"
	if on {
		stmt = "PRAGMA query_only = ON;"
	}
	if _, err := db.SQLDB().ExecContext(context.Background(), stmt); err != nil {
		t.Fatalf("set query_only=%t: %v", on, err)
	}
}

// seedLegacyProbeTunnel inserts a pre-#43 AWG backend row (no dedicated probe
// key) and returns its tunnel id.
func seedLegacyProbeTunnel(t *testing.T, db *database.DB, serverID int64) int64 {
	t.Helper()
	ctx := context.Background()
	_, dataPriv, err := GenerateCurve25519KeyPair()
	if err != nil {
		t.Fatalf("generate data keypair: %v", err)
	}
	id, err := db.CreateBackendTunnel(ctx, &models.BackendTunnel{
		ServerID:      serverID,
		InterfaceName: fmt.Sprintf("awg-be-%d", serverID),
		PublicKey:     "backend-server-pubkey",
		PrivateKey:    dataPriv,
		Endpoint:      "198.51.100.90:51820",
		Enabled:       true,
		Status:        models.TunnelStatusActive,
		Protocol:      models.ProtocolAWG,
	})
	if err != nil {
		t.Fatalf("create legacy backend tunnel: %v", err)
	}
	return id
}

func TestSyncFromDBLegacyProbeKeyBackfillPersistFailureIsLogged(t *testing.T) {
	db := setupTestDB(t)
	ctx := context.Background()

	srvID, err := db.CreateServer(ctx, &models.Server{Name: "legacy-probe-key", Host: "198.51.100.90"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	tunnelID := seedLegacyProbeTunnel(t, db, srvID)

	// Freeze writes AFTER the row exists: the load below reads fine, the
	// backfill persist fails.
	setSQLiteQueryOnly(t, db, true)
	t.Cleanup(func() { setSQLiteQueryOnly(t, db, false) })

	buf := &syncBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	pool := NewPool(db)
	if err := pool.SyncFromDB(ctx); err != nil {
		t.Fatalf("SyncFromDB must not abort startup on a probe-key persist failure: %v", err)
	}

	logged := buf.String()
	if !strings.Contains(logged, "failed to persist backfilled probe private key") {
		t.Errorf("persist failure not surfaced in the log; got: %q", logged)
	}
	for _, want := range []string{
		fmt.Sprintf("tunnel_id=%d", tunnelID),
		fmt.Sprintf("server_id=%d", srvID),
	} {
		if !strings.Contains(logged, want) {
			t.Errorf("log record missing %q; got: %q", want, logged)
		}
	}

	// The generated key is kept in memory: the probe needs an identity, and
	// EnsureBackendProbeKeys re-persists it on the next pass.
	memTun, err := pool.GetTunnelByID(tunnelID)
	if err != nil {
		t.Fatalf("GetTunnelByID: %v", err)
	}
	if memTun.ProbePrivateKey == "" {
		t.Fatal("in-memory probe key was dropped on persist failure")
	}

	// The write really did fail, so storage still diverges at this point.
	setSQLiteQueryOnly(t, db, false)
	dbTun, err := db.GetBackendTunnel(ctx, tunnelID)
	if err != nil {
		t.Fatalf("GetBackendTunnel: %v", err)
	}
	if dbTun.ProbePrivateKey != "" {
		t.Fatalf("expected the persist to have failed, but storage holds a probe key")
	}
}

func TestBackfillProbeKeyMissingDBRowSurfacesNotFound(t *testing.T) {
	db := setupTestDB(t)
	ctx := context.Background()

	srvID, err := db.CreateServer(ctx, &models.Server{Name: "vanished-row", Host: "198.51.100.91"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	tunnelID := seedLegacyProbeTunnel(t, db, srvID)

	// The row disappears behind the pool's back: the stricter update path
	// reports zero rows affected as "not found" (#346/#363).
	if err := db.DeleteBackendTunnelAndReleaseEnrollment(ctx, tunnelID, srvID); err != nil {
		t.Fatalf("delete backend tunnel row: %v", err)
	}

	pool := NewPool(db)
	legacy := &models.BackendTunnel{ID: tunnelID, ServerID: srvID}

	err = pool.backfillProbeKey(ctx, legacy)
	if err == nil {
		t.Fatal("missing row must not be reported as a successful persist")
	}
	if !strings.Contains(err.Error(), "not found") {
		t.Errorf("expected the stricter update path's not-found error, got: %v", err)
	}
	for _, want := range []string{fmt.Sprintf("tunnel %d", tunnelID), fmt.Sprintf("server %d", srvID)} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("backfill error missing %q context: %v", want, err)
		}
	}
	if legacy.ProbePrivateKey == "" {
		t.Error("in-memory probe key was dropped after the failed persist")
	}
}

func TestBackfillProbeKeyGenerationFailureIsReported(t *testing.T) {
	db := setupTestDB(t)
	ctx := context.Background()

	srvID, err := db.CreateServer(ctx, &models.Server{Name: "keygen-failure", Host: "198.51.100.92"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	tunnelID := seedLegacyProbeTunnel(t, db, srvID)

	pool := NewPool(db)
	pool.SetGenerateKeyPairForTest(func() (string, string, error) {
		return "", "", fmt.Errorf("entropy unavailable")
	})
	t.Cleanup(func() { pool.SetGenerateKeyPairForTest(nil) })

	legacy := &models.BackendTunnel{ID: tunnelID, ServerID: srvID}
	err = pool.backfillProbeKey(ctx, legacy)
	if err == nil {
		t.Fatal("key generation failure must be reported")
	}
	if !strings.Contains(err.Error(), "failed to generate probe private key") {
		t.Errorf("unexpected generation error: %v", err)
	}
	if legacy.ProbePrivateKey != "" {
		t.Errorf("no key should be kept when generation failed, got %q", legacy.ProbePrivateKey)
	}
}
