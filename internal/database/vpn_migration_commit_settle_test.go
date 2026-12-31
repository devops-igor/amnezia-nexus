package database

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// settleRowOnTarget places the fixture's connected row on its target through the
// same source-conditional UPDATE the migration commit uses, so the settlement
// tests start from the landed-but-ambiguous state.
func settleRowOnTarget(t *testing.T, f *moveFixture) {
	t.Helper()
	execSQL(t, f, "UPDATE vpn_sessions SET backend_tunnel_id = ? WHERE id = ? AND backend_tunnel_id = ? AND status = 'connected'",
		f.targetID, f.sessionID, f.sourceID)
	if got := f.session(t); got.BackendTunnelID != f.targetID || got.Status != "connected" {
		t.Fatalf("fixture did not stage the connected row on the target: %+v", got)
	}
}

// TestConnectedMigrationSettlementResolution pins the RESTORE settlement policy
// at the package boundary that owns it. The bounded read-back decides between a
// clean refusal (connected on source), a conditional restoration of a landed
// target row, and an uncertain outcome for any unreadable or unexpected state.
func TestConnectedMigrationSettlementResolution(t *testing.T) {
	t.Run("row_still_connected_on_source_is_clean_refusal", func(t *testing.T) {
		f := newMoveFixture(t)
		restored, err := f.db.settleAmbiguousSessionMove(t.Context(), f.sessionID, f.sourceID, f.targetID)
		if err != nil {
			t.Fatalf("source row settlement = %v, want clean refusal", err)
		}
		if restored {
			t.Fatal("source row settlement reported a restoration for a row that never moved")
		}
		if got := f.session(t); got.BackendTunnelID != f.sourceID || got.Status != "connected" {
			t.Fatalf("source row settlement changed row: %+v", got)
		}
	})

	t.Run("landed_target_row_is_conditionally_restored", func(t *testing.T) {
		f := newMoveFixture(t)
		settleRowOnTarget(t, f)
		restored, err := f.db.settleAmbiguousSessionMove(t.Context(), f.sessionID, f.sourceID, f.targetID)
		if err != nil {
			t.Fatalf("landed target settlement = %v, want restored clean refusal", err)
		}
		if !restored {
			t.Fatal("landed target settlement did not report the durable restoration")
		}
		if got := f.session(t); got.BackendTunnelID != f.sourceID || got.Status != "connected" {
			t.Fatalf("landed target settlement row = %+v, want connected source %d", got, f.sourceID)
		}
	})

	t.Run("canceled_request_context_does_not_prevent_settlement", func(t *testing.T) {
		f := newMoveFixture(t)
		settleRowOnTarget(t, f)
		canceled, cancel := context.WithCancel(t.Context())
		cancel()
		if restored, err := f.db.settleAmbiguousSessionMove(canceled, f.sessionID, f.sourceID, f.targetID); err != nil || !restored {
			t.Fatalf("settlement under canceled request context = restored=%t err=%v, want fresh bounded context restoration", restored, err)
		}
		if got := f.session(t); got.BackendTunnelID != f.sourceID || got.Status != "connected" {
			t.Fatalf("settlement under canceled request context left row %+v, want source %d", got, f.sourceID)
		}
	})

	t.Run("read_back_failure_is_inconclusive", func(t *testing.T) {
		f := newMoveFixture(t)
		settleRowOnTarget(t, f)
		readErr := errors.New("fixture settlement read failed")
		SetMigrationSettleFailureForTest(readErr, nil)
		t.Cleanup(func() { SetMigrationSettleFailureForTest(nil, nil) })
		if restored, err := f.db.settleAmbiguousSessionMove(t.Context(), f.sessionID, f.sourceID, f.targetID); !errors.Is(err, readErr) || !strings.Contains(err.Error(), "read back") || restored {
			t.Fatalf("settlement error = %v restored=%t, want read-back failure %v", err, restored, readErr)
		}
		if got := f.session(t); got.BackendTunnelID != f.targetID || got.Status != "connected" {
			t.Fatalf("unresolved read-back changed row: %+v", got)
		}
	})

	t.Run("restore_failure_is_inconclusive", func(t *testing.T) {
		f := newMoveFixture(t)
		settleRowOnTarget(t, f)
		restoreErr := errors.New("fixture settlement restore failed")
		SetMigrationSettleFailureForTest(nil, restoreErr)
		t.Cleanup(func() { SetMigrationSettleFailureForTest(nil, nil) })
		if restored, err := f.db.settleAmbiguousSessionMove(t.Context(), f.sessionID, f.sourceID, f.targetID); !errors.Is(err, restoreErr) || !strings.Contains(err.Error(), "restore") || restored {
			t.Fatalf("settlement error = %v restored=%t, want restore failure %v", err, restored, restoreErr)
		}
		if got := f.session(t); got.BackendTunnelID != f.targetID || got.Status != "connected" {
			t.Fatalf("unresolved restore changed row: %+v", got)
		}
	})

	t.Run("non_connected_row_is_inconclusive", func(t *testing.T) {
		f := newMoveFixture(t)
		execSQL(t, f, "UPDATE vpn_sessions SET status = 'disconnected' WHERE id = ?", f.sessionID)
		if _, err := f.db.settleAmbiguousSessionMove(t.Context(), f.sessionID, f.sourceID, f.targetID); err == nil || !strings.Contains(err.Error(), "expected connected") {
			t.Fatalf("settlement error = %v, want non-connected status refusal", err)
		}
	})

	t.Run("unexpected_backend_is_inconclusive", func(t *testing.T) {
		f := newMoveFixture(t)
		otherID, err := f.db.CreateBackendTunnel(t.Context(), &models.BackendTunnel{
			ServerID: f.sourceSrv, InterfaceName: "awg-mv2", PublicKey: "mv-pub2", PrivateKey: "mv-priv2",
			Endpoint: "127.0.0.1:56102", Status: "active", Enabled: true,
		})
		if err != nil {
			t.Fatalf("create unexpected third tunnel: %v", err)
		}
		execSQL(t, f, "UPDATE vpn_sessions SET backend_tunnel_id = ? WHERE id = ?", otherID, f.sessionID)
		if _, err := f.db.settleAmbiguousSessionMove(t.Context(), f.sessionID, f.sourceID, f.targetID); err == nil || !strings.Contains(err.Error(), "unexpected backend") {
			t.Fatalf("settlement error = %v, want unexpected-backend refusal", err)
		}
	})
}

// TestConnectedMigrationAmbiguousUpdateFailureIsUncertain drives the public
// commit with a failing UPDATE whose durable read-back also fails: the returned
// error must be the distinct uncertain outcome and never a clean stale
// refusal, with no publication.
func TestConnectedMigrationAmbiguousUpdateFailureIsUncertain(t *testing.T) {
	f := newMoveFixture(t)
	execSQL(t, f, "ALTER TABLE vpn_sessions RENAME TO vpn_sessions_unavailable")
	published := false
	err := f.db.CommitVPNSessionMigrationObserved(t.Context(), f.sessionID, f.sourceID, targetDestination(f), func() error {
		published = true
		return nil
	})
	if !errors.Is(err, ErrMigrationCommitUncertain) {
		t.Fatalf("commit error = %v, want ErrMigrationCommitUncertain", err)
	}
	if errors.Is(err, ErrDestinationRefused) || errors.Is(err, ErrDestinationProviderAbsent) || errors.Is(err, ErrSessionStale) {
		t.Fatalf("ambiguous UPDATE failure misclassified as a clean refusal: %v", err)
	}
	if published {
		t.Fatal("ambiguous UPDATE failure published")
	}
}
