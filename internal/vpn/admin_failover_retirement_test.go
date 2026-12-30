package vpn

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/loadbalancer"
)

// failoverReadHookStore wraps the real store and runs afterRead on a
// successful GetActiveVPNSessions call. It lets tests order a real concurrent
// retirement, row mutation, telemetry write or read failure at the exact
// planning-read boundary without touching any production seam.
type failoverReadHookStore struct {
	loadbalancer.StickyStore
	afterRead func(context.Context, []models.VPNSession) error
}

func (s failoverReadHookStore) GetActiveVPNSessions(ctx context.Context) ([]models.VPNSession, error) {
	rows, err := s.StickyStore.GetActiveVPNSessions(ctx)
	if err == nil && s.afterRead != nil {
		err = s.afterRead(ctx, rows)
	}
	return rows, err
}

func installFailoverStore(svc *Service, afterRead func(context.Context, []models.VPNSession) error) {
	svc.stickyMgr = loadbalancer.NewStickySessionManager(
		failoverReadHookStore{StickyStore: svc.db, afterRead: afterRead},
		svc.balancer, loadbalancer.CapacityConfig{})
}

// TestAdminFailoverRetirementWinsBeforeStaleTransfer pins the retirement arm:
// when the idle sweep's first phase removes the live session and its durable
// row after failover's active-row read and before its commit, the stale
// proposal must create nothing, move nothing, charge nothing and publish no
// destination affinity; the second phase still owns the old decrement/route.
func TestAdminFailoverRetirementWinsBeforeStaleTransfer(t *testing.T) {
	svc, sess, targetID, clock := newAdminFailoverFixture(t)
	ctx := t.Context()
	sourceID := sess.BackendTunnelID
	source, err := svc.pool.GetTunnelByID(sourceID)
	if err != nil {
		t.Fatalf("source tunnel %d: %v", sourceID, err)
	}
	if _, _, err := svc.SharedSessions(ctx); err != nil {
		t.Fatalf("SharedSessions seed: %v", err)
	}
	svc.sessionMgr.SetSessionLastSeen(sess.PeerPublicKey, time.Now().Add(-4*time.Minute))
	var expired []*models.VPNSession
	var seamErr error
	calls := 0
	installFailoverStore(svc, func(ctx context.Context, rows []models.VPNSession) error {
		calls++
		if len(rows) != 1 || rows[0].ID != sess.ID || rows[0].BackendTunnelID != sourceID || rows[0].Status != "connected" {
			seamErr = fmt.Errorf("real failover SELECT did not observe the source session: %+v", rows)
			return seamErr
		}
		expired, seamErr = svc.sessionMgr.CheckTimeouts(ctx, reapLoopIdleTimeout(svc))
		if seamErr != nil {
			return seamErr
		}
		if len(expired) != 1 || expired[0].ID != sess.ID || expired[0].BackendTunnelID != sourceID {
			seamErr = fmt.Errorf("phase 1 did not expire the snapshotted session: %+v", expired)
			return seamErr
		}
		row, readErr := svc.db.GetVPNSessionByID(ctx, sess.ID)
		if readErr != nil || row != nil {
			seamErr = fmt.Errorf("phase 1 did not remove the durable source row: row=%+v err=%v", row, readErr)
			return seamErr
		}
		return nil
	})
	svc.stickyMgr.AssignPeerAffinity(sess.PeerPublicKey, sourceID)
	if err := svc.DisableBackend(ctx, source.ServerID); err != nil {
		t.Fatalf("DisableBackend: %v", err)
	}
	if calls != 1 || seamErr != nil || len(expired) != 1 {
		t.Fatalf("seam calls=%d expired=%d err=%v", calls, len(expired), seamErr)
	}
	if live, ok := svc.sessionMgr.GetSessionSnapshotByID(sess.ID); ok {
		t.Fatalf("retired live session restored: %+v", live)
	}
	row, err := svc.db.GetVPNSessionByID(ctx, sess.ID)
	if err != nil || row != nil {
		t.Fatalf("retired durable row restored: row=%+v err=%v", row, err)
	}
	if got := tunnelPoolConnections(t, svc, targetID); got != 0 {
		t.Fatalf("target pool counter=%d before phase 2, want 0", got)
	}
	if got, ok := svc.stickyMgr.GetPeerAffinity(sess.PeerPublicKey); ok && got == targetID {
		t.Fatalf("stale proposal published destination affinity %d", got)
	}

	// Resume the real second sweep phase once DisableBackend released Service.mu.
	svc.reapSession(ctx, expired[0])
	if got := tunnelPoolConnections(t, svc, targetID); got != 0 {
		t.Fatalf("target pool counter=%d after reap, want 0", got)
	}
	if got := tunnelPoolConnections(t, svc, sourceID); got != 0 {
		t.Fatalf("source pool counter=%d after reap, want 0", got)
	}
	svc.reconcileConnectionCounts(ctx)
	if got := tunnelPoolConnections(t, svc, targetID); got != 0 {
		t.Fatalf("target pool counter=%d after reconcile, want 0", got)
	}
	for _, route := range svc.forwarder.InspectRoutes() {
		if route.SessionID == sess.ID || route.AssignedIP == sess.AssignedIP {
			t.Fatalf("old route survived: %+v", route)
		}
	}
	clock.Advance(viewerSampleWindow + time.Millisecond)
	status, sm, err := svc.SharedStatus(ctx)
	if err != nil {
		t.Fatalf("SharedStatus: %v", err)
	}
	table, tm, err := svc.SharedSessions(ctx)
	if err != nil {
		t.Fatalf("SharedSessions: %v", err)
	}
	if sm.Version == 0 || sm.Version != tm.Version {
		t.Fatalf("status/table versions differ: %+v %+v", sm, tm)
	}
	targetCount := -1
	for _, backend := range status.Backends.Backends {
		if backend.ID == targetID {
			targetCount = backend.ActiveSessions
		}
	}
	if targetCount < 0 {
		t.Fatal("target missing from viewer backend summaries")
	}
	if status.ConnectedSessions != 0 || len(table) != 0 || targetCount != 0 {
		t.Fatalf("fresh version v%d shows retired session: connected=%d table=%d target summary=%d",
			sm.Version, status.ConnectedSessions, len(table), targetCount)
	}
	t.Logf("retirement wins: fresh version=%d connected=%d table=%d target summary=%d old route absent",
		sm.Version, status.ConnectedSessions, len(table), targetCount)
}

// TestAdminFailoverPreservesConcurrentSQLiteTelemetry pins that a placement
// updates only backend_tunnel_id: telemetry written to SQLite between the
// planning read and the fenced write must survive rather than being replayed
// from the captured row.
func TestAdminFailoverPreservesConcurrentSQLiteTelemetry(t *testing.T) {
	svc, sess, targetID, _ := newAdminFailoverFixture(t)
	ctx := t.Context()
	sourceID := sess.BackendTunnelID
	source, err := svc.pool.GetTunnelByID(sourceID)
	if err != nil {
		t.Fatalf("source tunnel %d: %v", sourceID, err)
	}
	var wantRx, wantTx int64
	installFailoverStore(svc, func(ctx context.Context, rows []models.VPNSession) error {
		if len(rows) != 1 || rows[0].ID != sess.ID || rows[0].BackendTunnelID != sourceID {
			return fmt.Errorf("unexpected planning rows: %+v", rows)
		}
		if err := svc.db.UpdateVPNSessionTraffic(ctx, sess.ID, 500, 700); err != nil {
			return err
		}
		updated, err := svc.db.GetVPNSessionByID(ctx, sess.ID)
		if err != nil || updated == nil {
			return fmt.Errorf("read telemetry-updated row: %+v err=%v", updated, err)
		}
		wantRx, wantTx = updated.RxBytes, updated.TxBytes
		return nil
	})
	svc.stickyMgr.AssignPeerAffinity(sess.PeerPublicKey, sourceID)
	if err := svc.DisableBackend(ctx, source.ServerID); err != nil {
		t.Fatalf("DisableBackend: %v", err)
	}
	row, err := svc.db.GetVPNSessionByID(ctx, sess.ID)
	if err != nil || row == nil {
		t.Fatalf("durable read: row=%+v err=%v", row, err)
	}
	if row.BackendTunnelID != targetID || row.Status != "connected" {
		t.Fatalf("durable placement = backend %d status %q, want %d connected", row.BackendTunnelID, row.Status, targetID)
	}
	if row.RxBytes != wantRx || row.TxBytes != wantTx {
		t.Fatalf("placement replayed captured telemetry: rx=%d tx=%d, want %d/%d", row.RxBytes, row.TxBytes, wantRx, wantTx)
	}
	assertAdminFailoverPlacement(t, "telemetry variant", svc, sess, targetID, sourceID)
}

// TestAdminFailoverRowMutationRefusesFencedWrite changes only the durable row
// between planning and the fenced write while the live snapshot stays
// unchanged. The zero-row refusal must leave live placement, route, gauges and
// the intervening row untouched.
func TestAdminFailoverRowMutationRefusesFencedWrite(t *testing.T) {
	for _, mode := range []string{"source_changed", "draining"} {
		t.Run(mode, func(t *testing.T) {
			svc, sess, targetID, _ := newAdminFailoverFixture(t)
			ctx := t.Context()
			sourceID := sess.BackendTunnelID
			source, err := svc.pool.GetTunnelByID(sourceID)
			if err != nil {
				t.Fatalf("source tunnel %d: %v", sourceID, err)
			}
			installFailoverStore(svc, func(ctx context.Context, rows []models.VPNSession) error {
				if len(rows) != 1 || rows[0].ID != sess.ID || rows[0].BackendTunnelID != sourceID || rows[0].Status != "connected" {
					return fmt.Errorf("unexpected planning rows: %+v", rows)
				}
				switch mode {
				case "source_changed":
					_, err := svc.db.SQLDB().ExecContext(ctx,
						"UPDATE vpn_sessions SET backend_tunnel_id = ?, connection_name = ? WHERE id = ?",
						targetID, "intervening-writer", sess.ID)
					return err
				case "draining":
					_, err := svc.db.SQLDB().ExecContext(ctx, "UPDATE vpn_sessions SET status = 'draining' WHERE id = ?", sess.ID)
					return err
				}
				return nil
			})
			svc.stickyMgr.AssignPeerAffinity(sess.PeerPublicKey, sourceID)
			if err := svc.DisableBackend(ctx, source.ServerID); err != nil {
				t.Fatalf("DisableBackend: %v", err)
			}
			live, ok := svc.sessionMgr.GetSessionSnapshotByID(sess.ID)
			if !ok || live.BackendTunnelID != sourceID || live.Status != "connected" {
				t.Fatalf("refusal changed live session: %+v/%t", live, ok)
			}
			row, err := svc.db.GetVPNSessionByID(ctx, sess.ID)
			if err != nil || row == nil {
				t.Fatalf("durable read: row=%+v err=%v", row, err)
			}
			switch mode {
			case "source_changed":
				if row.BackendTunnelID != targetID || row.Status != "connected" || row.ConnectionName != "intervening-writer" {
					t.Fatalf("intervening row was rewritten: %+v", row)
				}
			case "draining":
				if row.BackendTunnelID != sourceID || row.Status != "draining" {
					t.Fatalf("intervening row was rewritten: %+v", row)
				}
			}
			if got := tunnelPoolConnections(t, svc, sourceID); got != 1 {
				t.Fatalf("source pool counter=%d, want 1", got)
			}
			if got := tunnelPoolConnections(t, svc, targetID); got != 0 {
				t.Fatalf("target pool counter=%d, want 0", got)
			}
			if got := svc.forwarder.RouteSessionID(sess.PeerPublicKey); got != sess.ID {
				t.Fatalf("route session=%q, want source session %s", got, sess.ID)
			}
			if got, ok := svc.stickyMgr.GetPeerAffinity(sess.PeerPublicKey); !ok || got != sourceID {
				t.Fatalf("affinity=%d/%t, want source %d", got, ok, sourceID)
			}
			if got := svc.stickyMgr.SkippedMigrationsTotal(); got != 1 {
				t.Fatalf("zero-row refusal reported %d skips, want 1", got)
			}
		})
	}
}

// TestAdminFailoverOwedRetirementRowIsNotTransferred pins the durable + owed
// close combination: phase 1 retires the live session but a fixture-only
// deletion fault leaves the old row at the source. Failover must not move or
// recreate it; the real owed-close retry deletes it once the fault is lifted.
func TestAdminFailoverOwedRetirementRowIsNotTransferred(t *testing.T) {
	svc, sess, targetID, _ := newAdminFailoverFixture(t)
	ctx := t.Context()
	sourceID := sess.BackendTunnelID
	source, err := svc.pool.GetTunnelByID(sourceID)
	if err != nil {
		t.Fatalf("source tunnel %d: %v", sourceID, err)
	}
	svc.sessionMgr.SetSessionLastSeen(sess.PeerPublicKey, time.Now().Add(-4*time.Minute))
	if _, err := svc.db.SQLDB().ExecContext(ctx, durableDeleteFailureTrigger); err != nil {
		t.Fatalf("install delete-failure trigger: %v", err)
	}
	t.Cleanup(func() { _, _ = svc.db.SQLDB().ExecContext(ctx, "DROP TRIGGER IF EXISTS issue408_fail_session_delete") })
	var expired []*models.VPNSession
	installFailoverStore(svc, func(ctx context.Context, rows []models.VPNSession) error {
		if len(rows) != 1 || rows[0].ID != sess.ID || rows[0].BackendTunnelID != sourceID {
			return fmt.Errorf("unexpected planning rows: %+v", rows)
		}
		var phaseErr error
		expired, phaseErr = svc.sessionMgr.CheckTimeouts(ctx, reapLoopIdleTimeout(svc))
		if phaseErr != nil {
			return phaseErr
		}
		if len(expired) != 1 || expired[0].ID != sess.ID {
			return fmt.Errorf("phase 1 expired %+v", expired)
		}
		return nil
	})
	svc.stickyMgr.AssignPeerAffinity(sess.PeerPublicKey, sourceID)
	if err := svc.DisableBackend(ctx, source.ServerID); err != nil {
		t.Fatalf("DisableBackend: %v", err)
	}
	if len(expired) != 1 {
		t.Fatal("phase 1 did not expire the idle session")
	}
	if !svc.sessionMgr.DurableCloseOwed(sess.PeerPublicKey) {
		t.Fatal("deletion fault did not leave an owed durable close")
	}
	if live, ok := svc.sessionMgr.GetSessionSnapshotByID(sess.ID); ok {
		t.Fatalf("live session survived phase 1: %+v", live)
	}
	row, err := svc.db.GetVPNSessionByID(ctx, sess.ID)
	if err != nil || row == nil || row.BackendTunnelID != sourceID || row.Status != "connected" {
		t.Fatalf("owed row was moved or deleted: row=%+v err=%v, want source %d connected", row, err, sourceID)
	}
	if got := tunnelPoolConnections(t, svc, targetID); got != 0 {
		t.Fatalf("target pool counter=%d, want 0", got)
	}
	if got, ok := svc.stickyMgr.GetPeerAffinity(sess.PeerPublicKey); ok && got == targetID {
		t.Fatalf("owed retirement published destination affinity %d", got)
	}
	if _, err := svc.db.SQLDB().ExecContext(ctx, "DROP TRIGGER issue408_fail_session_delete"); err != nil {
		t.Fatalf("lift delete-failure trigger: %v", err)
	}
	if failures := svc.sessionMgr.RetryDurableCloses(ctx, sess.PeerPublicKey); len(failures) != 0 {
		t.Fatalf("owed-close retry failed: %v", failures)
	}
	row, err = svc.db.GetVPNSessionByID(ctx, sess.ID)
	if err != nil || row != nil {
		t.Fatalf("owed-close retry did not delete row: row=%+v err=%v", row, err)
	}
	svc.reapSession(ctx, expired[0])
	svc.reconcileConnectionCounts(ctx)
	for _, backend := range []int64{sourceID, targetID} {
		if got := tunnelPoolConnections(t, svc, backend); got != 0 {
			t.Fatalf("pool counter backend %d=%d after reap+reconcile, want 0", backend, got)
		}
	}
}

// TestAdminFailoverLateCutAtCommitterRejectsOwedClose runs the real phase 1
// retirement at the shared committer seam after the live identity snapshot was
// copied and before SessionManager.mu is taken. Even with the close owed, the
// commit must reject and leave no destination effects.
func TestAdminFailoverLateCutAtCommitterRejectsOwedClose(t *testing.T) {
	svc, sess, targetID, _ := newAdminFailoverFixture(t)
	ctx := t.Context()
	sourceID := sess.BackendTunnelID
	source, err := svc.pool.GetTunnelByID(sourceID)
	if err != nil {
		t.Fatalf("source tunnel %d: %v", sourceID, err)
	}
	svc.sessionMgr.SetSessionLastSeen(sess.PeerPublicKey, time.Now().Add(-4*time.Minute))
	if _, err := svc.db.SQLDB().ExecContext(ctx, durableDeleteFailureTrigger); err != nil {
		t.Fatalf("install delete-failure trigger: %v", err)
	}
	t.Cleanup(func() { _, _ = svc.db.SQLDB().ExecContext(ctx, "DROP TRIGGER IF EXISTS issue408_fail_session_delete") })
	var expired []*models.VPNSession
	var hookErr error
	calls := 0
	svc.SetPreCommitMigrationHookForTest(func() {
		calls++
		if calls != 1 {
			return
		}
		expired, hookErr = svc.sessionMgr.CheckTimeouts(ctx, reapLoopIdleTimeout(svc))
	})
	t.Cleanup(func() { svc.SetPreCommitMigrationHookForTest(nil) })
	svc.stickyMgr.AssignPeerAffinity(sess.PeerPublicKey, sourceID)
	if err := svc.DisableBackend(ctx, source.ServerID); err != nil {
		t.Fatalf("DisableBackend: %v", err)
	}
	if live, ok := svc.sessionMgr.GetSessionSnapshotByID(sess.ID); ok {
		t.Fatalf("live session survived the late cut: %+v", live)
	}
	row, err := svc.db.GetVPNSessionByID(ctx, sess.ID)
	if err != nil || row == nil || row.BackendTunnelID != sourceID || row.Status != "connected" {
		t.Fatalf("late-cut row moved or deleted: row=%+v err=%v, want source %d connected", row, err, sourceID)
	}
	if calls == 0 || hookErr != nil || len(expired) != 1 || expired[0].ID != sess.ID {
		t.Fatalf("committer seam did not run phase 1: calls=%d expired=%d err=%v", calls, len(expired), hookErr)
	}
	if !svc.sessionMgr.DurableCloseOwed(sess.PeerPublicKey) {
		t.Fatal("deletion fault did not leave an owed durable close")
	}
	if got := tunnelPoolConnections(t, svc, targetID); got != 0 {
		t.Fatalf("target pool counter=%d, want 0", got)
	}
	if got := svc.forwarder.RouteSessionID(sess.PeerPublicKey); got != sess.ID {
		t.Fatalf("route session=%q, want source session %s", got, sess.ID)
	}
	if got, ok := svc.stickyMgr.GetPeerAffinity(sess.PeerPublicKey); ok && got == targetID {
		t.Fatalf("late cut published destination affinity %d", got)
	}
	if _, err := svc.db.SQLDB().ExecContext(ctx, "DROP TRIGGER issue408_fail_session_delete"); err != nil {
		t.Fatalf("lift delete-failure trigger: %v", err)
	}
	if failures := svc.sessionMgr.RetryDurableCloses(ctx, sess.PeerPublicKey); len(failures) != 0 {
		t.Fatalf("owed-close retry failed: %v", failures)
	}
	if row, err := svc.db.GetVPNSessionByID(ctx, sess.ID); err != nil || row != nil {
		t.Fatalf("owed-close retry did not delete row: row=%+v err=%v", row, err)
	}
	svc.reapSession(ctx, expired[0])
	svc.reconcileConnectionCounts(ctx)
	for _, backend := range []int64{sourceID, targetID} {
		if got := tunnelPoolConnections(t, svc, backend); got != 0 {
			t.Fatalf("pool counter backend %d=%d after reap+reconcile, want 0", backend, got)
		}
	}
}

// TestAdminFailoverAfterDisconnectTransfersNothing pins that a disconnect
// before disable leaves no proposal to count or publish.
func TestAdminFailoverAfterDisconnectTransfersNothing(t *testing.T) {
	svc, sess, targetID, _ := newAdminFailoverFixture(t)
	ctx := t.Context()
	sourceID := sess.BackendTunnelID
	source, err := svc.pool.GetTunnelByID(sourceID)
	if err != nil {
		t.Fatalf("source tunnel %d: %v", sourceID, err)
	}
	if err := svc.DisconnectSession(ctx, sess.ID); err != nil {
		t.Fatalf("DisconnectSession: %v", err)
	}
	if err := svc.DisableBackend(ctx, source.ServerID); err != nil {
		t.Fatalf("DisableBackend: %v", err)
	}
	if row, err := svc.db.GetVPNSessionByID(ctx, sess.ID); err != nil || row != nil {
		t.Fatalf("durable row present after disconnect+disable: row=%+v err=%v", row, err)
	}
	if live, ok := svc.sessionMgr.GetSessionSnapshotByID(sess.ID); ok {
		t.Fatalf("live session present after disconnect+disable: %+v", live)
	}
	for _, backend := range []int64{sourceID, targetID} {
		if got := tunnelPoolConnections(t, svc, backend); got != 0 {
			t.Fatalf("pool counter backend %d=%d, want 0", backend, got)
		}
	}
	for _, route := range svc.forwarder.InspectRoutes() {
		if route.SessionID == sess.ID || route.AssignedIP == sess.AssignedIP {
			t.Fatalf("route present after disconnect+disable: %+v", route)
		}
	}
	if got, ok := svc.stickyMgr.GetPeerAffinity(sess.PeerPublicKey); ok {
		t.Fatalf("disconnect+disable published affinity %d", got)
	}
	if got := svc.stickyMgr.SkippedMigrationsTotal(); got != 0 {
		t.Fatalf("disconnected peer reported %d skips, want 0", got)
	}
}

// TestAdminFailoverDisconnectAfterMoveDecrementsDestinationOnce pins that the
// cleanup after an accepted placement decrements the destination exactly once.
func TestAdminFailoverDisconnectAfterMoveDecrementsDestinationOnce(t *testing.T) {
	svc, sess, targetID, _ := newAdminFailoverFixture(t)
	ctx := t.Context()
	sourceID := sess.BackendTunnelID
	source, err := svc.pool.GetTunnelByID(sourceID)
	if err != nil {
		t.Fatalf("source tunnel %d: %v", sourceID, err)
	}
	if err := svc.DisableBackend(ctx, source.ServerID); err != nil {
		t.Fatalf("DisableBackend: %v", err)
	}
	assertAdminFailoverPlacement(t, "after accepted placement", svc, sess, targetID, sourceID)
	if err := svc.DisconnectSession(ctx, sess.ID); err != nil {
		t.Fatalf("DisconnectSession: %v", err)
	}
	if row, err := svc.db.GetVPNSessionByID(ctx, sess.ID); err != nil || row != nil {
		t.Fatalf("durable row present after disconnect: row=%+v err=%v", row, err)
	}
	if live, ok := svc.sessionMgr.GetSessionSnapshotByID(sess.ID); ok {
		t.Fatalf("live session present after disconnect: %+v", live)
	}
	if got := tunnelPoolConnections(t, svc, targetID); got != 0 {
		t.Fatalf("target counter=%d after disconnect, want 0", got)
	}
	if got := tunnelPoolConnections(t, svc, sourceID); got != 0 {
		t.Fatalf("source counter=%d after disconnect, want 0", got)
	}
	svc.reconcileConnectionCounts(ctx)
	if got := tunnelPoolConnections(t, svc, targetID); got != 0 {
		t.Fatalf("target counter=%d after reconcile, want 0", got)
	}
}

// TestAdminFailoverReplacementBeforeDelayedPhaseTwoKeepsSuccessor admits the
// same configured peer after disable released Service.mu and before the
// delayed second sweep phase. The successor keeps a new ID and its own
// route/affinity/gauge; the retired ID stays absent.
func TestAdminFailoverReplacementBeforeDelayedPhaseTwoKeepsSuccessor(t *testing.T) {
	svc, sess, targetID, _ := newAdminFailoverFixture(t)
	ctx := t.Context()
	sourceID := sess.BackendTunnelID
	source, err := svc.pool.GetTunnelByID(sourceID)
	if err != nil {
		t.Fatalf("source tunnel %d: %v", sourceID, err)
	}
	svc.sessionMgr.SetSessionLastSeen(sess.PeerPublicKey, time.Now().Add(-4*time.Minute))
	var expired []*models.VPNSession
	installFailoverStore(svc, func(ctx context.Context, rows []models.VPNSession) error {
		if len(rows) != 1 || rows[0].ID != sess.ID || rows[0].BackendTunnelID != sourceID {
			return fmt.Errorf("unexpected planning rows: %+v", rows)
		}
		var phaseErr error
		expired, phaseErr = svc.sessionMgr.CheckTimeouts(ctx, reapLoopIdleTimeout(svc))
		if phaseErr != nil {
			return phaseErr
		}
		if len(expired) != 1 || expired[0].ID != sess.ID {
			return fmt.Errorf("phase 1 expired %+v", expired)
		}
		return nil
	})
	svc.stickyMgr.AssignPeerAffinity(sess.PeerPublicKey, sourceID)
	if err := svc.DisableBackend(ctx, source.ServerID); err != nil {
		t.Fatalf("DisableBackend: %v", err)
	}
	if len(expired) != 1 {
		t.Fatal("phase 1 did not expire the idle session")
	}
	if row, err := svc.db.GetVPNSessionByID(ctx, sess.ID); err != nil || row != nil {
		t.Fatalf("retired row was recreated before admission: row=%+v err=%v", row, err)
	}
	successor, chosen, err := svc.HandleIncomingPeerForTest(ctx, sess.PeerPublicKey)
	if err != nil || successor == nil || chosen == nil {
		t.Fatalf("successor admission: sess=%+v backend=%+v err=%v", successor, chosen, err)
	}
	if successor.ID == sess.ID {
		t.Fatalf("successor reused retired session ID %s", sess.ID)
	}
	if chosen.ID != targetID {
		t.Fatalf("successor backend=%d, want target %d", chosen.ID, targetID)
	}
	// Delayed second sweep phase for the retired session.
	svc.reapSession(ctx, expired[0])
	svc.reconcileConnectionCounts(ctx)
	live, ok := svc.sessionMgr.GetSessionSnapshotByID(successor.ID)
	if !ok || live.BackendTunnelID != targetID || live.Status != "connected" {
		t.Fatalf("successor live session changed: %+v/%t", live, ok)
	}
	if _, ok := svc.sessionMgr.GetSessionSnapshotByID(sess.ID); ok {
		t.Fatal("retired session appears live after delayed phase 2")
	}
	if oldRow, err := svc.db.GetVPNSessionByID(ctx, sess.ID); err != nil || oldRow != nil {
		t.Fatalf("retired row present after delayed phase 2: row=%+v err=%v", oldRow, err)
	}
	row, err := svc.db.GetVPNSessionByID(ctx, successor.ID)
	if err != nil || row == nil || row.PeerPublicKey != sess.PeerPublicKey || row.BackendTunnelID != targetID || row.Status != "connected" {
		t.Fatalf("successor durable row: %+v err=%v", row, err)
	}
	if got := tunnelPoolConnections(t, svc, targetID); got != 1 {
		t.Fatalf("target pool counter=%d, want 1", got)
	}
	if got := tunnelPoolConnections(t, svc, sourceID); got != 0 {
		t.Fatalf("source pool counter=%d, want 0", got)
	}
	if got, ok := svc.stickyMgr.GetPeerAffinity(sess.PeerPublicKey); !ok || got != targetID {
		t.Fatalf("successor affinity=%d/%t, want %d", got, ok, targetID)
	}
	if got := svc.forwarder.RouteSessionID(sess.PeerPublicKey); got != successor.ID {
		t.Fatalf("route session=%q, want successor %s", got, successor.ID)
	}
	for _, route := range svc.forwarder.InspectRoutes() {
		if route.SessionID == sess.ID {
			t.Fatalf("retired route survived phase 2: %+v", route)
		}
	}
}

func newIdleFailoverFixture(t *testing.T) (*Service, string, int64, int64) {
	t.Helper()
	db := setupTestDB(t)
	svc, _, _, _, peerKey := setupTestVPNService(t, db)
	if err := svc.SyncBackendTunnelsForTest(t.Context()); err != nil {
		t.Fatalf("SyncBackendTunnelsForTest: %v", err)
	}
	tunnels := svc.pool.ListTunnels()
	if len(tunnels) != 2 {
		t.Fatalf("idle fixture expects two active tunnels, got %d", len(tunnels))
	}
	source, target := tunnels[0], tunnels[1]
	if source.ID > target.ID {
		source, target = target, source
	}
	svc.stickyMgr.AssignPeerAffinity(peerKey, source.ID)
	return svc, peerKey, source.ID, target.ID
}

// TestIdleAffinityHintMovesWithoutActiveEffects pins the affinity-only arm: a
// pre-existing source hint for a configured idle peer moves to the eligible
// destination while rows, routes, gauges, active results and lifecycle stay
// untouched; the next genuine admission counts once.
func TestIdleAffinityHintMovesWithoutActiveEffects(t *testing.T) {
	svc, peerKey, sourceID, targetID := newIdleFailoverFixture(t)
	ctx := t.Context()
	source, err := svc.pool.GetTunnelByID(sourceID)
	if err != nil {
		t.Fatalf("source tunnel %d: %v", sourceID, err)
	}
	versionBefore := svc.sessionMgr.LifecycleVersion()
	if err := svc.DisableBackend(ctx, source.ServerID); err != nil {
		t.Fatalf("DisableBackend: %v", err)
	}
	if got, ok := svc.stickyMgr.GetPeerAffinity(peerKey); !ok || got != targetID {
		t.Fatalf("idle hint=%d/%t, want %d", got, ok, targetID)
	}
	if rows, err := svc.db.GetActiveVPNSessions(ctx); err != nil || len(rows) != 0 {
		t.Fatalf("idle move created durable rows: %+v err=%v", rows, err)
	}
	if row, err := svc.db.GetVPNSessionByPeerKey(ctx, peerKey); err != nil || row != nil {
		t.Fatalf("idle move created durable row: row=%+v err=%v", row, err)
	}
	if live, ok := svc.sessionMgr.GetSessionSnapshotByPeer(peerKey); ok {
		t.Fatalf("idle move created live session: %+v", live)
	}
	for _, route := range svc.forwarder.InspectRoutes() {
		if route.PeerKey == peerKey {
			t.Fatalf("idle move created route: %+v", route)
		}
	}
	for _, backend := range []int64{sourceID, targetID} {
		if got := tunnelPoolConnections(t, svc, backend); got != 0 {
			t.Fatalf("idle move moved pool counter backend %d to %d", backend, got)
		}
	}
	if got := svc.sessionMgr.LifecycleVersion(); got != versionBefore {
		t.Fatalf("idle move changed lifecycle version %d -> %d", versionBefore, got)
	}
	if got := svc.sessionMgr.ActiveCount(); got != 0 {
		t.Fatalf("idle move active count=%d, want 0", got)
	}
	if got := svc.stickyMgr.SkippedMigrationsTotal(); got != 0 {
		t.Fatalf("idle move reported %d skips, want 0", got)
	}

	sess, backend, err := svc.HandleIncomingPeerForTest(ctx, peerKey)
	if err != nil || sess == nil || backend == nil {
		t.Fatalf("admission after idle move: sess=%+v backend=%+v err=%v", sess, backend, err)
	}
	if backend.ID != targetID {
		t.Fatalf("admission chose backend %d, want %d", backend.ID, targetID)
	}
	if got := tunnelPoolConnections(t, svc, targetID); got != 1 {
		t.Fatalf("target counter=%d after admission, want 1", got)
	}
	if got := tunnelPoolConnections(t, svc, sourceID); got != 0 {
		t.Fatalf("source counter=%d after admission, want 0", got)
	}
	if row, err := svc.db.GetVPNSessionByID(ctx, sess.ID); err != nil || row == nil || row.BackendTunnelID != targetID {
		t.Fatalf("admitted durable row: row=%+v err=%v", row, err)
	}
}

// TestIdleAffinitySuppressedWhenActiveReadFails pins that a failed active-row
// read is unknown, not idle: the hint stays on the disabled source and the
// stranding is reported as a skip.
func TestIdleAffinitySuppressedWhenActiveReadFails(t *testing.T) {
	svc, peerKey, sourceID, targetID := newIdleFailoverFixture(t)
	ctx := t.Context()
	source, err := svc.pool.GetTunnelByID(sourceID)
	if err != nil {
		t.Fatalf("source tunnel %d: %v", sourceID, err)
	}
	installFailoverStore(svc, func(context.Context, []models.VPNSession) error {
		return errors.New("fixture active-row read failure")
	})
	svc.stickyMgr.AssignPeerAffinity(peerKey, sourceID)
	if err := svc.DisableBackend(ctx, source.ServerID); err != nil {
		t.Fatalf("DisableBackend: %v", err)
	}
	if got, ok := svc.stickyMgr.GetPeerAffinity(peerKey); !ok || got != sourceID {
		t.Fatalf("unknown read moved hint: %d/%t, want source %d", got, ok, sourceID)
	}
	if got := svc.stickyMgr.SkippedMigrationsTotal(); got != 1 {
		t.Fatalf("unknown read reported %d skips, want 1", got)
	}
	if rows, err := svc.db.GetActiveVPNSessions(ctx); err != nil || len(rows) != 0 {
		t.Fatalf("unknown read created rows: %+v err=%v", rows, err)
	}
	for _, route := range svc.forwarder.InspectRoutes() {
		if route.PeerKey == peerKey {
			t.Fatalf("unknown read created route: %+v", route)
		}
	}
	for _, backend := range []int64{sourceID, targetID} {
		if got := tunnelPoolConnections(t, svc, backend); got != 0 {
			t.Fatalf("unknown read moved pool counter backend %d to %d", backend, got)
		}
	}
}
