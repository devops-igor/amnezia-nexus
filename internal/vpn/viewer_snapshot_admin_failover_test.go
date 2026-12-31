package vpn

import (
	"fmt"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// Shared viewer sample coherence across an administrative backend disable (#1056).
//
// A successful administrative failover commits the durable session row, the
// forwarder route and the pool counters. The live session authority used by the
// shared status/sessions sample and its enrichment must publish the same
// accepted destination, or diagnostics and the sessions table disagree on one
// sample version and stay split after the sample window expires.

func newAdminFailoverFixture(t *testing.T) (*Service, models.VPNSession, int64, *viewerTestClock) {
	t.Helper()
	svc, sess, targetID := newViewerMigrationFixture(t)
	clock := newViewerTestClock()
	svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         viewerSampleWindow,
		RequestTimeout: 2 * time.Second,
	})
	return svc, sess, targetID, clock
}

func tunnelPoolConnections(t *testing.T, svc *Service, tunnelID int64) int {
	t.Helper()
	tun, err := svc.pool.GetTunnelByID(tunnelID)
	if err != nil {
		t.Fatalf("GetTunnelByID(%d): %v", tunnelID, err)
	}
	return tun.ActiveConnections
}

// assertAdminFailoverPlacement asserts one session identity landed on the
// expected backend across every placement authority: durable SQLite row, live
// session manager, and pool connection counters.
func assertAdminFailoverPlacement(t *testing.T, label string, svc *Service, sess models.VPNSession, wantBackend, otherBackend int64) {
	t.Helper()
	ctx := t.Context()
	durable, err := svc.db.GetVPNSessionByID(ctx, sess.ID)
	if err != nil || durable == nil {
		t.Fatalf("%s: read durable session %s: %v", label, sess.ID, err)
	}
	if durable.ID != sess.ID || durable.PeerPublicKey != sess.PeerPublicKey || durable.AssignedIP != sess.AssignedIP {
		t.Fatalf("%s: durable row changed identity: %+v", label, durable)
	}
	if durable.BackendTunnelID != wantBackend || durable.Status != "connected" {
		t.Fatalf("%s: durable row backend=%d status=%q, want backend %d connected", label, durable.BackendTunnelID, durable.Status, wantBackend)
	}
	live, ok := svc.sessionMgr.GetSessionSnapshotByID(sess.ID)
	if !ok {
		t.Fatalf("%s: live session %s missing", label, sess.ID)
	}
	if live.ID != sess.ID || live.PeerPublicKey != sess.PeerPublicKey || live.AssignedIP != sess.AssignedIP {
		t.Fatalf("%s: live manager record changed identity: %+v", label, live)
	}
	if live.BackendTunnelID != wantBackend || live.Status != "connected" {
		t.Fatalf("%s: live manager backend=%d status=%q, want backend %d connected", label, live.BackendTunnelID, live.Status, wantBackend)
	}
	if got := tunnelPoolConnections(t, svc, wantBackend); got != 1 {
		t.Fatalf("%s: backend %d pool counter = %d, want 1", label, wantBackend, got)
	}
	if otherBackend > 0 {
		if got := tunnelPoolConnections(t, svc, otherBackend); got != 0 {
			t.Fatalf("%s: backend %d pool counter = %d, want 0", label, otherBackend, got)
		}
	}
}

// readCoherentAdminFailoverStage reads both shared viewer surfaces on one fresh
// version and asserts the status route/backend view and the enriched sessions
// table agree on the same session identity, target backend and server name.
func readCoherentAdminFailoverStage(t *testing.T, label string, svc *Service, sess models.VPNSession, wantBackend, otherBackend int64) uint64 {
	t.Helper()
	ctx := t.Context()
	status, meta, err := svc.SharedStatus(ctx)
	if err != nil {
		t.Fatalf("%s: SharedStatus: %v", label, err)
	}
	if status.ConnectedSessions != 1 {
		t.Fatalf("%s: status connected sessions = %d, want 1", label, status.ConnectedSessions)
	}
	assertViewerStatusBackendAssignment(t, label+" status", status, sess.ID, sess.AssignedIP, wantBackend, otherBackend)

	tableRows, tableMeta, err := svc.SharedSessions(ctx)
	if err != nil {
		t.Fatalf("%s: SharedSessions: %v", label, err)
	}
	if tableMeta.Version != meta.Version {
		t.Fatalf("%s: sessions table version = %d, want status version %d", label, tableMeta.Version, meta.Version)
	}
	if len(tableRows) != 1 || tableRows[0].ID != sess.ID ||
		tableRows[0].PeerPublicKey != sess.PeerPublicKey || tableRows[0].AssignedIP != sess.AssignedIP {
		t.Fatalf("%s: sessions table rows = %+v, want same session identity %s", label, tableRows, sess.ID)
	}
	if tableRows[0].BackendTunnelID != wantBackend {
		routeBackend := int64(0)
		for _, r := range status.AllRoutes {
			if r.SessionID == sess.ID || (r.SessionID == "" && r.AssignedIP == sess.AssignedIP) {
				routeBackend = r.BackendID
			}
		}
		t.Fatalf("%s: shared version v%d disagree: status route=%d, sessions table=%d, want both %d",
			label, meta.Version, routeBackend, tableRows[0].BackendTunnelID, wantBackend)
	}
	wantServerName := fmt.Sprintf("Server #%d", wantBackend)
	if tun, err := svc.pool.GetTunnelByID(wantBackend); err == nil && tun != nil {
		if srv, err := svc.db.GetServer(ctx, tun.ServerID); err == nil && srv != nil {
			wantServerName = srv.Name
		}
	}
	if tableRows[0].ServerName != wantServerName {
		t.Fatalf("%s: sessions table server name = %q, want %q", label, tableRows[0].ServerName, wantServerName)
	}
	return meta.Version
}

func TestDisableBackendPublishesLiveSessionPlacement(t *testing.T) {
	svc, sess, targetID, clock := newAdminFailoverFixture(t)
	ctx := t.Context()
	sourceID := sess.BackendTunnelID

	rows, seedMeta, err := svc.SharedSessions(ctx)
	if err != nil || len(rows) != 1 || rows[0].ID != sess.ID || rows[0].BackendTunnelID != sourceID || seedMeta.Version == 0 {
		t.Fatalf("precondition: seed=%+v rows=%+v err=%v", seedMeta, rows, err)
	}
	source, err := svc.pool.GetTunnelByID(sourceID)
	if err != nil {
		t.Fatalf("source tunnel %d: %v", sourceID, err)
	}

	if err := svc.DisableBackend(ctx, source.ServerID); err != nil {
		t.Fatalf("DisableBackend(%d): %v", source.ServerID, err)
	}

	// A fresh version published after the failover must pair the status route
	// with the sessions table row; the stale pre-failover sample must not be
	// served beside the new placement.
	v1 := readCoherentAdminFailoverStage(t, "same window", svc, sess, targetID, sourceID)
	assertAdminFailoverPlacement(t, "after disable", svc, sess, targetID, sourceID)
	if v1 <= seedMeta.Version {
		t.Fatalf("completed failover reused stale sample v%d under seed v%d", v1, seedMeta.Version)
	}

	// Ordinary expiry must not revive the disabled source placement.
	clock.Advance(viewerSampleWindow + time.Millisecond)
	v2 := readCoherentAdminFailoverStage(t, "after window expiry", svc, sess, targetID, sourceID)
	if v2 <= v1 {
		t.Fatalf("expired window kept shared version v%d, want > v%d", v2, v1)
	}
	t.Logf("admin failover coherent: seed=v%d then v%d and v%d, target=%d source=%d", seedMeta.Version, v1, v2, targetID, sourceID)

	// Backdate the moved live session and run both real sweep phases plus
	// reconciliation: the destination gives the session up exactly once.
	svc.sessionMgr.SetSessionLastSeen(sess.PeerPublicKey, time.Now().Add(-4*time.Minute))
	expired, err := svc.sessionMgr.CheckTimeouts(ctx, reapLoopIdleTimeout(svc))
	if err != nil {
		t.Fatalf("CheckTimeouts: %v", err)
	}
	if len(expired) != 1 || expired[0].ID != sess.ID || expired[0].BackendTunnelID != targetID {
		t.Fatalf("timed-out session = %+v, want %s on target %d", expired, sess.ID, targetID)
	}
	svc.reapSession(ctx, expired[0])
	svc.reconcileConnectionCounts(ctx)
	if live, ok := svc.sessionMgr.GetSessionSnapshotByID(sess.ID); ok {
		t.Fatalf("live session survived sweep: %+v", live)
	}
	if row, err := svc.db.GetVPNSessionByID(ctx, sess.ID); err != nil || row != nil {
		t.Fatalf("durable row survived sweep: row=%+v err=%v", row, err)
	}
	for _, backend := range []int64{sourceID, targetID} {
		if got := tunnelPoolConnections(t, svc, backend); got != 0 {
			t.Fatalf("pool counter backend %d=%d after sweep+reconcile, want 0", backend, got)
		}
	}
	for _, route := range svc.forwarder.InspectRoutes() {
		if route.SessionID == sess.ID || route.AssignedIP == sess.AssignedIP {
			t.Fatalf("old route survived sweep: %+v", route)
		}
	}
	clock.Advance(viewerSampleWindow + time.Millisecond)
	status, sm, err := svc.SharedStatus(ctx)
	if err != nil {
		t.Fatalf("SharedStatus after sweep: %v", err)
	}
	table, tm, err := svc.SharedSessions(ctx)
	if err != nil {
		t.Fatalf("SharedSessions after sweep: %v", err)
	}
	if sm.Version == 0 || sm.Version != tm.Version {
		t.Fatalf("post-sweep status/table versions differ: %+v %+v", sm, tm)
	}
	targetCount := -1
	for _, backend := range status.Backends.Backends {
		if backend.ID == targetID {
			targetCount = backend.ActiveSessions
		}
	}
	if status.ConnectedSessions != 0 || len(table) != 0 || targetCount != 0 {
		t.Fatalf("post-sweep fresh version v%d shows session: connected=%d table=%d target=%d",
			sm.Version, status.ConnectedSessions, len(table), targetCount)
	}
}

func TestDisableBackendRefusesProviderAbsentTargetKeepsPlacement(t *testing.T) {
	svc, sess, targetID, _ := newAdminFailoverFixture(t)
	ctx := t.Context()
	sourceID := sess.BackendTunnelID

	rows, seedMeta, err := svc.SharedSessions(ctx)
	if err != nil || len(rows) != 1 || rows[0].ID != sess.ID || rows[0].BackendTunnelID != sourceID || seedMeta.Version == 0 {
		t.Fatalf("precondition: seed=%+v rows=%+v err=%v", seedMeta, rows, err)
	}
	targetTun, err := svc.pool.GetTunnelByID(targetID)
	if err != nil {
		t.Fatalf("target tunnel %d: %v", targetID, err)
	}
	// The provider confirms the only alternate backend is gone: failover must
	// refuse the target and leave every placement authority on the source.
	if err := svc.db.SetServerProviderAbsence(ctx, targetTun.ServerID, time.Now().UTC(), "acct-admin-failover"); err != nil {
		t.Fatalf("record provider absence for server %d: %v", targetTun.ServerID, err)
	}
	source, err := svc.pool.GetTunnelByID(sourceID)
	if err != nil {
		t.Fatalf("source tunnel %d: %v", sourceID, err)
	}
	if err := svc.DisableBackend(ctx, source.ServerID); err != nil {
		t.Fatalf("DisableBackend(%d): %v", source.ServerID, err)
	}
	assertAdminFailoverPlacement(t, "after refused failover", svc, sess, sourceID, targetID)

	// Route and sessions table agree on the unchanged source placement.
	v := readCoherentAdminFailoverStage(t, "refused failover", svc, sess, sourceID, targetID)
	if v == 0 {
		t.Fatal("refused failover published version 0")
	}
}
