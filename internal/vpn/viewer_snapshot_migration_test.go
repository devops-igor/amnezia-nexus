package vpn

import (
	"fmt"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// Shared viewer sample coherence across a completed session migration (#1056).
//
// A completed migration keeps the session id, peer key and assigned IP and
// changes only the backend tunnel assignment. Telemetry-only movement (last
// seen, byte counters) is part of the same session and must not invalidate a
// shared sample, but a backend reassignment must: otherwise a sample seeded
// before the migration serves the sessions table from the old seed while the
// status build observes routes and pool counters that already point at the new
// backend, under one sample version.

// newViewerMigrationFixture returns a service with real database, session
// manager, tunnel pool and forwarder holding one admitted active session and
// one alternate active backend tunnel to migrate it to.
func newViewerMigrationFixture(t *testing.T) (*Service, models.VPNSession, int64) {
	t.Helper()
	db := setupTestDB(t)
	svc, _, _, _, peerKey := setupTestVPNService(t, db)
	ctx := t.Context()
	if err := svc.SyncBackendTunnelsForTest(ctx); err != nil {
		t.Fatalf("SyncBackendTunnelsForTest: %v", err)
	}

	sess, backend, err := svc.HandleIncomingPeerForTest(ctx, peerKey)
	if err != nil {
		t.Fatalf("HandleIncomingPeerForTest: %v", err)
	}
	if sess == nil || backend == nil {
		t.Fatalf("admission returned session=%v backend=%v", sess, backend)
	}

	var targetID int64
	for _, tun := range svc.pool.ListTunnels() {
		if tun.ID != sess.BackendTunnelID && tun.Enabled && tun.Status == TunnelStatusActive {
			targetID = tun.ID
			break
		}
	}
	if targetID == 0 {
		t.Fatalf("no alternate eligible backend tunnel beside %d (tunnels=%d)",
			sess.BackendTunnelID, len(svc.pool.ListTunnels()))
	}

	clock := newViewerTestClock()
	svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            clock.Now,
		Window:         viewerSampleWindow,
		RequestTimeout: 2 * time.Second,
	})
	return svc, *sess, targetID
}

// assertViewerStatusBackendAssignment asserts the status diagnostics report the
// session's backend assignment on both route and backend views.
func assertViewerStatusBackendAssignment(t *testing.T, label string, status *Status, sessionID, assignedIP string, wantBackend, otherBackend int64) {
	t.Helper()
	if status == nil {
		t.Fatalf("%s: nil status", label)
	}
	var routeFound bool
	for _, route := range status.AllRoutes {
		if route.SessionID == sessionID || (route.SessionID == "" && route.AssignedIP == assignedIP) {
			routeFound = true
			if route.BackendID != wantBackend {
				t.Fatalf("%s: all_routes backend = %d, want %d", label, route.BackendID, wantBackend)
			}
		}
	}
	if !routeFound {
		t.Fatalf("%s: session %s missing from status.AllRoutes (%d routes)", label, sessionID, len(status.AllRoutes))
	}

	var wantFound, otherFound bool
	for _, b := range status.Backends.Backends {
		switch b.ID {
		case wantBackend:
			wantFound = true
			if b.ActiveSessions != 1 {
				t.Fatalf("%s: backend %d active_sessions = %d, want 1", label, wantBackend, b.ActiveSessions)
			}
		case otherBackend:
			otherFound = true
			if b.ActiveSessions != 0 {
				t.Fatalf("%s: backend %d active_sessions = %d, want 0", label, otherBackend, b.ActiveSessions)
			}
		}
	}
	if !wantFound {
		t.Fatalf("%s: status.Backends missing backend %d", label, wantBackend)
	}
	if otherBackend > 0 && !otherFound {
		t.Fatalf("%s: status.Backends missing backend %d", label, otherBackend)
	}
}

func TestSharedViewerCohortInvalidatesOnCompletedBackendMigration(t *testing.T) {
	t.Run("sessions_first_same_window", func(t *testing.T) {
		svc, sess, targetID := newViewerMigrationFixture(t)
		ctx := t.Context()
		sourceID := sess.BackendTunnelID

		rows, seedMeta, err := svc.SharedSessions(ctx)
		if err != nil {
			t.Fatalf("SharedSessions seed: %v", err)
		}
		if len(rows) != 1 || rows[0].ID != sess.ID {
			t.Fatalf("sessions seed = %d rows (first id %q), want the admitted session %s",
				len(rows), firstSessionID(rows), sess.ID)
		}
		if seedMeta.Version == 0 {
			t.Fatal("sessions seed published version 0")
		}
		if rows[0].BackendTunnelID != sourceID {
			t.Fatalf("seeded sessions row backend = %d, want source %d", rows[0].BackendTunnelID, sourceID)
		}

		// A completed migration moves the live session to another backend tunnel.
		if err := svc.MigrateSession(ctx, rows[0].ID, targetID); err != nil {
			t.Fatalf("MigrateSession(%s -> %d): %v", rows[0].ID, targetID, err)
		}
		migrated, ok := svc.sessionMgr.GetSessionSnapshotByID(rows[0].ID)
		if !ok || migrated.BackendTunnelID != targetID {
			t.Fatalf("live session after migration = backend %d (ok=%t), want %d", migrated.BackendTunnelID, ok, targetID)
		}

		status, meta, err := svc.SharedStatus(ctx)
		if err != nil {
			t.Fatalf("SharedStatus after migration: %v", err)
		}

		rowsAfter, tableMeta, err := svc.SharedSessions(ctx)
		if err != nil {
			t.Fatalf("SharedSessions after migration: %v", err)
		}
		if meta.Version <= seedMeta.Version {
			statusBackend := int64(0)
			for _, route := range status.AllRoutes {
				if route.SessionID == rows[0].ID || route.AssignedIP == rows[0].AssignedIP {
					statusBackend = route.BackendID
				}
			}
			tableBackend := int64(0)
			if len(rowsAfter) == 1 {
				tableBackend = rowsAfter[0].BackendTunnelID
			}
			t.Fatalf("completed migration reused stale sample v%d under seed v%d: status route backend = %d, sessions table backend = %d, want new version > %d with backend %d on both",
				meta.Version, seedMeta.Version, statusBackend, tableBackend, seedMeta.Version, targetID)
		}
		if status.ConnectedSessions != 1 {
			t.Fatalf("status connected sessions = %d, want 1", status.ConnectedSessions)
		}
		assertViewerStatusBackendAssignment(t, "post-migration status", status, rows[0].ID, rows[0].AssignedIP, targetID, sourceID)

		if tableMeta.Version != meta.Version {
			t.Fatalf("post-migration table version = %d, want status version %d", tableMeta.Version, meta.Version)
		}
		if len(rowsAfter) != 1 {
			t.Fatalf("post-migration sessions table rows = %d, want 1", len(rowsAfter))
		}
		if rowsAfter[0].ID != rows[0].ID || rowsAfter[0].PeerPublicKey != rows[0].PeerPublicKey || rowsAfter[0].AssignedIP != rows[0].AssignedIP {
			t.Fatalf("migration changed session identity: before id=%s peer=%s ip=%s, after id=%s peer=%s ip=%s",
				rows[0].ID, rows[0].PeerPublicKey, rows[0].AssignedIP,
				rowsAfter[0].ID, rowsAfter[0].PeerPublicKey, rowsAfter[0].AssignedIP)
		}
		if rowsAfter[0].BackendTunnelID != targetID {
			t.Fatalf("post-migration sessions table backend = %d, want %d", rowsAfter[0].BackendTunnelID, targetID)
		}
		wantServerName := fmt.Sprintf("Server #%d", targetID)
		if tun, err := svc.pool.GetTunnelByID(targetID); err == nil && tun != nil {
			if srv, err := svc.db.GetServer(ctx, tun.ServerID); err == nil && srv != nil {
				wantServerName = srv.Name
			}
		}
		if rowsAfter[0].ServerName != wantServerName {
			t.Fatalf("post-migration sessions table server name = %q, want %q", rowsAfter[0].ServerName, wantServerName)
		}
	})

	t.Run("telemetry_only_change_keeps_sample", func(t *testing.T) {
		svc, sess, _ := newViewerMigrationFixture(t)
		ctx := t.Context()
		sourceID := sess.BackendTunnelID

		rows, seedMeta, err := svc.SharedSessions(ctx)
		if err != nil || len(rows) != 1 {
			t.Fatalf("SharedSessions seed = %d rows, err %v; want 1 row", len(rows), err)
		}
		statusBuildsBefore, sessionBuildsBefore := svc.ViewerSampleBuildCountsForTest()

		// Telemetry-only movement inside the same live membership.
		svc.sessionMgr.UpdateActivity(sess.PeerPublicKey, 4096, 8192)
		live, ok := svc.sessionMgr.GetSessionSnapshotByID(sess.ID)
		if !ok || live.BackendTunnelID != sourceID || live.RxBytes == sess.RxBytes {
			t.Fatalf("telemetry update did not move counters on the same backend: live=%+v", live)
		}

		status, meta, err := svc.SharedStatus(ctx)
		if err != nil {
			t.Fatalf("SharedStatus after telemetry change: %v", err)
		}
		if meta.Version != seedMeta.Version {
			t.Fatalf("telemetry-only change refreshed the shared sample: version = %d, want kept %d", meta.Version, seedMeta.Version)
		}
		statusBuilds, sessionBuilds := svc.ViewerSampleBuildCountsForTest()
		if statusBuilds != statusBuildsBefore+1 || sessionBuilds != sessionBuildsBefore {
			t.Fatalf("telemetry-only build counts = status %d (want %d), sessions %d (want %d)",
				statusBuilds, statusBuildsBefore+1, sessionBuilds, sessionBuildsBefore)
		}
		assertViewerStatusBackendAssignment(t, "telemetry-only status", status, rows[0].ID, rows[0].AssignedIP, sourceID, 0)

		rowsAfter, tableMeta, err := svc.SharedSessions(ctx)
		if err != nil || len(rowsAfter) != 1 {
			t.Fatalf("SharedSessions after telemetry change = %d rows, err %v", len(rowsAfter), err)
		}
		if tableMeta.Version != seedMeta.Version {
			t.Fatalf("telemetry-only table version = %d, want kept %d", tableMeta.Version, seedMeta.Version)
		}
		if rowsAfter[0].BackendTunnelID != sourceID {
			t.Fatalf("telemetry-only table backend = %d, want unchanged %d", rowsAfter[0].BackendTunnelID, sourceID)
		}
	})
}

func firstSessionID(rows []models.EnrichedVPNSession) string {
	if len(rows) == 0 {
		return ""
	}
	return rows[0].ID
}
