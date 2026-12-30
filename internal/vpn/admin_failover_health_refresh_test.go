package vpn

import (
	"context"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/loadbalancer"
)

// failoverSelectorDecorator runs after the real selector returns a destination.
// It changes only ordering: the real balancer, pool, database and session
// manager decide every outcome.
type failoverSelectorDecorator struct {
	loadbalancer.LoadBalancer
	after func(chosen *models.BackendTunnel)
}

func (b failoverSelectorDecorator) SelectBackend(ctx context.Context, r *loadbalancer.RoutingRequest) (*models.BackendTunnel, error) {
	chosen, err := b.LoadBalancer.SelectBackend(ctx, r)
	if err == nil {
		b.after(chosen)
	}
	return chosen, err
}

// TestAdminFailoverHealthRefreshPriorComparison is the retained ABI-independent
// selector fixture: after the real selector returns target B and before the
// commit, the exact pool writer of a successful health sample refreshes B's
// status to active again (same identity/family/enabled/active, version
// advanced). The candidate must move the session to B with one selection and
// zero skips; the refreshed destination is still the same eligible member.
func TestAdminFailoverHealthRefreshPriorComparison(t *testing.T) {
	for _, refresh := range []bool{false, true} {
		name := "no_refresh_control"
		if refresh {
			name = "active_to_active_health_refresh"
		}
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			svc, sess, targetID, _ := newAdminFailoverFixture(t)
			source, err := svc.pool.GetTunnelByID(sess.BackendTunnelID)
			if err != nil {
				t.Fatal(err)
			}
			target, err := svc.pool.GetTunnelByID(targetID)
			if err != nil {
				t.Fatal(err)
			}
			if !target.Enabled || target.Status != models.TunnelStatusActive || target.StateVersion <= 0 {
				t.Fatalf("fixture target eligibility/version: %t/%s/%d", target.Enabled, target.Status, target.StateVersion)
			}
			calls := 0
			refreshes := 0
			wrapper := failoverSelectorDecorator{LoadBalancer: svc.balancer, after: func(chosen *models.BackendTunnel) {
				calls++
				if !refresh || calls > 1 {
					return
				}
				if chosen == nil || chosen.ID != targetID || chosen.StateVersion != target.StateVersion || chosen.StateVersion <= 0 {
					t.Fatalf("unexpected selected target: %v", chosen)
				}
				if err := svc.pool.SetTunnelStatusIfCurrentWithVersion(ctx, target.ServerID, target.ID, target.StateVersion, models.TunnelStatusActive, target.LatencyMS+1); err != nil {
					t.Fatalf("active refresh did not commit: %v", err)
				}
				refreshes++
			}}
			svc.stickyMgr = loadbalancer.NewStickySessionManager(svc.db, wrapper, loadbalancer.CapacityConfig{})
			svc.stickyMgr.AssignPeerAffinity(sess.PeerPublicKey, source.ID)
			if err := svc.DisableBackend(ctx, source.ServerID); err != nil {
				t.Fatalf("DisableBackend: %v", err)
			}
			liveTarget, err := svc.pool.GetTunnelByID(targetID)
			if err != nil || !liveTarget.Enabled || liveTarget.Status != models.TunnelStatusActive {
				t.Fatalf("active refresh not established: target err=%v", err)
			}
			if refresh {
				if refreshes != 1 || liveTarget.StateVersion != target.StateVersion+1 || calls != 1 {
					t.Fatalf("active refresh not established: refreshes=%d selections=%d before=%d after=%d",
						refreshes, calls, target.StateVersion, liveTarget.StateVersion)
				}
			} else if liveTarget.StateVersion != target.StateVersion {
				t.Fatalf("no-refresh control changed target version %d -> %d", target.StateVersion, liveTarget.StateVersion)
			}
			saved, err := svc.db.GetVPNSessionByID(ctx, sess.ID)
			if err != nil || saved == nil {
				t.Fatalf("durable session unreadable: %v", err)
			}
			live, ok := svc.sessionMgr.GetSessionSnapshotByID(sess.ID)
			if !ok {
				t.Fatal("live session missing")
			}
			var routeID int64
			for _, route := range svc.forwarder.InspectRoutes() {
				if route.SessionID == sess.ID {
					routeID = route.BackendTunnelID
				}
			}
			t.Logf("selected active tunnel %d version %d→%d; row/live/route=%d/%d/%d; skips=%d",
				targetID, target.StateVersion, liveTarget.StateVersion, saved.BackendTunnelID, live.BackendTunnelID, routeID, svc.stickyMgr.SkippedMigrationsTotal())
			if saved.BackendTunnelID != targetID || live.BackendTunnelID != targetID || routeID != targetID || svc.stickyMgr.SkippedMigrationsTotal() != 0 {
				t.Fatal("eligible active-to-active health refresh stranded the session")
			}
		})
	}
}

// TestAdminFailoverHealthyRefreshKeepsOneAttemptMove strengthens the same
// boundary with the complete placement contract: sessions-first viewer v1, one
// selection and one commit attempt, coherent v2 status/table with the backend
// name, same ID/peer/IP/connected session across durable, live, route, affinity
// and gauges (A/B = 0/1), agreement after ordinary window expiry and a sweep
// that removes the destination once.
func TestAdminFailoverHealthyRefreshKeepsOneAttemptMove(t *testing.T) {
	for _, refresh := range []bool{false, true} {
		name := "no_refresh_control"
		if refresh {
			name = "active_to_active_health_refresh"
		}
		t.Run(name, func(t *testing.T) {
			svc, sess, targetID, clock := newAdminFailoverFixture(t)
			ctx := t.Context()
			sourceID := sess.BackendTunnelID
			source, err := svc.pool.GetTunnelByID(sourceID)
			if err != nil {
				t.Fatalf("source tunnel %d: %v", sourceID, err)
			}
			target, err := svc.pool.GetTunnelByID(targetID)
			if err != nil {
				t.Fatalf("target tunnel %d: %v", targetID, err)
			}

			// Sessions-first seed: the first coherent sample after the move must be
			// a strictly newer shared version.
			rows, seedMeta, err := svc.SharedSessions(ctx)
			if err != nil || len(rows) != 1 || rows[0].ID != sess.ID || rows[0].BackendTunnelID != sourceID || seedMeta.Version == 0 {
				t.Fatalf("precondition: seed=%+v rows=%+v err=%v", seedMeta, rows, err)
			}

			selections, refreshes := 0, 0
			wrapper := failoverSelectorDecorator{LoadBalancer: svc.balancer, after: func(chosen *models.BackendTunnel) {
				selections++
				if !refresh || selections > 1 {
					return
				}
				if chosen == nil || chosen.ID != targetID || chosen.StateVersion != target.StateVersion || chosen.StateVersion <= 0 {
					t.Fatalf("unexpected selected target: %v", chosen)
				}
				if err := svc.pool.SetTunnelStatusIfCurrentWithVersion(ctx, target.ServerID, target.ID, target.StateVersion, models.TunnelStatusActive, target.LatencyMS+1); err != nil {
					t.Fatalf("active refresh did not commit: %v", err)
				}
				refreshes++
			}}
			attempts := 0
			svc.SetPreCommitMigrationHookForTest(func() { attempts++ })
			t.Cleanup(func() { svc.SetPreCommitMigrationHookForTest(nil) })
			svc.stickyMgr = loadbalancer.NewStickySessionManager(svc.db, wrapper, loadbalancer.CapacityConfig{})
			svc.stickyMgr.AssignPeerAffinity(sess.PeerPublicKey, source.ID)

			if err := svc.DisableBackend(ctx, source.ServerID); err != nil {
				t.Fatalf("DisableBackend(%d): %v", source.ServerID, err)
			}
			liveTarget, err := svc.pool.GetTunnelByID(targetID)
			if err != nil || !liveTarget.Enabled || liveTarget.Status != models.TunnelStatusActive {
				t.Fatalf("target not healthy after drain: %v", err)
			}
			if refresh {
				if refreshes != 1 || liveTarget.StateVersion != target.StateVersion+1 {
					t.Fatalf("health refresh not established: refreshes=%d before=%d after=%d", refreshes, target.StateVersion, liveTarget.StateVersion)
				}
			}
			if selections != 1 || attempts != 1 {
				t.Fatalf("healthy destination must be committed on the original proposal: selections=%d attempts=%d, want 1/1", selections, attempts)
			}
			if got := svc.stickyMgr.SkippedMigrationsTotal(); got != 0 {
				t.Fatalf("healthy destination reported %d skips, want 0", got)
			}

			// Coherent v2: status route and sessions table agree on the same target
			// identity, name and fresh version, strictly newer than the seed.
			v2 := readCoherentAdminFailoverStage(t, "after health refresh", svc, sess, targetID, sourceID)
			if v2 <= seedMeta.Version {
				t.Fatalf("completed failover reused stale sample v%d under seed v%d", v2, seedMeta.Version)
			}
			assertAdminFailoverPlacement(t, "after health refresh", svc, sess, targetID, sourceID)
			if got := svc.forwarder.RouteSessionID(sess.PeerPublicKey); got != sess.ID {
				t.Fatalf("forwarder route session = %q, want %s", got, sess.ID)
			}
			if got, ok := svc.stickyMgr.GetPeerAffinity(sess.PeerPublicKey); !ok || got != targetID {
				t.Fatalf("affinity = %d/%t, want %d", got, ok, targetID)
			}

			// Ordinary viewer expiry still agrees.
			clock.Advance(viewerSampleWindow + time.Millisecond)
			v3 := readCoherentAdminFailoverStage(t, "after window expiry", svc, sess, targetID, sourceID)
			if v3 <= v2 {
				t.Fatalf("expired window kept shared version v%d, want > v%d", v3, v2)
			}

			// A sweep after the move removes the destination once.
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
		})
	}
}
