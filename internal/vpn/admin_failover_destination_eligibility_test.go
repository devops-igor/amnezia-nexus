package vpn

import (
	"context"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/loadbalancer"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/tunnel"
)

// failoverBoundarySelector records every candidate offer handed to the real
// selector and runs after on the chosen destination. It only orders a real pool
// or durable writer at the selection boundary; selection itself stays real.
type failoverBoundarySelector struct {
	loadbalancer.LoadBalancer
	after  func(call int, chosen *models.BackendTunnel)
	calls  int
	offers [][]int64
}

func (b *failoverBoundarySelector) SelectBackend(ctx context.Context, req *loadbalancer.RoutingRequest) (*models.BackendTunnel, error) {
	ids := make([]int64, 0, len(req.AvailableTunnels))
	for _, candidate := range req.AvailableTunnels {
		if candidate != nil {
			ids = append(ids, candidate.ID)
		}
	}
	b.offers = append(b.offers, ids)
	b.calls++
	chosen, err := b.LoadBalancer.SelectBackend(ctx, req)
	if err == nil && b.after != nil {
		b.after(b.calls, chosen)
	}
	return chosen, err
}

func containsTunnelID(ids []int64, want int64) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}

// TestAdminFailoverRefusesChangedDestinationAndUsesFreshSelection makes the
// preferred destination genuinely ineligible at the selection boundary while a
// healthy compatible alternative exists. The refused destination's server slot
// is excluded, one fresh pool snapshot is used to reselect, and exactly one
// connected transfer is committed to the alternative: no write, counter, route,
// affinity, hint or migration receipt lands on the refused destination.
func TestAdminFailoverRefusesChangedDestinationAndUsesFreshSelection(t *testing.T) {
	modes := []string{
		"non_active",
		"identity_key_changed",
		"re_enrolled_same_id",
		"durable_row_disabled",
		"durable_row_missing",
		"durable_row_inactive",
		"fresh_snapshot_added",
	}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			f := newFailoverFixture(t)
			ctx := t.Context()
			rec := &recordingFailoverNotifier{}
			f.svc.SetFailoverOutcomeNotifier(rec)

			var addedID int64
			selector := &failoverBoundarySelector{LoadBalancer: f.svc.balancer}
			selector.after = func(call int, chosen *models.BackendTunnel) {
				if call != 1 || chosen == nil || chosen.ID != f.first.ID {
					return
				}
				switch mode {
				case "non_active":
					if err := f.svc.pool.SetTunnelStatus(ctx, f.first.ServerID, models.TunnelStatusDegraded, 0); err != nil {
						t.Fatalf("make target non-active: %v", err)
					}
				case "identity_key_changed":
					if err := f.svc.pool.SetTunnelPublicKey(ctx, f.first.ID, "rotated-public-key"); err != nil {
						t.Fatalf("rotate target identity: %v", err)
					}
				case "re_enrolled_same_id":
					enrollCtx := context.WithValue(ctx, tunnel.DeployEnrollmentKey, true)
					if _, err := f.svc.pool.AddTunnel(enrollCtx, f.first.ServerID, f.first.Endpoint, f.first.PublicKey); err != nil {
						t.Fatalf("re-enroll target on the same id: %v", err)
					}
				case "durable_row_disabled":
					mutateDurableDestination(t, f, "UPDATE backend_tunnels SET enabled = 0 WHERE id = ?", f.first.ID)
				case "durable_row_missing":
					mutateDurableDestination(t, f, "DELETE FROM backend_tunnels WHERE id = ?", f.first.ID)
				case "durable_row_inactive":
					mutateDurableDestination(t, f, "UPDATE backend_tunnels SET status = 'connecting' WHERE id = ?", f.first.ID)
				case "fresh_snapshot_added":
					// The refused destination goes non-active in the durable pool
					// snapshot and a brand-new healthy backend appears after the
					// planning snapshot was taken.
					mutateDurableDestination(t, f, "UPDATE backend_tunnels SET status = 'degraded' WHERE id = ?", f.first.ID)
					srvID, err := f.svc.db.CreateServer(ctx, &models.Server{Name: "AP Fresh", Host: "198.51.100.4", Protocols: map[string]any{
						"awg": map[string]any{"public_key": "fresh-pubkey", "port": 51820},
					}})
					if err != nil {
						t.Fatalf("create fresh server: %v", err)
					}
					addedID, err = f.svc.db.CreateBackendTunnel(ctx, &models.BackendTunnel{
						ServerID: srvID, InterfaceName: "awg-be-fresh", PublicKey: "fresh-pubkey",
						PrivateKey: "fresh-privkey", Endpoint: "198.100.0.4:51820", Status: "active",
						Enabled: true, LatencyMS: 10,
					})
					if err != nil {
						t.Fatalf("create fresh tunnel: %v", err)
					}
					if err := f.svc.pool.SyncFromDB(ctx); err != nil {
						t.Fatalf("refresh pool snapshots: %v", err)
					}
				}
			}
			f.svc.stickyMgr = loadbalancer.NewStickySessionManager(f.svc.db, selector, loadbalancer.CapacityConfig{})
			f.svc.stickyMgr.AssignPeerAffinity(f.peer.peerKey, f.source.ID)

			if err := f.svc.DisableBackend(ctx, f.source.ServerID); err != nil {
				t.Fatalf("DisableBackend: %v", err)
			}

			want := f.second
			if mode == "fresh_snapshot_added" {
				added, err := f.svc.pool.GetTunnelByID(addedID)
				if err != nil {
					t.Fatalf("fresh tunnel %d missing: %v", addedID, err)
				}
				want = added
			}
			if selector.calls != 2 {
				t.Fatalf("selector calls = %d, want 2 (original proposal plus one fresh reselection)", selector.calls)
			}
			if len(selector.offers) != 2 || !containsTunnelID(selector.offers[0], f.first.ID) {
				t.Fatalf("first offer = %v, want the planning snapshot containing target %d", selector.offers, f.first.ID)
			}
			if containsTunnelID(selector.offers[1], f.first.ID) {
				t.Fatalf("fresh offer = %v still contains the refused server slot", selector.offers[1])
			}
			if mode == "fresh_snapshot_added" {
				if containsTunnelID(selector.offers[0], addedID) {
					t.Fatalf("planning snapshot already contained the fresh tunnel %d: %v", addedID, selector.offers[0])
				}
				if !containsTunnelID(selector.offers[1], addedID) {
					t.Fatalf("fresh offer = %v did not include the new pool snapshot %d", selector.offers[1], addedID)
				}
			}

			// One committed connected transfer to the healthy alternative; the
			// refused destination receives nothing.
			assertAdminFailoverPlacement(t, mode, f.svc, *f.sess, want.ID, f.first.ID)
			if got := tunnelPoolConnections(t, f.svc, f.source.ID); got != 0 {
				t.Fatalf("source pool counter=%d, want 0", got)
			}
			if !f.routedTo(t, want) {
				t.Fatalf("route does not point at accepted destination %d", want.ID)
			}
			if got, ok := f.svc.stickyMgr.GetPeerAffinity(f.peer.peerKey); !ok || got != want.ID {
				t.Fatalf("affinity = %d/%t, want %d", got, ok, want.ID)
			}
			if got := f.svc.stickyMgr.SkippedMigrationsTotal(); got != 0 {
				t.Fatalf("accepted fresh selection reported %d skips, want 0", got)
			}
			if len(rec.outcomes) != 1 || rec.outcomes[0].Decision != "success" ||
				rec.outcomes[0].Migrated != 1 || rec.outcomes[0].Stranded != 0 {
				t.Fatalf("authoritative outcome = %+v, want one moved session reported once", rec.outcomes)
			}

			// The boundary mutation really made the preferred target ineligible.
			switch mode {
			case "non_active":
				live, err := f.svc.pool.GetTunnelByID(f.first.ID)
				if err != nil || live.Status != models.TunnelStatusDegraded {
					t.Fatalf("target status = %v (err=%v), want degraded", live, err)
				}
			case "identity_key_changed":
				live, err := f.svc.pool.GetTunnelByID(f.first.ID)
				if err != nil || live.PublicKey != "rotated-public-key" {
					t.Fatalf("target key = %v (err=%v), want rotated", live, err)
				}
			case "re_enrolled_same_id":
				if !f.svc.pool.EnrollmentPending(f.first.ServerID) {
					t.Fatal("re-enrolled target was not runtime-enrollment-pending")
				}
			}
		})
	}
}

func mutateDurableDestination(t *testing.T, f *failoverFixture, query string, args ...any) {
	t.Helper()
	if _, err := f.svc.db.SQLDB().ExecContext(t.Context(), query, args...); err != nil {
		t.Fatalf("exec %q: %v", query, err)
	}
}

// TestAdminFailoverExhaustedAfterRefusalReportsRealStranding exhausts the
// alternatives by typed destination refusals. The source disable persists, no
// destination gets a write/counter/route/affinity, the refusal is observable as
// a skip, and the authoritative outcome reports zero moved and one really
// stranded connected session.
func TestAdminFailoverExhaustedAfterRefusalReportsRealStranding(t *testing.T) {
	f := newFailoverFixture(t)
	ctx := t.Context()
	rec := &recordingFailoverNotifier{}
	f.svc.SetFailoverOutcomeNotifier(rec)

	selector := &failoverBoundarySelector{LoadBalancer: f.svc.balancer}
	selector.after = func(call int, chosen *models.BackendTunnel) {
		if call != 1 || chosen == nil || chosen.ID != f.first.ID {
			return
		}
		if err := f.svc.pool.SetTunnelStatus(ctx, f.first.ServerID, models.TunnelStatusDegraded, 0); err != nil {
			t.Fatalf("make preferred target non-active: %v", err)
		}
		if err := f.svc.pool.SetTunnelStatus(ctx, f.second.ServerID, models.TunnelStatusDegraded, 0); err != nil {
			t.Fatalf("make alternative target non-active: %v", err)
		}
	}
	f.svc.stickyMgr = loadbalancer.NewStickySessionManager(f.svc.db, selector, loadbalancer.CapacityConfig{})
	f.svc.stickyMgr.AssignPeerAffinity(f.peer.peerKey, f.source.ID)

	if err := f.svc.DisableBackend(ctx, f.source.ServerID); err != nil {
		t.Fatalf("DisableBackend: %v", err)
	}

	if got := f.svc.stickyMgr.SkippedMigrationsTotal(); got != 1 {
		t.Fatalf("exhausted destinations reported %d skips, want 1", got)
	}
	liveSource, err := f.svc.pool.GetTunnelByID(f.source.ID)
	if err != nil || liveSource.Enabled {
		t.Fatalf("source disable did not persist: enabled=%t err=%v", liveSource != nil && liveSource.Enabled, err)
	}
	if selector.calls != 1 {
		t.Fatalf("selector calls = %d, want 1 (empty refreshed offer must not select)", selector.calls)
	}
	// Placement is unchanged everywhere: durable, live, route, affinity, gauges.
	assertAdminFailoverPlacement(t, "exhausted refusal", f.svc, *f.sess, f.source.ID, f.first.ID)
	if got := tunnelPoolConnections(t, f.svc, f.second.ID); got != 0 {
		t.Fatalf("alternative counter=%d, want 0", got)
	}
	if !f.routedTo(t, f.source) {
		t.Fatal("exhausted refusal changed the live route")
	}
	if got, ok := f.svc.stickyMgr.GetPeerAffinity(f.peer.peerKey); !ok || got != f.source.ID {
		t.Fatalf("affinity = %d/%t, want source %d", got, ok, f.source.ID)
	}
	if len(rec.outcomes) != 1 {
		t.Fatalf("outcomes = %+v, want one truthful partial outcome", rec.outcomes)
	}
	out := rec.outcomes[0]
	if out.Decision != "partial" || out.Migrated != 0 || out.Stranded != 1 {
		t.Fatalf("outcome = %+v, want partial with 0 moved / 1 stranded", out)
	}
}
