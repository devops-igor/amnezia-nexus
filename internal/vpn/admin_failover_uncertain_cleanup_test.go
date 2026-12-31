package vpn

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/tunnel"
)

// installReverseMoveRefusal installs a disposable SQLite trigger that refuses
// ONLY the settlement's target-to-source correction in this fixture. The
// forward UPDATE and every real lifecycle path are unchanged; the trigger is
// the fixture-only seam for "the bounded restoration failed".
func installReverseMoveRefusal(t *testing.T, f *adminNativeCommitFixture) {
	t.Helper()
	query := fmt.Sprintf(`CREATE TRIGGER fixture_refuse_reverse_move
BEFORE UPDATE OF backend_tunnel_id ON vpn_sessions
WHEN OLD.backend_tunnel_id = %d AND NEW.backend_tunnel_id = %d
BEGIN SELECT RAISE(ABORT, 'fixture reverse move refused'); END`, f.targetID, f.sourceID)
	if _, err := f.svc.db.SQLDB().ExecContext(t.Context(), query); err != nil {
		t.Fatalf("install fixture reverse-write refusal: %v", err)
	}
}

// routeBackendForSession returns the forwarder route backend serving sessionID,
// or 0 when no live route references it.
func routeBackendForSession(svc *Service, sessionID string) int64 {
	for _, route := range svc.forwarder.InspectRoutes() {
		if route.SessionID == sessionID {
			return route.BackendTunnelID
		}
	}
	return 0
}

// assertUnresolvedSourceSplit locks in the genuinely uncertain state: the
// durable row landed on the target, while live placement, route and the source
// gauges never moved, and the committed source disable is retained.
func (f *adminNativeCommitFixture) assertUnresolvedSourceSplit(t *testing.T, label string) {
	t.Helper()
	f.assertUncertainNotPublished(t, label)
	f.assertDurableLandedOnTarget(t, label)
	sourceRow, rowErr := f.svc.db.GetBackendTunnelByServerID(t.Context(), f.sourceSrv)
	if rowErr != nil || sourceRow == nil || sourceRow.Enabled {
		t.Fatalf("%s: committed source disable was not retained: row=%+v err=%v", label, sourceRow, rowErr)
	}
	if _, poolErr := f.svc.pool.GetTunnelByID(f.sourceID); poolErr != nil {
		t.Fatalf("%s: source tunnel left the pool: %v", label, poolErr)
	}
	if got := routeBackendForSession(f.svc, f.sess.ID); got != f.sourceID {
		t.Fatalf("%s: live route backend=%d, want source %d", label, got, f.sourceID)
	}
}

// TestAdminFailoverUncertainDrainPropagatesAndPreservesSource drives a failed
// bounded settlement through every real administrative drain entry. Each must
// report the typed uncertain non-success (never nil), keep the committed source
// disable, preserve the source registration and pool entry, and record no clean
// failover outcome.
func TestAdminFailoverUncertainDrainPropagatesAndPreservesSource(t *testing.T) {
	for _, operation := range []string{"disable", "withdraw", "delete_backend", "delete_server"} {
		t.Run(operation, func(t *testing.T) {
			f := newAdminNativeCommitFixture(t)
			ctx := t.Context()
			installReverseMoveRefusal(t, f)
			capture, drain := attachOutcomeHistory(t, f.svc)
			var observed *models.BackendTunnel
			if operation == "withdraw" {
				var snapErr error
				observed, snapErr = f.svc.pool.GetTunnel(f.sourceSrv)
				if snapErr != nil || observed == nil {
					t.Fatalf("snapshot observed generation: tunnel=%+v err=%v", observed, snapErr)
				}
			}
			probe := stageNativeCommitProbe(t, f, true)

			var err error
			switch operation {
			case "disable":
				err = f.svc.DisableBackend(ctx, f.sourceSrv)
			case "withdraw":
				err = f.svc.WithdrawObservedEnrollment(ctx, observed)
			case "delete_backend":
				err = f.svc.DeleteBackend(ctx, f.sourceSrv)
			case "delete_server":
				err = f.svc.DeleteServer(ctx, f.sourceSrv)
			}
			f.svc.SetPreCommitMigrationHookForTest(nil)
			registerSQLiteCommitHook(t, f.svc, nil)
			probe.assertStaged(t, ctx.Err())

			if !errors.Is(err, database.ErrMigrationCommitUncertain) {
				t.Errorf("%s: result=%v, want confirmed ErrMigrationCommitUncertain", operation, err)
			}
			if err == nil || !strings.Contains(err.Error(), "fixture reverse move refused") {
				t.Errorf("%s: error=%v, want the settlement cause carried through", operation, err)
			}
			f.assertUnresolvedSourceSplit(t, operation)
			if operation == "delete_server" {
				f.svc.mu.RLock()
				deleted := f.svc.isServerDeletedLocked(f.sourceSrv)
				f.svc.mu.RUnlock()
				if deleted {
					t.Fatalf("%s: refused teardown left the server tombstoned", operation)
				}
			}
			drain()
			if len(capture.outcomes) != 0 {
				t.Fatalf("%s: uncertain drain recorded failover outcome(s): %+v", operation, capture.outcomes)
			}
			history, histErr := f.svc.db.ListNotificationHistory(ctx, 10)
			if histErr != nil || len(history) != 0 {
				t.Fatalf("%s: uncertain drain recorded history: %+v err=%v", operation, history, histErr)
			}
			t.Logf("%s: result=%v durable target=%d live/route/source-gauge=%d/%d/1 source_row_present=true source_pool_present=true histories=0",
				operation, err, f.targetID, f.sourceID, routeBackendForSession(f.svc, f.sess.ID))
		})
	}
}

// TestAdminFailoverUncertainDrainGatesDestructiveCleanup proves that an
// immediate repeat delete cannot infer safety from SQLite (which now lists the
// row on the target while the live session and route remain on the source). The
// delete is refused while the live reference exists and succeeds once the live
// session has safely retired; no clean success history is ever recorded.
func TestAdminFailoverUncertainDrainGatesDestructiveCleanup(t *testing.T) {
	f := newAdminNativeCommitFixture(t)
	ctx := t.Context()
	installReverseMoveRefusal(t, f)
	capture, drain := attachOutcomeHistory(t, f.svc)
	probe := stageNativeCommitProbe(t, f, true)

	disableErr := f.svc.DisableBackend(ctx, f.sourceSrv)
	f.svc.SetPreCommitMigrationHookForTest(nil)
	registerSQLiteCommitHook(t, f.svc, nil)
	probe.assertStaged(t, ctx.Err())
	if !errors.Is(disableErr, database.ErrMigrationCommitUncertain) {
		t.Fatalf("initial disable=%v, want ErrMigrationCommitUncertain", disableErr)
	}
	f.assertUnresolvedSourceSplit(t, "after_uncertain_disable")

	attempts := []struct {
		name string
		run  func() error
	}{
		{"repeat_delete_backend", func() error { return f.svc.DeleteBackend(ctx, f.sourceSrv) }},
		{"repeat_delete_server", func() error { return f.svc.DeleteServer(ctx, f.sourceSrv) }},
	}
	for _, attempt := range attempts {
		err := attempt.run()
		if !errors.Is(err, database.ErrMigrationCommitUncertain) {
			t.Fatalf("%s=%v, want the destructive cleanup refused with ErrMigrationCommitUncertain", attempt.name, err)
		}
		f.assertUnresolvedSourceSplit(t, attempt.name)
		if attempt.name == "repeat_delete_server" {
			f.svc.mu.RLock()
			deleted := f.svc.isServerDeletedLocked(f.sourceSrv)
			f.svc.mu.RUnlock()
			if deleted {
				t.Fatal("repeat_delete_server left the server tombstoned after refusal")
			}
		}
		t.Logf("%s refused: %v (durable target=%d, live/route source=%d/%d)", attempt.name, err, f.targetID, f.sourceID, routeBackendForSession(f.svc, f.sess.ID))
	}

	// The live session retires normally (client disconnected): its runtime
	// session, route and durable row are gone. Only now may the source be removed.
	if err := f.svc.DisconnectSession(ctx, f.sess.ID); err != nil {
		t.Fatalf("retire live session: %v", err)
	}
	if _, ok := f.svc.sessionMgr.GetSessionSnapshotByID(f.sess.ID); ok {
		t.Fatal("retired session still live")
	}
	if got := routeBackendForSession(f.svc, f.sess.ID); got != 0 {
		t.Fatalf("retired session still has a live route on backend %d", got)
	}
	if got := tunnelPoolConnections(t, f.svc, f.sourceID); got != 0 {
		t.Fatalf("source gauge after retirement = %d, want 0", got)
	}
	if got := tunnelPoolConnections(t, f.svc, f.targetID); got != 0 {
		t.Fatalf("target gauge after retirement = %d, want 0", got)
	}
	if err := f.svc.DeleteBackend(ctx, f.sourceSrv); err != nil {
		t.Fatalf("post-retirement DeleteBackend: %v", err)
	}
	if _, err := f.svc.pool.GetTunnel(f.sourceSrv); !errors.Is(err, tunnel.ErrTunnelNotFound) {
		t.Fatalf("source tunnel still in pool after post-retirement delete: %v", err)
	}
	row, rowErr := f.svc.db.GetBackendTunnelByServerID(ctx, f.sourceSrv)
	if rowErr != nil || row != nil {
		t.Fatalf("source backend row after post-retirement delete: row=%+v err=%v", row, rowErr)
	}

	drain()
	history, histErr := f.svc.db.ListNotificationHistory(ctx, 10)
	if histErr != nil {
		t.Fatalf("list history: %v", histErr)
	}
	for _, item := range history {
		if item.Event.Type == "failover.succeeded" {
			t.Fatalf("unresolved split recorded a clean success history event: %+v", item)
		}
	}
	for _, outcome := range capture.outcomes {
		if outcome.Migrated != 0 || outcome.Decision == "success" {
			t.Fatalf("unresolved split recorded a clean moved outcome: %+v", outcome)
		}
	}
	t.Logf("post-retirement delete succeeded: source row and pool removed, gauges retired to 0/0 before removal, clean_success_histories=0")
}

// TestAdminFailoverReconcileRejectsSnapshotSpanningRestoredPlacement queues the
// real maintenance reconciliation read on the sole pooled connection while the
// native forward commit owns it, exactly as a periodic tick can. The ordinary
// arm publishes a live move (lifecycle version advances). The expired arm
// settles the durable row back to the source with no live publication; the
// overlapping pass must discard that read rather than charge the transient
// target, so the gauges are already correct (source 1, target 0) before any
// fresh pass runs.
func TestAdminFailoverReconcileRejectsSnapshotSpanningRestoredPlacement(t *testing.T) {
	for _, expire := range []bool{false, true} {
		name := "ordinary_publication"
		if expire {
			name = "expired_forward_then_successful_restore"
		}
		t.Run(name, func(t *testing.T) {
			f := newAdminNativeCommitFixture(t)
			capture, drain := attachOutcomeHistory(t, f.svc)
			sqlDB := f.svc.db.SQLDB()
			if sqlDB.Stats().MaxOpenConnections != 1 {
				t.Fatal("expected the production single-connection pool")
			}
			applied := 0
			f.svc.SetReconcilePreApplyHook(func() { applied++ })
			t.Cleanup(func() { f.svc.SetReconcilePreApplyHook(nil) })
			done := make(chan struct{})
			started := false
			var preStart, enter, release time.Time
			var waits int64
			calls := 0
			f.svc.SetPreCommitMigrationHookForTest(func() {
				preStart = time.Now()
				registerSQLiteCommitHook(t, f.svc, func() int32 {
					calls++
					if calls != 1 {
						return 0
					}
					enter = time.Now()
					before := sqlDB.Stats().WaitCount
					started = true
					go func() {
						defer close(done)
						f.svc.reconcileConnectionCounts(t.Context())
					}()
					until := time.Now().Add(time.Second)
					for waits == 0 && time.Now().Before(until) {
						waits = sqlDB.Stats().WaitCount - before
						if waits == 0 {
							time.Sleep(time.Millisecond)
						}
					}
					if expire {
						time.Sleep(time.Until(preStart.Add(adminDestinationWriteTimeout + 250*time.Millisecond)))
					}
					release = time.Now()
					return 0
				})
			})
			t.Cleanup(func() {
				f.svc.SetPreCommitMigrationHookForTest(nil)
				if started {
					<-done
				}
				registerSQLiteCommitHook(t, f.svc, nil)
			})

			err := f.svc.DisableBackend(t.Context(), f.sourceSrv)
			f.svc.SetPreCommitMigrationHookForTest(nil)
			if !started || waits != 1 || enter.Sub(preStart) >= adminDestinationWriteTimeout || t.Context().Err() != nil ||
				(expire && release.Sub(preStart) <= adminDestinationWriteTimeout) {
				t.Fatalf("fixture did not establish the in-commit SQLite read wait: started=%t calls=%d waits=%d entry=%s release=%s parent=%v",
					started, calls, waits, enter.Sub(preStart), release.Sub(preStart), t.Context().Err())
			}
			<-done
			registerSQLiteCommitHook(t, f.svc, nil)
			if err != nil {
				t.Fatalf("DisableBackend: %v", err)
			}

			wantID, wantSrc, wantDst, wantVersion, wantDecision := f.targetID, 0, 1, f.version+1, "success"
			if expire {
				wantID, wantSrc, wantDst, wantVersion, wantDecision = f.sourceID, 1, 0, f.version, "partial"
			}
			row, rowErr := f.svc.db.GetVPNSessionByID(t.Context(), f.sess.ID)
			reader, openErr := database.OpenReadOnly(f.journalPath)
			if openErr != nil {
				t.Fatal(openErr)
			}
			defer reader.Close()
			durable, durableErr := reader.GetVPNSessionByID(t.Context(), f.sess.ID)
			live, ok := f.svc.sessionMgr.GetSessionSnapshotByID(f.sess.ID)
			if rowErr != nil || row == nil || row.BackendTunnelID != wantID || durableErr != nil || durable == nil ||
				durable.BackendTunnelID != wantID || !ok || live.BackendTunnelID != wantID || live.Status != "connected" ||
				f.svc.sessionMgr.LifecycleVersion() != wantVersion {
				t.Fatalf("unexpected placement control: writer=%+v/%v reader=%+v/%v live=%+v/%t version=%d",
					row, rowErr, durable, durableErr, live, ok, f.svc.sessionMgr.LifecycleVersion())
			}
			drain()
			if len(capture.outcomes) != 1 || capture.outcomes[0].Decision != wantDecision {
				t.Fatalf("unexpected outcome control: %+v", capture.outcomes)
			}

			src, dst := tunnelPoolConnections(t, f.svc, f.sourceID), tunnelPoolConnections(t, f.svc, f.targetID)
			appliedByOverlap := applied
			f.svc.reconcileConnectionCounts(t.Context())
			nextSrc, nextDst := tunnelPoolConnections(t, f.svc, f.sourceID), tunnelPoolConnections(t, f.svc, f.targetID)
			t.Logf("calls=%d waits=%d entered=%s released=%s writer/independent/live=%d/%d/%d lifecycle=%d outcome=%s applied_by_overlapping_pass=%d gauges_after_overlapping=%d/%d gauges_after_fresh_pass=%d/%d",
				calls, waits, enter.Sub(preStart), release.Sub(preStart), row.BackendTunnelID, durable.BackendTunnelID, live.BackendTunnelID,
				wantVersion, wantDecision, appliedByOverlap, src, dst, nextSrc, nextDst)
			if appliedByOverlap != 0 {
				t.Errorf("overlapping reconcile applied a snapshot read across the placement change: pre-apply hook ran %d time(s)", appliedByOverlap)
			}
			if src != wantSrc || dst != wantDst {
				t.Errorf("overlapping reconcile produced gauges=%d/%d, want %d/%d immediately after %s", src, dst, wantSrc, wantDst, name)
			}
			if nextSrc != wantSrc || nextDst != wantDst {
				t.Fatalf("fresh reconcile control gauges=%d/%d, want %d/%d", nextSrc, nextDst, wantSrc, wantDst)
			}
			if applied != 1 {
				t.Errorf("fresh reconcile pre-apply hook ran %d times, want 1 (stale sample rejected, fresh sample applied)", applied)
			}
		})
	}
}
