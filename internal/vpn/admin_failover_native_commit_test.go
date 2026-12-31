package vpn

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"modernc.org/sqlite"
)

// registerSQLiteCommitHook installs a native SQLite commit hook on the fixture's
// sole pooled connection. The hook observes commit phases only: it neither
// vetoes nor rewrites the transaction. Passing nil removes it.
func registerSQLiteCommitHook(t *testing.T, svc *Service, fn sqlite.CommitHookFn) {
	t.Helper()
	regCtx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	conn, err := svc.db.SQLDB().Conn(regCtx)
	if err != nil {
		t.Fatalf("reserve SQLite connection for commit hook: %v", err)
	}
	defer conn.Close()
	if err := conn.Raw(func(raw any) error {
		hook, ok := raw.(interface{ RegisterCommitHook(sqlite.CommitHookFn) })
		if !ok {
			return fmt.Errorf("driver does not expose a SQLite commit hook: %T", raw)
		}
		hook.RegisterCommitHook(fn)
		return nil
	}); err != nil {
		t.Fatalf("register SQLite commit hook: %v", err)
	}
}

// adminNativeCommitFixture holds everything the native-commit deadline
// regression reads from one real administrative drain.
type adminNativeCommitFixture struct {
	svc         *Service
	sess        models.VPNSession
	clock       *viewerTestClock
	sourceID    int64
	targetID    int64
	sourceSrv   int64
	journalPath string
	seedVersion uint64
	version     uint64
}

// newAdminNativeCommitFixture prepares the real service/pool/session/forwarder
// fixture, verifies the production WAL configuration and captures the whole
// pinned session identity the assertions compare against.
func newAdminNativeCommitFixture(t *testing.T) *adminNativeCommitFixture {
	t.Helper()
	svc, sess, targetID, clock := newAdminFailoverFixture(t)
	ctx := t.Context()
	sourceID := sess.BackendTunnelID
	src, err := svc.pool.GetTunnelByID(sourceID)
	if err != nil {
		t.Fatalf("source tunnel %d: %v", sourceID, err)
	}
	var journalPath string
	if err := svc.db.SQLDB().QueryRowContext(ctx, "PRAGMA database_list").Scan(new(int), new(string), &journalPath); err != nil || journalPath == "" {
		t.Fatalf("fixture SQLite path unavailable: path=%q err=%v", journalPath, err)
	}
	var journalMode string
	if err := svc.db.SQLDB().QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&journalMode); err != nil || !strings.EqualFold(journalMode, "wal") {
		t.Fatalf("fixture does not run with the production WAL configuration: mode=%q err=%v", journalMode, err)
	}
	rows, seedMeta, err := svc.SharedSessions(ctx)
	if err != nil || len(rows) != 1 || rows[0].ID != sess.ID || seedMeta.Version == 0 {
		t.Fatalf("viewer seed: rows=%+v meta=%+v err=%v", rows, seedMeta, err)
	}
	return &adminNativeCommitFixture{
		svc:         svc,
		sess:        sess,
		clock:       clock,
		sourceID:    sourceID,
		targetID:    targetID,
		sourceSrv:   src.ServerID,
		journalPath: journalPath,
		seedVersion: seedMeta.Version,
		version:     svc.sessionMgr.LifecycleVersion(),
	}
}

// assertCoherentPlacement reads every placement authority independently: the
// writer-side durable row, a separate read-only SQLite handle on the same WAL
// database, the live session manager, the forwarder route, the sticky affinity
// and both pool gauges.
func (f *adminNativeCommitFixture) assertCoherentPlacement(t *testing.T, label string, wantBackend, otherBackend int64, wantSourceGauge, wantTargetGauge int) {
	t.Helper()
	ctx := t.Context()
	row, err := f.svc.db.GetVPNSessionByID(ctx, f.sess.ID)
	if err != nil || row == nil {
		t.Fatalf("%s: read durable placement: row=%+v err=%v", label, row, err)
	}
	if row.ID != f.sess.ID || row.PeerPublicKey != f.sess.PeerPublicKey || row.AssignedIP != f.sess.AssignedIP {
		t.Fatalf("%s: durable row changed identity: %+v", label, row)
	}
	if row.BackendTunnelID != wantBackend || row.Status != "connected" {
		t.Fatalf("%s: durable row backend=%d status=%q, want backend %d connected", label, row.BackendTunnelID, row.Status, wantBackend)
	}
	reader, err := database.OpenReadOnly(f.journalPath)
	if err != nil {
		t.Fatalf("%s: open independent read-only SQLite handle: %v", label, err)
	}
	defer reader.Close()
	independent, err := reader.GetVPNSessionByID(ctx, f.sess.ID)
	if err != nil || independent == nil {
		t.Fatalf("%s: independent WAL read-back: row=%+v err=%v", label, independent, err)
	}
	if independent.BackendTunnelID != wantBackend || independent.Status != "connected" {
		t.Fatalf("%s: independent WAL read-back backend=%d status=%q, want backend %d connected", label, independent.BackendTunnelID, independent.Status, wantBackend)
	}
	live, ok := f.svc.sessionMgr.GetSessionSnapshotByID(f.sess.ID)
	if !ok {
		t.Fatalf("%s: live session missing", label)
	}
	if live.ID != f.sess.ID || live.PeerPublicKey != f.sess.PeerPublicKey || live.AssignedIP != f.sess.AssignedIP {
		t.Fatalf("%s: live manager record changed identity: %+v", label, live)
	}
	if live.BackendTunnelID != wantBackend || live.Status != "connected" {
		t.Fatalf("%s: live manager backend=%d status=%q, want backend %d connected", label, live.BackendTunnelID, live.Status, wantBackend)
	}
	var routeBackend int64
	for _, route := range f.svc.forwarder.InspectRoutes() {
		if route.SessionID == f.sess.ID {
			routeBackend = route.BackendTunnelID
		}
	}
	if routeBackend != wantBackend {
		t.Fatalf("%s: forwarder route backend=%d, want %d", label, routeBackend, wantBackend)
	}
	affinity, affinityOK := f.svc.stickyMgr.GetPeerAffinity(f.sess.PeerPublicKey)
	if !affinityOK || affinity != wantBackend {
		t.Fatalf("%s: affinity=%d/%t, want backend %d", label, affinity, affinityOK, wantBackend)
	}
	if got := tunnelPoolConnections(t, f.svc, wantBackend); got != 1 {
		t.Fatalf("%s: backend %d pool counter=%d, want 1", label, wantBackend, got)
	}
	if got := tunnelPoolConnections(t, f.svc, otherBackend); got != 0 {
		t.Fatalf("%s: backend %d pool counter=%d, want 0", label, otherBackend, got)
	}
	if got := tunnelPoolConnections(t, f.svc, f.sourceID); got != wantSourceGauge {
		t.Fatalf("%s: source gauge=%d, want %d", label, got, wantSourceGauge)
	}
	if got := tunnelPoolConnections(t, f.svc, f.targetID); got != wantTargetGauge {
		t.Fatalf("%s: target gauge=%d, want %d", label, got, wantTargetGauge)
	}
}

// TestAdminFailoverNativeSQLiteCommitDeadline drives the real administrative
// drain through DisableBackend, real SQLite in the production WAL
// configuration, the real planner, session manager, pool, forwarder and
// failover notification producer. The test-only commit hook delays only the
// first native commit so the derived five-second deadline expires while SQLite
// is finalizing the source-to-target UPDATE, with the parent context left live.
// Under the RESTORE resolution the ambiguous commit settles back to the
// connected source, so the durable row (read back through a separate WAL
// handle), live placement, route, affinity, pool gauges before and after the
// real reconciliation consumer, the fresh shared viewer sample and history
// agree on one clean refusal. The opposite signature - a connected row on the
// target with the live placement on the source - is asserted unreachable.
func TestAdminFailoverNativeSQLiteCommitDeadline(t *testing.T) {
	for _, expire := range []bool{false, true} {
		name := "ordinary_commit"
		if expire {
			name = "deadline_inside_native_commit_restores_source"
		}
		t.Run(name, func(t *testing.T) {
			f := newAdminNativeCommitFixture(t)
			ctx := t.Context()
			capture, drain := attachOutcomeHistory(t, f.svc)

			calls := 0
			var start, entered, released time.Time
			f.svc.SetPreCommitMigrationHookForTest(func() {
				start = time.Now()
				registerSQLiteCommitHook(t, f.svc, func() int32 {
					calls++
					if calls == 1 {
						entered = time.Now()
						if expire {
							timer := time.NewTimer(time.Until(start.Add(adminDestinationWriteTimeout + 250*time.Millisecond)))
							<-timer.C
						}
						released = time.Now()
					}
					return 0
				})
			})
			t.Cleanup(func() {
				f.svc.SetPreCommitMigrationHookForTest(nil)
				registerSQLiteCommitHook(t, f.svc, nil)
			})

			disableErr := f.svc.DisableBackend(ctx, f.sourceSrv)
			f.svc.SetPreCommitMigrationHookForTest(nil)
			registerSQLiteCommitHook(t, f.svc, nil)
			if disableErr != nil {
				t.Fatalf("DisableBackend(%d): %v", f.sourceSrv, disableErr)
			}
			if calls == 0 || entered.Sub(start) >= adminDestinationWriteTimeout || ctx.Err() != nil {
				t.Fatalf("failed to stage native commit inside the forward budget: calls=%d entry=%v parent=%v", calls, entered.Sub(start), ctx.Err())
			}
			if expire && released.Sub(start) <= adminDestinationWriteTimeout {
				t.Fatalf("fixture released the native commit before the forward deadline: %v", released.Sub(start))
			}
			source, err := f.svc.pool.GetTunnelByID(f.sourceID)
			if err != nil || source == nil || source.Enabled {
				t.Fatalf("source disable was not retained: tunnel=%+v err=%v", source, err)
			}
			target, err := f.svc.pool.GetTunnelByID(f.targetID)
			if err != nil || target == nil || !target.Enabled || !strings.EqualFold(target.Status, "active") {
				t.Fatalf("destination eligibility changed independently: tunnel=%+v err=%v", target, err)
			}
			wantBackend, otherBackend := f.targetID, f.sourceID
			wantSourceGauge, wantTargetGauge := 0, 1
			wantMoved, wantStranded, wantDecision, wantHistory := 1, 0, "success", "failover.succeeded"
			wantVersion := f.version + 1
			if expire {
				wantBackend, otherBackend = f.sourceID, f.targetID
				wantSourceGauge, wantTargetGauge = 1, 0
				wantMoved, wantStranded, wantDecision, wantHistory = 0, 1, "partial", "failover.partial"
				wantVersion = f.version
			}

			f.assertCoherentPlacement(t, name, wantBackend, otherBackend, wantSourceGauge, wantTargetGauge)
			if expire {
				beforeSource, beforeTarget := tunnelPoolConnections(t, f.svc, f.sourceID), tunnelPoolConnections(t, f.svc, f.targetID)
				if beforeSource != 1 || beforeTarget != 0 {
					t.Fatalf("expired commit charged the target before reconciliation: gauges source/target=%d/%d", beforeSource, beforeTarget)
				}
			}
			f.clock.Advance(viewerSampleWindow + time.Millisecond)
			viewerVersion := readCoherentAdminFailoverStage(t, name, f.svc, f.sess, wantBackend, otherBackend)
			if viewerVersion <= f.seedVersion {
				t.Fatalf("%s: fresh viewer version=%d, want > seed %d", name, viewerVersion, f.seedVersion)
			}
			if got := f.svc.sessionMgr.LifecycleVersion(); got != wantVersion {
				t.Fatalf("%s: lifecycle version=%d, want %d", name, got, wantVersion)
			}

			drain()
			history, err := f.svc.db.ListNotificationHistory(ctx, 10)
			if err != nil || len(history) != 1 || len(capture.outcomes) != 1 {
				t.Fatalf("%s: read failover outcome: err=%v history=%d emitted=%d", name, err, len(history), len(capture.outcomes))
			}
			outcome := capture.outcomes[0]
			if outcome.Decision != wantDecision || outcome.Migrated != wantMoved || outcome.Stranded != wantStranded {
				t.Fatalf("%s: outcome=%+v, want decision=%s moved=%d stranded=%d", name, outcome, wantDecision, wantMoved, wantStranded)
			}
			if history[0].Event.Type != wantHistory {
				t.Fatalf("%s: history event=%s (%q), want %s", name, history[0].Event.Type, history[0].Event.Detail, wantHistory)
			}
			if expire {
				if !strings.HasPrefix(history[0].Event.Detail, "0 session(s) moved and 1 remained on the failed backend.") {
					t.Fatalf("%s: partial history detail=%q, want zero moved and one stranded", name, history[0].Event.Detail)
				}
				for _, item := range history {
					if item.Event.Type == "failover.succeeded" {
						t.Fatalf("%s: refused transfer wrote success history: %+v", name, item)
					}
				}
			} else if !strings.HasPrefix(history[0].Event.Detail, "1 session(s) moved to a healthy compatible backend.") {
				t.Fatalf("%s: success history detail=%q, want one moved session", name, history[0].Event.Detail)
			}

			// The real reconciliation consumer must keep the gauges on the same
			// placement as the row and live session.
			reconcileBeforeSource, reconcileBeforeTarget := tunnelPoolConnections(t, f.svc, f.sourceID), tunnelPoolConnections(t, f.svc, f.targetID)
			f.svc.reconcileConnectionCounts(ctx)
			reconcileAfterSource, reconcileAfterTarget := tunnelPoolConnections(t, f.svc, f.sourceID), tunnelPoolConnections(t, f.svc, f.targetID)
			if reconcileBeforeSource != wantSourceGauge || reconcileBeforeTarget != wantTargetGauge ||
				reconcileAfterSource != wantSourceGauge || reconcileAfterTarget != wantTargetGauge {
				t.Fatalf("%s: reconciliation drifted gauges source/target %d/%d -> %d/%d, want %d/%d",
					name, reconcileBeforeSource, reconcileBeforeTarget, reconcileAfterSource, reconcileAfterTarget, wantSourceGauge, wantTargetGauge)
			}
			f.assertCoherentPlacement(t, name+" after reconcile", wantBackend, otherBackend, wantSourceGauge, wantTargetGauge)
			f.clock.Advance(viewerSampleWindow + time.Millisecond)
			viewerAfter := readCoherentAdminFailoverStage(t, name+" after reconcile", f.svc, f.sess, wantBackend, otherBackend)
			if viewerAfter <= viewerVersion {
				t.Fatalf("%s: post-reconcile viewer version=%d, want > %d", name, viewerAfter, viewerVersion)
			}
			historyAfter, err := f.svc.db.ListNotificationHistory(ctx, 10)
			if err != nil || len(historyAfter) != 1 || historyAfter[0].Event.Type != wantHistory {
				t.Fatalf("%s: reconciliation changed failover history: err=%v history=%+v", name, err, historyAfter)
			}
			t.Logf("%s: SQLite commit calls=%d entered=%s released=%s parent=%v live_version=%d viewer=v%d/v%d backend=%d gauges=%d/%d->%d/%d outcome=%s moved=%d stranded=%d history=%s detail=%q",
				name, calls, entered.Sub(start), released.Sub(start), ctx.Err(), f.svc.sessionMgr.LifecycleVersion(),
				f.seedVersion, viewerVersion, wantBackend,
				reconcileBeforeSource, reconcileBeforeTarget, reconcileAfterSource, reconcileAfterTarget,
				outcome.Decision, outcome.Migrated, outcome.Stranded, history[0].Event.Type, history[0].Event.Detail)
		})
	}
}

// TestAdminFailoverNativeCommitDeadlineControls keeps the two refusal controls
// beside the in-flight arm: a cancellation before any durable attempt and a
// queued-admission expiry where the sole SQLite connection is held past the
// five-second budget so the UPDATE is never dispatched. Both stay ordinary
// clean refusals: the row, live placement, route, affinity, gauges and history
// remain on the source and no success is recorded.
func TestAdminFailoverNativeCommitDeadlineControls(t *testing.T) {
	for _, mode := range []string{"early_cancel_before_dispatch", "queued_admission_expiry"} {
		t.Run(mode, func(t *testing.T) {
			f := newAdminNativeCommitFixture(t)
			parent, cancel := context.WithCancel(t.Context())
			defer cancel()
			capture, drain := attachOutcomeHistory(t, f.svc)

			var released <-chan error
			attempts := 0
			f.svc.SetPreCommitMigrationHookForTest(func() {
				attempts++
				switch mode {
				case "early_cancel_before_dispatch":
					cancel()
				case "queued_admission_expiry":
					released = holdSoleSQLiteConnection(t, f.svc)
				}
			})
			t.Cleanup(func() { f.svc.SetPreCommitMigrationHookForTest(nil) })

			waitsBefore := f.svc.db.SQLDB().Stats().WaitCount
			started := time.Now()
			disableErr := f.svc.DisableBackend(parent, f.sourceSrv)
			elapsed := time.Since(started)
			if released != nil {
				if relErr := <-released; relErr != nil {
					t.Fatalf("release fixture SQLite connection: %v", relErr)
				}
			}
			waits := f.svc.db.SQLDB().Stats().WaitCount - waitsBefore
			if disableErr != nil {
				t.Fatalf("DisableBackend(%d): %v", f.sourceSrv, disableErr)
			}
			if attempts != 1 {
				t.Fatalf("commit attempts=%d, want one proposal attempt", attempts)
			}
			if mode == "early_cancel_before_dispatch" {
				if parent.Err() == nil {
					t.Fatal("fixture did not cancel the caller before commit")
				}
			} else {
				if parent.Err() != nil {
					t.Fatalf("parent unexpectedly canceled: %v", parent.Err())
				}
				if waits < 1 {
					t.Fatal("fixture did not establish a SQLite connection wait")
				}
				if elapsed < adminDestinationWriteTimeout || elapsed > adminDestinationWriteTimeout+4*time.Second {
					t.Fatalf("forward SQL budget did not bound the transfer: elapsed=%s budget=%s", elapsed, adminDestinationWriteTimeout)
				}
			}

			f.assertCoherentPlacement(t, mode, f.sourceID, f.targetID, 1, 0)
			if got := f.svc.sessionMgr.LifecycleVersion(); got != f.version {
				t.Fatalf("%s: lifecycle version=%d, want unchanged %d", mode, got, f.version)
			}
			f.clock.Advance(viewerSampleWindow + time.Millisecond)
			readCoherentAdminFailoverStage(t, mode, f.svc, f.sess, f.sourceID, f.targetID)
			drain()
			history, err := f.svc.db.ListNotificationHistory(t.Context(), 10)
			if err != nil || len(history) != 1 || len(capture.outcomes) != 1 {
				t.Fatalf("%s: read failover outcome: err=%v history=%d emitted=%d", mode, err, len(history), len(capture.outcomes))
			}
			outcome := capture.outcomes[0]
			if outcome.Decision != "partial" || outcome.Migrated != 0 || outcome.Stranded != 1 {
				t.Fatalf("%s: outcome=%+v, want partial 0 moved / 1 stranded", mode, outcome)
			}
			if history[0].Event.Type != "failover.partial" ||
				!strings.HasPrefix(history[0].Event.Detail, "0 session(s) moved and 1 remained on the failed backend.") {
				t.Fatalf("%s: history=%s (%q), want partial with zero moved and one stranded", mode, history[0].Event.Type, history[0].Event.Detail)
			}
			t.Logf("%s: elapsed=%s SQL_waits=%d parent=%v outcome=%s moved=%d stranded=%d history=%s",
				mode, elapsed, waits, parent.Err(), outcome.Decision, outcome.Migrated, outcome.Stranded, history[0].Event.Type)
		})
	}
}
