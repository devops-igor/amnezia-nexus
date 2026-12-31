package vpn

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/loadbalancer"
)

// The administrative connected transfer derives a five-second forward budget
// for the joined destination check, the source-conditional UPDATE and the
// compensation path. The fixture reserves the sole production SQLite connection
// past that budget and grants it 250 ms late, so a transfer that still captures
// the parent request context would wait for the grant and commit a late move
// and a durable success after the accepted boundary.
const fixtureForwardReleaseDelay = 250 * time.Millisecond

// holdSoleSQLiteConnection reserves the fixture's only pooled SQLite connection
// and schedules its close after the administrative write budget plus the late
// grant delay. The production shutdown path sets MaxOpenConns(1), so this is a
// real database/sql connection wait and not a held Go mutex. The returned
// channel carries conn.Close's result once the grant fires.
func holdSoleSQLiteConnection(t *testing.T, svc *Service) <-chan error {
	t.Helper()
	if got := svc.db.SQLDB().Stats().MaxOpenConnections; got != 1 {
		t.Fatalf("fixture connection pool max=%d, want production value 1", got)
	}
	holdCtx, cancelHold := context.WithTimeout(t.Context(), time.Second)
	conn, err := svc.db.SQLDB().Conn(holdCtx)
	cancelHold()
	if err != nil {
		t.Fatalf("reserve fixture SQLite connection: %v", err)
	}
	released := make(chan error, 1)
	timer := time.NewTimer(adminDestinationWriteTimeout + fixtureForwardReleaseDelay)
	go func() {
		<-timer.C
		released <- conn.Close()
	}()
	return released
}

// TestAdminFailoverForwardSQLDeadline drives the real administrative drain
// through DisableBackend, real SQLite, the real planner and the real failover
// notification producer. The ordinary path commits once onto the target. The
// earlier-cancellation and expired-budget paths both keep the source disable
// and the connected session on the source: a refused transfer writes no target
// placement, durable row, route, gauge, affinity or success history, and the
// fresh shared viewer surfaces agree on the source.
func TestAdminFailoverForwardSQLDeadline(t *testing.T) {
	for _, mode := range []string{
		"ordinary",
		"earlier_caller_cancellation",
		"local_budget_expires_before_SQL_admission",
	} {
		t.Run(mode, func(t *testing.T) {
			svc, sess, targetID, _ := newAdminFailoverFixture(t)
			parent, cancel := context.WithCancel(t.Context())
			defer cancel()
			sourceID := sess.BackendTunnelID
			source, err := svc.pool.GetTunnelByID(sourceID)
			if err != nil {
				t.Fatalf("source tunnel %d: %v", sourceID, err)
			}
			capture, drain := attachOutcomeHistory(t, svc)

			var released <-chan error
			attempts := 0
			svc.SetPreCommitMigrationHookForTest(func() {
				attempts++
				switch mode {
				case "earlier_caller_cancellation":
					cancel()
				case "local_budget_expires_before_SQL_admission":
					released = holdSoleSQLiteConnection(t, svc)
				}
			})
			t.Cleanup(func() { svc.SetPreCommitMigrationHookForTest(nil) })

			waitsBefore := svc.db.SQLDB().Stats().WaitCount
			started := time.Now()
			disableErr := svc.DisableBackend(parent, source.ServerID)
			elapsed := time.Since(started)
			if released != nil {
				if relErr := <-released; relErr != nil {
					t.Fatalf("release fixture SQLite connection: %v", relErr)
				}
			}
			waits := svc.db.SQLDB().Stats().WaitCount - waitsBefore

			if disableErr != nil {
				t.Fatalf("DisableBackend(%d): %v", source.ServerID, disableErr)
			}
			if attempts != 1 {
				t.Fatalf("commit attempts = %d, want one proposal attempt", attempts)
			}
			if mode == "earlier_caller_cancellation" {
				if parent.Err() == nil {
					t.Fatal("fixture did not cancel the caller before commit")
				}
			} else if parent.Err() != nil {
				t.Fatalf("parent unexpectedly canceled: %v", parent.Err())
			}
			disabled, err := svc.pool.GetTunnelByID(sourceID)
			if err != nil || disabled == nil || disabled.Enabled {
				t.Fatalf("source disable was not retained: enabled=%t err=%v", disabled != nil && disabled.Enabled, err)
			}
			target, err := svc.pool.GetTunnelByID(targetID)
			if err != nil || target == nil || !target.Enabled || target.Status != models.TunnelStatusActive {
				t.Fatalf("destination eligibility changed independently: err=%v", err)
			}

			// The deadline penalty applies only to the expired-budget arm; the
			// ordinary and canceled arms are bounded controls.
			if mode == "local_budget_expires_before_SQL_admission" {
				if waits < 1 {
					t.Fatal("fixture did not establish a SQLite connection wait")
				}
				if elapsed < adminDestinationWriteTimeout || elapsed > adminDestinationWriteTimeout+4*time.Second {
					t.Fatalf("forward SQL budget did not bound the transfer: elapsed=%s budget=%s", elapsed, adminDestinationWriteTimeout)
				}
			}

			wantBackend, wantFrom, wantTo := targetID, 0, 1
			wantMoved, wantStranded, wantDecision, wantHistory := 1, 0, "success", "failover.succeeded"
			if mode != "ordinary" {
				wantBackend, wantFrom, wantTo = sourceID, 1, 0
				wantMoved, wantStranded, wantDecision, wantHistory = 0, 1, "partial", "failover.partial"
			}

			row, err := svc.db.GetVPNSessionByID(t.Context(), sess.ID)
			if err != nil || row == nil {
				t.Fatalf("durable session unreadable: %v", err)
			}
			live, ok := svc.sessionMgr.GetSessionSnapshotByID(sess.ID)
			if !ok {
				t.Fatal("live session missing")
			}
			var routeBackend int64
			for _, route := range svc.forwarder.InspectRoutes() {
				if route.SessionID == sess.ID {
					routeBackend = route.BackendTunnelID
				}
			}
			from, to := tunnelPoolConnections(t, svc, source.ID), tunnelPoolConnections(t, svc, targetID)
			affinity, affinityOK := svc.stickyMgr.GetPeerAffinity(sess.PeerPublicKey)

			drain()
			history, err := svc.db.ListNotificationHistory(t.Context(), 10)
			if err != nil {
				t.Fatalf("ListNotificationHistory: %v", err)
			}
			if len(capture.outcomes) != 1 {
				t.Fatalf("outcomes = %+v, want one terminal outcome", capture.outcomes)
			}
			outcome := capture.outcomes[0]
			if len(history) != 1 {
				t.Fatalf("history = %+v, want one terminal event", history)
			}
			t.Logf("mode=%s budget=%s elapsed_to_disable_return=%s SQL_waits=%d parent=%v row/live/route=%d/%d/%d gauges=%d/%d affinity=%d/%t decision=%s moved=%d stranded=%d history=%s detail=%q",
				mode, adminDestinationWriteTimeout, elapsed, waits, parent.Err(),
				row.BackendTunnelID, live.BackendTunnelID, routeBackend, from, to, affinity, affinityOK,
				outcome.Decision, outcome.Migrated, outcome.Stranded, history[0].Event.Type, history[0].Event.Detail)

			if row.ID != sess.ID || row.PeerPublicKey != sess.PeerPublicKey || row.AssignedIP != sess.AssignedIP ||
				row.BackendTunnelID != wantBackend || row.Status != "connected" {
				t.Fatalf("durable placement = %+v, want same session on backend %d connected", row, wantBackend)
			}
			if live.ID != sess.ID || live.PeerPublicKey != sess.PeerPublicKey || live.AssignedIP != sess.AssignedIP ||
				live.BackendTunnelID != wantBackend || live.Status != "connected" {
				t.Fatalf("live placement = %+v, want same session on backend %d connected", live, wantBackend)
			}
			if routeBackend != wantBackend {
				t.Fatalf("forwarder route backend = %d, want %d", routeBackend, wantBackend)
			}
			if from != wantFrom || to != wantTo {
				t.Fatalf("gauges source/target = %d/%d, want %d/%d", from, to, wantFrom, wantTo)
			}
			if !affinityOK || affinity != wantBackend {
				t.Fatalf("affinity = %d/%t, want backend %d", affinity, affinityOK, wantBackend)
			}
			if outcome.Decision != wantDecision || outcome.Migrated != wantMoved || outcome.Stranded != wantStranded {
				t.Fatalf("outcome = %+v, want decision=%s moved=%d stranded=%d", outcome, wantDecision, wantMoved, wantStranded)
			}
			if history[0].Event.Type != wantHistory {
				t.Fatalf("history event = %s (%q), want %s", history[0].Event.Type, history[0].Event.Detail, wantHistory)
			}
			for _, item := range history {
				if item.Event.Type == "failover.succeeded" && wantHistory != "failover.succeeded" {
					t.Fatalf("refused transfer wrote success history: %+v", item)
				}
			}
			if wantHistory == "failover.partial" {
				if !strings.HasPrefix(history[0].Event.Detail, "0 session(s) moved and 1 remained on the failed backend.") {
					t.Fatalf("partial history detail = %q, want zero moved and one stranded", history[0].Event.Detail)
				}
				readCoherentAdminFailoverStage(t, mode+" refusal", svc, sess, sourceID, targetID)
			} else if !strings.HasPrefix(history[0].Event.Detail, "1 session(s) moved to a healthy compatible backend.") {
				t.Fatalf("success history detail = %q, want one moved session", history[0].Event.Detail)
			}
		})
	}
}

// TestAdminFailoverForwardSQLDeadlineRefusesTransfer asserts the classification
// the full drain path relies on: the administrative transfer itself returns the
// propagated deadline error rather than a typed destination refusal (which the
// planner would answer by discarding the slot and selecting another
// destination). Every placement authority stays on the connected source and no
// failover outcome or history is produced.
func TestAdminFailoverForwardSQLDeadlineRefusesTransfer(t *testing.T) {
	svc, sess, targetID, _ := newAdminFailoverFixture(t)
	ctx := t.Context()
	sourceID := sess.BackendTunnelID
	target, err := svc.pool.GetTunnelByID(targetID)
	if err != nil {
		t.Fatalf("target tunnel %d: %v", targetID, err)
	}
	capture, drain := attachOutcomeHistory(t, svc)
	versionBefore := svc.sessionMgr.LifecycleVersion()

	attempts := 0
	var released <-chan error
	svc.SetPreCommitMigrationHookForTest(func() {
		attempts++
		if released != nil {
			t.Fatal("administrative transfer retried after the deadline error")
		}
		released = holdSoleSQLiteConnection(t, svc)
	})
	t.Cleanup(func() { svc.SetPreCommitMigrationHookForTest(nil) })

	transfer := loadbalancer.FailoverTransfer{
		Source: loadbalancer.FailoverSessionRef{
			ID:              sess.ID,
			PeerPublicKey:   sess.PeerPublicKey,
			BackendTunnelID: sourceID,
		},
		Target:       target,
		SourceFamily: models.ProtocolAWG,
	}
	waitsBefore := svc.db.SQLDB().Stats().WaitCount
	started := time.Now()
	commitErr := svc.commitAdminFailoverTransfer(ctx, transfer)
	elapsed := time.Since(started)
	if released == nil {
		t.Fatal("administrative commit did not reach the pre-commit boundary")
	}
	if relErr := <-released; relErr != nil {
		t.Fatalf("release fixture SQLite connection: %v", relErr)
	}
	waits := svc.db.SQLDB().Stats().WaitCount - waitsBefore

	if !errors.Is(commitErr, context.DeadlineExceeded) {
		t.Fatalf("administrative transfer error = %v, want context.DeadlineExceeded", commitErr)
	}
	if errors.Is(commitErr, database.ErrMigrationCommitUncertain) {
		t.Fatalf("queued-admission deadline was misclassified as an uncertain commit outcome: %v", commitErr)
	}
	if errors.Is(commitErr, database.ErrDestinationRefused) {
		t.Fatal("deadline error was misclassified as a destination refusal")
	}
	if attempts != 1 {
		t.Fatalf("commit attempts = %d, want 1", attempts)
	}
	if waits < 1 {
		t.Fatal("fixture did not establish a SQLite connection wait")
	}
	if elapsed < adminDestinationWriteTimeout || elapsed > adminDestinationWriteTimeout+4*time.Second {
		t.Fatalf("forward SQL budget did not bound the transfer: elapsed=%s budget=%s", elapsed, adminDestinationWriteTimeout)
	}
	if got := svc.sessionMgr.LifecycleVersion(); got != versionBefore {
		t.Fatalf("refused transfer moved lifecycle version %d -> %d", versionBefore, got)
	}
	assertUnchangedRefusedPlacement(t, svc, sess, sourceID, targetID, versionBefore)
	readCoherentAdminFailoverStage(t, "deadline transfer refusal", svc, sess, sourceID, targetID)

	drain()
	if len(capture.outcomes) != 0 {
		t.Fatalf("direct refused transfer produced outcomes: %+v", capture.outcomes)
	}
	history, err := svc.db.ListNotificationHistory(ctx, 10)
	if err != nil {
		t.Fatalf("ListNotificationHistory: %v", err)
	}
	if len(history) != 0 {
		t.Fatalf("refused transfer wrote notification history: %+v", history)
	}
	t.Logf("deadline refusal: elapsed=%s SQL_waits=%d error=%v", elapsed, waits, commitErr)
}
