package vpn

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/notifications"
)

func TestAdminFailoverPlanningRefusalReportsRemainingConnectedSession(t *testing.T) {
	f := newFailoverFixture(t)
	ctx := t.Context()
	rec := &recordingFailoverNotifier{}
	f.svc.SetFailoverOutcomeNotifier(rec)
	// Every alternative is provider-confirmed absent before the operation: the
	// planner refuses early without selecting or committing any destination.
	f.markAbsent(t, f.first)
	f.markAbsent(t, f.second)

	if err := f.svc.DisableBackend(ctx, f.source.ServerID); err != nil {
		t.Fatalf("DisableBackend: %v", err)
	}
	liveSource, err := f.svc.pool.GetTunnelByID(f.source.ID)
	if err != nil || liveSource.Enabled {
		t.Fatalf("source disable did not persist: enabled=%t err=%v", liveSource != nil && liveSource.Enabled, err)
	}
	assertAdminFailoverPlacement(t, "planning refusal", f.svc, *f.sess, f.source.ID, f.first.ID)
	if got := tunnelPoolConnections(t, f.svc, f.second.ID); got != 0 {
		t.Fatalf("alternative counter=%d, want 0", got)
	}
	if !f.routedTo(t, f.source) {
		t.Fatal("planning refusal changed the live route")
	}
	if len(rec.outcomes) != 1 {
		t.Fatalf("outcomes = %+v, want one truthful partial outcome", rec.outcomes)
	}
	if out := rec.outcomes[0]; out.Decision != "partial" || out.Migrated != 0 || out.Stranded != 1 {
		t.Fatalf("outcome = %+v, want partial with 0 moved and the remaining connected session counted", out)
	}
}

// capturingOutcomeNotifier records the authoritative failover outcomes the
// service emits and forwards them to the real notification producer.
type capturingOutcomeNotifier struct {
	outcomes []models.FailoverOutcome
	next     FailoverOutcomeNotifier
}

func (c *capturingOutcomeNotifier) NotifyFailoverOutcome(outcome models.FailoverOutcome) {
	c.outcomes = append(c.outcomes, outcome)
	if c.next != nil {
		c.next.NotifyFailoverOutcome(outcome)
	}
}

// attachOutcomeHistory installs the real failover producer (real transition and
// history SQLite, no delivery worker) and returns the outcome capture and a
// drain helper that runs the producer's owned bounded drain synchronously.
func attachOutcomeHistory(t *testing.T, svc *Service) (*capturingOutcomeNotifier, func()) {
	t.Helper()
	producer := notifications.NewFailoverProducer(svc.db, notifications.NewService(svc.db, notifications.Options{}))
	capture := &capturingOutcomeNotifier{next: producer}
	svc.SetFailoverOutcomeNotifier(capture)
	drain := func() {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := producer.Start(ctx); err != nil {
			t.Fatalf("drain failover producer: %v", err)
		}
	}
	return capture, drain
}

// TestAdminFailoverOutcomeRecordsOnlyCommittedConnectedTransfers promotes the
// retained idle-hint witness into the normal checks: a successful idle hint
// change publishes no active migration receipt, no durable history and no
// failover transition, while a genuine connected move still records exactly one
// moved session. A mixed active+idle drain counts one, not two.
func TestAdminFailoverOutcomeRecordsOnlyCommittedConnectedTransfers(t *testing.T) {
	t.Run("genuine_connected_move", func(t *testing.T) {
		ctx := t.Context()
		svc, sess, targetID, _ := newAdminFailoverFixture(t)
		sourceID := sess.BackendTunnelID
		source, err := svc.pool.GetTunnelByID(sourceID)
		if err != nil {
			t.Fatal(err)
		}
		capture, drain := attachOutcomeHistory(t, svc)
		if err := svc.DisableBackend(ctx, source.ServerID); err != nil {
			t.Fatal(err)
		}
		drain()
		assertAdminFailoverPlacement(t, "genuine migration", svc, sess, targetID, sourceID)
		history, err := svc.db.ListNotificationHistory(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(history) != 1 || history[0].Event.Type != "failover.succeeded" ||
			!strings.HasPrefix(history[0].Event.Detail, "1 session(s) moved") ||
			history[0].Delivery.Status != models.NotificationDeliverySuppressed {
			t.Fatalf("real active move must create one history-only success: %+v", history)
		}
		if len(capture.outcomes) != 1 || capture.outcomes[0].Migrated != 1 || capture.outcomes[0].Stranded != 0 || capture.outcomes[0].Decision != "success" {
			t.Fatalf("outcome = %+v, want one moved session reported once", capture.outcomes)
		}
		t.Logf("active control: event=%s detail=%q", history[0].Event.Type, history[0].Event.Detail)
	})

	t.Run("idle_hint_only", func(t *testing.T) {
		ctx := t.Context()
		svc, sess, targetID, _ := newAdminFailoverFixture(t)
		sourceID := sess.BackendTunnelID
		source, err := svc.pool.GetTunnelByID(sourceID)
		if err != nil {
			t.Fatal(err)
		}
		// The ordinary idle sweep reaps the session and leaves only the source hint.
		svc.sessionMgr.SetSessionLastSeen(sess.PeerPublicKey, time.Now().Add(-4*time.Minute))
		swept, err := svc.SweepTimedOutSessions(ctx)
		if err != nil || len(swept) != 1 || swept[0].ID != sess.ID {
			t.Fatalf("ordinary sweep: count=%d err=%v", len(swept), err)
		}
		if got, ok := svc.stickyMgr.GetPeerAffinity(sess.PeerPublicKey); !ok || got != sourceID {
			t.Fatalf("ordinary admission/reap must leave source hint: %d/%t", got, ok)
		}
		lifecycleBefore := svc.sessionMgr.LifecycleVersion()
		capture, drain := attachOutcomeHistory(t, svc)
		if err := svc.DisableBackend(ctx, source.ServerID); err != nil {
			t.Fatal(err)
		}
		drain()

		if got, ok := svc.stickyMgr.GetPeerAffinity(sess.PeerPublicKey); !ok || got != targetID {
			t.Fatalf("idle hint did not move: %d/%t, want %d", got, ok, targetID)
		}
		rows, err := svc.db.GetActiveVPNSessions(ctx)
		if err != nil || len(rows) != 0 || svc.sessionMgr.ActiveCount() != 0 ||
			tunnelPoolConnections(t, svc, targetID) != 0 || svc.forwarder.RouteSessionID(sess.PeerPublicKey) != "" {
			t.Fatalf("idle terminal placement unexpectedly populated: rows=%d err=%v active=%d target=%d route=%q",
				len(rows), err, svc.sessionMgr.ActiveCount(), tunnelPoolConnections(t, svc, targetID), svc.forwarder.RouteSessionID(sess.PeerPublicKey))
		}
		if got := svc.sessionMgr.LifecycleVersion(); got != lifecycleBefore {
			t.Fatalf("idle hint move changed lifecycle version %d -> %d", lifecycleBefore, got)
		}
		if len(capture.outcomes) != 0 {
			t.Fatalf("idle hint move emitted active outcomes: %+v", capture.outcomes)
		}
		if written, generation, found, err := svc.db.ReadNotificationProducerState(ctx, "failover", strconv.FormatInt(sourceID, 10)); err != nil || found {
			t.Fatalf("idle hint move advanced the failover transition state: found=%t generation=%d written=%q err=%v", found, generation, written, err)
		}
		history, err := svc.db.ListNotificationHistory(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(history) != 0 {
			t.Fatalf("zero transfers, but durable history records %s %q (delivery=%s)",
				history[0].Event.Type, history[0].Event.Detail, history[0].Delivery.Status)
		}

		// The next genuine admission uses the new hint and counts once.
		successor, chosen, err := svc.HandleIncomingPeerForTest(ctx, sess.PeerPublicKey)
		if err != nil || successor == nil || chosen == nil {
			t.Fatalf("admission after idle hint move: sess=%+v backend=%+v err=%v", successor, chosen, err)
		}
		if chosen.ID != targetID {
			t.Fatalf("admission chose backend %d, want moved hint %d", chosen.ID, targetID)
		}
		if got := tunnelPoolConnections(t, svc, targetID); got != 1 {
			t.Fatalf("target counter=%d after admission, want 1", got)
		}
		if got := tunnelPoolConnections(t, svc, sourceID); got != 0 {
			t.Fatalf("source counter=%d after admission, want 0", got)
		}
		row, err := svc.db.GetVPNSessionByID(ctx, successor.ID)
		if err != nil || row == nil || row.BackendTunnelID != targetID {
			t.Fatalf("admitted durable row: row=%+v err=%v", row, err)
		}
	})

	t.Run("mixed_active_and_idle", func(t *testing.T) {
		ctx := t.Context()
		f := newFailoverFixture(t)
		// One connected session plus one idle peer whose only state is a hint on
		// the source.
		const idlePeer = "idle-hint-peer-0000000002"
		f.svc.stickyMgr.AssignPeerAffinity(idlePeer, f.source.ID)
		capture, drain := attachOutcomeHistory(t, f.svc)
		if err := f.svc.DisableBackend(ctx, f.source.ServerID); err != nil {
			t.Fatalf("DisableBackend: %v", err)
		}
		drain()

		// The connected session moved once and the idle hint moved off the source,
		// without creating any second session.
		rows, err := f.svc.db.GetActiveVPNSessions(ctx)
		if err != nil || len(rows) != 1 || rows[0].ID != f.sess.ID || rows[0].BackendTunnelID != f.first.ID {
			t.Fatalf("connected sessions after mixed drain: rows=%+v err=%v, want exactly %s on %d", rows, err, f.sess.ID, f.first.ID)
		}
		if !f.routedTo(t, f.first) {
			t.Fatal("connected session route did not move to the accepted destination")
		}
		if got := tunnelPoolConnections(t, f.svc, f.first.ID); got != 1 {
			t.Fatalf("accepted destination counter=%d, want 1", got)
		}
		if hint, ok := f.svc.stickyMgr.GetPeerAffinity(idlePeer); !ok || hint == f.source.ID {
			t.Fatalf("idle hint did not move off the source: %d/%t", hint, ok)
		}
		if len(capture.outcomes) != 1 {
			t.Fatalf("mixed drain emitted %d outcomes, want 1", len(capture.outcomes))
		}
		if out := capture.outcomes[0]; out.Decision != "success" || out.Migrated != 1 || out.Stranded != 0 {
			t.Fatalf("mixed outcome = %+v, want exactly one moved session and none stranded", out)
		}
		history, err := f.svc.db.ListNotificationHistory(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(history) != 1 || history[0].Event.Type != "failover.succeeded" ||
			!strings.HasPrefix(history[0].Event.Detail, "1 session(s) moved") {
			t.Fatalf("mixed active+idle history = %+v, want one moved session recorded once", history)
		}
	})

	t.Run("failed_active_read_does_not_move_hint_or_invent_history", func(t *testing.T) {
		ctx := t.Context()
		svc, sess, _, _ := newAdminFailoverFixture(t)
		sourceID := sess.BackendTunnelID
		source, err := svc.pool.GetTunnelByID(sourceID)
		if err != nil {
			t.Fatal(err)
		}
		svc.sessionMgr.SetSessionLastSeen(sess.PeerPublicKey, time.Now().Add(-4*time.Minute))
		swept, err := svc.SweepTimedOutSessions(ctx)
		if err != nil || len(swept) != 1 || swept[0].ID != sess.ID {
			t.Fatalf("ordinary sweep: count=%d err=%v", len(swept), err)
		}
		installFailoverStore(svc, func(context.Context, []models.VPNSession) error {
			return errors.New("fixture active-row read failure")
		})
		svc.stickyMgr.AssignPeerAffinity(sess.PeerPublicKey, sourceID)
		capture, drain := attachOutcomeHistory(t, svc)
		if err := svc.DisableBackend(ctx, source.ServerID); err != nil {
			t.Fatal(err)
		}
		drain()

		if got, ok := svc.stickyMgr.GetPeerAffinity(sess.PeerPublicKey); !ok || got != sourceID {
			t.Fatalf("failed active read moved the hint: %d/%t, want source %d", got, ok, sourceID)
		}
		if len(capture.outcomes) != 0 {
			t.Fatalf("failed active read invented an outcome: %+v", capture.outcomes)
		}
		history, err := svc.db.ListNotificationHistory(ctx, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(history) != 0 {
			t.Fatalf("failed active read invented durable history: %+v", history)
		}
	})
}
