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

// nativeCommitProbe stages the deterministic native-commit expiry used by the
// uncertain-settlement regressions: the first SQLite commit after the pre-commit
// boundary is delayed until the administrative forward budget has expired,
// without vetoing or rewriting the transaction.
type nativeCommitProbe struct {
	preCalls int
	calls    int
	start    time.Time
	entered  time.Time
	released time.Time
	expire   bool
}

func stageNativeCommitProbe(t *testing.T, f *adminNativeCommitFixture, expire bool) *nativeCommitProbe {
	t.Helper()
	p := &nativeCommitProbe{expire: expire}
	f.svc.SetPreCommitMigrationHookForTest(func() {
		p.preCalls++
		p.start = time.Now()
		registerSQLiteCommitHook(t, f.svc, func() int32 {
			p.calls++
			if p.calls == 1 {
				p.entered = time.Now()
				if p.expire {
					timer := time.NewTimer(time.Until(p.start.Add(adminDestinationWriteTimeout + 250*time.Millisecond)))
					<-timer.C
				}
				p.released = time.Now()
			}
			return 0
		})
	})
	t.Cleanup(func() {
		f.svc.SetPreCommitMigrationHookForTest(nil)
		registerSQLiteCommitHook(t, f.svc, nil)
	})
	return p
}

func (p *nativeCommitProbe) assertStaged(t *testing.T, parentErr error) {
	t.Helper()
	if p.preCalls != 1 {
		t.Fatalf("pre-commit attempts=%d, want exactly one proposal attempt", p.preCalls)
	}
	if p.calls == 0 || p.entered.Sub(p.start) >= adminDestinationWriteTimeout || parentErr != nil {
		t.Fatalf("failed to stage native commit inside the forward budget: calls=%d entry=%v parent=%v", p.calls, p.entered.Sub(p.start), parentErr)
	}
	if p.expire && p.released.Sub(p.start) <= adminDestinationWriteTimeout {
		t.Fatalf("fixture released the native commit before the forward deadline: %v", p.released.Sub(p.start))
	}
}

// assertUncertainNotPublished asserts that a failed settlement published
// nothing: the live session, route, affinity and pool gauges stay on the
// source, and the lifecycle version is unchanged. The durable row may still be
// on the target - that split is exactly what the uncertain outcome reports - so
// it is read independently and asserted separately.
func (f *adminNativeCommitFixture) assertUncertainNotPublished(t *testing.T, label string) {
	t.Helper()
	live, ok := f.svc.sessionMgr.GetSessionSnapshotByID(f.sess.ID)
	if !ok || live.BackendTunnelID != f.sourceID || live.Status != "connected" {
		t.Fatalf("%s: uncertain settlement published live placement: live=%+v ok=%t", label, live, ok)
	}
	var routeBackend int64
	for _, route := range f.svc.forwarder.InspectRoutes() {
		if route.SessionID == f.sess.ID {
			routeBackend = route.BackendTunnelID
		}
	}
	if routeBackend != f.sourceID {
		t.Fatalf("%s: uncertain settlement published forwarder route backend=%d, want %d", label, routeBackend, f.sourceID)
	}
	affinity, affinityOK := f.svc.stickyMgr.GetPeerAffinity(f.sess.PeerPublicKey)
	if !affinityOK || affinity != f.sourceID {
		t.Fatalf("%s: uncertain settlement published affinity=%d/%t, want %d", label, affinity, affinityOK, f.sourceID)
	}
	if got := tunnelPoolConnections(t, f.svc, f.sourceID); got != 1 {
		t.Fatalf("%s: uncertain settlement changed source gauge=%d, want 1", label, got)
	}
	if got := tunnelPoolConnections(t, f.svc, f.targetID); got != 0 {
		t.Fatalf("%s: uncertain settlement charged target gauge=%d, want 0", label, got)
	}
	if got := f.svc.sessionMgr.LifecycleVersion(); got != f.version {
		t.Fatalf("%s: uncertain settlement moved lifecycle version %d -> %d", label, f.version, got)
	}
}

// assertDurableLandedOnTarget reads the pinned connected row on both the writer
// connection and a separate read-only WAL handle. Both failure modes of the
// bounded settlement happen after the ambiguous UPDATE already committed to the
// target, so the durable move is real while nothing was published.
func (f *adminNativeCommitFixture) assertDurableLandedOnTarget(t *testing.T, label string) {
	t.Helper()
	ctx := t.Context()
	row, err := f.svc.db.GetVPNSessionByID(ctx, f.sess.ID)
	if err != nil || row == nil {
		t.Fatalf("%s: read durable placement: row=%+v err=%v", label, row, err)
	}
	if row.BackendTunnelID != f.targetID || row.Status != "connected" {
		t.Fatalf("%s: durable row backend=%d status=%q, want target %d connected", label, row.BackendTunnelID, row.Status, f.targetID)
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
	if independent.BackendTunnelID != f.targetID || independent.Status != "connected" {
		t.Fatalf("%s: independent WAL read-back backend=%d status=%q, want target %d connected", label, independent.BackendTunnelID, independent.Status, f.targetID)
	}
}

// TestAdminFailoverNativeCommitSettlementFailureIsUncertain drives the real
// administrative drain when the ambiguous forward commit cannot be settled:
// the bounded read-back or the conditional restoration fails deterministically.
// The session is neither a moved receipt nor a cleanly stranded refusal, so
// the service must not record a failover outcome or durable history event, and
// must not publish live placement, route, affinity or gauges.
func TestAdminFailoverNativeCommitSettlementFailureIsUncertain(t *testing.T) {
	for _, mode := range []string{"read_back_failure", "restore_failure"} {
		t.Run(mode, func(t *testing.T) {
			f := newAdminNativeCommitFixture(t)
			ctx := t.Context()
			capture, drain := attachOutcomeHistory(t, f.svc)
			settleErr := errors.New("fixture settlement " + mode + " failed")
			if mode == "read_back_failure" {
				database.SetMigrationSettleFailureForTest(settleErr, nil)
			} else {
				database.SetMigrationSettleFailureForTest(nil, settleErr)
			}
			t.Cleanup(func() { database.SetMigrationSettleFailureForTest(nil, nil) })
			probe := stageNativeCommitProbe(t, f, true)

			disableErr := f.svc.DisableBackend(ctx, f.sourceSrv)
			f.svc.SetPreCommitMigrationHookForTest(nil)
			registerSQLiteCommitHook(t, f.svc, nil)
			database.SetMigrationSettleFailureForTest(nil, nil)
			if !errors.Is(disableErr, database.ErrMigrationCommitUncertain) {
				t.Fatalf("DisableBackend(%d) = %v, want the uncertain drain error propagated", f.sourceSrv, disableErr)
			}
			if !strings.Contains(disableErr.Error(), settleErr.Error()) {
				t.Fatalf("DisableBackend(%d) error = %v, want the settlement cause %q", f.sourceSrv, disableErr, settleErr)
			}
			probe.assertStaged(t, ctx.Err())

			f.assertUncertainNotPublished(t, mode)
			f.assertDurableLandedOnTarget(t, mode)
			drain()
			if len(capture.outcomes) != 0 {
				t.Fatalf("%s: uncertain settlement recorded a failover outcome: %+v", mode, capture.outcomes)
			}
			history, err := f.svc.db.ListNotificationHistory(ctx, 10)
			if err != nil || len(history) != 0 {
				t.Fatalf("%s: uncertain settlement recorded failover history: history=%+v err=%v", mode, history, err)
			}
			t.Logf("%s: entered=%s released=%s live/route/affinity/source-gauge all on source %d; durable row read back on target %d; outcomes=%d history=%d",
				mode, probe.entered.Sub(probe.start), probe.released.Sub(probe.start), f.sourceID, f.targetID, len(capture.outcomes), len(history))
		})
	}
}

// TestAdminFailoverNativeCommitUncertainReturnsDistinctError asserts the
// administrative transfer itself reports a distinct uncertain-outcome error,
// never a destination refusal and never a stale-session classification, and
// does not retry or publish.
func TestAdminFailoverNativeCommitUncertainReturnsDistinctError(t *testing.T) {
	for _, mode := range []string{"read_back_failure", "restore_failure"} {
		t.Run(mode, func(t *testing.T) {
			f := newAdminNativeCommitFixture(t)
			ctx := t.Context()
			target, err := f.svc.pool.GetTunnelByID(f.targetID)
			if err != nil || target == nil {
				t.Fatalf("target tunnel %d: %v", f.targetID, err)
			}
			settleErr := errors.New("fixture settlement " + mode + " failed")
			if mode == "read_back_failure" {
				database.SetMigrationSettleFailureForTest(settleErr, nil)
			} else {
				database.SetMigrationSettleFailureForTest(nil, settleErr)
			}
			t.Cleanup(func() { database.SetMigrationSettleFailureForTest(nil, nil) })
			probe := stageNativeCommitProbe(t, f, true)

			transfer := loadbalancer.FailoverTransfer{
				Source: loadbalancer.FailoverSessionRef{
					ID:              f.sess.ID,
					PeerPublicKey:   f.sess.PeerPublicKey,
					BackendTunnelID: f.sourceID,
				},
				Target:       target,
				SourceFamily: models.ProtocolAWG,
			}
			commitErr := f.svc.commitAdminFailoverTransfer(ctx, transfer)
			f.svc.SetPreCommitMigrationHookForTest(nil)
			registerSQLiteCommitHook(t, f.svc, nil)
			database.SetMigrationSettleFailureForTest(nil, nil)
			probe.assertStaged(t, ctx.Err())

			if !errors.Is(commitErr, database.ErrMigrationCommitUncertain) {
				t.Fatalf("%s: error=%v, want ErrMigrationCommitUncertain", mode, commitErr)
			}
			if errors.Is(commitErr, database.ErrDestinationRefused) || errors.Is(commitErr, database.ErrDestinationProviderAbsent) {
				t.Fatalf("%s: uncertain outcome misclassified as a destination refusal: %v", mode, commitErr)
			}
			if errors.Is(commitErr, loadbalancer.ErrSessionNotCurrent) {
				t.Fatalf("%s: uncertain outcome misclassified as a stale session: %v", mode, commitErr)
			}
			f.assertUncertainNotPublished(t, mode)
			f.assertDurableLandedOnTarget(t, mode)
			t.Logf("%s: error=%v", mode, commitErr)
		})
	}
}

// TestAdminFailoverEarlyCancelIsNotUncertain keeps the early-cancel control
// beside the uncertain regressions: a caller canceled before any durable
// attempt is an ordinary clean refusal, never an uncertain commit outcome.
func TestAdminFailoverEarlyCancelIsNotUncertain(t *testing.T) {
	f := newAdminNativeCommitFixture(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	target, err := f.svc.pool.GetTunnelByID(f.targetID)
	if err != nil || target == nil {
		t.Fatalf("target tunnel %d: %v", f.targetID, err)
	}
	transfer := loadbalancer.FailoverTransfer{
		Source: loadbalancer.FailoverSessionRef{
			ID:              f.sess.ID,
			PeerPublicKey:   f.sess.PeerPublicKey,
			BackendTunnelID: f.sourceID,
		},
		Target:       target,
		SourceFamily: models.ProtocolAWG,
	}
	commitErr := f.svc.commitAdminFailoverTransfer(ctx, transfer)
	if commitErr == nil {
		t.Fatal("canceled caller unexpectedly committed")
	}
	if errors.Is(commitErr, database.ErrMigrationCommitUncertain) {
		t.Fatalf("early cancel misclassified as an uncertain commit outcome: %v", commitErr)
	}
	if !errors.Is(commitErr, context.Canceled) && !strings.Contains(commitErr.Error(), "context canceled") {
		t.Fatalf("early cancel error=%v, want context cancellation", commitErr)
	}
	f.assertCoherentPlacement(t, "early cancel", f.sourceID, f.targetID, 1, 0)
	if got := f.svc.sessionMgr.LifecycleVersion(); got != f.version {
		t.Fatalf("early cancel moved lifecycle version %d -> %d", f.version, got)
	}
	t.Logf("early cancel: error=%v", commitErr)
}
