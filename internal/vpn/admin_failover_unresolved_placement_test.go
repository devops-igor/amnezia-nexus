package vpn

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/ingress"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/loadbalancer"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/session"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/tunnel"
)

// unresolvedSplit is one real initial administrative drain whose forward
// SQLite commit landed on the target while the bounded reverse failed. Only the
// native timing and reverse failure are staged; the registry is never seeded.
type unresolvedSplit struct {
	f       *adminNativeCommitFixture
	capture *capturingOutcomeNotifier
	drain   func()
	probe   *nativeCommitProbe
}

func targetServerIDForFixture(t *testing.T, f *adminNativeCommitFixture) int64 {
	t.Helper()
	tun, err := f.svc.pool.GetTunnelByID(f.targetID)
	if err != nil || tun == nil {
		t.Fatalf("target tunnel %d: %v", f.targetID, err)
	}
	return tun.ServerID
}

// startUnresolvedSplit drives the real operation through the real service
// against a real SQLite WAL store and asserts the initial typed uncertainty.
func startUnresolvedSplit(t *testing.T, operation string) *unresolvedSplit {
	t.Helper()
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
	t.Cleanup(func() {
		f.svc.SetPreCommitMigrationHookForTest(nil)
		registerSQLiteCommitHook(t, f.svc, nil)
	})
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
	default:
		t.Fatalf("unknown operation %q", operation)
	}
	f.svc.SetPreCommitMigrationHookForTest(nil)
	registerSQLiteCommitHook(t, f.svc, nil)
	probe.assertStaged(t, ctx.Err())
	if !errors.Is(err, database.ErrMigrationCommitUncertain) {
		t.Fatalf("%s: result=%v, want confirmed ErrMigrationCommitUncertain", operation, err)
	}
	return &unresolvedSplit{f: f, capture: capture, drain: drain, probe: probe}
}

func independentReader(t *testing.T, f *adminNativeCommitFixture) *database.DB {
	t.Helper()
	reader, err := database.OpenReadOnly(f.journalPath)
	if err != nil {
		t.Fatalf("open independent read-only SQLite handle: %v", err)
	}
	t.Cleanup(func() { _ = reader.Close() })
	return reader
}

// assertSplitState reads every placement authority independently (writer row,
// separate read-only WAL handle, live manager, structural route inventory,
// affinity and both gauges from the pool and the reloaded store). A zero/absent
// target is asserted as such.
func assertSplitState(t *testing.T, f *adminNativeCommitFixture, label string, wantDurable, wantLive, wantRoute, wantAffinity int64, wantSourceGauge, wantTargetGauge int) {
	t.Helper()
	ctx := t.Context()
	reader := independentReader(t, f)
	durable, err := reader.GetVPNSessionByID(ctx, f.sess.ID)
	if err != nil {
		t.Fatalf("%s: independent durable read: %v", label, err)
	}
	if wantDurable == 0 {
		if durable != nil {
			t.Fatalf("%s: durable row still present on backend %d, want absent", label, durable.BackendTunnelID)
		}
	} else {
		if durable == nil || durable.BackendTunnelID != wantDurable || durable.Status != "connected" {
			t.Fatalf("%s: durable row=%+v, want connected on backend %d", label, durable, wantDurable)
		}
		// Non-placement columns stay exactly the accepted session identity.
		if durable.ID != f.sess.ID || durable.PeerPublicKey != f.sess.PeerPublicKey || durable.AssignedIP != f.sess.AssignedIP ||
			durable.UserID != f.sess.UserID || durable.Generation != f.sess.Generation || durable.ConnectionName != f.sess.ConnectionName {
			t.Fatalf("%s: durable non-placement columns changed: %+v", label, durable)
		}
	}
	live, liveOK := f.svc.sessionMgr.GetSessionSnapshotByID(f.sess.ID)
	if wantLive == 0 {
		if liveOK {
			t.Fatalf("%s: live session still present on backend %d", label, live.BackendTunnelID)
		}
	} else {
		if !liveOK || live.BackendTunnelID != wantLive || live.Status != "connected" {
			t.Fatalf("%s: live session=%+v ok=%t, want connected on backend %d", label, live, liveOK, wantLive)
		}
		if live.ID != f.sess.ID || live.PeerPublicKey != f.sess.PeerPublicKey || live.AssignedIP != f.sess.AssignedIP || live.UserID != f.sess.UserID {
			t.Fatalf("%s: live session identity changed: %+v", label, live)
		}
	}
	routeBackend := int64(0)
	for _, route := range f.svc.forwarder.StructuralRouteReferences() {
		if route.SessionID == f.sess.ID {
			routeBackend = route.BackendTunnelID
		}
	}
	if routeBackend != wantRoute {
		t.Fatalf("%s: live route backend=%d, want %d", label, routeBackend, wantRoute)
	}
	affinity, affinityOK := f.svc.stickyMgr.GetPeerAffinity(f.sess.PeerPublicKey)
	if wantAffinity == 0 {
		if affinityOK {
			t.Fatalf("%s: affinity=%d still set, want absent", label, affinity)
		}
	} else if !affinityOK || affinity != wantAffinity {
		t.Fatalf("%s: affinity=%d/%t, want %d", label, affinity, affinityOK, wantAffinity)
	}
	if got := tunnelPoolConnections(t, f.svc, f.sourceID); got != wantSourceGauge {
		t.Fatalf("%s: source pool gauge=%d, want %d", label, got, wantSourceGauge)
	}
	if got := tunnelPoolConnections(t, f.svc, f.targetID); got != wantTargetGauge {
		t.Fatalf("%s: target pool gauge=%d, want %d", label, got, wantTargetGauge)
	}
	srcRow, srcErr := reader.GetBackendTunnelByServerID(ctx, f.sourceSrv)
	tgtRow, tgtErr := reader.GetBackendTunnelByServerID(ctx, targetServerIDForFixture(t, f))
	if srcErr != nil || tgtErr != nil || srcRow == nil || tgtRow == nil {
		t.Fatalf("%s: independent gauge reload: src=%+v/%v tgt=%+v/%v", label, srcRow, srcErr, tgtRow, tgtErr)
	}
	if srcRow.ActiveConnections != wantSourceGauge || tgtRow.ActiveConnections != wantTargetGauge {
		t.Fatalf("%s: independently reloaded gauges=%d/%d, want %d/%d", label, srcRow.ActiveConnections, tgtRow.ActiveConnections, wantSourceGauge, wantTargetGauge)
	}
}

// assertLiveRegistryRecord pins the exact session-owned unresolved record.
func assertLiveRegistryRecord(t *testing.T, f *adminNativeCommitFixture, label string) session.UnresolvedPlacement {
	t.Helper()
	rec, ok := f.svc.sessionMgr.UnresolvedPlacement(f.sess.ID)
	if !ok {
		t.Fatalf("%s: no unresolved placement record for session %s", label, f.sess.ID)
	}
	if rec.SessionID != f.sess.ID || rec.Generation != f.sess.Generation || rec.PeerPublicKey != f.sess.PeerPublicKey {
		t.Fatalf("%s: record identity mismatch: %+v", label, rec)
	}
	if rec.Phase != session.UnresolvedPhaseLive {
		t.Fatalf("%s: record phase=%q, want %q", label, rec.Phase, session.UnresolvedPhaseLive)
	}
	targetServer := targetServerIDForFixture(t, f)
	if rec.SourceTunnelID != f.sourceID || rec.TargetTunnelID != f.targetID ||
		rec.SourceServerID != f.sourceSrv || rec.TargetServerID != targetServer {
		t.Fatalf("%s: record placements=%+v, want source %d/%d target %d/%d", label, rec,
			f.sourceID, f.sourceSrv, f.targetID, targetServer)
	}
	if rec.Cause == nil || !errors.Is(rec.Cause, database.ErrMigrationCommitUncertain) {
		t.Fatalf("%s: record cause=%v, want the typed uncertainty carried", label, rec.Cause)
	}
	return rec
}

// F1: the real initial native-commit expiry plus failed reverse through every
// administrative entry creates the session-owned record and keeps the live
// placement on the live source.
func TestUnresolvedPlacementF1InitialSplitAcrossEntries(t *testing.T) {
	for _, operation := range []string{"disable", "withdraw", "delete_backend", "delete_server"} {
		t.Run(operation, func(t *testing.T) {
			split := startUnresolvedSplit(t, operation)
			f := split.f
			assertLiveRegistryRecord(t, f, operation)
			assertSplitState(t, f, operation, f.targetID, f.sourceID, f.sourceID, f.sourceID, 1, 0)
			if strings.Contains(operation, "delete") {
				f.svc.mu.RLock()
				tombstoned := f.svc.isServerDeletedLocked(f.sourceSrv)
				f.svc.mu.RUnlock()
				if tombstoned {
					t.Fatalf("%s: refused teardown left the server tombstoned", operation)
				}
			}
			split.drain()
			if len(split.capture.outcomes) != 0 {
				t.Fatalf("%s: uncertain drain recorded failover outcome(s): %+v", operation, split.capture.outcomes)
			}
		})
	}
}

// F2: after the split every subsequent operation that touches the implicated
// identities refuses typed with NO forward attempt; a fresh gauge pass keeps
// the live source charge; healthy activity for an unrelated session still works.
func TestUnresolvedPlacementF2RepeatsRefuseWithoutForwardAttempt(t *testing.T) {
	split := startUnresolvedSplit(t, "disable")
	f := split.f
	ctx := t.Context()
	before := f.svc.sessionMgr.PlacementVersion()

	targetTun, err := f.svc.pool.GetTunnelByID(f.targetID)
	if err != nil || targetTun == nil {
		t.Fatalf("target tunnel: %v", err)
	}
	observedSource, err := f.svc.pool.GetTunnel(f.sourceSrv)
	if err != nil || observedSource == nil {
		t.Fatalf("observed source tunnel: %v", err)
	}
	staleObserved := *observedSource
	staleObserved.ID = observedSource.ID + 1000

	steps := []struct {
		name string
		run  func() error
	}{
		{"repeat_disable_source", func() error { return f.svc.DisableBackend(ctx, f.sourceSrv) }},
		{"stale_observed_withdraw", func() error { return f.svc.WithdrawObservedEnrollment(ctx, &staleObserved) }},
		{"explicit_move_target", func() error { return f.svc.MigrateSession(ctx, f.sess.ID, f.targetID) }},
		{"health_commit_transfer", func() error {
			f.svc.mu.Lock()
			defer f.svc.mu.Unlock()
			return f.svc.commitAdminFailoverTransfer(ctx, loadbalancer.FailoverTransfer{
				Source: loadbalancer.FailoverSessionRef{
					ID: f.sess.ID, PeerPublicKey: f.sess.PeerPublicKey, BackendTunnelID: f.sourceID,
				},
				Target:       targetTun,
				SourceFamily: models.ProtocolAWG,
			})
		}},
		{"disable_target", func() error { return f.svc.DisableBackend(ctx, targetServerIDForFixture(t, f)) }},
	}
	for _, step := range steps {
		err := step.run()
		if step.name == "stale_observed_withdraw" {
			if !errors.Is(err, tunnel.ErrTunnelGenerationRetired) {
				t.Errorf("%s: result=%v, want the stale generation refusal", step.name, err)
			}
			// A stale observation never acts on a successor and leaves the
			// record untouched.
			if _, ok := f.svc.sessionMgr.UnresolvedPlacement(f.sess.ID); !ok {
				t.Fatalf("%s: stale observed withdraw cleared the record", step.name)
			}
			continue
		}
		if !errors.Is(err, database.ErrMigrationCommitUncertain) {
			t.Errorf("%s: result=%v, want typed uncertainty", step.name, err)
		}
		assertLiveRegistryRecord(t, f, step.name)
	}
	// The session-pinned commit boundary refuses a marked session even when
	// the requested target IS the live source (the same-target fast path):
	// the commit callback must never run.
	liveSnap, ok := f.svc.sessionMgr.GetSessionSnapshotByID(f.sess.ID)
	if !ok {
		t.Fatal("live session missing for boundary probe")
	}
	boundaryErr := f.svc.sessionMgr.CommitBackendMigrationOwned(liveSnap, f.sourceID, f.sourceSrv, f.sourceSrv, func(func()) error {
		t.Error("commit callback ran for a session with an unresolved placement")
		return nil
	})
	if !errors.Is(boundaryErr, database.ErrMigrationCommitUncertain) {
		t.Errorf("same-target commit boundary result=%v, want typed uncertainty", boundaryErr)
	}
	assertSplitState(t, f, "after_repeats", f.targetID, f.sourceID, f.sourceID, f.sourceID, 1, 0)

	// Fresh maintenance pass after the failed settlement (not an old sample).
	// The source remains charged once and the unpublished target is not.
	f.svc.reconcileConnectionCounts(ctx)
	assertSplitState(t, f, "after_fresh_gauge_pass", f.targetID, f.sourceID, f.sourceID, f.sourceID, 1, 0)
	if got := f.svc.sessionMgr.PlacementVersion(); got != before {
		t.Fatalf("fresh gauge pass changed the placement epoch: %d -> %d", before, got)
	}

	// Healthy activity for an unrelated session still works beside the marker:
	// a fresh unmarked session on the target counts normally.
	unrelated, _, err := f.svc.sessionMgr.CreateSessionWithDelta(ctx, f.sess.UserID, "unrelated-peer-key", "10.100.0.77", f.targetID, "unrelated-conn", f.sess.Generation+1)
	if err != nil {
		t.Fatalf("unrelated session creation: %v", err)
	}
	f.svc.pool.IncrementConnections(f.targetID)
	f.svc.reconcileConnectionCounts(ctx)
	if got := tunnelPoolConnections(t, f.svc, f.sourceID); got != 1 {
		t.Fatalf("fresh pass with unrelated session: source gauge=%d, want 1", got)
	}
	if got := tunnelPoolConnections(t, f.svc, f.targetID); got != 1 {
		t.Fatalf("fresh pass with unrelated session: target gauge=%d, want 1 (unrelated only)", got)
	}
	if err := f.svc.sessionMgr.CloseSession(ctx, unrelated.ID, "disconnected"); err != nil {
		t.Fatalf("close unrelated session: %v", err)
	}
	f.svc.pool.DecrementConnections(f.targetID)
	assertSplitState(t, f, "after_unrelated_cleanup", f.targetID, f.sourceID, f.sourceID, f.sourceID, 1, 0)
	split.drain()
	if len(split.capture.outcomes) != 0 {
		t.Fatalf("refused operations recorded failover outcomes: %+v", split.capture.outcomes)
	}
}

// F3: destructive cleanup of either implicated end refuses typed before any
// destructive effect; the unrelated registration stays deletable.
func TestUnresolvedPlacementF3DeleteGatesBothEnds(t *testing.T) {
	split := startUnresolvedSplit(t, "disable")
	f := split.f
	ctx := t.Context()
	targetServer := targetServerIDForFixture(t, f)

	attempts := []struct {
		name string
		run  func() error
	}{
		{"delete_backend_source", func() error { return f.svc.DeleteBackend(ctx, f.sourceSrv) }},
		{"delete_server_source", func() error { return f.svc.DeleteServer(ctx, f.sourceSrv) }},
		{"delete_backend_target", func() error { return f.svc.DeleteBackend(ctx, targetServer) }},
		{"delete_server_target", func() error { return f.svc.DeleteServer(ctx, targetServer) }},
	}
	reader := independentReader(t, f)
	for _, attempt := range attempts {
		err := attempt.run()
		if !errors.Is(err, database.ErrMigrationCommitUncertain) {
			t.Fatalf("%s: result=%v, want typed uncertainty", attempt.name, err)
		}
		if !strings.Contains(err.Error(), "unresolved") {
			t.Errorf("%s: refusal should name the unresolved placement: %v", attempt.name, err)
		}
		// Both registrations and the durable session row survive untouched.
		srcRow, srcErr := reader.GetBackendTunnelByServerID(ctx, f.sourceSrv)
		tgtRow, tgtErr := reader.GetBackendTunnelByServerID(ctx, targetServer)
		walRow, walErr := reader.GetVPNSessionByID(ctx, f.sess.ID)
		if srcErr != nil || srcRow == nil || tgtErr != nil || tgtRow == nil || walErr != nil || walRow == nil || walRow.Status != "connected" {
			t.Fatalf("%s: destructive effect on registrations or durable row: src=%+v/%v tgt=%+v/%v row=%+v/%v",
				attempt.name, srcRow, srcErr, tgtRow, tgtErr, walRow, walErr)
		}
		if attempt.name == "delete_server_source" || attempt.name == "delete_server_target" {
			f.svc.mu.RLock()
			tombstoned := f.svc.isServerDeletedLocked(f.sourceSrv) || f.svc.isServerDeletedLocked(targetServer)
			f.svc.mu.RUnlock()
			if tombstoned {
				t.Fatalf("%s: refusal left a server tombstone", attempt.name)
			}
		}
		assertLiveRegistryRecord(t, f, attempt.name)
		assertSplitState(t, f, attempt.name, f.targetID, f.sourceID, f.sourceID, f.sourceID, 1, 0)
	}

	// An unrelated registration is still deletable while the marker exists.
	unrelated := lbTunnel(t, f.svc, f.svc.db, 0, "unrelated-r4", "unrel-pub", "unrel-priv", "10.9.9.240:51820")
	if err := f.svc.DeleteBackend(ctx, unrelated.ServerID); err != nil {
		t.Fatalf("unrelated backend delete: %v", err)
	}
	if _, err := f.svc.pool.GetTunnel(unrelated.ServerID); err == nil {
		t.Fatal("unrelated backend still in pool after delete")
	}
	if row, rowErr := f.svc.db.GetBackendTunnelByServerID(ctx, unrelated.ServerID); rowErr != nil || row != nil {
		t.Fatalf("unrelated registration row survived delete: row=%+v err=%v", row, rowErr)
	}

	// B sent down the missing-pool / leftover path while its durable reference
	// is still present: the pool no longer knows the target tunnel, so a plain
	// delete would run the leftover sweep; the registry refuses it typed before
	// any reassignment or row removal.
	if err := f.svc.pool.Close(); err != nil {
		t.Fatalf("close pool to stage the missing-pool path: %v", err)
	}
	err := f.svc.DeleteBackend(ctx, targetServer)
	if !errors.Is(err, database.ErrMigrationCommitUncertain) {
		t.Fatalf("missing-pool target delete: result=%v, want typed uncertainty", err)
	}
	walRow, walErr := reader.GetVPNSessionByID(ctx, f.sess.ID)
	tgtRow, tgtErr := reader.GetBackendTunnelByServerID(ctx, targetServer)
	if walErr != nil || walRow == nil || walRow.Status != "connected" || walRow.BackendTunnelID != f.targetID || tgtErr != nil || tgtRow == nil {
		t.Fatalf("missing-pool target delete touched the durable split: row=%+v/%v registration=%+v/%v", walRow, walErr, tgtRow, tgtErr)
	}
	split.drain()
	if len(split.capture.outcomes) != 0 {
		t.Fatalf("refusals recorded failover outcomes: %+v", split.capture.outcomes)
	}
}

// F3 (barrier): after the final orphan decision the sweep holds the server
// claim; a concurrent registration cannot adopt the claimed row, and the
// sweep's conditional reassignment + exact-row DELETE wins.
func TestUnresolvedPlacementF3LeftoverSweepClaimBarrier(t *testing.T) {
	db := setupTestDB(t)
	svc, s1ID, _, uID, _ := setupTestVPNService(t, db)
	ctx := t.Context()
	if err := svc.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	origTun, err := svc.pool.GetTunnel(s1ID)
	if err != nil || origTun == nil {
		t.Fatalf("initial tunnel for server %d: %v", s1ID, err)
	}
	// Drift: a second backend_tunnels row for the same server with a connected
	// session, invisible to the pool.
	leftoverID, err := db.CreateBackendTunnel(ctx, &models.BackendTunnel{
		ServerID:      s1ID,
		InterfaceName: "r4-drift-leftover",
		PublicKey:     "r4-drift-pub",
		PrivateKey:    "r4-drift-priv",
		Endpoint:      "10.9.9.250:51820",
		Status:        "active",
	})
	if err != nil {
		t.Fatalf("create drift row: %v", err)
	}
	seed := &models.VPNSession{
		UserID:          uID,
		BackendTunnelID: leftoverID,
		PeerPublicKey:   "r4-drift-peer",
		AssignedIP:      "10.201.0.51",
		Status:          "connected",
	}
	if err := db.CreateVPNSession(ctx, seed); err != nil {
		t.Fatalf("create drift session: %v", err)
	}

	var enableAttempts int
	var enableErr error
	svc.SetSweepPostDecisionHookForTest(func() {
		enableAttempts++
		enableErr = svc.EnableBackend(ctx, s1ID)
	})
	t.Cleanup(func() { svc.SetSweepPostDecisionHookForTest(nil) })

	if err := svc.DeleteBackend(ctx, s1ID); err != nil {
		t.Fatalf("DeleteBackend(%d): %v", s1ID, err)
	}
	if enableAttempts != 1 {
		t.Fatalf("barrier hook ran %d times, want 1", enableAttempts)
	}
	if !errors.Is(enableErr, ErrBackendCleanupClaimed) {
		// The registration attempt may also be refused for a later identity
		// reason, but it must never have adopted the claimed row.
		if enableErr == nil {
			t.Fatalf("concurrent registration succeeded during the claimed sweep")
		}
	}
	// The claimed sweep won: the drift row is gone and its session was
	// conditionally reassigned off the orphan and left draining.
	if row, rowErr := db.GetBackendTunnelByServerID(ctx, s1ID); rowErr != nil || row != nil {
		t.Fatalf("leftover row survived the claimed sweep: row=%+v err=%v", row, rowErr)
	}
	sess, err := db.GetVPNSessionByID(ctx, seed.ID)
	if err != nil || sess == nil || sess.BackendTunnelID == leftoverID || sess.Status != "draining" {
		t.Fatalf("drifted session was not conditionally reassigned: sess=%+v err=%v", sess, err)
	}
	if _, enableTun := svc.pool.GetTunnel(s1ID); enableTun == nil {
		t.Fatal("no registration exists after the claimed sweep")
	}
	// The claim is released on exit, so the slot is free again.
	svc.mu.RLock()
	held := svc.anySweepClaimHeldLocked()
	svc.mu.RUnlock()
	if held {
		t.Fatal("sweep claim still held after DeleteBackend returned")
	}
	_ = origTun
}

// F4: a fresh maintenance pass after the failed settlement keeps the live
// source charge; normal retirement removes row/live/route/affinity and both
// gauges without any extra worker, after which cleanup is legal.
func TestUnresolvedPlacementF4FreshMaintenanceThenRetirement(t *testing.T) {
	split := startUnresolvedSplit(t, "disable")
	f := split.f
	ctx := t.Context()

	// Pre-seed wrong gauges to prove the fresh pass applies A=1, B=0 from the
	// joined placement rather than from the stored counts.
	if err := f.svc.pool.SetConnectionCount(ctx, f.sourceID, 0); err != nil {
		t.Fatalf("pre-seed source gauge: %v", err)
	}
	if err := f.svc.pool.SetConnectionCount(ctx, f.targetID, 1); err != nil {
		t.Fatalf("pre-seed target gauge: %v", err)
	}
	f.svc.reconcileConnectionCounts(ctx)
	assertSplitState(t, f, "after_fresh_pass", f.targetID, f.sourceID, f.sourceID, f.sourceID, 1, 0)

	if err := f.svc.DisconnectSession(ctx, f.sess.ID); err != nil {
		t.Fatalf("DisconnectSession: %v", err)
	}
	assertSplitState(t, f, "after_disconnect", 0, 0, 0, 0, 0, 0)
	f.svc.reconcileConnectionCounts(ctx)
	assertSplitState(t, f, "after_post_retire_pass", 0, 0, 0, 0, 0, 0)
	if _, ok := f.svc.sessionMgr.UnresolvedPlacement(f.sess.ID); ok {
		t.Fatal("retiring record survived complete retirement")
	}
	for _, serverID := range []int64{f.sourceSrv, targetServerIDForFixture(t, f)} {
		if err := f.svc.DeleteBackend(ctx, serverID); err != nil {
			t.Fatalf("post-retirement DeleteBackend(%d): %v", serverID, err)
		}
	}
	split.drain()
	if len(split.capture.outcomes) != 0 {
		t.Fatalf("settled retirement recorded failover outcomes: %+v", split.capture.outcomes)
	}
}

// F5: phase one of the two-phase timeout wins without Service; the durable
// close fails and stays owed; fresh reconciliation excludes the old row and
// does not charge the target; repeated delete stays refused until the debt and
// runtime ownership complete; a successor is never published over the owed
// close; after the retry the exact old row disappears and cleanup is legal.
func TestUnresolvedPlacementF5TwoPhaseTimeoutAndOwedClose(t *testing.T) {
	split := startUnresolvedSplit(t, "disable")
	f := split.f
	ctx := t.Context()
	reader := independentReader(t, f)
	targetServer := targetServerIDForFixture(t, f)

	if _, err := f.svc.db.SQLDB().ExecContext(ctx, durableDeleteFailureTrigger); err != nil {
		t.Fatalf("install delete-failure trigger: %v", err)
	}
	dropTrigger := func() {
		_, _ = f.svc.db.SQLDB().ExecContext(ctx, "DROP TRIGGER IF EXISTS issue408_fail_session_delete")
	}
	t.Cleanup(dropTrigger)

	f.svc.sessionMgr.SetSessionLastSeen(f.sess.PeerPublicKey, time.Now().Add(-10*time.Minute))
	timedOut, err := f.svc.sessionMgr.CheckTimeouts(ctx, 3*time.Minute)
	if err != nil || len(timedOut) != 1 || timedOut[0].ID != f.sess.ID {
		t.Fatalf("phase one timeout: timedOut=%v err=%v", timedOut, err)
	}
	// Phase one removed live ownership; the stale WAL row on B remains owed and
	// no B charge exists.
	rec, ok := f.svc.sessionMgr.UnresolvedPlacement(f.sess.ID)
	if !ok || rec.Phase != session.UnresolvedPhaseRetiring || rec.DurableCloseProven {
		t.Fatalf("retiring record after phase one = %+v (ok=%t), want retiring with owed durable close", rec, ok)
	}
	if !f.svc.sessionMgr.DurableCloseOwed(f.sess.PeerPublicKey) {
		t.Fatal("phase one did not record the owed durable close")
	}
	if row, rowErr := reader.GetVPNSessionByID(ctx, f.sess.ID); rowErr != nil || row == nil || row.BackendTunnelID != f.targetID {
		t.Fatalf("stale WAL B row missing after phase one: row=%+v err=%v", row, rowErr)
	}

	// Fresh gauge reconciliation before delayed phase two: the old durable row
	// is suppressed, the retiring entry has no live owner, and no target
	// charge exists.
	f.svc.reconcileConnectionCounts(ctx)
	if got := tunnelPoolConnections(t, f.svc, f.sourceID); got != 0 {
		t.Fatalf("source gauge after fresh reconcile=%d, want 0", got)
	}
	if got := tunnelPoolConnections(t, f.svc, f.targetID); got != 0 {
		t.Fatalf("target gauge after fresh reconcile=%d, want 0 (no B charge)", got)
	}

	// A successor is refused while the exact old durable close is owed.
	conn, err := f.svc.db.GetConnectionByClientID(ctx, f.sess.PeerPublicKey, 0)
	if err != nil || conn == nil {
		t.Fatalf("read durable connection: conn=%+v err=%v", conn, err)
	}
	ownership := ingress.PeerOwnership{
		PeerPublicKey: f.sess.PeerPublicKey,
		ConnectionID:  conn.ID,
		UserID:        f.sess.UserID,
		IP:            netip.MustParseAddr(f.sess.AssignedIP),
	}
	if _, _, _, err := f.svc.EnsureBackendSessionForIngress(ctx, ownership); err == nil {
		t.Fatal("successor was published over the owed exact durable close")
	}

	// Delayed phase two retires the old route; the watermark from the fresh
	// reconciliation avoids a second decrement.
	f.svc.reapSession(ctx, timedOut[0])
	if got := tunnelPoolConnections(t, f.svc, f.sourceID); got != 0 {
		t.Fatalf("source gauge after phase two=%d, want 0 (no double decrement)", got)
	}
	if got := routeBackendForSession(f.svc, f.sess.ID); got != 0 {
		t.Fatalf("old route backend after phase two=%d, want retired", got)
	}
	rec, ok = f.svc.sessionMgr.UnresolvedPlacement(f.sess.ID)
	if !ok || rec.Phase != session.UnresolvedPhaseRetiring || rec.DurableCloseProven || !rec.RouteRetired || !rec.GaugeRetired {
		t.Fatalf("retiring record after phase two=%+v ok=%t, want cleanup complete and durable close still owed", rec, ok)
	}
	// Repeated delete stays refused while the retiring debt remains.
	for _, serverID := range []int64{f.sourceSrv, targetServer} {
		if err := f.svc.DeleteBackend(ctx, serverID); !errors.Is(err, database.ErrMigrationCommitUncertain) {
			t.Fatalf("delete(%d) with retiring debt: result=%v, want typed uncertainty", serverID, err)
		}
	}

	// Retry the owed close: only the exact owed old ID is retried and, once
	// proven gone, the retiring record and the cleanup barrier are released.
	dropTrigger()
	if failures := f.svc.sessionMgr.RetryDurableCloses(ctx, f.sess.PeerPublicKey); len(failures) != 0 {
		t.Fatalf("RetryDurableCloses: %v", failures)
	}
	if _, ok := f.svc.sessionMgr.UnresolvedPlacement(f.sess.ID); ok {
		t.Fatal("retiring record survived the proven owed-close retry")
	}
	if row, rowErr := reader.GetVPNSessionByID(ctx, f.sess.ID); rowErr != nil || row != nil {
		t.Fatalf("retry did not delete the exact old row: row=%+v err=%v", row, rowErr)
	}

	// A legitimate ingress successor now succeeds and owns its own increment.
	successor, successorBackend, _, err := f.svc.EnsureBackendSessionForIngress(ctx, ownership)
	if err != nil {
		t.Fatalf("ingress successor after retry: %v", err)
	}
	if successor.ID == f.sess.ID || successorBackend == nil {
		t.Fatalf("successor identity=%+v backend=%+v", successor, successorBackend)
	}
	if got := tunnelPoolConnections(t, f.svc, successorBackend.ID); got != 1 {
		t.Fatalf("successor backend gauge=%d, want 1", got)
	}
	if got := tunnelPoolConnections(t, f.svc, f.sourceID); got != 0 {
		t.Fatalf("source gauge after successor=%d, want 0", got)
	}
	// Now cleanup of both ends is legal (successor is on the target, so the
	// source has no live reference).
	if err := f.svc.DeleteBackend(ctx, f.sourceSrv); err != nil {
		t.Fatalf("cleanup of retired source after debt completion: %v", err)
	}
	if err := f.svc.DisconnectSession(ctx, successor.ID); err != nil {
		t.Fatalf("disconnect successor: %v", err)
	}
	if err := f.svc.DeleteBackend(ctx, targetServer); err != nil {
		t.Fatalf("target cleanup after successor retirement: %v", err)
	}
	split.drain()
	if len(split.capture.outcomes) != 0 {
		t.Fatalf("timeout/retirement recorded failover outcome(s): %+v", split.capture.outcomes)
	}
}

// F6: shared viewer halves held across the unresolved transition keep showing
// the LIVE source, never the durable target; later retirement and a real move
// are reflected coherently.
func TestUnresolvedPlacementF6SharedViewerCoherence(t *testing.T) {
	f := newAdminNativeCommitFixture(t)
	ctx := t.Context()
	installReverseMoveRefusal(t, f)
	capture, drain := attachOutcomeHistory(t, f.svc)

	// Preload both real shared viewer halves before the transition.
	statusBefore, metaBefore, err := f.svc.SharedStatus(ctx)
	if err != nil {
		t.Fatalf("preload SharedStatus: %v", err)
	}
	sessionsBefore, _, err := f.svc.SharedSessions(ctx)
	if err != nil || len(sessionsBefore) != 1 {
		t.Fatalf("preload SharedSessions: sessions=%d err=%v", len(sessionsBefore), err)
	}
	_ = statusBefore

	// Hold the first post-transition sample build while the unresolved
	// transition lands, then read both halves.
	release := make(chan struct{})
	hookEntered := make(chan struct{})
	var holdOnce sync.Once
	f.svc.ConfigureViewerSamplesForTest(ViewerSampleTestControls{
		Now:            f.clock.Now,
		Window:         viewerSampleWindow,
		RequestTimeout: 12 * time.Second,
		BuildTimeout:   12 * time.Second,
		SessionsHook: func(context.Context) error {
			holdOnce.Do(func() {
				close(hookEntered)
				<-release
			})
			return nil
		},
	})
	// Expire anything cached before the transition.
	f.clock.Advance(viewerSampleWindow + time.Millisecond)
	type sessionsResult struct {
		sessions []models.EnrichedVPNSession
		meta     ViewerSampleMeta
		err      error
	}
	held := make(chan sessionsResult, 1)
	go func() {
		s, m, e := f.svc.SharedSessions(ctx)
		held <- sessionsResult{sessions: s, meta: m, err: e}
	}()
	<-hookEntered

	probe := stageNativeCommitProbe(t, f, true)
	disableErr := f.svc.DisableBackend(ctx, f.sourceSrv)
	f.svc.SetPreCommitMigrationHookForTest(nil)
	registerSQLiteCommitHook(t, f.svc, nil)
	probe.assertStaged(t, ctx.Err())
	if !errors.Is(disableErr, database.ErrMigrationCommitUncertain) {
		t.Fatalf("initial drain: %v", disableErr)
	}
	assertLiveRegistryRecord(t, f, "transition")
	// Let the held build finish; it must not label its old seed with the new
	// placement epoch, and the served result must still be the live source.
	close(release)
	got := <-held
	if got.err != nil {
		t.Fatalf("held sessions read: %v", got.err)
	}
	if len(got.sessions) != 1 || got.sessions[0].BackendTunnelID != f.sourceID {
		t.Fatalf("held sessions read served placement %+v, want live source %d", got.sessions, f.sourceID)
	}
	if got.meta.Version <= metaBefore.Version {
		t.Fatalf("sessions sample version=%d, want > preload %d (stale seed discarded)", got.meta.Version, metaBefore.Version)
	}
	// Both halves inside the window agree on the live source and version.
	f.clock.Advance(viewerSampleWindow + time.Millisecond)
	splitVersion := readCoherentAdminFailoverStage(t, "split", f.svc, f.sess, f.sourceID, f.targetID)
	if splitVersion <= got.meta.Version && splitVersion <= metaBefore.Version {
		t.Fatalf("split viewer version=%d did not advance", splitVersion)
	}
	// WAL still reports the durable target while the viewer reports live source.
	reader := independentReader(t, f)
	if row, rowErr := reader.GetVPNSessionByID(ctx, f.sess.ID); rowErr != nil || row == nil || row.BackendTunnelID != f.targetID {
		t.Fatalf("WAL control: row=%+v err=%v", row, rowErr)
	}

	// After fake-clock expiry the fresh sample still shows the live source.
	f.clock.Advance(viewerSampleWindow + time.Millisecond)
	expiredVersion := readCoherentAdminFailoverStage(t, "split_after_expiry", f.svc, f.sess, f.sourceID, f.targetID)
	if expiredVersion <= splitVersion {
		t.Fatalf("expired sample version=%d, want > %d", expiredVersion, splitVersion)
	}

	// Retirement: the new sample has no old session.
	if err := f.svc.DisconnectSession(ctx, f.sess.ID); err != nil {
		t.Fatalf("DisconnectSession: %v", err)
	}
	f.clock.Advance(viewerSampleWindow + time.Millisecond)
	statusAfter, _, err := f.svc.SharedStatus(ctx)
	if err != nil {
		t.Fatalf("SharedStatus after retirement: %v", err)
	}
	sessionsAfter, _, err := f.svc.SharedSessions(ctx)
	if err != nil {
		t.Fatalf("SharedSessions after retirement: %v", err)
	}
	if statusAfter.ConnectedSessions != 0 || len(sessionsAfter) != 0 {
		t.Fatalf("retired session still visible: status=%d sessions=%d", statusAfter.ConnectedSessions, len(sessionsAfter))
	}
	drain()
	if len(capture.outcomes) != 0 {
		t.Fatalf("unresolved split recorded failover outcomes: %+v", capture.outcomes)
	}
}

// F7: removing only the reverse failure and running an authorized source retry
// restores the durable row to the source, clears the exact marker once with no
// forward attempt, and reports zero-move / actual-stranding once. A later
// fresh drain may then really move the session.
func TestUnresolvedPlacementF7VerifiedRestoreClearsMarkerOnce(t *testing.T) {
	split := startUnresolvedSplit(t, "disable")
	f := split.f
	ctx := t.Context()
	if _, err := f.svc.db.SQLDB().ExecContext(ctx, "DROP TRIGGER IF EXISTS fixture_refuse_reverse_move"); err != nil {
		t.Fatalf("drop reverse refusal: %v", err)
	}
	forwardAttempts := 0
	f.svc.SetPreCommitMigrationHookForTest(func() { forwardAttempts++ })
	defer f.svc.SetPreCommitMigrationHookForTest(nil)

	if err := f.svc.DisableBackend(ctx, f.sourceSrv); err != nil {
		t.Fatalf("authorized source retry: %v", err)
	}
	if forwardAttempts != 0 {
		t.Fatalf("recovery-only retry performed %d forward attempt(s), want 0", forwardAttempts)
	}
	assertSplitState(t, f, "restored", f.sourceID, f.sourceID, f.sourceID, f.sourceID, 1, 0)
	if _, ok := f.svc.sessionMgr.UnresolvedPlacement(f.sess.ID); ok {
		t.Fatal("verified restore did not clear the marker")
	}
	f.svc.reconcileConnectionCounts(ctx)
	assertSplitState(t, f, "restored_after_reconcile", f.sourceID, f.sourceID, f.sourceID, f.sourceID, 1, 0)

	split.drain()
	if len(split.capture.outcomes) != 1 {
		t.Fatalf("restore recovery outcomes=%+v, want one zero-move accounting", split.capture.outcomes)
	}
	outcome := split.capture.outcomes[0]
	if outcome.Migrated != 0 || outcome.Decision != "partial" || outcome.Stranded != 1 {
		t.Fatalf("restore outcome=%+v, want zero moved / one still-stranded partial", outcome)
	}
	history, err := f.svc.db.ListNotificationHistory(ctx, 10)
	if err != nil {
		t.Fatalf("list history: %v", err)
	}
	for _, item := range history {
		if item.Event.Type == "failover.succeeded" {
			t.Fatalf("restore recovery recorded a moved receipt: %+v", item)
		}
	}

	// Delete B can succeed; A still fails the ordinary live-reference gate.
	if err := f.svc.DeleteBackend(ctx, targetServerIDForFixture(t, f)); err != nil {
		t.Fatalf("delete target after restore: %v", err)
	}
	if err := f.svc.DeleteBackend(ctx, f.sourceSrv); !errors.Is(err, database.ErrMigrationCommitUncertain) {
		t.Fatalf("delete live source after restore: result=%v, want live-reference refusal", err)
	}

	// A later fresh drain plans normally; B is already gone so no move occurs.
	// Every outcome so far is only the truthful zero-move accounting for the
	// still-stranded live session; no moved receipt and no recovery replay.
	if err := f.svc.DisableBackend(ctx, f.sourceSrv); err != nil {
		t.Fatalf("later fresh drain: %v", err)
	}
	split.drain()
	if len(split.capture.outcomes) < 1 {
		t.Fatal("no failover accounting recorded")
	}
	for _, got := range split.capture.outcomes {
		if got.Migrated != 0 || got.Decision == "success" {
			t.Fatalf("later fresh drain reported a committed move: %+v", got)
		}
	}
	historyAll, err := f.svc.db.ListNotificationHistory(ctx, 10)
	if err != nil {
		t.Fatalf("list history after later drain: %v", err)
	}
	for _, item := range historyAll {
		if item.Event.Type == "failover.succeeded" {
			t.Fatalf("later drain recorded a moved history receipt: %+v", item)
		}
	}
}

// F8: clean paths (ordinary commit, earlier cancellation, successful native
// restore) create no unresolved record and, in the negative settlement arms,
// an unexpected durable owner or a not-connected durable row keeps the record
// instead of clearing it.
func TestUnresolvedPlacementUnexpectedDurableOwnerAndNegativeSettlements(t *testing.T) {
	t.Run("unexpected_third_durable_owner", func(t *testing.T) {
		split := startUnresolvedSplit(t, "disable")
		f := split.f
		ctx := t.Context()
		third := lbTunnel(t, f.svc, f.svc.db, 0, "third-r4", "third-pub", "third-priv", "10.9.9.251:51820")
		if _, err := f.svc.db.SQLDB().ExecContext(ctx,
			"UPDATE vpn_sessions SET backend_tunnel_id = ? WHERE id = ?", third.ID, f.sess.ID); err != nil {
			t.Fatalf("move durable row to unexpected third owner: %v", err)
		}
		err := f.svc.DisableBackend(ctx, f.sourceSrv)
		if !errors.Is(err, database.ErrMigrationCommitUncertain) {
			t.Fatalf("retry with unexpected durable owner: result=%v, want typed uncertainty", err)
		}
		rec, ok := f.svc.sessionMgr.UnresolvedPlacement(f.sess.ID)
		if !ok || rec.Phase != session.UnresolvedPhaseLive || rec.TargetTunnelID != f.targetID || rec.SourceTunnelID != f.sourceID {
			t.Fatalf("record after unexpected owner = %+v ok=%t, want live with unchanged target %d", rec, ok, f.targetID)
		}
		if !testHasID(rec.ProtectedDurableTunnelIDs, third.ID) || !testHasID(rec.ProtectedDurableServerIDs, third.ServerID) {
			t.Fatalf("unexpected third tunnel not retained as protected durable reference: %+v", rec)
		}
		if err := f.svc.DeleteBackend(ctx, third.ServerID); !errors.Is(err, database.ErrMigrationCommitUncertain) {
			t.Fatalf("delete unexpected durable owner: result=%v, want typed refusal", err)
		}
		if _, err := f.svc.db.SQLDB().ExecContext(ctx,
			"UPDATE vpn_sessions SET backend_tunnel_id = ? WHERE id = ?", f.targetID, f.sess.ID); err != nil {
			t.Fatalf("return durable row to target: %v", err)
		}
		if _, err := f.svc.db.SQLDB().ExecContext(ctx, "DROP TRIGGER IF EXISTS fixture_refuse_reverse_move"); err != nil {
			t.Fatalf("drop reverse refusal: %v", err)
		}
		if err := f.svc.DisableBackend(ctx, f.sourceSrv); err != nil {
			t.Fatalf("restore after unexpected owner: %v", err)
		}
		if _, ok := f.svc.sessionMgr.UnresolvedPlacement(f.sess.ID); ok {
			t.Fatal("verified restore did not clear the record after the unexpected-owner arm")
		}
		if err := f.svc.DeleteBackend(ctx, third.ServerID); err != nil {
			t.Fatalf("unexpected owner should be deletable once the record cleared: %v", err)
		}
		split.drain()
	})
	t.Run("not_connected_row_keeps_record", func(t *testing.T) {
		split := startUnresolvedSplit(t, "disable")
		f := split.f
		ctx := t.Context()
		if _, err := f.svc.db.SQLDB().ExecContext(ctx,
			"UPDATE vpn_sessions SET status = 'draining' WHERE id = ?", f.sess.ID); err != nil {
			t.Fatalf("mark durable row not connected: %v", err)
		}
		if err := f.svc.DisableBackend(ctx, f.sourceSrv); !errors.Is(err, database.ErrMigrationCommitUncertain) {
			t.Fatalf("retry with not-connected durable row: result=%v, want typed uncertainty", err)
		}
		if _, ok := f.svc.sessionMgr.UnresolvedPlacement(f.sess.ID); !ok {
			t.Fatal("not-connected durable row cleared the record")
		}
		if _, err := f.svc.db.SQLDB().ExecContext(ctx,
			"UPDATE vpn_sessions SET status = 'connected' WHERE id = ?", f.sess.ID); err != nil {
			t.Fatalf("restore connected status: %v", err)
		}
		if _, err := f.svc.db.SQLDB().ExecContext(ctx, "DROP TRIGGER IF EXISTS fixture_refuse_reverse_move"); err != nil {
			t.Fatalf("drop reverse refusal: %v", err)
		}
		if err := f.svc.DisableBackend(ctx, f.sourceSrv); err != nil {
			t.Fatalf("restore after connected status returned: %v", err)
		}
		if _, ok := f.svc.sessionMgr.UnresolvedPlacement(f.sess.ID); ok {
			t.Fatal("record not cleared after the durable row became connected on the target again")
		}
		split.drain()
	})
}

func testHasID(list []int64, id int64) bool {
	for _, item := range list {
		if item == id {
			return true
		}
	}
	return false
}

func TestUnresolvedPlacementF8CleanPathsCreateNoRecord(t *testing.T) {
	t.Run("ordinary", func(t *testing.T) {
		f := newAdminNativeCommitFixture(t)
		if err := f.svc.DisableBackend(t.Context(), f.sourceSrv); err != nil {
			t.Fatalf("ordinary DisableBackend: %v", err)
		}
		if records := f.svc.sessionMgr.UnresolvedPlacements(); len(records) != 0 {
			t.Fatalf("ordinary move created unresolved record(s): %+v", records)
		}
		assertSplitState(t, f, "ordinary", f.targetID, f.targetID, f.targetID, f.targetID, 0, 1)
	})
	t.Run("early_cancel", func(t *testing.T) {
		f := newAdminNativeCommitFixture(t)
		parent, cancel := context.WithCancel(t.Context())
		defer cancel()
		f.svc.SetPreCommitMigrationHookForTest(func() { cancel() })
		t.Cleanup(func() { f.svc.SetPreCommitMigrationHookForTest(nil) })
		if err := f.svc.DisableBackend(parent, f.sourceSrv); err != nil {
			t.Fatalf("early-cancelled DisableBackend: %v", err)
		}
		if records := f.svc.sessionMgr.UnresolvedPlacements(); len(records) != 0 {
			t.Fatalf("early cancel created unresolved record(s): %+v", records)
		}
		assertSplitState(t, f, "early_cancel", f.sourceID, f.sourceID, f.sourceID, f.sourceID, 1, 0)
	})
	t.Run("successful_native_restore", func(t *testing.T) {
		f := newAdminNativeCommitFixture(t)
		ctx := t.Context()
		probe := stageNativeCommitProbe(t, f, true)
		t.Cleanup(func() {
			f.svc.SetPreCommitMigrationHookForTest(nil)
			registerSQLiteCommitHook(t, f.svc, nil)
		})
		if err := f.svc.DisableBackend(ctx, f.sourceSrv); err != nil {
			t.Fatalf("restored DisableBackend: %v", err)
		}
		f.svc.SetPreCommitMigrationHookForTest(nil)
		registerSQLiteCommitHook(t, f.svc, nil)
		probe.assertStaged(t, ctx.Err())
		if records := f.svc.sessionMgr.UnresolvedPlacements(); len(records) != 0 {
			t.Fatalf("successful native restore created unresolved record(s): %+v", records)
		}
		assertSplitState(t, f, "restored", f.sourceID, f.sourceID, f.sourceID, f.sourceID, 1, 0)
	})
}
