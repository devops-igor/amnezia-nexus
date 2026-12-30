package vpn

import (
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/loadbalancer"
)

// The administrative failover placement publisher only moves the live record
// that matches the migration it was handed: a missing manager, an absent peer,
// a record already on another backend, or a record whose status is no longer
// connected must be left untouched.
func TestPublishFailoverSessionPlacementSkipsUnmatchedLiveRecord(t *testing.T) {
	svc, sess, targetID, _ := newAdminFailoverFixture(t)
	sourceID := sess.BackendTunnelID
	migration := loadbalancer.FailoverMigration{
		PeerPublicKey:      sess.PeerPublicKey,
		UserID:             sess.UserID,
		NewBackendTunnelID: targetID,
	}

	// A service without a live session manager is a no-op.
	(&Service{}).publishFailoverSessionPlacement(sourceID, migration)

	// The peer is gone from the live manager: nothing to move.
	if _, ok := svc.sessionMgr.GetSessionSnapshotByID(sess.ID); !ok {
		t.Fatalf("live session %s missing", sess.ID)
	}
	versionBefore := svc.sessionMgr.LifecycleVersion()
	(&Service{sessionMgr: svc.sessionMgr}).publishFailoverSessionPlacement(sourceID, loadbalancer.FailoverMigration{
		PeerPublicKey:      "absent-peer-key",
		NewBackendTunnelID: targetID,
	})
	if got := svc.sessionMgr.LifecycleVersion(); got != versionBefore {
		t.Fatalf("absent peer moved lifecycle version %d -> %d", versionBefore, got)
	}

	// The live record is already on another backend: the migration names the
	// disabled source, so the record must not be clobbered.
	if _, _, _, err := svc.sessionMgr.UpdateSessionBackend(sess.ID, targetID, "connected"); err != nil {
		t.Fatalf("stage live record on target: %v", err)
	}
	staged, ok := svc.sessionMgr.GetSessionSnapshotByID(sess.ID)
	if !ok || staged.BackendTunnelID != targetID {
		t.Fatalf("staged live record = %+v (ok=%t), want backend %d", staged, ok, targetID)
	}
	versionBefore = svc.sessionMgr.LifecycleVersion()
	svc.publishFailoverSessionPlacement(sourceID, migration)
	after, ok := svc.sessionMgr.GetSessionSnapshotByID(sess.ID)
	if !ok || after.BackendTunnelID != staged.BackendTunnelID || after.Status != staged.Status {
		t.Fatalf("changed live record was clobbered: before=%+v after=%+v", staged, after)
	}
	if got := svc.sessionMgr.LifecycleVersion(); got != versionBefore {
		t.Fatalf("skipped publication moved lifecycle version %d -> %d", versionBefore, got)
	}

	// A live record on the source backend whose status is no longer connected
	// (for example a draining session) is left untouched as well.
	if _, _, _, err := svc.sessionMgr.UpdateSessionBackend(sess.ID, sourceID, "draining"); err != nil {
		t.Fatalf("stage draining live record: %v", err)
	}
	draining, ok := svc.sessionMgr.GetSessionSnapshotByID(sess.ID)
	if !ok || draining.BackendTunnelID != sourceID || draining.Status != "draining" {
		t.Fatalf("staged draining record = %+v (ok=%t)", draining, ok)
	}
	versionBefore = svc.sessionMgr.LifecycleVersion()
	svc.publishFailoverSessionPlacement(sourceID, migration)
	afterDrain, ok := svc.sessionMgr.GetSessionSnapshotByID(sess.ID)
	if !ok || afterDrain.BackendTunnelID != draining.BackendTunnelID || afterDrain.Status != "draining" {
		t.Fatalf("draining live record was clobbered: before=%+v after=%+v", draining, afterDrain)
	}
	if got := svc.sessionMgr.LifecycleVersion(); got != versionBefore {
		t.Fatalf("skipped draining publication moved lifecycle version %d -> %d", versionBefore, got)
	}
}
