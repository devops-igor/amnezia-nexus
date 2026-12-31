package vpn

import (
	"errors"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/loadbalancer"
)

// The administrative failover committer only accepts a proposal whose captured
// identity still matches the current connected live session. A missing manager,
// a missing session ID, or the same ID with a mismatched source or status is a
// terminal refusal that touches no placement authority.
func TestAdminFailoverCommitterRejectsUnmatchedLiveSession(t *testing.T) {
	svc, sess, targetID, _ := newAdminFailoverFixture(t)
	ctx := t.Context()
	sourceID := sess.BackendTunnelID
	target, err := svc.pool.GetTunnelByID(targetID)
	if err != nil {
		t.Fatalf("target tunnel %d: %v", targetID, err)
	}
	transfer := loadbalancer.FailoverTransfer{
		Source: loadbalancer.FailoverSessionRef{
			ID:              sess.ID,
			PeerPublicKey:   sess.PeerPublicKey,
			BackendTunnelID: sourceID,
		},
		Target:       target,
		SourceFamily: models.ProtocolAWG,
	}

	// A service without a live session manager refuses the proposal.
	if err := (&Service{}).commitAdminFailoverTransfer(ctx, transfer); !errors.Is(err, loadbalancer.ErrSessionNotCurrent) {
		t.Fatalf("nil manager: error=%v, want ErrSessionNotCurrent", err)
	}

	// A stale session ID is refused without touching the durable row.
	versionBefore := svc.sessionMgr.LifecycleVersion()
	missing := transfer
	missing.Source.ID = "missing-session-id"
	if err := svc.commitAdminFailoverTransfer(ctx, missing); !errors.Is(err, loadbalancer.ErrSessionNotCurrent) {
		t.Fatalf("stale ID: error=%v, want ErrSessionNotCurrent", err)
	}
	assertUnchangedRefusedPlacement(t, svc, sess, sourceID, targetID, versionBefore)

	// Same ID but a mismatched live source (already moved elsewhere) is refused.
	if _, _, _, err := svc.sessionMgr.UpdateSessionBackend(sess.ID, targetID, "connected"); err != nil {
		t.Fatalf("stage live source: %v", err)
	}
	versionBefore = svc.sessionMgr.LifecycleVersion()
	if err := svc.commitAdminFailoverTransfer(ctx, transfer); !errors.Is(err, loadbalancer.ErrSessionNotCurrent) {
		t.Fatalf("mismatched source: error=%v, want ErrSessionNotCurrent", err)
	}
	live, ok := svc.sessionMgr.GetSessionSnapshotByID(sess.ID)
	if !ok || live.BackendTunnelID != targetID || live.Status != "connected" {
		t.Fatalf("refused committer clobbered staged live record: %+v/%t", live, ok)
	}
	if got := svc.sessionMgr.LifecycleVersion(); got != versionBefore {
		t.Fatalf("refused committer moved lifecycle version %d -> %d", versionBefore, got)
	}

	// Same ID and source but a non-connected live status is refused as well.
	if _, _, _, err := svc.sessionMgr.UpdateSessionBackend(sess.ID, sourceID, "draining"); err != nil {
		t.Fatalf("stage draining live record: %v", err)
	}
	versionBefore = svc.sessionMgr.LifecycleVersion()
	if err := svc.commitAdminFailoverTransfer(ctx, transfer); !errors.Is(err, loadbalancer.ErrSessionNotCurrent) {
		t.Fatalf("draining live record: error=%v, want ErrSessionNotCurrent", err)
	}
	live, ok = svc.sessionMgr.GetSessionSnapshotByID(sess.ID)
	if !ok || live.BackendTunnelID != sourceID || live.Status != "draining" {
		t.Fatalf("refused committer clobbered draining record: %+v/%t", live, ok)
	}
	if got := svc.sessionMgr.LifecycleVersion(); got != versionBefore {
		t.Fatalf("dragging refusal moved lifecycle version %d -> %d", versionBefore, got)
	}
}

func assertUnchangedRefusedPlacement(t *testing.T, svc *Service, sess models.VPNSession, sourceID, targetID int64, versionBefore uint64) {
	t.Helper()
	ctx := t.Context()
	row, err := svc.db.GetVPNSessionByID(ctx, sess.ID)
	if err != nil || row == nil || row.BackendTunnelID != sourceID || row.Status != "connected" {
		t.Fatalf("durable row changed: row=%+v err=%v, want source %d connected", row, err, sourceID)
	}
	if got := svc.sessionMgr.LifecycleVersion(); got != versionBefore {
		t.Fatalf("lifecycle version moved %d -> %d", versionBefore, got)
	}
	if got := tunnelPoolConnections(t, svc, sourceID); got != 1 {
		t.Fatalf("source pool counter = %d, want 1", got)
	}
	if got := tunnelPoolConnections(t, svc, targetID); got != 0 {
		t.Fatalf("target pool counter = %d, want 0", got)
	}
	if got := svc.forwarder.RouteSessionID(sess.PeerPublicKey); got != sess.ID {
		t.Fatalf("route session = %q, want %s on source", got, sess.ID)
	}
	if got, ok := svc.stickyMgr.GetPeerAffinity(sess.PeerPublicKey); !ok || got != sourceID {
		t.Fatalf("affinity = %d/%t, want source %d", got, ok, sourceID)
	}
}
