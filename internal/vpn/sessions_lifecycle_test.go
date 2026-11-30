package vpn

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/session"
)

func TestDisconnectUser_Lifecycle(t *testing.T) {
	db := setupTestDB(t)
	ctx := context.Background()

	vpnSvc, s1ID, _, uID, peerKeyAlice := setupTestVPNService(t, db)
	defer func() { _ = vpnSvc.Stop() }()

	if err := vpnSvc.pool.SyncFromDB(ctx); err != nil {
		t.Fatalf("SyncFromDB failed: %v", err)
	}

	tunnels := vpnSvc.pool.GetActiveTunnels()
	if len(tunnels) == 0 {
		t.Fatalf("expected active tunnels in pool")
	}
	var targetTunnel *models.BackendTunnel
	for _, tun := range tunnels {
		if tun.ServerID == s1ID {
			targetTunnel = tun
			break
		}
	}
	if targetTunnel == nil {
		targetTunnel = tunnels[0]
	}
	tunID := targetTunnel.ID

	sessID := "sess-disc-user-lifecycle"
	assignedIP := "10.100.0.81"
	createdSess, err := vpnSvc.sessionMgr.CreateSession(ctx, uID, peerKeyAlice, assignedIP, tunID, sessID)
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	vpnSvc.forwarder.RegisterSession(createdSess.ID, "conn-user-1", peerKeyAlice, assignedIP, tunID)
	vpnSvc.stickyMgr.AssignAffinity(uID, tunID)
	vpnSvc.stickyMgr.AssignPeerAffinity(peerKeyAlice, tunID)
	vpnSvc.pool.IncrementConnections(tunID)

	if err := vpnSvc.DisconnectUser(ctx, uID); err != nil {
		t.Fatalf("DisconnectUser failed: %v", err)
	}

	if _, ok := vpnSvc.sessionMgr.GetSessionByID(createdSess.ID); ok {
		t.Errorf("expected session %s to be closed in sessionMgr", createdSess.ID)
	}
	if _, ok := vpnSvc.forwarder.GetClientPacketChannel(peerKeyAlice); ok {
		t.Errorf("expected forwarder route for %s to be retired", peerKeyAlice)
	}
	if _, ok := vpnSvc.stickyMgr.GetAffinity(uID); ok {
		t.Errorf("expected user affinity for %s to be cleared", uID)
	}
	if _, ok := vpnSvc.stickyMgr.GetPeerAffinity(peerKeyAlice); ok {
		t.Errorf("expected peer affinity for %s to be cleared", peerKeyAlice)
	}
	tunAfter, err := vpnSvc.pool.GetTunnelByID(tunID)
	if err != nil || tunAfter == nil {
		t.Fatalf("GetTunnelByID(%d): %v", tunID, err)
	}
	if tunAfter.ActiveConnections != 0 {
		t.Errorf("ActiveConnections = %d, want 0", tunAfter.ActiveConnections)
	}

	if err := vpnSvc.DisconnectUser(ctx, "non-existent-user"); err != nil {
		t.Errorf("DisconnectUser non-existent user failed: %v", err)
	}
}

func TestDisconnectSession_Lifecycle(t *testing.T) {
	db := setupTestDB(t)
	ctx := context.Background()

	vpnSvc, _, _, uID, peerKeyAlice := setupTestVPNService(t, db)
	defer func() { _ = vpnSvc.Stop() }()

	if err := vpnSvc.pool.SyncFromDB(ctx); err != nil {
		t.Fatalf("SyncFromDB failed: %v", err)
	}

	tunnels := vpnSvc.pool.GetActiveTunnels()
	if len(tunnels) == 0 {
		t.Fatalf("expected active tunnels in pool")
	}
	tunID := tunnels[0].ID

	// 1. Unknown session returns session.ErrSessionNotFound
	err := vpnSvc.DisconnectSession(ctx, "unknown-sess-id")
	if !errors.Is(err, session.ErrSessionNotFound) {
		t.Fatalf("expected ErrSessionNotFound for unknown session, got %v", err)
	}

	// 2. Successful disconnect of active session
	sessID := "sess-disc-session-lifecycle"
	assignedIP := "10.100.0.82"
	createdSess, err := vpnSvc.sessionMgr.CreateSession(ctx, uID, peerKeyAlice, assignedIP, tunID, sessID)
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	vpnSvc.forwarder.RegisterSession(createdSess.ID, "conn-sess-1", peerKeyAlice, assignedIP, tunID)
	vpnSvc.stickyMgr.AssignAffinity(uID, tunID)
	vpnSvc.stickyMgr.AssignPeerAffinity(peerKeyAlice, tunID)
	vpnSvc.pool.IncrementConnections(tunID)

	if err := vpnSvc.DisconnectSession(ctx, createdSess.ID); err != nil {
		t.Fatalf("DisconnectSession failed: %v", err)
	}

	if _, ok := vpnSvc.sessionMgr.GetSessionByID(createdSess.ID); ok {
		t.Errorf("expected session %s to be closed", createdSess.ID)
	}
	if _, ok := vpnSvc.forwarder.GetClientPacketChannel(peerKeyAlice); ok {
		t.Errorf("expected forwarder route to be retired")
	}
	if _, ok := vpnSvc.stickyMgr.GetAffinity(uID); ok {
		t.Errorf("expected user affinity to be cleared")
	}
	if _, ok := vpnSvc.stickyMgr.GetPeerAffinity(peerKeyAlice); ok {
		t.Errorf("expected peer affinity to be cleared")
	}
	tunAfter, err := vpnSvc.pool.GetTunnelByID(tunID)
	if err != nil || tunAfter == nil {
		t.Fatalf("GetTunnelByID(%d): %v", tunID, err)
	}
	if tunAfter.ActiveConnections != 0 {
		t.Errorf("ActiveConnections = %d, want 0", tunAfter.ActiveConnections)
	}
}

func TestRevokeUpstreamPeerSession_Lifecycle(t *testing.T) {
	db := setupTestDB(t)
	ctx := context.Background()

	vpnSvc, _, _, uID, peerKeyAlice := setupTestVPNService(t, db)
	defer func() { _ = vpnSvc.Stop() }()

	if err := vpnSvc.pool.SyncFromDB(ctx); err != nil {
		t.Fatalf("SyncFromDB failed: %v", err)
	}

	tunnels := vpnSvc.pool.GetActiveTunnels()
	if len(tunnels) == 0 {
		t.Fatalf("expected active tunnels in pool")
	}
	tunID := tunnels[0].ID

	// 1. Unknown peer returns nil safely
	if err := vpnSvc.RevokeUpstreamPeerSession(ctx, "unknown-peer-key"); err != nil {
		t.Fatalf("expected nil error for unknown peer, got %v", err)
	}

	// 2. Active peer session revoked
	sessID := "sess-revoke-lifecycle"
	assignedIP := "10.100.0.83"
	createdSess, err := vpnSvc.sessionMgr.CreateSession(ctx, uID, peerKeyAlice, assignedIP, tunID, sessID)
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	vpnSvc.forwarder.RegisterSession(createdSess.ID, "conn-revoke-1", peerKeyAlice, assignedIP, tunID)
	vpnSvc.stickyMgr.AssignAffinity(uID, tunID)
	vpnSvc.stickyMgr.AssignPeerAffinity(peerKeyAlice, tunID)
	vpnSvc.pool.IncrementConnections(tunID)

	var hookPeerKey, hookSessID string
	vpnSvc.SetPreRevokeCloseHookForTest(func(pk, sid string) {
		hookPeerKey = pk
		hookSessID = sid
	})

	if err := vpnSvc.RevokeUpstreamPeerSession(ctx, peerKeyAlice); err != nil {
		t.Fatalf("RevokeUpstreamPeerSession failed: %v", err)
	}

	if hookPeerKey != peerKeyAlice || hookSessID != createdSess.ID {
		t.Errorf("preRevokeCloseHookForTest got (%q, %q), want (%q, %q)", hookPeerKey, hookSessID, peerKeyAlice, createdSess.ID)
	}
	if _, ok := vpnSvc.sessionMgr.GetSessionByID(createdSess.ID); ok {
		t.Errorf("expected session %s to be closed", createdSess.ID)
	}
	if _, ok := vpnSvc.forwarder.GetClientPacketChannel(peerKeyAlice); ok {
		t.Errorf("expected forwarder route to be retired")
	}
	if _, ok := vpnSvc.stickyMgr.GetPeerAffinity(peerKeyAlice); ok {
		t.Errorf("expected peer affinity to be cleared")
	}
	tunAfter, err := vpnSvc.pool.GetTunnelByID(tunID)
	if err != nil || tunAfter == nil {
		t.Fatalf("GetTunnelByID(%d): %v", tunID, err)
	}
	if tunAfter.ActiveConnections != 0 {
		t.Errorf("ActiveConnections = %d, want 0", tunAfter.ActiveConnections)
	}

	// 3. Race condition: session evicted between GetSession and CloseSession
	sessID2 := "sess-revoke-race"
	assignedIP2 := "10.100.0.84"
	_, err = vpnSvc.sessionMgr.CreateSession(ctx, uID, peerKeyAlice, assignedIP2, tunID, sessID2)
	if err != nil {
		t.Fatalf("CreateSession 2 failed: %v", err)
	}
	vpnSvc.SetPreRevokeCloseHookForTest(func(pk, sid string) {
		_ = vpnSvc.sessionMgr.CloseSession(ctx, sid, "evicted")
	})
	if err := vpnSvc.RevokeUpstreamPeerSession(ctx, peerKeyAlice); err != nil {
		t.Errorf("expected nil when session evicted under race, got: %v", err)
	}
}

func TestReleaseClient_Lifecycle(t *testing.T) {
	db := setupTestDB(t)
	ctx := context.Background()

	vpnSvc, _, _, uID, peerKeyAlice := setupTestVPNService(t, db)
	defer func() { _ = vpnSvc.Stop() }()

	if err := vpnSvc.pool.SyncFromDB(ctx); err != nil {
		t.Fatalf("SyncFromDB failed: %v", err)
	}

	tunnels := vpnSvc.pool.GetActiveTunnels()
	if len(tunnels) == 0 {
		t.Fatalf("expected active tunnels in pool")
	}
	tunID := tunnels[0].ID

	allocatedIP, err := vpnSvc.ipam.Allocate(peerKeyAlice)
	if err != nil {
		t.Fatalf("IPAM Allocate failed: %v", err)
	}

	sessID := "sess-release-client-lifecycle"
	createdSess, err := vpnSvc.sessionMgr.CreateSession(ctx, uID, peerKeyAlice, allocatedIP.String(), tunID, sessID)
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	vpnSvc.forwarder.RegisterSession(createdSess.ID, "conn-rel-1", peerKeyAlice, allocatedIP.String(), tunID)
	vpnSvc.stickyMgr.AssignPeerAffinity(peerKeyAlice, tunID)
	vpnSvc.pool.IncrementConnections(tunID)

	if _, ok := vpnSvc.ipam.GetAssignedIP(peerKeyAlice); !ok {
		t.Fatalf("expected IP to be allocated in IPAM")
	}

	if err := vpnSvc.ReleaseClient(ctx, peerKeyAlice); err != nil {
		t.Fatalf("ReleaseClient failed: %v", err)
	}

	if _, ok := vpnSvc.sessionMgr.GetSessionByID(createdSess.ID); ok {
		t.Errorf("expected session to be closed")
	}
	if _, ok := vpnSvc.forwarder.GetClientPacketChannel(peerKeyAlice); ok {
		t.Errorf("expected forwarder route to be retired")
	}
	if _, ok := vpnSvc.stickyMgr.GetPeerAffinity(peerKeyAlice); ok {
		t.Errorf("expected peer affinity to be cleared")
	}
	tunAfter, err := vpnSvc.pool.GetTunnelByID(tunID)
	if err != nil || tunAfter == nil {
		t.Fatalf("GetTunnelByID(%d): %v", tunID, err)
	}
	if tunAfter.ActiveConnections != 0 {
		t.Errorf("ActiveConnections = %d, want 0", tunAfter.ActiveConnections)
	}
	if _, ok := vpnSvc.ipam.GetAssignedIP(peerKeyAlice); ok {
		t.Errorf("expected IPAM allocation to be released")
	}

	if err := vpnSvc.ReleaseClient(ctx, ""); err != nil {
		t.Errorf("ReleaseClient(\"\") returned error: %v", err)
	}
}

func TestSweepTimedOutSessions_Lifecycle(t *testing.T) {
	db := setupTestDB(t)
	ctx := context.Background()

	vpnSvc, _, _, uID, peerKeyAlice := setupTestVPNService(t, db)
	defer func() { _ = vpnSvc.Stop() }()

	if err := vpnSvc.pool.SyncFromDB(ctx); err != nil {
		t.Fatalf("SyncFromDB failed: %v", err)
	}
	tunnels := vpnSvc.pool.GetActiveTunnels()
	if len(tunnels) == 0 {
		t.Fatalf("expected active tunnels in pool")
	}
	tunID := tunnels[0].ID

	// 1. Test with SetSessionReaperHookForTest
	sessID1 := "sess-sweep-hook"
	assignedIP1 := "10.100.0.85"
	sess1, err := vpnSvc.sessionMgr.CreateSession(ctx, uID, peerKeyAlice, assignedIP1, tunID, sessID1)
	if err != nil {
		t.Fatalf("CreateSession failed: %v", err)
	}
	vpnSvc.sessionMgr.SetSessionLastSeen(peerKeyAlice, time.Now().UTC().Add(-10*time.Minute))

	var hookCalled bool
	var reapedID string
	vpnSvc.SetSessionReaperHookForTest(func(c context.Context, s *models.VPNSession) {
		hookCalled = true
		reapedID = s.ID
	})

	timedOut, err := vpnSvc.SweepTimedOutSessions(ctx)
	if err != nil {
		t.Fatalf("SweepTimedOutSessions failed: %v", err)
	}
	if len(timedOut) != 1 || timedOut[0].ID != sess1.ID {
		t.Fatalf("expected 1 timed out session with ID %s, got %v", sess1.ID, timedOut)
	}
	if !hookCalled || reapedID != sess1.ID {
		t.Errorf("reaper hook not called properly: called=%v, reapedID=%s", hookCalled, reapedID)
	}

	// 2. Test default path (hook=nil) invoking reapSession / reapIngressSession
	vpnSvc.SetSessionReaperHookForTest(nil)

	peerKeyBob := "peer-key-bob-sweep"
	sessID2 := "sess-sweep-default"
	assignedIP2 := "10.100.0.86"
	sess2, err := vpnSvc.sessionMgr.CreateSession(ctx, uID, peerKeyBob, assignedIP2, tunID, sessID2)
	if err != nil {
		t.Fatalf("CreateSession 2 failed: %v", err)
	}
	vpnSvc.forwarder.RegisterSession(sess2.ID, "conn-sweep-2", peerKeyBob, assignedIP2, tunID)
	vpnSvc.pool.IncrementConnections(tunID)
	vpnSvc.sessionMgr.SetSessionLastSeen(peerKeyBob, time.Now().UTC().Add(-10*time.Minute))

	timedOut2, err := vpnSvc.SweepTimedOutSessions(ctx)
	if err != nil {
		t.Fatalf("SweepTimedOutSessions default failed: %v", err)
	}
	if len(timedOut2) != 1 || timedOut2[0].ID != sess2.ID {
		t.Fatalf("expected 1 timed out session with ID %s, got %v", sess2.ID, timedOut2)
	}
	if _, ok := vpnSvc.forwarder.GetClientPacketChannel(peerKeyBob); ok {
		t.Errorf("expected route to be unregistered by default reap")
	}
	tunAfter, err := vpnSvc.pool.GetTunnelByID(tunID)
	if err != nil || tunAfter == nil {
		t.Fatalf("GetTunnelByID(%d): %v", tunID, err)
	}
	if tunAfter.ActiveConnections != 0 {
		t.Errorf("ActiveConnections = %d, want 0", tunAfter.ActiveConnections)
	}
}

// newTrackedSession creates a connected session, registers its forwarder route
// and increments the backend pool gauge, mirroring one admitted live
// connection on a backend tunnel.
func newTrackedSession(t *testing.T, ctx context.Context, svc *Service, userID, peerKey, assignedIP, sessionID string, tunnelID int64) *models.VPNSession {
	t.Helper()
	sess, err := svc.sessionMgr.CreateSession(ctx, userID, peerKey, assignedIP, tunnelID, sessionID)
	if err != nil {
		t.Fatalf("CreateSession(%s) failed: %v", sessionID, err)
	}
	svc.forwarder.RegisterSession(sess.ID, "conn-"+sessionID, peerKey, assignedIP, tunnelID)
	svc.pool.IncrementConnections(tunnelID)
	return sess
}

// poolCount reports the live connection gauge of a backend tunnel.
func poolCount(t *testing.T, svc *Service, tunnelID int64) int {
	t.Helper()
	tun, err := svc.pool.GetTunnelByID(tunnelID)
	if err != nil || tun == nil {
		t.Fatalf("GetTunnelByID(%d) = (%v, %v)", tunnelID, tun, err)
	}
	return tun.ActiveConnections
}

// evictSessionAsReaper reproduces the state the idle-timeout sweep leaves
// behind between the session lookup and CloseSession of a racing disconnect:
// CheckTimeouts has removed the session from the manager and the reaper has
// decremented its backend pool count.
func evictSessionAsReaper(t *testing.T, ctx context.Context, svc *Service, sess *models.VPNSession) {
	t.Helper()
	if err := svc.sessionMgr.CloseSession(ctx, sess.ID, "timed_out"); err != nil {
		t.Fatalf("evict session %s failed: %v", sess.ID, err)
	}
	svc.pool.DecrementConnections(sess.BackendTunnelID)
}

// firstTunnelID returns the first active pool tunnel ID, failing when the
// fixture has none.
func firstTunnelID(t *testing.T, svc *Service) int64 {
	t.Helper()
	tunnels := svc.pool.GetActiveTunnels()
	if len(tunnels) == 0 {
		t.Fatalf("expected active tunnels in pool")
	}
	return tunnels[0].ID
}

// The gauge decrement is per tunnel and floored at zero, so a single-session
// fixture cannot distinguish "decremented once" from "decremented twice": the
// second decrement is clamped away or lands on a live peer's count. Every
// regression below therefore keeps a second live session on the same tunnel
// and asserts the gauge still covers it. That is exactly the production
// symptom of issue #601: a disconnect that races the idle reaper left the
// backend reporting a live peer as disconnected.
func TestDisconnectSession_EvictedBeforeCloseLeavesReaperTeardownAlone(t *testing.T) {
	db := setupTestDB(t)
	ctx := context.Background()

	vpnSvc, _, _, uID, peerKeyAlice := setupTestVPNService(t, db)
	defer func() { _ = vpnSvc.Stop() }()

	if err := vpnSvc.pool.SyncFromDB(ctx); err != nil {
		t.Fatalf("SyncFromDB failed: %v", err)
	}
	tunID := firstTunnelID(t, vpnSvc)

	subject := newTrackedSession(t, ctx, vpnSvc, uID, peerKeyAlice, "10.100.0.90", "sess-601-disc-evicted", tunID)
	vpnSvc.stickyMgr.AssignAffinity(uID, tunID)
	vpnSvc.stickyMgr.AssignPeerAffinity(peerKeyAlice, tunID)

	bystanderPeer := "peer-601-disc-bystander"
	bystander := newTrackedSession(t, ctx, vpnSvc, uID, bystanderPeer, "10.100.0.91", "sess-601-disc-bystander", tunID)

	if got := poolCount(t, vpnSvc, tunID); got != 2 {
		t.Fatalf("fixture pool count = %d, want 2", got)
	}

	vpnSvc.SetPreDisconnectCloseHookForTest(func(peerKey, sessionID string) {
		if sessionID == subject.ID {
			evictSessionAsReaper(t, ctx, vpnSvc, subject)
		}
	})
	t.Cleanup(func() { vpnSvc.SetPreDisconnectCloseHookForTest(nil) })

	if err := vpnSvc.DisconnectSession(ctx, subject.ID); err != nil {
		t.Fatalf("DisconnectSession of an idle-reaped session = %v, want nil", err)
	}

	if got := poolCount(t, vpnSvc, tunID); got != 1 {
		t.Errorf("ActiveConnections = %d, want 1: the evicted session's count was already decremented by the reaper and the remaining live session must keep its count", got)
	}
	if _, ok := vpnSvc.forwarder.GetClientPacketChannel(peerKeyAlice); !ok {
		t.Errorf("forwarder route of the reaped session was retired by the disconnect; the reaper owns that teardown")
	}
	if _, ok := vpnSvc.stickyMgr.GetPeerAffinity(peerKeyAlice); !ok {
		t.Errorf("peer affinity of the reaped session was cleared by the disconnect; the reaper owns that teardown")
	}
	if _, ok := vpnSvc.sessionMgr.GetSessionByID(bystander.ID); !ok {
		t.Errorf("bystander session %s must stay live", bystander.ID)
	}
}

func TestDisconnectUser_EvictedSessionDoesNotStopOthersAndKeepsItsCount(t *testing.T) {
	db := setupTestDB(t)
	ctx := context.Background()

	vpnSvc, _, _, uID, peerKeyAlice := setupTestVPNService(t, db)
	defer func() { _ = vpnSvc.Stop() }()

	if err := vpnSvc.pool.SyncFromDB(ctx); err != nil {
		t.Fatalf("SyncFromDB failed: %v", err)
	}
	tunID := firstTunnelID(t, vpnSvc)

	subject := newTrackedSession(t, ctx, vpnSvc, uID, peerKeyAlice, "10.100.0.92", "sess-601-user-evicted", tunID)
	vpnSvc.stickyMgr.AssignPeerAffinity(peerKeyAlice, tunID)
	survivorPeer := "peer-601-user-survivor"
	survivor := newTrackedSession(t, ctx, vpnSvc, uID, survivorPeer, "10.100.0.93", "sess-601-user-survivor", tunID)
	vpnSvc.stickyMgr.AssignPeerAffinity(survivorPeer, tunID)

	// A third live session on the same tunnel belongs to another user, so this
	// disconnect must not touch it and its count keeps the gauge above the
	// floor: otherwise a second decrement for the evicted session would be
	// clamped at zero and invisible.
	bobID, err := db.CreateUser(ctx, &models.User{Username: "bob-601", Enabled: true})
	if err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}
	thirdPeer := "peer-601-user-third"
	third := newTrackedSession(t, ctx, vpnSvc, bobID, thirdPeer, "10.100.0.94", "sess-601-user-third", tunID)

	if got := poolCount(t, vpnSvc, tunID); got != 3 {
		t.Fatalf("fixture pool count = %d, want 3", got)
	}

	var hooked []string
	vpnSvc.SetPreDisconnectCloseHookForTest(func(peerKey, sessionID string) {
		hooked = append(hooked, sessionID)
		if sessionID == subject.ID {
			evictSessionAsReaper(t, ctx, vpnSvc, subject)
		}
	})
	t.Cleanup(func() { vpnSvc.SetPreDisconnectCloseHookForTest(nil) })

	if err := vpnSvc.DisconnectUser(ctx, uID); err != nil {
		t.Fatalf("DisconnectUser = %v, want nil", err)
	}

	// GetSessionsByUserID iterates a map, so order is not asserted; both
	// sessions must have been attempted regardless of which came first.
	if len(hooked) != 2 {
		t.Fatalf("disconnect attempted %d sessions (%v), want 2: an already-evicted session must not stop the remaining ones", len(hooked), hooked)
	}
	if _, ok := vpnSvc.sessionMgr.GetSessionByID(subject.ID); ok {
		t.Errorf("evicted session %s is still live", subject.ID)
	}
	if _, ok := vpnSvc.sessionMgr.GetSessionByID(survivor.ID); ok {
		t.Errorf("surviving session %s was not disconnected", survivor.ID)
	}
	if got := poolCount(t, vpnSvc, tunID); got != 1 {
		t.Errorf("ActiveConnections = %d, want 1: only the session this call closed may be decremented, and the other user's live session keeps its count", got)
	}
	if _, ok := vpnSvc.sessionMgr.GetSessionByID(third.ID); !ok {
		t.Errorf("session %s of the other user was disconnected", third.ID)
	}
	if _, ok := vpnSvc.forwarder.GetClientPacketChannel(survivorPeer); ok {
		t.Errorf("forwarder route of the session this call closed was not retired")
	}
	if _, ok := vpnSvc.forwarder.GetClientPacketChannel(peerKeyAlice); !ok {
		t.Errorf("forwarder route of the reaped session was retired; the reaper owns that teardown")
	}
}

func TestReleaseClient_EvictedBeforeCloseStillReleasesIPAM(t *testing.T) {
	db := setupTestDB(t)
	ctx := context.Background()

	vpnSvc, _, _, uID, peerKeyAlice := setupTestVPNService(t, db)
	defer func() { _ = vpnSvc.Stop() }()

	if err := vpnSvc.pool.SyncFromDB(ctx); err != nil {
		t.Fatalf("SyncFromDB failed: %v", err)
	}
	tunID := firstTunnelID(t, vpnSvc)

	allocatedIP, err := vpnSvc.ipam.Allocate(peerKeyAlice)
	if err != nil {
		t.Fatalf("IPAM Allocate failed: %v", err)
	}
	// Persist the address as the portal connection's durable assignment, the
	// shape a real admitted peer has. Without it CloseSession's
	// releaseUnpersistedLease frees the temporary lease inside the eviction
	// hook, the final assertion is already true before ReleaseClient resumes,
	// and the test cannot attribute the release to ReleaseClient at all.
	conn, err := db.GetConnectionByClientID(ctx, peerKeyAlice, 0)
	if err != nil || conn == nil {
		t.Fatalf("GetConnectionByClientID(%s) = (%v, %v)", peerKeyAlice, conn, err)
	}
	params := conn.ClientParams
	if params == nil {
		params = map[string]any{}
	}
	params["assigned_ip"] = allocatedIP.String()
	if _, err := db.UpdateConnection(ctx, conn.ID, map[string]any{"client_params": params}); err != nil {
		t.Fatalf("persist assigned_ip on connection %s: %v", conn.ID, err)
	}
	subject := newTrackedSession(t, ctx, vpnSvc, uID, peerKeyAlice, allocatedIP.String(), "sess-601-release-evicted", tunID)
	vpnSvc.stickyMgr.AssignPeerAffinity(peerKeyAlice, tunID)
	vpnSvc.stickyMgr.AssignAffinity(uID, tunID)

	bystanderPeer := "peer-601-release-bystander"
	newTrackedSession(t, ctx, vpnSvc, uID, bystanderPeer, "10.100.0.95", "sess-601-release-bystander", tunID)

	if _, ok := vpnSvc.ipam.GetAssignedIP(peerKeyAlice); !ok {
		t.Fatalf("fixture expected an IPAM allocation for %s", peerKeyAlice)
	}
	if got := poolCount(t, vpnSvc, tunID); got != 2 {
		t.Fatalf("fixture pool count = %d, want 2", got)
	}

	var leaseHeldAfterEviction bool
	vpnSvc.SetPreDisconnectCloseHookForTest(func(peerKey, sessionID string) {
		if sessionID == subject.ID {
			evictSessionAsReaper(t, ctx, vpnSvc, subject)
			// A durable assignment must survive the idle-timeout sweep, so the
			// address is still reserved when the racing release resumes.
			_, leaseHeldAfterEviction = vpnSvc.ipam.GetAssignedIP(peerKeyAlice)
		}
	})
	t.Cleanup(func() { vpnSvc.SetPreDisconnectCloseHookForTest(nil) })

	if err := vpnSvc.ReleaseClient(ctx, peerKeyAlice); err != nil {
		t.Fatalf("ReleaseClient of an idle-reaped session = %v, want nil", err)
	}

	if !leaseHeldAfterEviction {
		t.Fatalf("lease for %s was already free immediately after the idle-timeout eviction: the fixture's durable assignment did not survive CloseSession, so this test cannot prove ReleaseClient released anything", peerKeyAlice)
	}
	if _, ok := vpnSvc.ipam.GetAssignedIP(peerKeyAlice); ok {
		t.Errorf("IPAM allocation was not released: releasing the client must free its address even when the reaper already closed the session")
	}
	if got := poolCount(t, vpnSvc, tunID); got != 1 {
		t.Errorf("ActiveConnections = %d, want 1: the evicted session's count was already decremented by the reaper", got)
	}
	if _, ok := vpnSvc.forwarder.GetClientPacketChannel(peerKeyAlice); !ok {
		t.Errorf("forwarder route of the reaped session was retired; the reaper owns that teardown")
	}
}

// Positive control for the regression above: a disconnect that wins the race
// still performs the full teardown exactly once.
func TestDisconnectSession_NormalPathDecrementsExactlyOnce(t *testing.T) {
	db := setupTestDB(t)
	ctx := context.Background()

	vpnSvc, _, _, uID, peerKeyAlice := setupTestVPNService(t, db)
	defer func() { _ = vpnSvc.Stop() }()

	if err := vpnSvc.pool.SyncFromDB(ctx); err != nil {
		t.Fatalf("SyncFromDB failed: %v", err)
	}
	tunID := firstTunnelID(t, vpnSvc)

	subject := newTrackedSession(t, ctx, vpnSvc, uID, peerKeyAlice, "10.100.0.96", "sess-601-control-disc", tunID)
	vpnSvc.stickyMgr.AssignAffinity(uID, tunID)
	vpnSvc.stickyMgr.AssignPeerAffinity(peerKeyAlice, tunID)

	bystanderPeer := "peer-601-control-bystander"
	newTrackedSession(t, ctx, vpnSvc, uID, bystanderPeer, "10.100.0.97", "sess-601-control-bystander", tunID)

	if got := poolCount(t, vpnSvc, tunID); got != 2 {
		t.Fatalf("fixture pool count = %d, want 2", got)
	}

	if err := vpnSvc.DisconnectSession(ctx, subject.ID); err != nil {
		t.Fatalf("DisconnectSession = %v, want nil", err)
	}

	if got := poolCount(t, vpnSvc, tunID); got != 1 {
		t.Errorf("ActiveConnections = %d, want 1 (exactly one decrement)", got)
	}
	if _, ok := vpnSvc.sessionMgr.GetSessionByID(subject.ID); ok {
		t.Errorf("session %s was not closed", subject.ID)
	}
	if _, ok := vpnSvc.forwarder.GetClientPacketChannel(peerKeyAlice); ok {
		t.Errorf("forwarder route was not retired")
	}
	if _, ok := vpnSvc.stickyMgr.GetAffinity(uID); ok {
		t.Errorf("user affinity was not cleared")
	}
	if _, ok := vpnSvc.stickyMgr.GetPeerAffinity(peerKeyAlice); ok {
		t.Errorf("peer affinity was not cleared")
	}
}

// Positive control for the reaper: an idle session is still reaped and its
// count decremented exactly once when the disconnect path is not involved.
func TestSweepTimedOutSessions_DecrementsReapedSessionExactlyOnce(t *testing.T) {
	db := setupTestDB(t)
	ctx := context.Background()

	vpnSvc, _, _, uID, peerKeyAlice := setupTestVPNService(t, db)
	defer func() { _ = vpnSvc.Stop() }()

	if err := vpnSvc.pool.SyncFromDB(ctx); err != nil {
		t.Fatalf("SyncFromDB failed: %v", err)
	}
	tunID := firstTunnelID(t, vpnSvc)

	idle := newTrackedSession(t, ctx, vpnSvc, uID, peerKeyAlice, "10.100.0.98", "sess-601-control-reap", tunID)
	vpnSvc.sessionMgr.SetSessionLastSeen(peerKeyAlice, time.Now().UTC().Add(-10*time.Minute))

	bystanderPeer := "peer-601-control-reap-bystander"
	newTrackedSession(t, ctx, vpnSvc, uID, bystanderPeer, "10.100.0.99", "sess-601-control-reap-bystander", tunID)

	if got := poolCount(t, vpnSvc, tunID); got != 2 {
		t.Fatalf("fixture pool count = %d, want 2", got)
	}

	reaped, err := vpnSvc.SweepTimedOutSessions(ctx)
	if err != nil {
		t.Fatalf("SweepTimedOutSessions failed: %v", err)
	}
	if len(reaped) != 1 || reaped[0].ID != idle.ID {
		t.Fatalf("reaped %v, want only %s", reaped, idle.ID)
	}

	if got := poolCount(t, vpnSvc, tunID); got != 1 {
		t.Errorf("ActiveConnections = %d, want 1 (exactly one decrement for the reaped session)", got)
	}
	if _, ok := vpnSvc.forwarder.GetClientPacketChannel(peerKeyAlice); ok {
		t.Errorf("forwarder route of the reaped session was not retired")
	}
}

func TestPruneExpiredAffinity_Lifecycle(t *testing.T) {
	db := setupTestDB(t)
	vpnSvc, _, _, uID, peerKeyAlice := setupTestVPNService(t, db)
	defer func() { _ = vpnSvc.Stop() }()

	tunID := int64(42)
	vpnSvc.stickyMgr.AssignAffinity(uID, tunID)
	vpnSvc.stickyMgr.AssignPeerAffinity(peerKeyAlice, tunID)

	pruned := vpnSvc.PruneExpiredAffinity()
	if pruned != 0 {
		t.Errorf("expected 0 pruned affinities before expiry, got %d", pruned)
	}

	vpnSvc.stickyMgr.SetNowFunc(func() time.Time {
		return time.Now().UTC().Add(35 * time.Minute)
	})

	pruned = vpnSvc.PruneExpiredAffinity()
	if pruned != 2 {
		t.Errorf("expected 2 pruned affinities after expiry, got %d", pruned)
	}

	if prunedAgain := vpnSvc.PruneExpiredAffinity(); prunedAgain != 0 {
		t.Errorf("expected 0 on second prune, got %d", prunedAgain)
	}
}

func TestReconcileTestHooks_Lifecycle(t *testing.T) {
	db := setupTestDB(t)
	ctx := context.Background()

	vpnSvc, _, _, _, _ := setupTestVPNService(t, db)
	defer func() { _ = vpnSvc.Stop() }()

	var order []string
	vpnSvc.SetReconcilePostSnapshotHook(func() {
		order = append(order, "post_snapshot")
	})
	vpnSvc.SetReconcilePreApplyHook(func() {
		order = append(order, "pre_apply")
	})
	vpnSvc.SetReconcilePreCommitHook(func() {
		order = append(order, "pre_commit")
	})

	var adoptCalled, routeRegCalled bool
	vpnSvc.SetPreAdoptHookForTest(func(pk, sid string) {
		adoptCalled = true
	})
	vpnSvc.SetPreIngressRouteRegistrationHookForTest(func() {
		routeRegCalled = true
	})

	vpnSvc.mu.Lock()
	if vpnSvc.preAdoptHookForTest != nil {
		vpnSvc.preAdoptHookForTest("test-peer", "test-sid")
	}
	if vpnSvc.preIngressRouteRegistrationHookForTest != nil {
		vpnSvc.preIngressRouteRegistrationHookForTest()
	}
	vpnSvc.mu.Unlock()

	if !adoptCalled || !routeRegCalled {
		t.Errorf("expected pre-adopt and pre-route-reg hooks to be set and callable")
	}

	vpnSvc.reconcileConnectionCounts(ctx)

	expectedOrder := []string{"post_snapshot", "pre_apply", "pre_commit"}
	if len(order) != len(expectedOrder) {
		t.Fatalf("expected %d hooks called, got %d: %v", len(expectedOrder), len(order), order)
	}
	for i, name := range expectedOrder {
		if order[i] != name {
			t.Errorf("hook %d: want %s, got %s", i, name, order[i])
		}
	}
}
