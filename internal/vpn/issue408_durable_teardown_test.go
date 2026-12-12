package vpn

// Issue #408 F408-02B: a failed durable session delete is a teardown
// obligation, not a success.
//
// The failure is a REAL SQLite error raised by a trigger on vpn_sessions, so
// the exact row survives, the publication of the predecessor's successor is
// withheld, and the retry only publishes once the row is verifiably gone.
// Nothing here is a modeled error or a short-circuited callback.

import (
	"net/netip"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
)

// durableDeleteFailureTrigger aborts every DELETE on vpn_sessions, which makes
// the production close path observe a genuine SQL error while leaving the row
// in place.
const durableDeleteFailureTrigger = `CREATE TRIGGER issue408_fail_session_delete
	BEFORE DELETE ON vpn_sessions
	BEGIN
		SELECT RAISE(ABORT, 'injected durable delete failure');
	END`

func sessionRowCount(t *testing.T, db *database.DB, sessionID string) int {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), "SELECT COUNT(*) FROM vpn_sessions WHERE id = ?", sessionID)
	if err != nil {
		t.Fatalf("count session rows: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var count int
	if rows.Next() {
		if err := rows.Scan(&count); err != nil {
			t.Fatalf("scan session row count: %v", err)
		}
	}
	return count
}

func TestFailedDurableSessionDeleteKeepsTheRowAndWithholdsPublication(t *testing.T) {
	ctx := t.Context()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "durable-teardown")
	ip := netip.MustParseAddr(peer.assignedIP)
	engine := startEngine(t, svc, "durable-teardown-portal", []clientawg.Peer{
		{PublicKey: peer.publicKey, AllowedIP: netip.PrefixFrom(ip, 32)},
	})
	detachPeerNotificationsForTest(t, engine)

	sess := admitThroughRouter(t, svc, engine, ip, 0x40860001)
	if got := sessionRowCount(t, db, sess.ID); got != 1 {
		t.Fatalf("fixture session rows = %d, want 1", got)
	}
	_, token0, ok := engine.Resolver().Authorize(ip)
	if !ok {
		t.Fatal("fixture did not publish the peer")
	}

	// Same principal, replaced connection: a permitted handoff whose
	// predecessor teardown must delete this exact session row.
	conn := portalConnOf(t, db, peer.publicKey)
	newConnID := replacePortalConnectionID(t, db, conn)

	if _, err := db.ExecContext(ctx, durableDeleteFailureTrigger); err != nil {
		t.Fatalf("install delete-failure trigger: %v", err)
	}
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, "DROP TRIGGER IF EXISTS issue408_fail_session_delete") })

	// Pass 1: the real delete fails. The row stays, the successor must NOT be
	// published, and the teardown obligation must survive.
	if err := engine.peerSync.reconcileNow(ctx); err == nil {
		t.Fatal("reconcile published a successor although the predecessor row could not be deleted")
	}
	if got := sessionRowCount(t, db, sess.ID); got != 1 {
		t.Fatalf("the exact predecessor row was deleted despite the failure: %d rows", got)
	}
	if owner, _, tracked := engine.Resolver().Authorize(ip); tracked {
		t.Fatalf("the successor was published over a still-visible predecessor row: %+v", owner)
	}
	if !engine.peerSync.revokePending(peer.publicKey) {
		t.Fatal("the failed durable teardown was forgotten")
	}
	if !svc.sessionMgr.DurableCloseOwed(peer.publicKey) {
		t.Fatal("the failed session delete is not recorded as owed")
	}

	// Pass 2: the fault persists. The obligation is retried exactly, not
	// re-derived from a live session that no longer exists.
	if err := engine.peerSync.reconcileNow(ctx); err == nil {
		t.Fatal("a repeated pass reported success while the row could not be deleted")
	}
	if got := sessionRowCount(t, db, sess.ID); got != 1 {
		t.Fatalf("the predecessor row vanished on a failing retry: %d rows", got)
	}

	// The fault clears: the retry deletes the row and only then publishes the
	// handoff under a fresh incarnation.
	if _, err := db.ExecContext(ctx, "DROP TRIGGER IF EXISTS issue408_fail_session_delete"); err != nil {
		t.Fatalf("drop delete-failure trigger: %v", err)
	}
	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("recovery pass: %v", err)
	}
	if got := sessionRowCount(t, db, sess.ID); got != 0 {
		t.Fatalf("the predecessor row survived a successful retry: %d rows", got)
	}
	owner, token1, tracked := engine.Resolver().Authorize(ip)
	if !tracked || owner.ConnectionID != newConnID {
		t.Fatalf("recovery did not publish the replaced connection: tracked=%v owner=%+v", tracked, owner)
	}
	if token1 == token0 {
		t.Fatalf("recovery resurrected the retired incarnation (%d)", token1)
	}
	if engine.peerSync.revokePending(peer.publicKey) {
		t.Fatal("the discharged teardown is still recorded as owed")
	}
	if svc.sessionMgr.DurableCloseOwed(peer.publicKey) {
		t.Fatal("the deleted row is still recorded as an owed durable close")
	}
}
