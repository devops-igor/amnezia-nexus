package vpn

// Issue #408 F408-02B at the adjacent boundary: a DIFFERENT-key successor at
// the same address must not be published while the predecessor's exact durable
// close is still owed.
//
// The earlier same-key oracle proved the exact row is retried; it could not see
// this case, where the lease moves to a new credential at the same address and
// the old writer is already gone. The obligation therefore has to follow the
// ADDRESS, not the retired key: only that address stays unauthorized, and it
// becomes authorized again in the pass whose retry proves the row absent.
//
// The failure is a REAL SQLite error from a trigger on vpn_sessions, so the
// exact row survives and still reads connected to durable consumers.

import (
	"net/netip"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
)

// sessionStatus reads the durable status of one session row, which is what the
// active-session and backend consumers see.
func sessionStatus(t *testing.T, db *database.DB, sessionID string) string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(), "SELECT status FROM vpn_sessions WHERE id = ?", sessionID)
	if err != nil {
		t.Fatalf("read session status: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var status string
	if rows.Next() {
		if err := rows.Scan(&status); err != nil {
			t.Fatalf("scan session status: %v", err)
		}
	}
	return status
}

func TestDifferentKeySuccessorWaitsForThePredecessorsOwedDurableClose(t *testing.T) {
	ctx := t.Context()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	pre, _ := newEnginePeer(t, svc, db, "owedclose-predecessor")
	unrelated, _ := newEnginePeer(t, svc, db, "owedclose-unrelated")
	ipPre := netip.MustParseAddr(pre.assignedIP)
	ipUnrelated := netip.MustParseAddr(unrelated.assignedIP)

	// The successor's credential is a REAL, freshly minted keypair that was
	// never issued to another principal. It deliberately does NOT reuse a
	// credential minted for a different user: that transfer is exactly what the
	// credential-principal policy refuses (issue #408), while this
	// fixture is about the owed-close withholding that follows a legitimate
	// rotation. Every assertion below is unchanged.
	successorPriv, successorKey := engineKeys(t)

	engine := startEngine(t, svc, "owedclose-portal", []clientawg.Peer{
		{PublicKey: pre.publicKey, AllowedIP: netip.PrefixFrom(ipPre, 32)},
		{PublicKey: unrelated.publicKey, AllowedIP: netip.PrefixFrom(ipUnrelated, 32)},
	})
	detachPeerNotificationsForTest(t, engine)

	sess := admitThroughRouter(t, svc, engine, ipPre, 0x408b0001)
	_, tokenPre0, ok := engine.Resolver().Authorize(ipPre)
	if !ok {
		t.Fatal("fixture did not publish the predecessor")
	}
	_, tokenUnrelated0, ok := engine.Resolver().Authorize(ipUnrelated)
	if !ok {
		t.Fatal("fixture did not publish the unrelated peer")
	}

	// The lease moves to a DIFFERENT credential at the SAME address: the
	// successor keypair is real and freshly minted, and it is the only desired
	// owner of this address from here on.
	preConn := portalConnOf(t, db, pre.publicKey)
	rotatedParams := make(map[string]any, len(preConn.ClientParams))
	for k, v := range preConn.ClientParams {
		rotatedParams[k] = v
	}
	rotatedParams["client_private_key"] = successorPriv
	if ok, err := db.UpdateConnection(ctx, preConn.ID, map[string]any{
		"client_id":     successorKey,
		"client_params": rotatedParams,
	}); !ok || err != nil {
		t.Fatalf("issue the new credential at the predecessor's address: ok=%v err=%v", ok, err)
	}

	if _, err := db.ExecContext(ctx, durableDeleteFailureTrigger); err != nil {
		t.Fatalf("install delete-failure trigger: %v", err)
	}
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, "DROP TRIGGER IF EXISTS issue408_fail_session_delete") })

	// Pass 1: the predecessor's exact row cannot be deleted, its upstream
	// writer is removed, and the successor holds a DIFFERENT key at the same
	// address. Publication must still be withheld.
	if err := engine.peerSync.reconcileNow(ctx); err == nil {
		t.Fatal("reconcile published a different-key successor while the predecessor row could not be deleted")
	}
	if got := sessionRowCount(t, db, sess.ID); got != 1 {
		t.Fatalf("the exact predecessor row was deleted despite the failure: %d rows", got)
	}
	if status := sessionStatus(t, db, sess.ID); status != "connected" {
		t.Fatalf("the surviving predecessor row no longer reads connected: %q", status)
	}
	if owner, _, tracked := engine.Resolver().Authorize(ipPre); tracked {
		t.Fatalf("a successor was published over a still-visible predecessor row: %+v", owner)
	}
	if !svc.sessionMgr.DurableCloseOwed(pre.publicKey) {
		t.Fatal("the failed session delete is not recorded as owed")
	}
	if owner, token, tracked := engine.Resolver().Authorize(ipUnrelated); !tracked || owner.PeerPublicKey != unrelated.publicKey || token != tokenUnrelated0 {
		t.Fatalf("an unrelated peer was withheld or churned: tracked=%v owner=%+v token=%d want %d", tracked, owner, token, tokenUnrelated0)
	}

	// Pass 2: the fault persists. The obligation is retried, the row stays,
	// and the address stays closed.
	if err := engine.peerSync.reconcileNow(ctx); err == nil {
		t.Fatal("a repeated pass reported success while the row could not be deleted")
	}
	if got := sessionRowCount(t, db, sess.ID); got != 1 {
		t.Fatalf("the predecessor row vanished on a failing retry: %d rows", got)
	}
	if _, _, tracked := engine.Resolver().Authorize(ipPre); tracked {
		t.Fatal("the address was authorized on a pass whose retry failed")
	}

	// The fault clears: the retry deletes the row and only then publishes the
	// different-key successor under a fresh incarnation.
	if _, err := db.ExecContext(ctx, "DROP TRIGGER IF EXISTS issue408_fail_session_delete"); err != nil {
		t.Fatalf("drop delete-failure trigger: %v", err)
	}
	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("recovery pass: %v", err)
	}
	if got := sessionRowCount(t, db, sess.ID); got != 0 {
		t.Fatalf("the predecessor row survived a successful retry: %d rows", got)
	}
	owner, tokenPre1, tracked := engine.Resolver().Authorize(ipPre)
	if !tracked || owner.PeerPublicKey != successorKey {
		t.Fatalf("recovery did not publish the different-key successor: tracked=%v owner=%+v", tracked, owner)
	}
	if tokenPre1 == tokenPre0 {
		t.Fatalf("recovery resurrected the retired incarnation (%d)", tokenPre1)
	}
	if svc.sessionMgr.DurableCloseOwed(pre.publicKey) {
		t.Fatal("the deleted row is still recorded as an owed durable close")
	}
}
