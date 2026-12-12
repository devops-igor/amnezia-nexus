package vpn

// Issue #408 F408-07: the bulk disconnect must join the retirement handle even
// when the durable session row could not be deleted.
//
// closeAndRetireSession retires the forwarder route generation BEFORE it
// inspects the durable deletion error, so returning early on that error leaves
// an admitted write of the retired generation running with nobody to join it.
// The failure below is a REAL SQLite abort on vpn_sessions, and the in-flight
// write is a real return packet blocked inside the registered ReturnPath, so
// the ordering is observed at the production seam rather than modelled.

import (
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
)

func TestDisconnectUserJoinsTheRetirementWhenTheDurableDeleteFails(t *testing.T) {
	ctx := t.Context()
	db := setupTestDB(t)
	svc, _, _, uID, peerKey := setupTestVPNService(t, db)
	if err := svc.pool.SyncFromDB(ctx); err != nil {
		t.Fatalf("SyncFromDB: %v", err)
	}
	tunID := firstTunnelID(t, svc)
	// The route pump is what carries an admitted return packet into the client
	// write, so it must be running for the retirement to have anything to join.
	svc.forwarder.StartPumps(ctx)
	t.Cleanup(svc.forwarder.StopPumps)

	const assignedIP = "10.100.0.121"
	sess, err := svc.sessionMgr.CreateSession(ctx, uID, peerKey, assignedIP, tunID, "sess-408-bulk-retire")
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	svc.pool.IncrementConnections(tunID)
	t.Cleanup(func() { _, _ = db.ExecContext(ctx, "DROP TRIGGER IF EXISTS issue408_fail_session_delete") })

	// One return packet admitted into the retired generation and blocked inside
	// the device write, which is exactly the work Retirement.Wait must join.
	var entered, release = make(chan struct{}), make(chan struct{})
	var once, releaseOnce sync.Once
	releaseWrite := func() { releaseOnce.Do(func() { close(release) }) }
	// Cleanups run LIFO, and StopPumps waits for the pump that is blocked in
	// this write: releasing it must therefore be registered AFTER StopPumps so
	// it runs FIRST, including when the test fails before it releases the write
	// itself.
	t.Cleanup(releaseWrite)
	path := forwarder.NewReturnPath(func(_, _ string, packet []byte) (int, error) {
		once.Do(func() { close(entered) })
		<-release
		return len(packet), nil
	})
	svc.forwarder.RegisterSessionWithReturnPath(sess.ID, "conn-"+sess.ID, peerKey, assignedIP, tunID, path)
	if err := svc.forwarder.RouteBackendToClient(tunID, replyPacket(netip.MustParseAddr(assignedIP)), assignedIP); err != nil {
		t.Fatalf("route return packet: %v", err)
	}
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the return packet never reached the client write")
	}

	// The durable delete really fails from here on.
	if _, err := db.ExecContext(ctx, durableDeleteFailureTrigger); err != nil {
		t.Fatalf("install delete-failure trigger: %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- svc.DisconnectUser(ctx, uID) }()
	select {
	case err := <-done:
		t.Fatalf("bulk disconnect returned while the retired generation still had an admitted write in flight: %v", err)
	case <-time.After(time.Second):
		// Still blocked where the retirement wait belongs.
	}
	releaseWrite()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("bulk disconnect reported success although the durable row could not be deleted")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("bulk disconnect never finished after its in-flight write completed")
	}

	// The failure is reported, not hidden: the row is still there for the
	// reconciler to retry, and the route generation is retired.
	if got := sessionRowCount(t, db, sess.ID); got != 1 {
		t.Fatalf("the durable session row was deleted despite the injected failure: %d rows", got)
	}
	if _, ok := svc.forwarder.GetClientPacketChannel(peerKey); ok {
		t.Fatal("the retired route generation is still registered")
	}
}
