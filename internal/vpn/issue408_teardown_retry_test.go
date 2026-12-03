package vpn

// Issue #408 F408-02: a routing-session teardown that fails must not be
// forgotten. The teardown gates the handoff, so the pass that could not
// complete it must not publish the replacement, the obligation must survive into
// the next pass, and that pass must retry it before publishing anything.

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
)

// flakyRevoker wraps the engine's routing teardown with a bounded number of
// injected failures, so the retry path is driven through the real reconciler
// and the real session manager.
type flakyRevoker struct {
	real    func(ctx context.Context, peerKey string) error
	mu      sync.Mutex
	failFor string
	fails   int
	calls   int
}

func (r *flakyRevoker) revoke(ctx context.Context, peerKey string) error {
	r.mu.Lock()
	r.calls++
	if peerKey == r.failFor && r.fails > 0 {
		r.fails--
		r.mu.Unlock()
		return errors.New("injected routing teardown failure")
	}
	r.mu.Unlock()
	return r.real(ctx, peerKey)
}

func (r *flakyRevoker) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.calls
}

func TestFailedSessionTeardownBlocksPublicationUntilItSucceeds(t *testing.T) {
	ctx := t.Context()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "revoke-retry")
	ip := netip.MustParseAddr(peer.assignedIP)
	engine := startEngine(t, svc, "revoke-retry-portal", []clientawg.Peer{
		{PublicKey: peer.publicKey, AllowedIP: netip.PrefixFrom(ip, 32)},
	})
	detachPeerNotificationsForTest(t, engine)

	// A live session is what the teardown must retire.
	admitThroughRouter(t, svc, engine, ip, 0x40850001)
	_, oldToken, ok := engine.Resolver().Authorize(ip)
	if !ok {
		t.Fatal("fixture did not publish the peer")
	}

	// Same principal, replaced connection: a permitted handoff that owes a
	// teardown.
	conn := portalConnOf(t, db, peer.publicKey)
	newConnID := replacePortalConnectionID(t, db, conn)

	revoker := &flakyRevoker{real: engine.peerSync.revokeSession, failFor: peer.publicKey, fails: 2}
	engine.peerSync.mu.Lock()
	engine.peerSync.revokeSession = revoker.revoke
	engine.peerSync.mu.Unlock()
	t.Cleanup(func() {
		engine.peerSync.mu.Lock()
		engine.peerSync.revokeSession = revoker.real
		engine.peerSync.mu.Unlock()
	})

	// Pass 1: the teardown fails (both the in-pass attempt and the immediate
	// retry). Nothing may be published and the obligation must be remembered.
	if err := engine.peerSync.reconcileNow(ctx); err == nil {
		t.Fatal("reconcile published a replacement although the old session was never retired")
	}
	if _, _, tracked := engine.Resolver().Authorize(ip); tracked {
		t.Fatal("the address stayed authorized with an unretired predecessor session")
	}
	if !engine.peerSync.revokePending(peer.publicKey) {
		t.Fatal("the failed teardown was forgotten")
	}
	if !engine.peerSync.quiescePending(peer.publicKey) {
		t.Fatal("the failed teardown did not keep the retirement obligation")
	}

	// Pass 2: the teardown succeeds. The retry clears the obligation and the
	// handoff completes with a fresh incarnation.
	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("recovery pass: %v", err)
	}
	if engine.peerSync.revokePending(peer.publicKey) {
		t.Fatal("the discharged teardown is still recorded as owed")
	}
	if engine.peerSync.quiescePending(peer.publicKey) {
		t.Fatal("the discharged handoff is still recorded as pending")
	}
	owner, token, ok := engine.Resolver().Authorize(ip)
	if !ok || owner.ConnectionID != newConnID {
		t.Fatalf("recovery did not publish the replaced connection: ok=%v owner=%+v", ok, owner)
	}
	if token == oldToken {
		t.Fatalf("recovery resurrected the retired incarnation (%d)", token)
	}
	if revoker.count() == 0 {
		t.Fatal("the retry never ran")
	}
}
