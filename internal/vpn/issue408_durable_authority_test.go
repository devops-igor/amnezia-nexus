package vpn

// Issue #408 F408-02A: publication must be bound to durable authority at the
// actual mutation boundary.
//
// The regression drives the REAL window: the pass has read durable intent and
// repaired the device, and is parked at its publication decision because a warm
// admission holds one affected address's fence. While it is parked, a REAL
// durable access change commits (through the production database API, not a
// fabricated answer). Publication must then withhold the identity that change
// touched instead of installing the pass's snapshot — and it must do so per
// owner, so an unrelated peer keeps its authorization and its incarnation.
//
// The second case is the ABA shape: a disable and a re-enable that returns the
// SAME desired values. A value comparison cannot see it, so the invalidated
// incarnation must be retired anyway.

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/virtualtun"
)

// holdAddressFence takes the address's shared admission fence and returns an
// idempotent release, so a test can park a publication the way an in-flight
// dispatch does.
func holdAddressFence(t *testing.T, engine *IngressEngine, ip netip.Addr) func() {
	t.Helper()
	_, _, release, ok := engine.Resolver().EnterAuthorization(ip)
	if !ok {
		t.Fatalf("fixture did not authorize %s", ip)
	}
	var once sync.Once
	return func() { once.Do(release) }
}

// waitForPassAtPublication starts one reconciliation pass in the background and
// returns a channel that receives its result. The pass is parked at the
// publication decision by the caller's held address fence, and reached reports
// when it gets there.
func waitForPassAtPublication(t *testing.T, engine *IngressEngine) (reached <-chan struct{}, result <-chan error) {
	t.Helper()
	reachedCh := make(chan struct{}, 1)
	resultCh := make(chan error, 1)
	engine.peerSync.setPrePublishHookForTest(func() {
		select {
		case reachedCh <- struct{}{}:
		default:
		}
	})
	go func() { resultCh <- engine.peerSync.reconcileNow(t.Context()) }()
	select {
	case <-reachedCh:
	case <-time.After(10 * time.Second):
		t.Fatal("the pass never reached its publication decision")
	}
	return reachedCh, resultCh
}

// startTwoPeerEngine builds a portal with two real peers and publishes both.
func startTwoPeerEngine(t *testing.T, name string) (*Service, *IngressEngine, enginePeer, enginePeer) {
	t.Helper()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	a, _ := newEnginePeer(t, svc, db, name+"-changed")
	b, _ := newEnginePeer(t, svc, db, name+"-control")
	ipA := netip.MustParseAddr(a.assignedIP)
	ipB := netip.MustParseAddr(b.assignedIP)
	engine := startEngine(t, svc, name+"-portal", []clientawg.Peer{
		{PublicKey: a.publicKey, AllowedIP: netip.PrefixFrom(ipA, 32)},
		{PublicKey: b.publicKey, AllowedIP: netip.PrefixFrom(ipB, 32)},
	})
	if _, _, ok := engine.Resolver().Authorize(ipA); !ok {
		t.Fatal("fixture did not publish the changed peer")
	}
	if _, _, ok := engine.Resolver().Authorize(ipB); !ok {
		t.Fatal("fixture did not publish the control peer")
	}
	detachPeerNotificationsForTest(t, engine)
	return svc, engine, a, b
}

// TestCommittedAccessChangeIsNeverPublishedFromThePassSnapshot is the decisive
// supersession oracle: a real commit lands after the pass read durable intent
// and before its publication decision commits.
func TestCommittedAccessChangeIsNeverPublishedFromThePassSnapshot(t *testing.T) {
	ctx := t.Context()
	svc, engine, changed, control := startTwoPeerEngine(t, "superseded-commit")
	db := svc.db
	ipChanged := netip.MustParseAddr(changed.assignedIP)
	ipControl := netip.MustParseAddr(control.assignedIP)
	_, tokenControl0, ok := engine.Resolver().Authorize(ipControl)
	if !ok {
		t.Fatal("fixture did not publish the control peer")
	}

	release := holdAddressFence(t, engine, ipChanged)
	defer release()
	_, result := waitForPassAtPublication(t, engine)

	// The pass is now parked at its publication decision. Commit a REAL
	// durable access change through the production API: the changed peer
	// stops being eligible.
	conn := portalConnOf(t, db, changed.publicKey)
	if ok, err := db.UpdateUser(ctx, conn.UserID, map[string]any{"enabled": false}); err != nil || !ok {
		t.Fatalf("commit the access change: ok=%v err=%v", ok, err)
	}
	release()

	select {
	case err := <-result:
		if err == nil {
			t.Fatal("reconcile reported success after a committed access change superseded its snapshot")
		}
		if !strings.Contains(err.Error(), "publication deferred") {
			t.Fatalf("supersession error = %v, want a deferred-publication failure", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the pass never returned after the fence was released")
	}

	// The superseded owner was NOT published, and the evidence of what the
	// engine had authorized survives for the next pass.
	if owner, _, tracked := engine.Resolver().Authorize(ipChanged); tracked {
		t.Fatalf("the superseded owner was published: %+v", owner)
	}
	if _, ok := engine.peerSync.retainedOwners[changed.publicKey]; !ok {
		t.Fatal("the withheld owner's predecessor evidence was not retained")
	}

	// The stable control keeps its authorization AND its incarnation: one
	// peer's supersession must not churn an untouched peer.
	owner, tokenControl1, tracked := engine.Resolver().Authorize(ipControl)
	if !tracked || owner.PeerPublicKey != control.publicKey {
		t.Fatalf("the unrelated peer lost its authorization: tracked=%v owner=%+v", tracked, owner)
	}
	if tokenControl1 != tokenControl0 {
		t.Fatalf("the unrelated peer's incarnation changed: %d -> %d", tokenControl0, tokenControl1)
	}
}

// failingReRead answers the pass's first desired read and fails every later
// one, which is exactly the publication decision's final read.
type failingReRead struct {
	real  func(context.Context) (map[string]desiredPeer, int, error)
	mu    sync.Mutex
	calls int
}

func (r *failingReRead) read(ctx context.Context) (map[string]desiredPeer, int, error) {
	r.mu.Lock()
	r.calls++
	call := r.calls
	r.mu.Unlock()
	if call >= 2 {
		return nil, 0, errors.New("injected durable re-read failure")
	}
	return r.real(ctx)
}

// TestPublicationFailsClosedWhenTheDecisionCannotBeMade proves that an
// unreadable durable authority at the mutation boundary publishes NOTHING: the
// candidates this pass would otherwise have authorized are withdrawn instead of
// being installed from a snapshot the fence could not confirm.
func TestPublicationFailsClosedWhenTheDecisionCannotBeMade(t *testing.T) {
	ctx := t.Context()
	_, engine, changed, control := startTwoPeerEngine(t, "fence-unreadable")
	ipChanged := netip.MustParseAddr(changed.assignedIP)
	ipControl := netip.MustParseAddr(control.assignedIP)
	_, tokenChanged0, ok := engine.Resolver().Authorize(ipChanged)
	if !ok {
		t.Fatal("fixture did not publish the changed peer")
	}
	_, tokenControl0, ok := engine.Resolver().Authorize(ipControl)
	if !ok {
		t.Fatal("fixture did not publish the control peer")
	}

	reader := &failingReRead{real: engine.peerSync.desired}
	engine.peerSync.setDesiredReaderForTest(reader.read)

	err := engine.peerSync.reconcileNow(ctx)
	if err == nil {
		t.Fatal("reconcile reported success although its publication decision could not read durable intent")
	}
	if !strings.Contains(err.Error(), "re-read durable ownership") {
		t.Fatalf("error = %v, want the unreadable-authority failure", err)
	}
	for _, ip := range []netip.Addr{ipChanged, ipControl} {
		if owner, _, tracked := engine.Resolver().Authorize(ip); tracked {
			t.Fatalf("%s was published from an unconfirmed snapshot: %+v", ip, owner)
		}
	}
	if _, ok := engine.peerSync.retainedOwners[changed.publicKey]; !ok {
		t.Fatal("the withheld owner's predecessor evidence was not retained")
	}

	// The next pass, with a readable authority, republishes both under fresh
	// incarnations.
	engine.peerSync.setDesiredReaderForTest(nil)
	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("recovery pass: %v", err)
	}
	for _, tc := range []struct {
		ip     netip.Addr
		peer   string
		token0 virtualtun.AuthorizationToken
	}{{ipChanged, changed.publicKey, tokenChanged0}, {ipControl, control.publicKey, tokenControl0}} {
		owner, token, tracked := engine.Resolver().Authorize(tc.ip)
		if !tracked || owner.PeerPublicKey != tc.peer {
			t.Fatalf("recovery did not republish %s: tracked=%v owner=%+v", tc.ip, tracked, owner)
		}
		if token == tc.token0 {
			t.Fatalf("recovery resurrected the withdrawn incarnation of %s (%d)", tc.peer, token)
		}
	}
}

// TestInvalidationAndRestorationCannotPreserveTheIncarnation is the ABA case: a
// disable and a re-enable inside the publication window leave the desired
// values byte-identical, so only a recorded invalidation can withhold the
// stale incarnation.
func TestInvalidationAndRestorationCannotPreserveTheIncarnation(t *testing.T) {
	ctx := t.Context()
	svc, engine, changed, control := startTwoPeerEngine(t, "aba-commit")
	db := svc.db
	ipChanged := netip.MustParseAddr(changed.assignedIP)
	ipControl := netip.MustParseAddr(control.assignedIP)
	_, tokenChanged0, ok := engine.Resolver().Authorize(ipChanged)
	if !ok {
		t.Fatal("fixture did not publish the changed peer")
	}
	_, tokenControl0, ok := engine.Resolver().Authorize(ipControl)
	if !ok {
		t.Fatal("fixture did not publish the control peer")
	}
	conn := portalConnOf(t, db, changed.publicKey)

	release := holdAddressFence(t, engine, ipChanged)
	defer release()
	_, result := waitForPassAtPublication(t, engine)

	// Invalidate and restore: the desired values return to exactly what the
	// pass already captured, so a value comparison alone cannot see this.
	if ok, err := db.UpdateUser(ctx, conn.UserID, map[string]any{"enabled": false}); err != nil || !ok {
		t.Fatalf("invalidate: ok=%v err=%v", ok, err)
	}
	if ok, err := db.UpdateUser(ctx, conn.UserID, map[string]any{"enabled": true}); err != nil || !ok {
		t.Fatalf("restore: ok=%v err=%v", ok, err)
	}
	release()

	select {
	case err := <-result:
		if err == nil {
			t.Fatal("reconcile published an incarnation invalidated inside its own window")
		}
		if !strings.Contains(err.Error(), "publication deferred") {
			t.Fatalf("supersession error = %v, want a deferred-publication failure", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the pass never returned after the fence was released")
	}

	if owner, _, tracked := engine.Resolver().Authorize(ipChanged); tracked {
		t.Fatalf("the invalidated incarnation was preserved: %+v", owner)
	}
	if _, tokenControl1, tracked := engine.Resolver().Authorize(ipControl); !tracked || tokenControl1 != tokenControl0 {
		t.Fatalf("the unrelated peer was churned: tracked=%v token=%d want %d", tracked, tokenControl1, tokenControl0)
	}

	// The next pass republishes the current intent under a FRESH incarnation:
	// the invalidated token never comes back into service.
	engine.peerSync.setPrePublishHookForTest(nil)
	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("recovery pass: %v", err)
	}
	owner, tokenChanged1, tracked := engine.Resolver().Authorize(ipChanged)
	if !tracked || owner.ConnectionID != conn.ID {
		t.Fatalf("recovery did not republish the peer: tracked=%v owner=%+v", tracked, owner)
	}
	if tokenChanged1 == tokenChanged0 {
		t.Fatalf("recovery resurrected the invalidated incarnation (%d)", tokenChanged1)
	}
	if _, tokenControl1, tracked := engine.Resolver().Authorize(ipControl); !tracked || tokenControl1 != tokenControl0 {
		t.Fatalf("recovery churned the unrelated peer: tracked=%v token=%d want %d", tracked, tokenControl1, tokenControl0)
	}
}
