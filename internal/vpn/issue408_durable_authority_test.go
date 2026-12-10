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
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/ingress"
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

// TestInvalidationAndRestorationCannotPreserveTheIncarnation is the ABA case
// INSIDE the publication window: a disable and a re-enable leave the desired
// values byte-identical, so only the recorded invalidation can keep the
// invalidated incarnation out of service. The pass must republish the current
// intent under a NEW incarnation rather than continue the one that was live
// across the loss.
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
		if err != nil {
			t.Fatalf("the pass did not republish the restored intent: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the pass never returned after the fence was released")
	}

	// The ownership is authorized again, but NOT under the incarnation that
	// was live across the invalidation, and a packet still carrying that
	// stamp is refused instead of being routed.
	owner, tokenChanged1, tracked := engine.Resolver().Authorize(ipChanged)
	if !tracked || owner.ConnectionID != conn.ID {
		t.Fatalf("the restored intent was not republished: tracked=%v owner=%+v", tracked, owner)
	}
	if tokenChanged1 == tokenChanged0 {
		t.Fatalf("reconcile kept the incarnation that was live across the invalidation (%d)", tokenChanged1)
	}
	stale := virtualtun.OutboundPacket{
		Payload: engineUDPPacket(ipChanged, netip.MustParseAddr("198.51.100.7"), 0x40830001),
		Token:   tokenChanged0,
		Stamped: true,
	}
	if err := engine.Router().HandlePacket(stale); !errors.Is(err, ingress.ErrDropStaleOwnership) {
		t.Fatalf("a packet stamped under the invalidated incarnation = %v, want ErrDropStaleOwnership", err)
	}

	// The unrelated peer was not churned, and an unchanged follow-up pass
	// does not churn the refreshed incarnation either: the refresh is the
	// invalidation, not churn on every pass.
	if _, tokenControl1, tracked := engine.Resolver().Authorize(ipControl); !tracked || tokenControl1 != tokenControl0 {
		t.Fatalf("the unrelated peer was churned: tracked=%v token=%d want %d", tracked, tokenControl1, tokenControl0)
	}
	engine.peerSync.setPrePublishHookForTest(nil)
	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("follow-up pass: %v", err)
	}
	if _, tokenChanged2, tracked := engine.Resolver().Authorize(ipChanged); !tracked || tokenChanged2 != tokenChanged1 {
		t.Fatalf("an unchanged pass churned the refreshed incarnation: tracked=%v token=%d want %d", tracked, tokenChanged2, tokenChanged1)
	}
	if _, tokenControl2, tracked := engine.Resolver().Authorize(ipControl); !tracked || tokenControl2 != tokenControl0 {
		t.Fatalf("the follow-up pass churned the unrelated peer: tracked=%v token=%d want %d", tracked, tokenControl2, tokenControl0)
	}
}

// TestCoalescedInvalidationAdvancesThePublishedIncarnation is the
// BETWEEN-publication half of F408-02A: a disable and a re-enable both commit
// before any pass runs, so no pass ever observes the ineligible state and the
// pass's own baseline is captured AFTER the loss is already restored. Value and
// revision both look unchanged from that baseline, yet the incarnation that was
// live across the invalidation must not keep serving.
func TestCoalescedInvalidationAdvancesThePublishedIncarnation(t *testing.T) {
	ctx := t.Context()
	svc, engine, changed, control := startTwoPeerEngine(t, "coalesced-invalidation")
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

	// Both commits land between publications. Notifications are detached, so
	// no pass observes the ineligible state in between: the invalidation is
	// coalesced into the pass below, exactly as a coalescing wake channel
	// collapses two notifications into one pass.
	if ok, err := db.UpdateUser(ctx, conn.UserID, map[string]any{"enabled": false}); err != nil || !ok {
		t.Fatalf("invalidate: ok=%v err=%v", ok, err)
	}
	if ok, err := db.UpdateUser(ctx, conn.UserID, map[string]any{"enabled": true}); err != nil || !ok {
		t.Fatalf("restore: ok=%v err=%v", ok, err)
	}

	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("reconcile after a coalesced invalidation: %v", err)
	}

	owner, tokenChanged1, tracked := engine.Resolver().Authorize(ipChanged)
	if !tracked || owner.ConnectionID != conn.ID {
		t.Fatalf("the restored intent is not published: tracked=%v owner=%+v", tracked, owner)
	}
	if tokenChanged1 == tokenChanged0 {
		t.Fatalf("a coalesced invalidation kept the incarnation that was live across it (%d)", tokenChanged1)
	}
	stale := virtualtun.OutboundPacket{
		Payload: engineUDPPacket(ipChanged, netip.MustParseAddr("198.51.100.7"), 0x40830002),
		Token:   tokenChanged0,
		Stamped: true,
	}
	if err := engine.Router().HandlePacket(stale); !errors.Is(err, ingress.ErrDropStaleOwnership) {
		t.Fatalf("a packet stamped under the coalesced invalidated incarnation = %v, want ErrDropStaleOwnership", err)
	}
	if owner, token, tracked := engine.Resolver().Authorize(ipControl); !tracked || owner.PeerPublicKey != control.publicKey || token != tokenControl0 {
		t.Fatalf("the unrelated peer was churned: tracked=%v owner=%+v token=%d want %d", tracked, owner, token, tokenControl0)
	}

	// And the invalidation is not re-applied on every following pass.
	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("follow-up pass: %v", err)
	}
	if _, tokenChanged2, tracked := engine.Resolver().Authorize(ipChanged); !tracked || tokenChanged2 != tokenChanged1 {
		t.Fatalf("an unchanged pass churned the new incarnation: tracked=%v token=%d want %d", tracked, tokenChanged2, tokenChanged1)
	}
}

// TestDurableWriterCannotInterleaveWithTheAuthorizedMapSwap is the F408-04
// oracle for the boundary itself. It parks the pass INSIDE the publication's
// durable-authority exclusion — after the decision's final durable read, before
// the map swap — and starts a REAL durable access change. That change must not
// be able to commit until the map it would supersede is installed, because the
// swap is a continuation of the same critical section rather than a later step.
func TestDurableWriterCannotInterleaveWithTheAuthorizedMapSwap(t *testing.T) {
	t.Run("actual_commit_continuation", durableWriterAtCommitContinuation)

	ctx := t.Context()
	svc, engine, changed, control := startTwoPeerEngine(t, "swap-window-writer")
	db := svc.db
	ipChanged := netip.MustParseAddr(changed.assignedIP)
	ipControl := netip.MustParseAddr(control.assignedIP)
	_, tokenControl0, ok := engine.Resolver().Authorize(ipControl)
	if !ok {
		t.Fatal("fixture did not publish the control peer")
	}
	conn := portalConnOf(t, db, changed.publicKey)

	entered := make(chan struct{})
	gate := make(chan struct{})
	var enterOnce, gateOnce sync.Once
	releaseGate := func() { gateOnce.Do(func() { close(gate) }) }
	engine.peerSync.setPreSwapHookForTest(func() {
		enterOnce.Do(func() { close(entered) })
		<-gate
	})
	t.Cleanup(func() {
		releaseGate()
		engine.peerSync.setPreSwapHookForTest(nil)
	})

	result := make(chan error, 1)
	go func() { result <- engine.peerSync.reconcileNow(ctx) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the pass never reached the publication swap")
	}

	written := make(chan error, 1)
	go func() {
		ok, err := db.UpdateUser(ctx, conn.UserID, map[string]any{"enabled": false})
		if err == nil && !ok {
			err = errors.New("the access change did not commit")
		}
		written <- err
	}()
	select {
	case err := <-written:
		t.Fatalf("a durable access change committed between the publication's final read and its map swap: %v", err)
	case <-time.After(300 * time.Millisecond):
	}

	releaseGate()
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("the parked pass failed: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the pass never returned after the swap gate was released")
	}
	select {
	case err := <-written:
		if err != nil {
			t.Fatalf("the access change failed after the swap: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the access change never committed after the swap")
	}

	// The pass published the authorization that was current when it swapped;
	// the commit is linearized after it, so the NEXT pass withdraws it. The
	// unrelated peer is untouched.
	engine.peerSync.setPreSwapHookForTest(nil)
	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("follow-up pass: %v", err)
	}
	if owner, _, tracked := engine.Resolver().Authorize(ipChanged); tracked {
		t.Fatalf("the disabled peer is still authorized: %+v", owner)
	}
	if _, tokenControl1, tracked := engine.Resolver().Authorize(ipControl); !tracked || tokenControl1 != tokenControl0 {
		t.Fatalf("the unrelated peer was churned: tracked=%v token=%d want %d", tracked, tokenControl1, tokenControl0)
	}
}

// durableWriterAtCommitContinuation observes the call AFTER plan's final read,
// hook and selection. It delegates to the real resolver commit, so an unlock
// immediately before that call cannot hide behind the earlier hook's exclusion.
func durableWriterAtCommitContinuation(t *testing.T) {
	svc, engine, changed, control := startTwoPeerEngine(t, "commit-continuation")
	conn := portalConnOf(t, svc.db, changed.publicKey)
	ip := netip.MustParseAddr(changed.assignedIP)
	ipControl := netip.MustParseAddr(control.assignedIP)
	_, tokenControl, _ := engine.resolver.Authorize(ipControl)
	desired, _, err := engine.peerSync.desired(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	keys := sortedKeysOf(desired)

	// Removing only this fixture's map entry makes the real commit observable;
	// device verification and durable intent remain the production inputs.
	if _, removed := engine.resolver.Remove(changed.publicKey); !removed {
		t.Fatal("fixture did not withdraw the owner before the observed commit")
	}
	written := make(chan error, 1)
	var committed atomic.Bool
	var invoked, early bool
	err = func() error {
		engine.peerSync.mu.Lock()
		defer engine.peerSync.mu.Unlock()
		owners := engine.peerSync.retainCandidates(desired, keys)
		fence := &publicationFence{synchronizer: engine.peerSync, ctx: t.Context(), keys: keys, candidates: desired}
		return engine.resolver.ReplaceFenced(owners, func(commit func(ingress.Publication) error) error {
			return fence.plan(func(pub ingress.Publication) error {
				invoked = true
				started := make(chan struct{})
				go func() {
					close(started)
					ok, err := svc.db.UpdateUser(t.Context(), conn.UserID, map[string]any{"enabled": false})
					if err == nil && !ok {
						err = errors.New("the access change did not commit")
					}
					if !committed.Load() {
						err = errors.Join(err, errors.New("durable writer completed before the real map commit"))
					}
					written <- err
				}()
				<-started
				select {
				case writerErr := <-written:
					early = true
					t.Errorf("durable writer completed before the real map commit: %v", writerErr)
				case <-time.After(300 * time.Millisecond):
				}
				if err := commit(pub); err != nil {
					return err
				}
				owner, _, tracked := engine.resolver.Authorize(ip)
				if !tracked || owner.ConnectionID != conn.ID {
					t.Errorf("the real commit did not install its selected owner: tracked=%v owner=%+v", tracked, owner)
				}
				committed.Store(true)
				return nil
			})
		})
	}()
	if err != nil {
		t.Fatalf("fenced publication: %v", err)
	}
	if !invoked || !committed.Load() {
		t.Fatal("the production plan did not invoke and complete the real map commit")
	}
	if !early {
		select {
		case err := <-written:
			if err != nil {
				t.Fatalf("the access change did not follow the real map commit: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the access change never committed after publication")
		}
	}
	if err := engine.peerSync.reconcileNow(t.Context()); err != nil {
		t.Fatalf("follow-up pass: %v", err)
	}
	if owner, _, tracked := engine.resolver.Authorize(ip); tracked {
		t.Fatalf("the disabled peer is still authorized: %+v", owner)
	}
	if _, token, tracked := engine.resolver.Authorize(ipControl); !tracked || token != tokenControl {
		t.Fatalf("the unrelated peer was churned: tracked=%v token=%d want %d", tracked, token, tokenControl)
	}
}
