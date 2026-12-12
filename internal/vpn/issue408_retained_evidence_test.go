package vpn

// Issue #408 F408-02 oracles: a failed durable or upstream read must not be
// able to turn a still-running predecessor into a "stable" peer, and
// publication must be bound to durable intent that is still current.
//
// The three properties driven here are exactly the ones the pre-fix code
// failed:
//
//   - a resolver MISS after a failed read is NOT proof of a new peer: the
//     recovered pass must compare durable intent against retained predecessor
//     evidence, so a changed connection is removed/joined and re-added
//     instead of being silently republished;
//   - an unchanged peer recovered from the same failure is NOT churned;
//   - an access change that commits during a reconcile must not be
//     overwritten by the snapshot captured at the start.

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
)

// detachPeerNotificationsForTest removes the engine's database listener and
// waits for any in-flight pass, so a durable change made by a test is enforced
// ONLY by the pass the test runs itself. Without this the background worker can
// win the race and complete the handoff before the test installs its fault,
// which is the ordering defect the review found in the previous fixture.
func detachPeerNotificationsForTest(t *testing.T, engine *IngressEngine) {
	t.Helper()
	if engine.unsubscribePeerChanges != nil {
		engine.unsubscribePeerChanges()
	}
	engine.peerSync.quiesceNotifyWorker()
}

// replacePortalConnectionID rewrites a portal connection's durable id in place,
// leaving its user, peer key and assigned address untouched: a same-principal
// connection replacement, which the writer barrier must handle but which the
// credential-reuse policy permits.
func replacePortalConnectionID(t *testing.T, db *database.DB, conn models.UserConnection) string {
	t.Helper()
	newID := "conn-replaced-" + conn.ID
	if _, err := db.ExecContext(t.Context(), "UPDATE user_connections SET id = ? WHERE id = ?", newID, conn.ID); err != nil {
		t.Fatalf("rewrite connection id: %v", err)
	}
	return newID
}

// countingDesiredReader wraps the real durable reader and can be switched into
// a failure mode or made to answer differently on a chosen call.
type countingDesiredReader struct {
	real  func(context.Context) (map[string]desiredPeer, int, error)
	fail  atomic.Bool
	calls atomic.Int64
	// supersede, when set, replaces the answer from the given call onwards.
	supersedeFrom atomic.Int64
	supersede     func() (map[string]desiredPeer, int, error)
	mu            sync.Mutex
}

func (r *countingDesiredReader) read(ctx context.Context) (map[string]desiredPeer, int, error) {
	if r.fail.Load() {
		return nil, 0, errors.New("injected durable read failure")
	}
	call := r.calls.Add(1)
	if from := r.supersedeFrom.Load(); from > 0 && call >= from {
		r.mu.Lock()
		fn := r.supersede
		r.mu.Unlock()
		if fn != nil {
			return fn()
		}
	}
	return r.real(ctx)
}

func TestDurableReadFailureKeepsPredecessorEvidenceAndRecoversAsHandoff(t *testing.T) {
	ctx := t.Context()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	a, _ := newEnginePeer(t, svc, db, "readfail-predecessor")
	b, _ := newEnginePeer(t, svc, db, "readfail-unaffected")
	ipA := netip.MustParseAddr(a.assignedIP)
	ipB := netip.MustParseAddr(b.assignedIP)
	engine := startEngine(t, svc, "readfail-portal", []clientawg.Peer{
		{PublicKey: a.publicKey, AllowedIP: netip.PrefixFrom(ipA, 32)},
		{PublicKey: b.publicKey, AllowedIP: netip.PrefixFrom(ipB, 32)},
	})
	detachPeerNotificationsForTest(t, engine)

	sessA := admitThroughRouter(t, svc, engine, ipA, 0x40820101)
	connB := portalConnOf(t, db, b.publicKey)
	sessB := admitThroughRouter(t, svc, engine, ipB, 0x40820102)
	_, tokenA0, ok := engine.Resolver().Authorize(ipA)
	if !ok {
		t.Fatal("fixture did not publish the predecessor")
	}

	revokes := newRevokeCounter(a.publicKey)
	svc.SetPreRevokeCloseHookForTest(revokes.hook)
	t.Cleanup(func() { svc.SetPreRevokeCloseHookForTest(nil) })

	// Same principal, new durable connection id: a connection replacement.
	connA := portalConnOf(t, db, a.publicKey)
	newConnID := replacePortalConnectionID(t, db, connA)

	dev := &countingDevice{real: engine.Portal()}
	engine.peerSync.setPortalDeviceForTest(dev)
	reader := &countingDesiredReader{real: engine.peerSync.desired}
	reader.fail.Store(true)
	engine.peerSync.setDesiredReaderForTest(reader.read)

	// Pass 1: the durable read fails. Nothing may be published, every address
	// closes, and the predecessor evidence survives.
	if err := engine.peerSync.reconcileNow(ctx); err == nil {
		t.Fatal("reconcile reported success although the durable read failed")
	}
	if _, _, tracked := engine.Resolver().Authorize(ipA); tracked {
		t.Fatal("the address stayed authorized after a failed durable read")
	}
	if prev, ok := engine.peerSync.retainedOwners[a.publicKey]; !ok || prev.ConnectionID != connA.ID {
		t.Fatalf("the predecessor was forgotten: retained=%+v ok=%v", prev, ok)
	}
	if prev, ok := engine.peerSync.retainedOwners[b.publicKey]; !ok || prev.ConnectionID != connB.ID {
		t.Fatalf("the unaffected peer's evidence was not retained: %+v", prev)
	}
	if edits := dev.edits(); len(edits) != 0 {
		t.Fatalf("a pass with an unreadable durable state edited the device: %v", edits)
	}

	// Pass 2: reads recover. The changed peer is a HANDOFF (remove/join/re-add)
	// and the unchanged peer is not churned at all.
	reader.fail.Store(false)
	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("recovery pass: %v", err)
	}
	edits := dev.edits()
	wantEdits := []string{"remove:" + a.publicKey, "add:" + a.publicKey}
	if len(edits) != len(wantEdits) || edits[0] != wantEdits[0] || edits[1] != wantEdits[1] {
		t.Fatalf("recovery edits = %v, want %v (the changed peer only, in remove/join/re-add order)", edits, wantEdits)
	}
	owner, tokenA, ok := engine.Resolver().Authorize(ipA)
	if !ok || owner.ConnectionID != newConnID || owner.UserID != sessA.UserID {
		t.Fatalf("recovery published the wrong owner: ok=%v owner=%+v", ok, owner)
	}
	if tokenA == tokenA0 {
		t.Fatalf("recovery resurrected the predecessor incarnation (%d)", tokenA)
	}
	if got := revokes.get(); got != 1 {
		t.Fatalf("the predecessor's routing session was retired %d times, want exactly 1", got)
	}
	if snap, ok := svc.sessionMgr.GetSessionSnapshotByPeer(a.publicKey); ok {
		t.Fatalf("the predecessor's routing session survived the handoff: %+v", snap)
	}
	if _, ok := engine.peerSync.retainedOwners[a.publicKey]; ok {
		t.Fatal("the discharged predecessor evidence was not settled")
	}

	// The unchanged peer kept its routing session and forwards normally.
	if snap, ok := svc.sessionMgr.GetSessionSnapshotByPeer(b.publicKey); !ok || snap.ID != sessB.ID {
		t.Fatalf("the unaffected peer's session changed: ok=%v sess=%+v", ok, snap)
	}
	pktB := engineUDPPacket(ipB, netip.MustParseAddr("198.51.100.7"), 0x40820103)
	if err := engine.Router().HandlePacket(outbound(engine, pktB)); err != nil {
		t.Fatalf("the unaffected peer stopped forwarding: %v", err)
	}
}

// TestStatusFailurePauseKeepsUnrelatedPeerAndRemembersTheObligation is the
// fail-closed pass with an unrelated peer making progress DURING the pause. The
// changed peer's address closes and its retirement obligation is recorded; the
// unrelated peer keeps its incarnation, its session and its forwarding path.
// The recovery pass then removes and joins the changed peer instead of
// mistaking the withdrawn resolver record for a brand-new peer.
func TestStatusFailurePauseKeepsUnrelatedPeerAndRemembersTheObligation(t *testing.T) {
	ctx := t.Context()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	a, _ := newEnginePeer(t, svc, db, "statuspause-predecessor")
	b, _ := newEnginePeer(t, svc, db, "statuspause-unaffected")
	ipA := netip.MustParseAddr(a.assignedIP)
	ipB := netip.MustParseAddr(b.assignedIP)
	engine := startEngine(t, svc, "statuspause-portal", []clientawg.Peer{
		{PublicKey: a.publicKey, AllowedIP: netip.PrefixFrom(ipA, 32)},
		{PublicKey: b.publicKey, AllowedIP: netip.PrefixFrom(ipB, 32)},
	})
	detachPeerNotificationsForTest(t, engine)

	admitThroughRouter(t, svc, engine, ipA, 0x40820201)
	admitThroughRouter(t, svc, engine, ipB, 0x40820202)
	_, tokenA0, okA := engine.Resolver().Authorize(ipA)
	_, tokenB0, okB := engine.Resolver().Authorize(ipB)
	if !okA || !okB {
		t.Fatal("fixture did not publish both peers")
	}

	connA := portalConnOf(t, db, a.publicKey)
	newConnID := replacePortalConnectionID(t, db, connA)

	dev := &countingDevice{real: engine.Portal()}
	engine.peerSync.setPortalDeviceForTest(statusFailDevice{real: dev})
	engine.peerSync.setDesiredReaderForTest(engine.peerSync.desired)

	// Pass 1: the upstream peer set is unreadable.
	if err := engine.peerSync.reconcileNow(ctx); err == nil {
		t.Fatal("reconcile reported success with an unreadable upstream device")
	}
	if _, _, tracked := engine.Resolver().Authorize(ipA); tracked {
		t.Fatal("a status failure kept the changed address authorized")
	}
	if !engine.peerSync.quiescePending(a.publicKey) {
		t.Fatal("the status-failure withdrawal did not record the retirement obligation")
	}
	if prev, ok := engine.peerSync.retainedOwners[a.publicKey]; !ok || prev.ConnectionID != connA.ID {
		t.Fatalf("the status-failure withdrawal forgot the predecessor: %+v", prev)
	}
	// The unrelated peer keeps its incarnation and still forwards DURING the
	// pause: a failure on another address must not stop working traffic.
	if _, gotB, tracked := engine.Resolver().Authorize(ipB); !tracked || gotB != tokenB0 {
		t.Fatalf("the unrelated peer's incarnation changed during the pause: tracked=%v token=%d want %d", tracked, gotB, tokenB0)
	}
	pktB := engineUDPPacket(ipB, netip.MustParseAddr("198.51.100.7"), 0x40820203)
	if err := engine.Router().HandlePacket(outbound(engine, pktB)); err != nil {
		t.Fatalf("the unrelated peer stopped forwarding during the pause: %v", err)
	}

	// Pass 2: the device is readable again. The remembered obligation forces
	// the remove/join/re-add the pre-fix code skipped.
	engine.peerSync.setPortalDeviceForTest(dev)
	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("recovery pass: %v", err)
	}
	edits := dev.edits()
	wantEdits := []string{"remove:" + a.publicKey, "add:" + a.publicKey}
	if len(edits) != len(wantEdits) || edits[0] != wantEdits[0] || edits[1] != wantEdits[1] {
		t.Fatalf("recovery edits = %v, want %v", edits, wantEdits)
	}
	if owner, tokenA, ok := engine.Resolver().Authorize(ipA); !ok || owner.ConnectionID != newConnID || tokenA == tokenA0 {
		t.Fatalf("recovery did not publish the replaced connection: ok=%v owner=%+v token=%d", ok, owner, tokenA)
	}
	if engine.peerSync.quiescePending(a.publicKey) {
		t.Fatal("the discharged obligation is still recorded as pending")
	}
	if _, gotB, tracked := engine.Resolver().Authorize(ipB); !tracked || gotB != tokenB0 {
		t.Fatalf("the recovery pass churned the unrelated peer's incarnation: tracked=%v token=%d want %d", tracked, gotB, tokenB0)
	}
	for _, edit := range edits {
		if edit == "remove:"+b.publicKey || edit == "add:"+b.publicKey {
			t.Fatalf("the recovery pass churned the unrelated peer: %v", edits)
		}
	}
}

// TestPublicationIsDeferredWhenDurableIntentMovedDuringThePass proves a
// superseding commit is not overwritten by the snapshot the pass started from:
// the pass publishes nothing, closes the address whose justification is gone,
// and reports the failure instead of returning success.
func TestPublicationIsDeferredWhenDurableIntentMovedDuringThePass(t *testing.T) {
	ctx := t.Context()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _ := newEnginePeer(t, svc, db, "superseded-peer")
	ip := netip.MustParseAddr(peer.assignedIP)
	engine := startEngine(t, svc, "superseded-portal", []clientawg.Peer{
		{PublicKey: peer.publicKey, AllowedIP: netip.PrefixFrom(ip, 32)},
	})
	detachPeerNotificationsForTest(t, engine)

	_, token0, ok := engine.Resolver().Authorize(ip)
	if !ok {
		t.Fatal("fixture did not publish the peer")
	}

	reader := &countingDesiredReader{real: engine.peerSync.desired}
	// The re-read before publication answers as if a DELEting commit landed
	// while the pass was repairing the device.
	reader.supersedeFrom.Store(2)
	reader.supersede = func() (map[string]desiredPeer, int, error) {
		return map[string]desiredPeer{}, 0, nil
	}
	engine.peerSync.setDesiredReaderForTest(reader.read)

	err := engine.peerSync.reconcileNow(ctx)
	if err == nil {
		t.Fatal("reconcile published a snapshot that durable state had superseded")
	}
	if !strings.Contains(err.Error(), "publication deferred") {
		t.Fatalf("supersession error = %v, want a deferred-publication failure", err)
	}
	// Fail closed: the authorization this pass can no longer justify is gone.
	if owner, _, tracked := engine.Resolver().Authorize(ip); tracked {
		t.Fatalf("the superseded authorization was published anyway: %+v", owner)
	}
	if _, ok := engine.peerSync.retainedOwners[peer.publicKey]; !ok {
		t.Fatal("the withdrawn predecessor evidence was not retained")
	}

	// The next pass, with the real reader, republishes the current intent under
	// a fresh incarnation.
	engine.peerSync.setDesiredReaderForTest(nil)
	if err := engine.peerSync.reconcileNow(ctx); err != nil {
		t.Fatalf("recovery pass: %v", err)
	}
	owner, token1, ok := engine.Resolver().Authorize(ip)
	if !ok || owner.PeerPublicKey != peer.publicKey {
		t.Fatalf("recovery did not republish the peer: ok=%v owner=%+v", ok, owner)
	}
	if token1 == token0 {
		t.Fatalf("recovery resurrected the withdrawn incarnation (%d)", token1)
	}
}
