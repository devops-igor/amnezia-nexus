package vpn

// Issue #408 F408-06D: an acknowledgement must be attributable to exactly the
// access changes the reporting pass covered.
//
// The round-8 isolation fix separates "a standing refusal of another row"
// (reported to nobody) from "a refusal this pass newly reached" (reported to the
// caller whose change the pass covers). Its first implementation advanced the
// standing ledger from whatever durable state the pass happened to read, which
// can be NEWER than the changes the pass covered: a pass that captured its
// coverage before a later access commit then read that commit's refused row,
// recorded the refusal as standing, and published the denial only for its own
// (earlier) coverage. The pass that actually covered the later change then found
// the refusal already standing and acknowledged the change as successful, while
// the credential stayed refused in the dataplane and the durable flag read true.
//
// A pass now publishes at a durable coverage watermark and records a refusal
// only when its causing commit is at or below that watermark, so the pass that
// covers the change must report it (see recordQuarantines).
//
// These cases reproduce the exact legal ordering: a reporting pass has captured
// its coverage and is stopped at its durable read, a later access change commits
// and queues its own pass, then both passes drain. The assertions are on the
// caller-visible convergence API, after the denial itself was observed, so a
// regression fails on the acknowledgement rather than on the fixture.
//
// Every symbol used here exists on the pre-fix head, so the identical file runs
// against that head and fails on the acknowledgement assertion instead of on a
// missing symbol.

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
)

// holdCoveredPassAtItsDurableRead installs the desired-reader seam that parks
// the next reporting pass AFTER it captured its coverage watermark and BEFORE it
// reads durable intent. That is the exact window the defect needs: a later
// access change can commit while the pass's read is parked. The returned
// release function unparks it; the caller must also drain the worker before
// reading the acknowledgement, so the assertion never depends on waiter
// scheduling.
func holdCoveredPassAtItsDurableRead(t *testing.T, ps *peerSynchronizer) (entered <-chan struct{}, release func()) {
	t.Helper()
	enteredCh, releaseCh := make(chan struct{}), make(chan struct{})
	var enteredOnce, releaseOnce sync.Once
	release = func() { releaseOnce.Do(func() { close(releaseCh) }) }
	t.Cleanup(release)
	ps.setDesiredReaderForTest(func(ctx context.Context) (map[string]desiredPeer, int, error) {
		enteredOnce.Do(func() { close(enteredCh) })
		select {
		case <-releaseCh:
		case <-ctx.Done():
		}
		return ps.desired(ctx)
	})
	return enteredCh, release
}

// drainNotifyWorker drains every queued pass without depending on goroutine
// scheduling, so both passes have published before the acknowledgement is read.
func drainNotifyWorker(t *testing.T, ps *peerSynchronizer) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		ps.quiesceNotifyWorker()
		close(done)
	}()
	select {
	case <-done:
	case <-t.Context().Done():
		t.Fatal("notification worker did not drain")
	}
}

// stageQueuedAccessChange commits two REAL durable access changes against one
// connection, waiting after the first for the parked reporting pass to take it,
// so the second is accepted as a queued notification behind that pass. The
// stop-transition lifecycle test uses it: the convergence watermark is the
// durable access revision, so a queued notification has to come from a
// committed change.
func stageQueuedAccessChange(t *testing.T, db *database.DB, connID string, gate *gatedPortalDevice) {
	t.Helper()
	ctx := t.Context()
	updates, err := syncProbeUpdate(ctx, db, connID)
	if err != nil {
		t.Fatalf("build notifying update: %v", err)
	}
	for i := 0; i < 2; i++ {
		if ok, err := db.UpdateConnection(ctx, connID, updates); !ok || err != nil {
			t.Fatalf("access commit %d: ok=%v err=%v", i, ok, err)
		}
		if i == 0 {
			waitGateEntered(t, gate, 1)
		}
	}
}

// TestNewRefusalBeyondTheCoveredWatermarkReachesItsCaller is the transfer form
// of the F408-06D false-success path: the pass that reports first covers an
// earlier notification, a later commit transfers a live credential to another
// principal while that pass is parked at its durable read, and the caller of the
// transfer must still be told that its access change was refused.
func TestNewRefusalBeyondTheCoveredWatermarkReachesItsCaller(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _, _, connID := createPeerForUser(t, svc, db, "covered-watermark-transfer")
	peerIP := netip.MustParseAddr(peer.assignedIP)
	refusedFor := issueForeignPrincipalTarget(t, svc, "covered-watermark-transferee")
	owner, _ := peerOwnerOf(t, db, peer.publicKey)
	engine, err := constructStartupEngine(t, svc, "covered-watermark-transfer-portal", nil)
	if err != nil {
		t.Fatalf("construction: %v", err)
	}
	t.Cleanup(func() { _ = engine.Stop() })
	if err := db.AwaitPeerRuntimeSync(ctx); err != nil {
		t.Fatalf("initial convergence: %v", err)
	}

	entered, release := holdCoveredPassAtItsDurableRead(t, engine.peerSync)

	// An ordinary earlier access notification whose pass is parked at the read.
	if ok, err := db.UpdateUser(ctx, owner, map[string]any{"enabled": true}); !ok || err != nil {
		t.Fatalf("earlier access commit: ok=%v err=%v", ok, err)
	}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("the reporting pass never reached its durable read")
	}

	// The later change: this credential moves to another principal while that
	// pass has already captured (and published) its own coverage.
	if ok, err := db.UpdateConnection(ctx, connID, map[string]any{"user_id": refusedFor}); !ok || err != nil {
		t.Fatalf("later transfer commit: ok=%v err=%v", ok, err)
	}
	release()
	drainNotifyWorker(t, engine.peerSync)

	ack := db.AwaitPeerRuntimeSync(ctx)

	// The refusal itself is intact: the credential is not published, not held
	// upstream, and visible in the pass status. These are asserted BEFORE the
	// acknowledgement so a failure names the acknowledgement, not the fixture.
	if _, found := engine.Resolver().Lookup(peerIP); found {
		t.Fatal("the refused transfer was published")
	}
	state, err := engine.Portal().Status()
	if err != nil {
		t.Fatalf("read upstream peers: %v", err)
	}
	for _, upstream := range state.Peers {
		if upstream.PublicKey == peer.publicKey {
			t.Fatal("the refused credential is still held upstream")
		}
	}
	if !strings.Contains(engine.PeerSyncStatus().LastError, "refusing to re-authorize") {
		t.Fatalf("the refusal was not reached by the fixture: last_error=%q", engine.PeerSyncStatus().LastError)
	}
	if ack == nil {
		t.Fatal("a NEW denied transfer was reported as success: the earlier pass consumed a refusal beyond its covered watermark")
	}
	if !errors.Is(ack, database.ErrPeerRuntimeSync) {
		t.Fatalf("unexpected acknowledgement error: %v", ack)
	}
}

// TestAccessEnableRefusalBeyondTheCoveredWatermarkReachesItsCaller is the
// ordinary management form: re-enabling a disabled user whose persisted
// credential already belongs to the previous principal is a genuine, expected
// refusal, and it must fail its own caller even though an earlier pass observed
// the same row beyond its coverage.
func TestAccessEnableRefusalBeyondTheCoveredWatermarkReachesItsCaller(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, peerIP, _, refusedFor := stageQuarantinedPeer(t, svc, db, "covered-watermark-enable")
	if ok, err := db.UpdateUser(ctx, refusedFor, map[string]any{"enabled": false}); !ok || err != nil {
		t.Fatalf("disable the quarantined principal: ok=%v err=%v", ok, err)
	}
	_, _, independentUser, _ := createPeerForUser(t, svc, db, "covered-watermark-independent")
	engine, err := constructStartupEngine(t, svc, "covered-watermark-enable-portal", nil)
	if err != nil {
		t.Fatalf("construction: %v", err)
	}
	t.Cleanup(func() { _ = engine.Stop() })
	if err := db.AwaitPeerRuntimeSync(ctx); err != nil {
		t.Fatalf("initial convergence: %v", err)
	}

	entered, release := holdCoveredPassAtItsDurableRead(t, engine.peerSync)

	if ok, err := db.UpdateUser(ctx, independentUser, map[string]any{"enabled": true}); !ok || err != nil {
		t.Fatalf("earlier independent access commit: ok=%v err=%v", ok, err)
	}
	select {
	case <-entered:
	case <-ctx.Done():
		t.Fatal("the reporting pass never reached its durable read")
	}

	// The later change: re-enable the principal whose persisted credential is
	// bound to someone else. Its caller must learn that the grant was refused.
	if ok, err := db.UpdateUser(ctx, refusedFor, map[string]any{"enabled": true}); !ok || err != nil {
		t.Fatalf("later enable commit: ok=%v err=%v", ok, err)
	}
	release()
	drainNotifyWorker(t, engine.peerSync)

	ack := db.AwaitPeerRuntimeSync(ctx)

	if _, found := engine.Resolver().Lookup(peerIP); found {
		t.Fatal("the refused credential was authorized")
	}
	state, err := engine.Portal().Status()
	if err != nil {
		t.Fatalf("read upstream peers: %v", err)
	}
	for _, upstream := range state.Peers {
		if upstream.PublicKey == peer.publicKey {
			t.Fatal("the refused credential is still held upstream")
		}
	}
	if !strings.Contains(engine.PeerSyncStatus().LastError, "refusing to re-authorize") {
		t.Fatalf("the refusal was not reached by the fixture: last_error=%q", engine.PeerSyncStatus().LastError)
	}
	if ack == nil {
		t.Fatal("a NEW denied access enable was reported as success: an earlier pass consumed a refusal beyond its covered watermark")
	}
	if !errors.Is(ack, database.ErrPeerRuntimeSync) {
		t.Fatalf("unexpected acknowledgement error: %v", ack)
	}
}

// TestCoveredRefusalIsStillReportedToItsCaller is the paired control in the other
// direction: when the refusal IS inside the pass's coverage, the same durable
// shape must fail its caller. Without it, "the refusal is not consumed beyond
// coverage" could be satisfied by never reporting a refusal at all.
func TestCoveredRefusalIsStillReportedToItsCaller(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	db := setupTestDB(t)
	svc := newIngressEngineService(t, db)
	peer, _, _, connID := createPeerForUser(t, svc, db, "covered-watermark-in-coverage")
	peerIP := netip.MustParseAddr(peer.assignedIP)
	refusedFor := issueForeignPrincipalTarget(t, svc, "covered-watermark-in-coverage-target")
	engine, err := constructStartupEngine(t, svc, "covered-watermark-in-coverage-portal", nil)
	if err != nil {
		t.Fatalf("construction: %v", err)
	}
	t.Cleanup(func() { _ = engine.Stop() })
	if err := db.AwaitPeerRuntimeSync(ctx); err != nil {
		t.Fatalf("initial convergence: %v", err)
	}

	// No concurrent commit and no held pass: the transfer's own pass covers it.
	if ok, err := db.UpdateConnection(ctx, connID, map[string]any{"user_id": refusedFor}); !ok || err != nil {
		t.Fatalf("transfer commit: ok=%v err=%v", ok, err)
	}
	ack := db.AwaitPeerRuntimeSync(ctx)
	if _, found := engine.Resolver().Lookup(peerIP); found {
		t.Fatal("the refused transfer was published")
	}
	if ack == nil || !errors.Is(ack, database.ErrPeerRuntimeSync) {
		t.Fatalf("a refusal inside the pass's coverage was not reported to its caller: %v", ack)
	}
}
