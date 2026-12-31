package loadbalancer

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// Tests for issue #85: sticky failover must not do DB I/O while holding
// sm.mu, must never silently strand a peer on the disabled backend, and must
// surface persist errors instead of dropping them.

// failingBalancer fails selection for a configured peer key only; other peers
// are served by the wrapped fallback balancer.
type failingBalancer struct {
	inner      LoadBalancer
	failPeers  map[string]bool
	failErrors map[string]error
}

func (f *failingBalancer) SelectBackend(ctx context.Context, req *RoutingRequest) (*models.BackendTunnel, error) {
	if f.failPeers[req.PeerPublicKey] {
		err := f.failErrors[req.PeerPublicKey]
		if err == nil {
			err = ErrCapacityExceeded
		}
		return nil, err
	}
	return f.inner.SelectBackend(ctx, req)
}

func (f *failingBalancer) UpdateBackends(tunnels []*models.BackendTunnel) {
	f.inner.UpdateBackends(tunnels)
}

func (f *failingBalancer) GetAlgorithm() models.LoadBalancingAlgorithm {
	return f.inner.GetAlgorithm()
}

// slowDB wraps database.DB to inject a delay into GetActiveVPNSessions.
type slowDB struct {
	*database.DB
	delay time.Duration
}

func (s *slowDB) GetActiveVPNSessions(ctx context.Context) ([]models.VPNSession, error) {
	time.Sleep(s.delay)
	return s.DB.GetActiveVPNSessions(ctx)
}

func newTestDB(t *testing.T) *database.DB {
	t.Helper()
	dir := t.TempDir()
	db, err := database.Open(filepath.Join(dir, "test_85.db"), "test-secret-key-1234567890123456")
	if err != nil {
		t.Fatalf("failed to open test db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// fixture: DB with a server, one degraded tunnel t1 and one healthy tunnel t2.
func failoverFixture(t *testing.T) (*database.DB, int64, int64) {
	t.Helper()
	db := newTestDB(t)
	ctx := context.Background()
	sID, err := db.CreateServer(ctx, &models.Server{Name: "host85", Host: "10.8.5.5"})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	t1, err := db.CreateBackendTunnel(ctx, &models.BackendTunnel{
		ServerID: sID, InterfaceName: "awg-t1", PublicKey: "pk1", PrivateKey: "pr1",
		Endpoint: "10.8.5.5:51820", Enabled: true, Status: "active",
	})
	if err != nil {
		t.Fatalf("CreateBackendTunnel t1: %v", err)
	}
	t2, err := db.CreateBackendTunnel(ctx, &models.BackendTunnel{
		ServerID: sID, InterfaceName: "awg-t2", PublicKey: "pk2", PrivateKey: "pr2",
		Endpoint: "10.8.5.5:51821", Enabled: true, Status: "active",
	})
	if err != nil {
		t.Fatalf("CreateBackendTunnel t2: %v", err)
	}
	return db, t1, t2
}

func mkSession(t *testing.T, db *database.DB, id, username, peer string, backend int64) {
	t.Helper()
	ctx := context.Background()
	if _, err := db.CreateUser(ctx, &models.User{Username: username, Enabled: true}); err != nil {
		t.Fatalf("CreateUser %s: %v", username, err)
	}
	u, err := db.GetUserByUsername(ctx, username)
	if err != nil || u == nil {
		t.Fatalf("GetUserByUsername %s: %v, %v", username, u, err)
	}
	if err := db.CreateVPNSession(ctx, &models.VPNSession{
		ID: id, UserID: u.ID, BackendTunnelID: backend, PeerPublicKey: peer,
		AssignedIP: "10.85.0." + id[len(id)-1:] + "0", Status: "connected",
	}); err != nil {
		t.Fatalf("CreateVPNSession %s: %v", id, err)
	}
}

// TestFailoverSelectionFailureDoesNotStrandOthers pins issue #85: when
// backend selection fails for ONE peer, the other peers must still migrate,
// and the failing peer must be counted + reported - never silently left.
func TestFailoverSelectionFailureDoesNotStrandOthers(t *testing.T) {
	db, t1, t2 := failoverFixture(t)
	ctx := context.Background()

	base := NewLeastConnectionsBalancer(CapacityConfig{MaxTotalPeers: 100, MaxPeersPerBackend: 50})
	lb := &failingBalancer{inner: base, failPeers: map[string]bool{"peer-bad": true}}
	caps := CapacityConfig{MaxTotalPeers: 100, MaxPeersPerBackend: 50}
	sm := NewStickySessionManager(db, lb, caps)

	// The alternative healthy candidate is a real pool row; a hint move is not
	// an active migration receipt.
	t2Row, err := db.GetBackendTunnelByID(ctx, t2)
	if err != nil || t2Row == nil {
		t.Fatalf("read healthy tunnel %d: %v", t2, err)
	}
	healthy := []*models.BackendTunnel{t2Row}

	sm.AssignPeerAffinity("peer-ok", t1)
	sm.AssignPeerAffinity("peer-bad", t1)

	res, err := sm.HandleFailover(ctx, t1, healthy, FailoverHooks{})
	if err != nil {
		t.Fatalf("HandleFailover: %v", err)
	}

	// peer-ok's hint moved to the healthy backend; a hint-only change never
	// produces an active migration receipt. peer-bad did not move.
	if len(res.Migrations) != 0 {
		t.Errorf("hint-only failover produced active migration receipts: %+v", res.Migrations)
	}
	if got, ok := sm.GetPeerAffinity("peer-ok"); !ok || got != t2 {
		t.Errorf("peer-ok hint = %d/%t, want %d", got, ok, t2)
	}
	if got, ok := sm.GetPeerAffinity("peer-bad"); !ok || got != t1 {
		t.Errorf("peer-bad hint = %d/%t, want source %d", got, ok, t1)
	}

	// The skip is explicit: counted + reported.
	if sm.SkippedMigrationsTotal() != 1 {
		t.Errorf("SkippedMigrationsTotal = %d, want 1", sm.SkippedMigrationsTotal())
	}
	if len(res.Skipped) != 1 {
		t.Fatalf("expected exactly 1 skipped peer, got %+v", res.Skipped)
	}
	if res.Skipped[0].PeerPublicKey != "peer-bad" || res.Skipped[0].Reason == "" {
		t.Errorf("skipped peer report malformed: %+v", res.Skipped[0])
	}
}

// TestFailoverNoSessionLeftOnDisabledBackendUnlessReported pins issue #85:
// after HandleFailover, every DB session on the degraded backend is either
// migrated or present in Skipped - nothing in between.
func TestFailoverNoSessionLeftOnDisabledBackendUnlessReported(t *testing.T) {
	db, t1, t2 := failoverFixture(t)
	ctx := context.Background()

	caps := CapacityConfig{MaxTotalPeers: 100, MaxPeersPerBackend: 50}
	sm := NewStickySessionManager(db, NewLeastConnectionsBalancer(caps), caps)

	healthy := []*models.BackendTunnel{{ID: t2, Enabled: true, Status: "active", ActiveConnections: 0}}

	// One peer with in-memory affinity, one DB-only peer (no affinity).
	mkSession(t, db, "sess-a", "u85a", "peer-aff", t1)
	mkSession(t, db, "sess-b", "u85b", "peer-dbonly", t1)
	sm.AssignPeerAffinity("peer-aff", t1)

	res, err := sm.HandleFailover(ctx, t1, healthy, FailoverHooks{CommitTransfer: fixtureCommitter(sm, db)})
	if err != nil {
		t.Fatalf("HandleFailover: %v", err)
	}
	if len(res.Skipped) != 0 {
		t.Errorf("expected no skipped peers, got %+v", res.Skipped)
	}
	migrated := map[string]bool{}
	for _, m := range res.Migrations {
		migrated[m.PeerPublicKey] = true
	}
	if !migrated["peer-aff"] || !migrated["peer-dbonly"] {
		t.Errorf("expected both peers migrated, got %+v", res.Migrations)
	}

	// Every connected session row must be off the degraded backend.
	sessions, err := db.GetActiveVPNSessions(ctx)
	if err != nil {
		t.Fatalf("GetActiveVPNSessions: %v", err)
	}
	for _, s := range sessions {
		if s.BackendTunnelID == t1 {
			t.Errorf("session %s (peer %s) still on disabled backend %d and NOT reported skipped", s.ID, s.PeerPublicKey, t1)
		}
	}
}

// failingCommitter fails the first N commit calls, then delegates to the
// fixture committer.
func failingCommitter(sm *StickySessionManager, db *database.DB, failures int) FailoverCommitter {
	calls := 0
	return func(ctx context.Context, transfer FailoverTransfer) error {
		calls++
		if calls <= failures {
			return errors.New("injected persist failure")
		}
		return fixtureCommitter(sm, db)(ctx, transfer)
	}
}

// TestFailoverPersistErrorSurfaced pins issue #85: a DB write failure during
// migration is reported once and never blindly retried - the peer is in Skipped
// and the row stays at the source. A control with no injected failure persists
// the same move with no skips, so the reporting is not vacuous.
func TestFailoverPersistErrorSurfaced(t *testing.T) {
	db, t1, t2 := failoverFixture(t)
	ctx := context.Background()
	caps := CapacityConfig{MaxTotalPeers: 100, MaxPeersPerBackend: 50}
	sm := NewStickySessionManager(db, NewLeastConnectionsBalancer(caps), caps)
	t2Row, err := db.GetBackendTunnelByID(ctx, t2)
	if err != nil || t2Row == nil {
		t.Fatalf("read healthy tunnel %d: %v", t2, err)
	}
	healthy := []*models.BackendTunnel{t2Row}

	mkSession(t, db, "sess-p", "u85p", "peer-persist", t1)

	res, err := sm.HandleFailover(ctx, t1, healthy, FailoverHooks{CommitTransfer: failingCommitter(sm, db, 1)})
	if err != nil {
		t.Fatalf("HandleFailover: %v", err)
	}
	if len(res.Migrations) != 0 {
		t.Errorf("a failed commit produced a migration receipt: %+v", res.Migrations)
	}
	if len(res.Skipped) != 1 || res.Skipped[0].PeerPublicKey != "peer-persist" {
		t.Fatalf("persist failure must be reported in Skipped, got %+v", res.Skipped)
	}
	if sm.SkippedMigrationsTotal() != 1 {
		t.Errorf("SkippedMigrationsTotal = %d, want 1 (persist failure counts as an un-migrated peer)", sm.SkippedMigrationsTotal())
	}
	s, err := db.GetVPNSessionByID(ctx, "sess-p")
	if err != nil || s == nil {
		t.Fatalf("GetVPNSessionByID: %v, %v", s, err)
	}
	if s.BackendTunnelID != t1 {
		t.Errorf("un-persisted row must still point at the old backend, got %d", s.BackendTunnelID)
	}

	// Control: with a working committer the same setup moves the row.
	db2, t1b, t2b := failoverFixture(t)
	sm2 := NewStickySessionManager(db2, NewLeastConnectionsBalancer(caps), caps)
	t2bRow, err := db2.GetBackendTunnelByID(ctx, t2b)
	if err != nil || t2bRow == nil {
		t.Fatalf("read healthy tunnel %d: %v", t2b, err)
	}
	healthy2 := []*models.BackendTunnel{t2bRow}
	mkSession(t, db2, "sess-q", "uq", "peer-ok", t1b)

	res2, err := sm2.HandleFailover(ctx, t1b, healthy2, FailoverHooks{CommitTransfer: fixtureCommitter(sm2, db2)})
	if err != nil {
		t.Fatalf("HandleFailover (control): %v", err)
	}
	if len(res2.Skipped) != 0 || len(res2.Migrations) != 1 || res2.Migrations[0].NewBackendTunnelID != t2b {
		t.Fatalf("control move: migrations=%+v skips=%+v", res2.Migrations, res2.Skipped)
	}
	s2, err := db2.GetVPNSessionByID(ctx, "sess-q")
	if err != nil || s2 == nil || s2.BackendTunnelID != t2b {
		t.Fatalf("control row: %+v err=%v, want backend %d", s2, err, t2b)
	}
}

// TestGetAffinityNotBlockedBehindFailoverDBDelay pins issue #85: concurrent
// GetAffinity readers must complete while failover DB I/O is in flight.
// With the old code the reader would block for the full DB delay because
// HandleFailover held sm.mu (write) across the DB call.
func TestGetAffinityNotBlockedBehindFailoverDBDelay(t *testing.T) {
	db, t1, t2 := failoverFixture(t)
	ctx := context.Background()
	const dbDelay = 300 * time.Millisecond
	sdb := &slowDB{DB: db, delay: dbDelay}

	caps := CapacityConfig{MaxTotalPeers: 100, MaxPeersPerBackend: 50}
	sm := NewStickySessionManager(sdb, NewLeastConnectionsBalancer(caps), caps)
	healthy := []*models.BackendTunnel{{ID: t2, Enabled: true, Status: "active", ActiveConnections: 0}}

	mkSession(t, db, "sess-r", "u85r", "peer-reader", t1)
	sm.AssignPeerAffinity("peer-reader", t1)
	sm.AssignAffinity("user-reader", t1)

	failoverStarted := make(chan struct{})
	failoverDone := make(chan struct{})
	go func() {
		close(failoverStarted)
		if _, err := sm.HandleFailover(ctx, t1, healthy, FailoverHooks{CommitTransfer: fixtureCommitter(sm, db)}); err != nil {
			t.Errorf("HandleFailover: %v", err)
		}
		close(failoverDone)
	}()
	<-failoverStarted
	time.Sleep(10 * time.Millisecond) // let the failover take sm.mu (snapshot) then enter the DB call

	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		deadline := time.Now().Add(50 * time.Millisecond)
		for i := 0; i < 50; i++ {
			if _, ok := sm.GetAffinity("user-reader"); !ok {
				t.Errorf("GetAffinity(user-reader) lost affinity unexpectedly")
			}
			if time.Now().After(deadline) {
				break
			}
		}
	}()

	select {
	case <-readDone:
		// Readers finished while failover DB I/O was in flight: mutex not
		// held across DB I/O. (failoverDone intentionally not awaited yet.)
	case <-failoverDone:
		t.Fatal("failover completed before readers - reader was blocked behind DB delay")
	}
	<-failoverDone
}
