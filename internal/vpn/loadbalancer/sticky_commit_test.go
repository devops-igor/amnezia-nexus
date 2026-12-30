package loadbalancer

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

type refusingDestinationStore struct {
	StickyStore
	attempts []database.MigrationDestination
	refuse   func(dest database.MigrationDestination) error
}

func (s *refusingDestinationStore) GetActiveVPNSessions(context.Context) ([]models.VPNSession, error) {
	return nil, nil
}

func (s *refusingDestinationStore) ListProviderAbsentServerIDs(context.Context) ([]int64, error) {
	return nil, nil
}

func (s *refusingDestinationStore) CommitPeerAffinityDestination(ctx context.Context, dest database.MigrationDestination, publish func()) error {
	s.attempts = append(s.attempts, dest)
	if s.refuse != nil {
		if err := s.refuse(dest); err != nil {
			return err
		}
	}
	publish()
	return nil
}

type countingBalancer struct {
	inner LoadBalancer
	calls int
	last  int
}

func (b *countingBalancer) SelectBackend(ctx context.Context, req *RoutingRequest) (*models.BackendTunnel, error) {
	b.calls++
	b.last = len(req.AvailableTunnels)
	return b.inner.SelectBackend(ctx, req)
}

func (b *countingBalancer) UpdateBackends(tunnels []*models.BackendTunnel) {
	b.inner.UpdateBackends(tunnels)
}

func (b *countingBalancer) GetAlgorithm() models.LoadBalancingAlgorithm {
	return b.inner.GetAlgorithm()
}

// fixtureCommitter is the explicit connected-row committer for planner tests:
// it applies the durable source-conditional move through the administrative
// observed-destination commit primitive and publishes the peer affinity the
// service committer owns, without a service session manager.
func fixtureCommitter(sm *StickySessionManager, db *database.DB) FailoverCommitter {
	return func(ctx context.Context, transfer FailoverTransfer) error {
		target, err := db.GetBackendTunnelByID(ctx, transfer.Target.ID)
		if err != nil || target == nil {
			return fmt.Errorf("fixture committer could not read destination %d: %w", transfer.Target.ID, err)
		}
		if err := db.CommitVPNSessionMigrationObserved(ctx, transfer.Source.ID, transfer.Source.BackendTunnelID,
			database.MigrationDestination{TunnelID: target.ID, ServerID: target.ServerID}, func() error { return nil }); err != nil {
			return err
		}
		sm.AssignPeerAffinity(transfer.Source.PeerPublicKey, transfer.Target.ID)
		return nil
	}
}

// A typed destination refusal excludes the refused server slot for this peer -
// including any replacement row on that same server - refreshes the offered
// snapshots once from the caller's pool snapshot reader, and tries each
// remaining slot at most once. The refused destination is never retried and the
// hint is only published for an accepted destination.
func TestFailoverDestinationRefusalExcludesServerSlotAndReselectsOnce(t *testing.T) {
	caps := CapacityConfig{MaxTotalPeers: 100, MaxPeersPerBackend: 100}
	candidates := []*models.BackendTunnel{
		{ID: 2, ServerID: 20, Enabled: true, Status: "active"},
		{ID: 3, ServerID: 30, Enabled: true, Status: "active"},
	}
	refreshed := []*models.BackendTunnel{
		{ID: 2, ServerID: 20, Enabled: true, Status: "active"},
		{ID: 4, ServerID: 20, Enabled: true, Status: "active"}, // replacement row on the refused server
		{ID: 3, ServerID: 30, Enabled: true, Status: "active"},
	}
	for _, accept3 := range []bool{false, true} {
		name := "exhausted"
		if accept3 {
			name = "fresh_alternative_accepted"
		}
		t.Run(name, func(t *testing.T) {
			store := &refusingDestinationStore{refuse: func(dest database.MigrationDestination) error {
				if dest.TunnelID == 2 || (!accept3 && dest.TunnelID == 3) {
					return database.ErrDestinationProviderAbsent
				}
				return nil
			}}
			selector := &countingBalancer{inner: NewLeastConnectionsBalancer(caps)}
			sm := NewStickySessionManager(store, selector, caps)
			sm.AssignPeerAffinity("peer", 1)
			refreshCalls := 0
			hooks := FailoverHooks{RefreshCandidates: func() []*models.BackendTunnel {
				refreshCalls++
				return refreshed
			}}
			err := sm.commitAffinityMove(t.Context(), 1, peerMove{peerKey: "peer"}, models.ProtocolAWG, candidates[0], candidates, nil, hooks)
			if refreshCalls != 1 {
				t.Fatalf("pool snapshot refreshed %d times, want exactly 1", refreshCalls)
			}
			wantAttempts := []int64{2, 3}
			if len(store.attempts) != len(wantAttempts) {
				t.Fatalf("commit attempts = %v, want %v (never the refused server's replacement row 4)", store.attempts, wantAttempts)
			}
			for i, want := range wantAttempts {
				if store.attempts[i].TunnelID != want {
					t.Fatalf("attempt[%d] = tunnel %d, want %d", i, store.attempts[i].TunnelID, want)
				}
			}
			if selector.calls != 1 {
				t.Fatalf("selector called %d times, want 1 (fresh slot 3 only)", selector.calls)
			}
			got, ok := sm.GetPeerAffinity("peer")
			if accept3 {
				if err != nil || !ok || got != 3 {
					t.Fatalf("accepted alternative: error=%v affinity=%d/%t, want 3", err, got, ok)
				}
				return
			}
			if !errors.Is(err, database.ErrDestinationProviderAbsent) {
				t.Fatalf("exhaustion error = %v, want ErrDestinationProviderAbsent", err)
			}
			if !ok || got != 1 {
				t.Fatalf("exhaustion changed the hint: %d/%t, want source 1", got, ok)
			}
		})
	}
}

// A non-refusal failure is terminal for the proposal: it never refreshes the
// candidate set or tries another destination, and the hint stays on the source.
func TestFailoverDestinationUnknownErrorIsTerminal(t *testing.T) {
	caps := CapacityConfig{MaxTotalPeers: 100, MaxPeersPerBackend: 100}
	store := &refusingDestinationStore{refuse: func(database.MigrationDestination) error {
		return errors.New("store unavailable")
	}}
	selector := &countingBalancer{inner: NewLeastConnectionsBalancer(caps)}
	sm := NewStickySessionManager(store, selector, caps)
	sm.AssignPeerAffinity("peer", 1)
	refreshes := 0
	hooks := FailoverHooks{RefreshCandidates: func() []*models.BackendTunnel {
		refreshes++
		return []*models.BackendTunnel{{ID: 3, ServerID: 30, Enabled: true, Status: "active"}}
	}}
	candidates := []*models.BackendTunnel{{ID: 2, ServerID: 20, Enabled: true, Status: "active"}}
	err := sm.commitAffinityMove(t.Context(), 1, peerMove{peerKey: "peer"}, models.ProtocolAWG, candidates[0], candidates, nil, hooks)
	if err == nil || len(store.attempts) != 1 || refreshes != 0 || selector.calls != 0 {
		t.Fatalf("error=%v attempts=%v refreshes=%d selections=%d", err, store.attempts, refreshes, selector.calls)
	}
	if got, ok := sm.GetPeerAffinity("peer"); !ok || got != 1 {
		t.Fatalf("unknown failure changed the hint: %d/%t", got, ok)
	}
}

func TestFailoverAlternativeSelectionErrorIsReported(t *testing.T) {
	caps := CapacityConfig{MaxTotalPeers: 100, MaxPeersPerBackend: 100}
	store := &refusingDestinationStore{refuse: func(database.MigrationDestination) error {
		return database.ErrDestinationProviderAbsent
	}}
	balancer := &failingBalancer{inner: NewLeastConnectionsBalancer(caps), failPeers: map[string]bool{"peer": true}}
	sm := NewStickySessionManager(store, balancer, caps)
	sm.AssignPeerAffinity("peer", 1)
	candidates := []*models.BackendTunnel{
		{ID: 2, ServerID: 20, Enabled: true, Status: "active"},
		{ID: 3, ServerID: 30, Enabled: true, Status: "active"},
	}
	hooks := FailoverHooks{RefreshCandidates: func() []*models.BackendTunnel {
		return []*models.BackendTunnel{{ID: 3, ServerID: 30, Enabled: true, Status: "active"}}
	}}
	err := sm.commitAffinityMove(t.Context(), 1, peerMove{peerKey: "peer"}, models.ProtocolAWG, candidates[0], candidates, nil, hooks)
	if err == nil || len(store.attempts) != 1 {
		t.Fatalf("attempts=%v error=%v", store.attempts, err)
	}
	if got, ok := sm.GetPeerAffinity("peer"); !ok || got != 1 {
		t.Fatalf("refusal changed affinity: %d/%t", got, ok)
	}
}

// An empty refreshed candidate set is exhaustion: a balancer with cached
// backends is never handed an empty offer, so its private fallback cannot be
// selected as a destination.
func TestFailoverEmptyOfferNeverCallsTheBalancer(t *testing.T) {
	caps := CapacityConfig{MaxTotalPeers: 100, MaxPeersPerBackend: 100}
	store := &refusingDestinationStore{refuse: func(database.MigrationDestination) error {
		return database.ErrDestinationProviderAbsent
	}}
	base := NewRoundRobinBalancer(caps)
	base.UpdateBackends([]*models.BackendTunnel{{ID: 9, ServerID: 90, Enabled: true, Status: "active"}})
	selector := &countingBalancer{inner: base}
	sm := NewStickySessionManager(store, selector, caps)
	sm.AssignPeerAffinity("peer", 1)
	candidates := []*models.BackendTunnel{{ID: 2, ServerID: 20, Enabled: true, Status: "active"}}
	hooks := FailoverHooks{RefreshCandidates: func() []*models.BackendTunnel {
		return []*models.BackendTunnel{{ID: 2, ServerID: 20, Enabled: true, Status: "active"}}
	}}
	err := sm.commitAffinityMove(t.Context(), 1, peerMove{peerKey: "peer"}, models.ProtocolAWG, candidates[0], candidates, nil, hooks)
	if !errors.Is(err, database.ErrDestinationProviderAbsent) {
		t.Fatalf("error = %v, want ErrDestinationProviderAbsent", err)
	}
	if selector.calls != 0 {
		t.Fatalf("selector called %d times with an empty offer (cached fallback consulted)", selector.calls)
	}
	if got, ok := sm.GetPeerAffinity("peer"); !ok || got != 1 {
		t.Fatalf("exhaustion changed affinity: %d/%t", got, ok)
	}
}
