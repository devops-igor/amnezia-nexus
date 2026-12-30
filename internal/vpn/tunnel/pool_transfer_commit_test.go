package tunnel

import (
	"errors"
	"fmt"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func observedTransferFixture() (*Pool, *models.BackendTunnel, *models.BackendTunnel) {
	p := NewPool(nil)
	source := &models.BackendTunnel{ID: 1, ServerID: 11, InterfaceName: "awg-src", ActiveConnections: 1, Enabled: true, Status: models.TunnelStatusActive, Protocol: models.ProtocolAWG, Endpoint: "198.51.100.1:51820", PublicKey: "src-pub", PrivateKey: "src-priv"}
	target := &models.BackendTunnel{ID: 2, ServerID: 22, InterfaceName: "awg-dst", StateVersion: 7, Enabled: true, Status: models.TunnelStatusActive, Protocol: models.ProtocolAWG, Endpoint: "198.51.100.2:51820", PublicKey: "dst-pub", PrivateKey: "dst-priv"}
	p.tunnelsByID[source.ID] = source
	p.tunnelsByID[target.ID] = target
	p.tunnelsByServerID[source.ServerID] = source
	p.tunnelsByServerID[target.ServerID] = target
	return p, source, target
}

func copyObservation(t *models.BackendTunnel) *models.BackendTunnel {
	observed := *t
	return &observed
}

// The explicit version entry point refuses a zero/unpinned generation: there is
// no expectedVersion=0 bypass.
func TestExplicitConnectionTransferRequiresPinnedVersion(t *testing.T) {
	p, _, _ := observedTransferFixture()
	called := false
	persist, err := p.CommitConnectionTransfer(1, 2, 0, func(func()) error { called = true; return nil })
	if err == nil || persist != nil || called {
		t.Fatalf("zero version accepted: error=%v persist=%t called=%t", err, persist != nil, called)
	}
}

// The administrative observed-destination entry point accepts the same current
// eligible member even when a health sample advanced the target's state version,
// latency and timestamp, and pins the pool owner across commit and publication.
func TestObservedConnectionTransferAcceptsCurrentEligibleMemberIgnoringHealthVersion(t *testing.T) {
	p, source, target := observedTransferFixture()
	observed := copyObservation(target)
	// Simulate the real health writer: same identity/family/enabled/active with
	// only health evidence advanced.
	target.StateVersion++
	target.LatencyMS = 42
	target.Status = models.TunnelStatusActive
	target.Enabled = true
	if target.StateVersion == observed.StateVersion {
		t.Fatal("fixture did not advance the target health version")
	}
	persist, err := p.CommitObservedConnectionTransfer(source.ID, observed, models.ProtocolAWG, func(publish func()) error {
		if p.mu.TryLock() {
			p.mu.Unlock()
			t.Error("pool owner not held during commit")
		}
		if source.ActiveConnections != 1 || target.ActiveConnections != 0 {
			t.Error("gauge moved before the accepted publication ran")
		}
		publish()
		return nil
	})
	if err != nil || persist == nil {
		t.Fatalf("commit error=%v persistence=%t", err, persist != nil)
	}
	persist()
	if source.ActiveConnections != 0 || target.ActiveConnections != 1 {
		t.Fatalf("gauges = %d/%d, want 0/1", source.ActiveConnections, target.ActiveConnections)
	}
}

func TestObservedConnectionTransferRefusesIneligibleDestinations(t *testing.T) {
	cases := []struct {
		name       string
		fromID     func(*models.BackendTunnel) int64
		mutate     func(p *Pool, source, target *models.BackendTunnel, observed *models.BackendTunnel)
		family     string
		poolClosed bool
	}{
		{name: "closed pool is terminal", poolClosed: true},
		{name: "missing server slot", mutate: func(p *Pool, _, _ *models.BackendTunnel, _ *models.BackendTunnel) { delete(p.tunnelsByServerID, 22) }},
		{name: "server index mismatch", mutate: func(p *Pool, _, target *models.BackendTunnel, _ *models.BackendTunnel) {
			p.tunnelsByID[target.ID] = &models.BackendTunnel{ID: target.ID, ServerID: target.ServerID, Enabled: true, Status: models.TunnelStatusActive}
		}},
		{name: "replaced row on same server", mutate: func(p *Pool, _, target *models.BackendTunnel, _ *models.BackendTunnel) {
			replacement := copyObservation(target)
			replacement.ID = target.ID + 1
			delete(p.tunnelsByID, target.ID)
			p.tunnelsByID[replacement.ID] = replacement
			p.tunnelsByServerID[target.ServerID] = replacement
		}},
		{name: "identity changed", mutate: func(_ *Pool, _, target *models.BackendTunnel, _ *models.BackendTunnel) {
			target.Endpoint = "198.51.100.9:51820"
		}},
		{name: "key changed", mutate: func(_ *Pool, _, target *models.BackendTunnel, _ *models.BackendTunnel) {
			target.PublicKey = "rotated-key"
		}},
		{name: "enrollment attempt advanced", mutate: func(_ *Pool, _, target *models.BackendTunnel, _ *models.BackendTunnel) { target.EnrollmentAttempt = 3 }},
		{name: "observation carried a stale attempt", mutate: func(_ *Pool, _, _ *models.BackendTunnel, observed *models.BackendTunnel) {
			observed.EnrollmentAttempt = 3
		}},
		{name: "family mismatch", family: models.ProtocolAWG, mutate: func(_ *Pool, _, target *models.BackendTunnel, observed *models.BackendTunnel) {
			target.Protocol = models.ProtocolNaive
			target.ProtocolParams = []byte(`{}`)
			observed.Protocol = models.ProtocolNaive
			observed.ProtocolParams = []byte(`{}`)
		}},
		{name: "multiprotocol not admitted", family: models.ProtocolNaive, mutate: func(_ *Pool, _, target *models.BackendTunnel, observed *models.BackendTunnel) {
			target.Protocol = models.ProtocolNaive
			target.ProtocolParams = []byte(`{}`)
			observed.Protocol = models.ProtocolNaive
			observed.ProtocolParams = []byte(`{}`)
		}},
		{name: "disabled", mutate: func(_ *Pool, _, target *models.BackendTunnel, _ *models.BackendTunnel) { target.Enabled = false }},
		{name: "non-active", mutate: func(_ *Pool, _, target *models.BackendTunnel, _ *models.BackendTunnel) {
			target.Status = models.TunnelStatusDegraded
		}},
		{name: "runtime enrollment pending", mutate: func(p *Pool, _, target *models.BackendTunnel, _ *models.BackendTunnel) {
			p.enrollmentPending[target.ID] = true
		}},
		{name: "source equals target", fromID: func(target *models.BackendTunnel) int64 { return target.ID }},
		{name: "incomplete observation", mutate: func(_ *Pool, _, _ *models.BackendTunnel, observed *models.BackendTunnel) { observed.ServerID = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, source, target := observedTransferFixture()
			observed := copyObservation(target)
			family := tc.family
			if family == "" {
				family = models.ProtocolAWG
			}
			if tc.mutate != nil {
				tc.mutate(p, source, target, observed)
			}
			if tc.poolClosed {
				p.closed = true
			}
			fromID := source.ID
			if tc.fromID != nil {
				fromID = tc.fromID(target)
			}
			called := false
			persist, err := p.CommitObservedConnectionTransfer(fromID, observed, family, func(func()) error {
				called = true
				return nil
			})
			if persist != nil || called {
				t.Fatalf("refused destination reached commit: persist=%t called=%t", persist != nil, called)
			}
			if tc.poolClosed {
				if !errors.Is(err, ErrPoolClosed) {
					t.Fatalf("closed pool error = %v, want ErrPoolClosed", err)
				}
			} else if !errors.Is(err, database.ErrDestinationRefused) {
				t.Fatalf("error = %v, want destination refusal", err)
			}
			if source.ActiveConnections != 1 || target.ActiveConnections != 0 {
				t.Fatalf("refusal moved gauges %d/%d, want 1/0", source.ActiveConnections, target.ActiveConnections)
			}
		})
	}
	// Missing observation is a refusal as well.
	p, _, _ := observedTransferFixture()
	if _, err := p.CommitObservedConnectionTransfer(1, nil, models.ProtocolAWG, func(func()) error { return fmt.Errorf("must not run") }); !errors.Is(err, database.ErrDestinationRefused) {
		t.Fatalf("nil observation error = %v, want destination refusal", err)
	}
}

// The affinity destination entry point shares the same commit-time decision:
// it accepts a still-current eligible member (including after a health refresh)
// and runs the callback under the pool owner without moving gauges; an
// ineligible member never runs the callback.
func TestCommitAffinityDestinationSharesDestinationDecision(t *testing.T) {
	p, source, target := observedTransferFixture()
	observed := copyObservation(target)
	target.StateVersion++
	called := 0
	err := p.CommitAffinityDestination(source.ID, observed, models.ProtocolAWG, func() error {
		if p.mu.TryLock() {
			p.mu.Unlock()
			t.Error("pool owner not held during affinity commit")
		}
		called++
		return nil
	})
	if err != nil || called != 1 {
		t.Fatalf("eligible affinity destination: error=%v called=%d", err, called)
	}
	if source.ActiveConnections != 1 || target.ActiveConnections != 0 {
		t.Fatalf("affinity destination moved gauges %d/%d", source.ActiveConnections, target.ActiveConnections)
	}

	target.Status = models.TunnelStatusDegraded
	called = 0
	err = p.CommitAffinityDestination(source.ID, observed, models.ProtocolAWG, func() error {
		called++
		return nil
	})
	if !errors.Is(err, database.ErrDestinationRefused) || called != 0 {
		t.Fatalf("ineligible affinity destination: error=%v called=%d", err, called)
	}

	target.Status = models.TunnelStatusActive
	p.closed = true
	err = p.CommitAffinityDestination(source.ID, observed, models.ProtocolAWG, func() error {
		called++
		return nil
	})
	if !errors.Is(err, ErrPoolClosed) || called != 0 {
		t.Fatalf("closed pool affinity destination: error=%v called=%d", err, called)
	}
}

func TestConnectionTransferCommitPinsGenerationAndDefersPersistence(t *testing.T) {
	p := NewPool(nil)
	p.tunnelsByID[1] = &models.BackendTunnel{ID: 1, ActiveConnections: 1}
	p.tunnelsByID[2] = &models.BackendTunnel{ID: 2, Enabled: true, Status: "active", StateVersion: 7}
	persist, err := p.CommitConnectionTransfer(1, 2, 7, func(publish func()) error {
		if p.mu.TryLock() {
			p.mu.Unlock()
			t.Error("target generation not pinned during commit")
		}
		publish()
		return nil
	})
	if err != nil || persist == nil {
		t.Fatalf("commit error=%v persistence=%t", err, persist != nil)
	}
	persist()
	if p.tunnelsByID[1].ActiveConnections != 0 || p.tunnelsByID[2].ActiveConnections != 1 {
		t.Fatal("accepted transfer did not move exactly one connection")
	}
}

func TestConnectionTransferCommitRejectsWithoutGaugeMutation(t *testing.T) {
	for _, mode := range []string{"closed", "missing", "disabled", "inactive", "stale", "refused", "missing_source"} {
		t.Run(mode, func(t *testing.T) {
			p := NewPool(nil)
			p.tunnelsByID[1] = &models.BackendTunnel{ID: 1, ActiveConnections: 1}
			p.tunnelsByID[2] = &models.BackendTunnel{ID: 2, Enabled: true, Status: "active", StateVersion: 7}
			switch mode {
			case "closed":
				p.closed = true
			case "missing":
				delete(p.tunnelsByID, 2)
			case "disabled":
				p.tunnelsByID[2].Enabled = false
			case "inactive":
				p.tunnelsByID[2].Status = "degraded"
			case "stale":
				p.tunnelsByID[2].StateVersion++
			case "missing_source":
				delete(p.tunnelsByID, 1)
			}
			persist, err := p.CommitConnectionTransfer(1, 2, 7, func(publish func()) error {
				if mode == "missing_source" {
					publish()
					return nil
				}
				return errors.New("placement refused")
			})
			if mode == "missing_source" {
				if err != nil || persist == nil {
					t.Fatalf("missing source: %v", err)
				}
				persist()
				return
			}
			if err == nil || persist != nil || p.tunnelsByID[1].ActiveConnections != 1 {
				t.Fatalf("refusal: error=%v persistence=%t", err, persist != nil)
			}
		})
	}
}
