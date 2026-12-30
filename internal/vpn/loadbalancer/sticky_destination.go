package loadbalancer

// Destination eligibility at the moment of choice.
//
// The candidate list a failover receives is a snapshot its caller built before taking its own
// service lock. Provider absence is written by an independent inventory cycle that takes the
// database lock, not the service lock, so a mark can commit between the snapshot and the
// choice. A destination decision made from the snapshot alone therefore commits a peer onto a
// backend the provider has already deleted - the peer keeps a route to a machine that is gone.
//
// These helpers make the decision authoritative where it is actually made: one bounded re-read
// immediately before selection, applied with the same predicate every other consumer uses
// (models.TunnelDestinationAllowed), and an UNKNOWN state that refuses the move instead of
// silently allowing it on stale information.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// failoverAbsenceReadTimeout bounds the re-read and the affinity-only
// destination callback, so a slow or locked store cannot stall a disable.
const failoverAbsenceReadTimeout = 2 * time.Second

// SetCandidateSnapshotHookForTest runs between the candidate snapshot and the destination
// re-read. It exists so a test can commit a mark at exactly that boundary deterministically,
// instead of racing two goroutines and hoping to hit the window.
func (sm *StickySessionManager) SetCandidateSnapshotHookForTest(fn func()) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.candidateHookForTest = fn
}

// SetAbsentReadFailureForTest makes the destination re-read fail, so a test can assert the
// refusal path without a second goroutine racing the store.
func (sm *StickySessionManager) SetAbsentReadFailureForTest(err error) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.absentReadErrForTest = err
}

// snapshotPeers returns the degraded peers of a snapshot sorted the way the result reports
// them, so a refusal is reported deterministically.
func (sm *StickySessionManager) snapshotPeers(snap failoverSnapshot) []stickyPeerTarget {
	peers := make([]stickyPeerTarget, len(snap.degradedPeers))
	copy(peers, snap.degradedPeers)
	sort.Slice(peers, func(i, j int) bool { return peers[i].peerKey < peers[j].peerKey })
	return peers
}

// revalidateDestinations re-reads the provider-absence marks and returns the candidates that
// may still receive the move plus the absence set it applied.
//
// The third return value is false when the marks could not be read at all: the caller must
// then refuse the move rather than treat the snapshot as still valid. A store that is present
// but has no durable inventory writer (a test or embedded service built without a database)
// reports "nothing confirmed absent", which is the truth for it: no writer exists to record a
// deletion there.
func (sm *StickySessionManager) revalidateDestinations(ctx context.Context, candidates []*models.BackendTunnel) ([]*models.BackendTunnel, models.AbsentServerSet, bool) {
	if sm.absentReadErrForTest != nil {
		log.Printf("[vpn] sticky failover: cannot re-read provider absence, refusing to choose a destination from a stale snapshot: %v", sm.absentReadErrForTest)
		return nil, nil, false
	}
	if sm.db == nil {
		return candidates, nil, true
	}
	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failoverAbsenceReadTimeout)
	defer cancel()

	ids, err := sm.db.ListProviderAbsentServerIDs(readCtx)
	if err != nil {
		// Unknown, not empty. Logged so the refusal below is explainable.
		log.Printf("[vpn] sticky failover: cannot re-read provider absence, refusing to choose a destination from a stale snapshot: %v", err)
		return nil, nil, false
	}
	absent := models.NewAbsentServerSet(ids)
	if len(absent) == 0 {
		return candidates, nil, true
	}
	eligible := make([]*models.BackendTunnel, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate == nil || absent.Contains(candidate.ServerID) {
			continue
		}
		eligible = append(eligible, candidate)
	}
	return eligible, absent, true
}

// isDestinationRefusal reports whether an error is a typed pre-publication
// destination refusal: the proposal named a destination that is no longer
// eligible (pool identity/eligibility or the durable row/absence policy). Every
// other error - stale session, closed pool, unknown store, publication or
// compensation failure - is terminal for the proposal and is never a reason to
// choose another destination.
func isDestinationRefusal(err error) bool {
	return errors.Is(err, database.ErrDestinationRefused) || errors.Is(err, database.ErrDestinationProviderAbsent)
}

// copiedFailoverObservation copies one selected pool snapshot so the proposal
// owns its mutable members instead of aliasing the pool row or a balancer's
// cached pointer. Identity credentials travel only inside the committed
// observation and never appear in a result, error or log.
func copiedFailoverObservation(tunnel *models.BackendTunnel) *models.BackendTunnel {
	if tunnel == nil {
		return nil
	}
	observation := *tunnel
	if tunnel.ProtocolParams != nil {
		observation.ProtocolParams = append(json.RawMessage(nil), tunnel.ProtocolParams...)
	}
	if tunnel.LastHealthCheck != nil {
		checked := *tunnel.LastHealthCheck
		observation.LastHealthCheck = &checked
	}
	return &observation
}

// offeredFailoverObservation resolves the selector's answer inside the explicit
// set of candidates it was offered and returns this planner's own copy. A
// selector answer outside that offer is a terminal diagnostic, never a
// destination taken from a balancer's private fallback list or the live pool.
func offeredFailoverObservation(offered []*models.BackendTunnel, chosen *models.BackendTunnel) (*models.BackendTunnel, error) {
	if chosen == nil {
		return nil, errors.New("selector returned no destination")
	}
	for _, candidate := range offered {
		if candidate != nil && candidate.ID == chosen.ID && candidate.ServerID == chosen.ServerID {
			return copiedFailoverObservation(candidate), nil
		}
	}
	return nil, fmt.Errorf("selector returned backend %d outside the offered candidate snapshot", chosen.ID)
}

// excludeFailoverServer removes every candidate for one refused server slot, so
// a refused destination cannot be retried through its replacement row either.
func excludeFailoverServer(candidates []*models.BackendTunnel, serverID int64) []*models.BackendTunnel {
	remaining := make([]*models.BackendTunnel, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate != nil && candidate.ServerID != serverID {
			remaining = append(remaining, candidate)
		}
	}
	return remaining
}

// refreshFailoverCandidates rebuilds the offered candidate snapshots once per
// peer after a typed refusal. It reads the caller's pool snapshots in memory
// (no aggregate SQL read), reapplies the source, family, availability and known
// provider-absence exclusions, and drops the server slots this peer already
// refused.
func (sm *StickySessionManager) refreshFailoverCandidates(snapshot func() []*models.BackendTunnel, family string, sourceID int64, refused map[int64]bool, absent models.AbsentServerSet) []*models.BackendTunnel {
	if snapshot == nil {
		return nil
	}
	sameFamily := models.FilterTunnelsByProtocol(snapshot(), family)
	offered := make([]*models.BackendTunnel, 0, len(sameFamily))
	for _, candidate := range sameFamily {
		if candidate == nil || candidate.ID == sourceID || refused[candidate.ServerID] || absent.Contains(candidate.ServerID) {
			continue
		}
		offered = append(offered, candidate)
	}
	healthy := FilterHealthy(offered, sm.caps.MaxPeersPerBackend)
	observations := make([]*models.BackendTunnel, 0, len(healthy))
	for _, candidate := range healthy {
		observations = append(observations, copiedFailoverObservation(candidate))
	}
	return observations
}
