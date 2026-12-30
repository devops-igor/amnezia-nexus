package tunnel

import (
	"fmt"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// CommitConnectionTransfer pins the explicit migration target's generation while
// commit accepts a placement. It is the explicit MigrateSession entry point: a
// caller must supply the pinned health state version (there is no zero-value
// bypass), so a target refreshed between preflight and commit is refused. Its
// synchronous publish callback changes memory only and must be called at most
// once. Callers hold the service and session locks before entering; commit may
// take the database lock but must not re-enter the pool. Counter persistence is
// deliberately deferred until all nested locks are gone.
func (p *Pool) CommitConnectionTransfer(fromID, toID, expectedVersion int64, commit func(publish func()) error) (persist func(), err error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if expectedVersion <= 0 {
		return nil, fmt.Errorf("target backend tunnel %d requires a pinned state version", toID)
	}
	target, err := p.connectionTransferTargetLocked(toID, expectedVersion)
	if err != nil {
		return nil, err
	}
	err = commit(func() { persist = p.transferConnectionCountsLocked(fromID, target) })
	return persist, err
}

func (p *Pool) connectionTransferTargetLocked(toID, expectedVersion int64) (*models.BackendTunnel, error) {
	if p.closed {
		return nil, ErrPoolClosed
	}
	target, ok := p.tunnelsByID[toID]
	if !ok {
		return nil, ErrTunnelNotFound
	}
	if !target.Enabled || !strings.EqualFold(target.Status, models.TunnelStatusActive) {
		return nil, fmt.Errorf("target backend tunnel %d is not eligible (enabled=%t status=%s)", toID, target.Enabled, target.Status)
	}
	if target.StateVersion != expectedVersion {
		return nil, fmt.Errorf("target backend tunnel %d state version mismatch (expected %d, got %d)", toID, expectedVersion, target.StateVersion)
	}
	return target, nil
}

// CommitObservedConnectionTransfer is the administrative connected-session
// entry point. It accepts the destination by its copied observation: under the
// pool owner the observed server slot and the tunnel index must designate the
// same current member, that member must still own the observation's identity
// configuration and enrollment attempt, serve the source protocol family, and
// be enabled, runtime-active and not enrollment-pending. A health sample that
// only advanced StateVersion leaves that answer unchanged, so a quiet refresh
// never refuses an otherwise current destination. commit runs under the pool
// owner, may take the database writer lock, and must not re-enter the pool;
// counter persistence is returned and runs after every owner lock is released.
func (p *Pool) CommitObservedConnectionTransfer(fromID int64, observed *models.BackendTunnel, sourceFamily string, commit func(publish func()) error) (persist func(), err error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	target, err := p.observedDestinationLocked(fromID, observed, sourceFamily)
	if err != nil {
		return nil, err
	}
	err = commit(func() { persist = p.transferConnectionCountsLocked(fromID, target) })
	return persist, err
}

// CommitAffinityDestination applies the same destination decision to an idle
// peer-affinity hint, then runs the affinity-only callback while the pool owner
// is held. The callback takes the database writer lock and edits in-memory hint
// state only; it never mutates a durable session row.
func (p *Pool) CommitAffinityDestination(fromID int64, observed *models.BackendTunnel, sourceFamily string, commit func() error) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if _, err := p.observedDestinationLocked(fromID, observed, sourceFamily); err != nil {
		return err
	}
	return commit()
}

// observedDestinationLocked is the one commit-time destination decision shared
// by the administrative connected transfer and the idle hint. The caller holds
// p.mu. A closed pool is a terminal state, not a destination refusal; every
// destination-specific ineligibility is a typed pre-publication refusal.
func (p *Pool) observedDestinationLocked(fromID int64, observed *models.BackendTunnel, sourceFamily string) (*models.BackendTunnel, error) {
	if p.closed {
		return nil, ErrPoolClosed
	}
	if observed == nil || observed.ID <= 0 || observed.ServerID <= 0 {
		return nil, fmt.Errorf("%w: destination observation is incomplete", database.ErrDestinationRefused)
	}
	live, ok := p.tunnelsByServerID[observed.ServerID]
	if !ok {
		return nil, fmt.Errorf("%w: backend tunnel %d no longer owns server %d", database.ErrDestinationRefused, observed.ID, observed.ServerID)
	}
	indexed, indexedOK := p.tunnelsByID[observed.ID]
	if !indexedOK || indexed != live {
		return nil, fmt.Errorf("%w: backend tunnel %d is not the current member for server %d", database.ErrDestinationRefused, observed.ID, observed.ServerID)
	}
	if !ObservedOwnsLive(live, observed) {
		return nil, fmt.Errorf("%w: backend tunnel %d identity changed after selection", database.ErrDestinationRefused, live.ID)
	}
	family := models.NormalizeTunnelProtocol(live.Protocol)
	if family != models.NormalizeTunnelProtocol(sourceFamily) {
		return nil, fmt.Errorf("%w: backend tunnel %d protocol family %s does not match source family", database.ErrDestinationRefused, live.ID, family)
	}
	if !p.multiProtocolEnabled && family != models.ProtocolAWG {
		return nil, fmt.Errorf("%w: backend tunnel %d protocol family %s is not admitted", database.ErrDestinationRefused, live.ID, family)
	}
	if live.ID == fromID {
		return nil, fmt.Errorf("%w: backend tunnel %d is already the captured source", database.ErrDestinationRefused, live.ID)
	}
	if !live.Enabled || !strings.EqualFold(live.Status, models.TunnelStatusActive) {
		return nil, fmt.Errorf("%w: backend tunnel %d is not eligible (enabled=%t status=%s)", database.ErrDestinationRefused, live.ID, live.Enabled, live.Status)
	}
	if p.enrollmentPending[live.ID] {
		return nil, fmt.Errorf("%w: backend tunnel %d enrollment is not yet qualified", database.ErrDestinationRefused, live.ID)
	}
	return live, nil
}

// transferConnectionCountsLocked captures the accepted gauge delta exactly once;
// the returned persistence action must run after releasing all owner locks.
func (p *Pool) transferConnectionCountsLocked(fromID int64, target *models.BackendTunnel) func() {
	var sourceCount int
	source, exists := p.tunnelsByID[fromID]
	if exists {
		if source.ActiveConnections > 0 {
			source.ActiveConnections--
		}
		sourceCount = source.ActiveConnections
	}
	target.ActiveConnections++
	targetID, targetCount := target.ID, target.ActiveConnections
	return func() {
		if exists {
			p.persistConnectionCount(fromID, int64(sourceCount))
		}
		p.persistConnectionCount(targetID, int64(targetCount))
	}
}
