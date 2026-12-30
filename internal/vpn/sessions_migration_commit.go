package vpn

import (
	"context"
	"errors"
	"fmt"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/loadbalancer"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/session"
)

// commitSessionMigration nests session -> pool -> database ownership. Publication
// never re-enters those owners, and gauge persistence runs after their release.
func (s *Service) commitSessionMigration(ctx context.Context, observed models.VPNSession, targetID, expectedVersion int64) error {
	// The test hook runs after the live identity snapshot was captured and
	// before the commit owners are pinned, so a test can mutate target or row
	// state at the exact pre-commit boundary.
	if s.preCommitMigrationHookForTest != nil {
		s.preCommitMigrationHookForTest()
	}
	var persist func()
	err := s.sessionMgr.CommitBackendMigration(observed, targetID, func(publishSession func()) error {
		commit := func(publishCounters func()) error {
			publish := func() error {
				if err := s.publishMigrationRoute(observed, targetID); err != nil {
					return err
				}
				publishSession()
				publishCounters()
				if s.stickyMgr != nil {
					s.stickyMgr.AssignPeerAffinity(observed.PeerPublicKey, targetID)
				}
				return nil
			}
			if s.db == nil {
				return publish()
			}
			return s.db.CommitVPNSessionMigration(ctx, observed.ID, observed.BackendTunnelID, targetID, publish)
		}
		if s.pool == nil {
			return commit(func() {})
		}
		var err error
		persist, err = s.pool.CommitConnectionTransfer(observed.BackendTunnelID, targetID, expectedVersion, commit)
		return err
	})
	if err != nil {
		return fmt.Errorf("commit session %s backend migration: %w", observed.ID, err)
	}
	if persist != nil {
		persist()
	}
	return nil
}

// commitAdminFailoverTransfer hands one planned administrative connected-session
// transfer to the guarded migration commit. The planning row is never trusted as
// current state: the live session is read as a value snapshot by the captured ID
// and must still match the same peer, source tunnel and connected status before
// the commit owners are pinned. A stale proposal is terminal and is never retried
// or downgraded to an affinity-only move.
func (s *Service) commitAdminFailoverTransfer(ctx context.Context, transfer loadbalancer.FailoverTransfer) error {
	if s.sessionMgr == nil {
		return fmt.Errorf("%w: session manager is not initialized", loadbalancer.ErrSessionNotCurrent)
	}
	live, ok := s.sessionMgr.GetSessionSnapshotByID(transfer.Source.ID)
	if !ok || live.PeerPublicKey != transfer.Source.PeerPublicKey ||
		live.BackendTunnelID != transfer.Source.BackendTunnelID || live.Status != "connected" {
		return fmt.Errorf("%w: session %s is no longer the connected session on backend %d",
			loadbalancer.ErrSessionNotCurrent, transfer.Source.ID, transfer.Source.BackendTunnelID)
	}
	if transfer.Target == nil {
		return fmt.Errorf("%w: session %s has no destination", loadbalancer.ErrSessionNotCurrent, transfer.Source.ID)
	}
	if err := s.commitSessionMigration(ctx, live, transfer.Target.ID, transfer.Target.StateVersion); err != nil {
		if isStaleSessionTransfer(err) {
			return fmt.Errorf("%w: %w", loadbalancer.ErrSessionNotCurrent, err)
		}
		return err
	}
	return nil
}

func isStaleSessionTransfer(err error) bool {
	return errors.Is(err, session.ErrSessionNotFound) ||
		errors.Is(err, session.ErrSessionStale) ||
		errors.Is(err, database.ErrSessionStale)
}

func (s *Service) publishMigrationRoute(observed models.VPNSession, targetID int64) error {
	if s.forwarder == nil {
		return nil
	}
	err := s.forwarder.UpdateSessionBackend(observed.PeerPublicKey, targetID)
	if errors.Is(err, forwarder.ErrSessionNotRegistered) {
		return nil
	}
	return err
}
