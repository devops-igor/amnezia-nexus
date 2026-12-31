package vpn

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/loadbalancer"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/session"
)

// migrationCommitPlan separates the destination-specific durable commit from
// the shared session-pinned publication chain. dbCommit runs under the pool
// owner and takes the database writer lock. It receives the context handed to
// runMigrationCommit rather than capturing one, so the caller's deadline and
// cancellation reach the SQL statements and no closure can fall back to a wider
// request context. poolCommit pins the pool owner; both publish callbacks
// change memory only and never re-enter an owner.
type migrationCommitPlan struct {
	targetID       int64
	targetServerID int64
	sourceServerID int64
	dbCommit       func(ctx context.Context, publish func() error) error
	poolCommit     func(commit func(publish func()) error) (persist func(), err error)
}

// runMigrationCommit nests session -> pool -> database ownership. Publication
// never re-enters those owners, and gauge persistence runs after their release.
func (s *Service) runMigrationCommit(ctx context.Context, observed models.VPNSession, plan migrationCommitPlan) error {
	// The test hook runs after the live identity snapshot was captured and
	// before the commit owners are pinned, so a test can mutate target or row
	// state at the exact pre-commit boundary.
	if s.preCommitMigrationHookForTest != nil {
		s.preCommitMigrationHookForTest()
	}
	var persist func()
	err := s.sessionMgr.CommitBackendMigrationOwned(observed, plan.targetID, plan.sourceServerID, plan.targetServerID, func(publishSession func()) error {
		commit := func(publishCounters func()) error {
			publish := func() error {
				if err := s.publishMigrationRoute(observed, plan.targetID); err != nil {
					return err
				}
				publishSession()
				publishCounters()
				if s.stickyMgr != nil {
					s.stickyMgr.AssignPeerAffinity(observed.PeerPublicKey, plan.targetID)
				}
				return nil
			}
			return plan.dbCommit(ctx, publish)
		}
		var err error
		persist, err = plan.poolCommit(commit)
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

// commitSessionMigration is the explicit migration commit used by MigrateSession:
// it pins both destination eligibility and the target's health state version.
func (s *Service) commitSessionMigration(ctx context.Context, observed models.VPNSession, targetID, expectedVersion int64) error {
	return s.runMigrationCommit(ctx, observed, migrationCommitPlan{
		targetID:       targetID,
		sourceServerID: s.tunnelServerID(observed.BackendTunnelID),
		targetServerID: s.tunnelServerID(targetID),
		dbCommit: func(ctx context.Context, publish func() error) error {
			if s.db == nil {
				return publish()
			}
			return s.db.CommitVPNSessionMigration(ctx, observed.ID, observed.BackendTunnelID, targetID, publish)
		},
		poolCommit: func(commit func(publish func()) error) (func(), error) {
			if s.pool == nil {
				return nil, commit(func() {})
			}
			return s.pool.CommitConnectionTransfer(observed.BackendTunnelID, targetID, expectedVersion, commit)
		},
	})
}

// adminDestinationWriteTimeout bounds the administrative destination commit and
// its source-conditional update while the pool owner is held. It derives from
// the caller context, so an earlier deadline still applies. Compensation keeps
// its own separate bounded, non-cancelable context.
const adminDestinationWriteTimeout = 5 * time.Second

// commitObservedSessionMigration is the administrative connected transfer. The
// accepted destination is decided at commit by the copied pool observation
// (current member identity/configuration/enrollment, protocol family and
// eligibility) and the joined durable destination policy, never by the health
// state version. The derived write budget is handed to runMigrationCommit and
// threaded into the database commit, so the joined destination read, the
// source-conditional UPDATE and the compensation path all see it.
func (s *Service) commitObservedSessionMigration(ctx context.Context, observed models.VPNSession, transfer loadbalancer.FailoverTransfer) error {
	destination := transfer.Target
	writeCtx, cancel := context.WithTimeout(ctx, adminDestinationWriteTimeout)
	defer cancel()
	return s.runMigrationCommit(writeCtx, observed, migrationCommitPlan{
		targetID:       destination.ID,
		sourceServerID: s.tunnelServerID(observed.BackendTunnelID),
		targetServerID: destination.ServerID,
		dbCommit: func(ctx context.Context, publish func() error) error {
			if s.db == nil {
				return publish()
			}
			return s.db.CommitVPNSessionMigrationObserved(ctx, observed.ID, observed.BackendTunnelID,
				database.MigrationDestination{TunnelID: destination.ID, ServerID: destination.ServerID}, publish)
		},
		poolCommit: func(commit func(publish func()) error) (func(), error) {
			if s.pool == nil {
				return nil, fmt.Errorf("%w: tunnel pool is not initialized", loadbalancer.ErrSessionNotCurrent)
			}
			return s.pool.CommitObservedConnectionTransfer(observed.BackendTunnelID, destination, transfer.SourceFamily, commit)
		},
	})
}

// commitAdminFailoverTransfer hands one planned administrative connected-session
// transfer to the guarded migration commit. The planning row is never trusted as
// current state: the live session is read as a value snapshot by the captured ID
// and must still match the same peer, source tunnel and connected status before
// the commit owners are pinned; that snapshot carries its Generation into
// CommitBackendMigration. A stale proposal is terminal and is never retried or
// downgraded to an affinity-only move.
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
	if err := s.commitObservedSessionMigration(ctx, live, transfer); err != nil {
		if isStaleSessionTransfer(err) {
			return fmt.Errorf("%w: %w", loadbalancer.ErrSessionNotCurrent, err)
		}
		return err
	}
	return nil
}

func isStaleSessionTransfer(err error) bool {
	if errors.Is(err, database.ErrMigrationCommitUncertain) {
		return false
	}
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
