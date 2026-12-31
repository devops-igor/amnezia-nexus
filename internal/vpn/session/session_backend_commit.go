package session

import (
	"errors"
	"fmt"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// ErrSessionStale reports that the live session no longer matches the observed
// identity/placement a migration proposal was built from. The proposal is
// terminal and must not be retried or rebound to another session.
var ErrSessionStale = errors.New("vpn session changed before backend migration")

// CommitBackendMigration pins the observed session while commit accepts its
// durable placement. commit calls publish only after acceptance; publish changes
// memory only and must run synchronously, at most once. The lock order is session
// then pool then database; commit must not re-enter the session manager.
//
// An error wrapping database.ErrMigrationCommitRestored means the durable row was
// moved back to its source after an ambiguous commit that published nothing.
// The lifecycle version deliberately stays put (no live placement moved), and
// placementVersion advances here, still inside the session lock, so a snapshot
// observer that captured the earlier epoch rejects its read instead of applying
// the transient placement the restore undid.
//
// An error wrapping database.ErrMigrationCommitUncertain means the durable
// placement of the still-live connected session could not be proven: the row
// may sit on the attempted target while the live session, route and gauges
// stayed on the source. The unresolved placement is recorded here, at the
// common session-pinned commit boundary and before the session owner is
// released, so no later consumer can mistake the live source for a settled
// placement. A session whose placement is still unresolved refuses a new
// forward commit with the same typed uncertainty.
func (sm *SessionManager) CommitBackendMigration(expected models.VPNSession, targetID int64, commit func(publish func()) error) error {
	return sm.CommitBackendMigrationOwned(expected, targetID, 0, 0, commit)
}

// CommitBackendMigrationOwned is CommitBackendMigration carrying the owning
// server IDs captured from the accepted attempt, so destructive cleanup can be
// refused by server identity as well as by exact tunnel ID.
func (sm *SessionManager) CommitBackendMigrationOwned(expected models.VPNSession, targetID, sourceServerID, targetServerID int64, commit func(publish func()) error) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	live, err := sm.pinMigrationSessionLocked(expected)
	if err != nil {
		return err
	}
	if sm.placementUnresolvedLocked(expected.ID) {
		return fmt.Errorf("%w: session %s placement is unresolved; refusing forward commit",
			database.ErrMigrationCommitUncertain, expected.ID)
	}
	err = commit(func() {
		live.BackendTunnelID = targetID
		live.Status = "connected"
		sm.lifecycleVersion.Add(1)
	})
	switch {
	case errors.Is(err, database.ErrMigrationCommitUncertain):
		// The attempted target is a possible durable target, never proven
		// placement; the live placement never changed.
		sm.installUnresolvedFromFailedMoveLocked(live, expected, targetID, sourceServerID, targetServerID, err)
	case errors.Is(err, database.ErrMigrationCommitRestored):
		sm.placementVersion.Add(1)
	}
	return err
}

// pinMigrationSessionLocked returns the live session pointer when it still
// matches the observed identity and placement. Caller holds sm.mu.
func (sm *SessionManager) pinMigrationSessionLocked(expected models.VPNSession) (*models.VPNSession, error) {
	live, ok := sm.sessionsByID[expected.ID]
	if !ok || live == nil {
		return nil, ErrSessionNotFound
	}
	if live.Generation != expected.Generation || live.PeerPublicKey != expected.PeerPublicKey ||
		live.BackendTunnelID != expected.BackendTunnelID || live.Status != expected.Status {
		return nil, fmt.Errorf("%w: session %s", ErrSessionStale, expected.ID)
	}
	return live, nil
}

// placementUnresolvedLocked reports whether the exact session has a still-live
// unresolved placement record. Caller holds sm.mu.
func (sm *SessionManager) placementUnresolvedLocked(sessionID string) bool {
	rec, ok := sm.unresolved[sessionID]
	return ok && rec.Phase == UnresolvedPhaseLive
}

// installUnresolvedFromFailedMoveLocked records the split of a failed or
// unproven connected move at the session-pinned commit boundary. Caller holds
// sm.mu.
func (sm *SessionManager) installUnresolvedFromFailedMoveLocked(live *models.VPNSession, expected models.VPNSession, targetID, sourceServerID, targetServerID int64, cause error) {
	sm.recordUnresolvedLocked(UnresolvedPlacement{
		SessionID:      live.ID,
		Generation:     live.Generation,
		PeerPublicKey:  live.PeerPublicKey,
		SourceTunnelID: expected.BackendTunnelID,
		SourceServerID: sourceServerID,
		TargetTunnelID: targetID,
		TargetServerID: targetServerID,
		RecordedAt:     time.Now().UTC(),
		Cause:          cause,
		Phase:          UnresolvedPhaseLive,
	})
}
