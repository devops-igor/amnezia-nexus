package vpn

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/session"
)

// unresolvedPlacementSettlementBudget bounds ONE settlement pass over every
// still-live unresolved record relevant to a source backend: a single shared
// two-second SQL budget for the whole pass, not one fresh budget per record.
// The pass derives it with WithoutCancel so a caller's expired request budget
// cannot prevent settling.
const unresolvedPlacementSettlementBudget = 2 * time.Second

// ErrBackendCleanupClaimed reports that a bounded destructive claim on a
// server's registration slot is held: another caller is reassigning or deleting
// the exact orphan row for that server, so adoption and final deletion cannot
// both win.
var ErrBackendCleanupClaimed = errors.New("backend registration cleanup is in progress")

// sweepClaim is the bounded destructive claim one leftover sweep holds on a
// server's registration slot for its exact orphan row. It lasts through the
// conditional reassignment and exact-row DELETE and is released on every exit.
type sweepClaim struct {
	token    uint64
	serverID int64
	tunnelID int64
}

// tunnelServerID resolves the owning server of a tunnel from the in-memory
// pool. Zero means unknown.
func (s *Service) tunnelServerID(tunnelID int64) int64 {
	if s == nil || s.pool == nil || tunnelID == 0 {
		return 0
	}
	tun, err := s.pool.GetTunnelByID(tunnelID)
	if err != nil || tun == nil {
		return 0
	}
	return tun.ServerID
}

// unresolvedPlacementRefusal builds the typed refusal for a destructive
// operation on serverID (and tunnelID when known) that is implicated by an
// unresolved placement record. It always names the server and the exact tunnel
// identities so a pool miss or a different row in the same slot cannot hide a
// leftover.
func unresolvedPlacementRefusal(action string, serverID, tunnelID int64, records []session.UnresolvedPlacement) error {
	rec := records[0]
	tunnels := make([]string, 0, 4)
	seen := make(map[int64]struct{})
	appendTunnel := func(id int64) {
		if id == 0 {
			return
		}
		if _, dup := seen[id]; dup {
			return
		}
		seen[id] = struct{}{}
		tunnels = append(tunnels, fmt.Sprintf("%d", id))
	}
	appendTunnel(rec.SourceTunnelID)
	appendTunnel(rec.TargetTunnelID)
	for _, id := range rec.ProtectedDurableTunnelIDs {
		appendTunnel(id)
	}
	return fmt.Errorf("%w: %s refused for server %d (tunnel %d): session %s placement is unresolved (%s); live source tunnel %d, possible durable target %d, protected tunnels [%s]", database.ErrMigrationCommitUncertain,
		action, serverID, tunnelID, rec.SessionID, rec.Phase, rec.SourceTunnelID, rec.TargetTunnelID, strings.Join(tunnels, ","))
}

// refuseDeleteForUnresolvedPlacementLocked consults the session-owned registry
// and refuses a destructive cleanup that implicates the requested server or
// tunnel. The caller holds Service.mu.
func (s *Service) refuseDeleteForUnresolvedPlacementLocked(action string, serverID, tunnelID int64) error {
	if s == nil || s.sessionMgr == nil {
		return nil
	}
	records := s.sessionMgr.UnresolvedPlacementsForBackend(tunnelID, serverID)
	if len(records) == 0 {
		return nil
	}
	return unresolvedPlacementRefusal(action, serverID, tunnelID, records)
}

// livePlacementMatchesPin reports whether the live session is still the exact
// connected session on the pinned live source.
func livePlacementMatchesPin(live models.VPNSession, pinned session.UnresolvedPlacement) bool {
	return live.Generation == pinned.Generation &&
		live.PeerPublicKey == pinned.PeerPublicKey &&
		live.Status == "connected" &&
		live.BackendTunnelID == pinned.SourceTunnelID
}

// recordMatchesPin reports whether the current record is still the pinned live
// record for the same session generation and placement pair.
func recordMatchesPin(cur, pinned session.UnresolvedPlacement) bool {
	return cur.Phase == session.UnresolvedPhaseLive &&
		cur.Generation == pinned.Generation &&
		cur.PeerPublicKey == pinned.PeerPublicKey &&
		cur.SourceTunnelID == pinned.SourceTunnelID &&
		cur.TargetTunnelID == pinned.TargetTunnelID &&
		cur.RecordedAt.Equal(pinned.RecordedAt)
}

// settleOneUnresolvedPlacementLocked tries to prove the durable placement of
// one pinned live-unresolved record. It never picks or publishes a target and
// reverses only the conditional target-to-owned-source move through the shared
// store helper. It returns true only when the record was cleared.
func (s *Service) settleOneUnresolvedPlacementLocked(ctx context.Context, pinned session.UnresolvedPlacement) bool {
	if s.db == nil || s.sessionMgr == nil {
		return false
	}
	// Recheck current ownership: the exact recorded generation, peer and
	// connected live placement on the owned source.
	live, ok := s.sessionMgr.GetSessionSnapshotByID(pinned.SessionID)
	if !ok || !livePlacementMatchesPin(live, pinned) {
		return false
	}
	cur, ok := s.sessionMgr.UnresolvedPlacement(pinned.SessionID)
	if !ok || !recordMatchesPin(cur, pinned) {
		return false
	}
	obs, err := s.db.SettleUnresolvedSessionPlacement(ctx, pinned.SessionID, pinned.SourceTunnelID, pinned.TargetTunnelID)
	if err != nil {
		s.sessionMgr.UpdateUnresolvedCause(pinned, fmt.Errorf("settle unresolved placement: %w", err))
		return false
	}
	return s.settleObservationLocked(pinned, obs)
}

// settleObservationLocked applies one bounded-settlement observation to the
// pinned record. It returns true only when the record was cleared.
func (s *Service) settleObservationLocked(pinned session.UnresolvedPlacement, obs database.UnresolvedPlacementObservation) bool {
	switch obs.State {
	case database.UnresolvedPlacementSource, database.UnresolvedPlacementRestored:
		liveAgain, stillLive := s.sessionMgr.GetSessionSnapshotByID(pinned.SessionID)
		if stillLive && livePlacementMatchesPin(liveAgain, pinned) {
			return s.sessionMgr.ClearUnresolvedPlacementIfMatch(pinned)
		}
		return false
	case database.UnresolvedPlacementUnexpected:
		// The durable row sits on neither the owned source nor the attempted
		// target. Retain that observed tunnel as an additional protected
		// durable reference; never overwrite the record's target identity.
		s.sessionMgr.AddProtectedDurableReference(pinned, obs.ObservedTunnelID, s.tunnelServerID(obs.ObservedTunnelID))
		s.sessionMgr.UpdateUnresolvedCause(pinned, fmt.Errorf("settlement observed a connected row on unexpected backend %d", obs.ObservedTunnelID))
		return false
	case database.UnresolvedPlacementAbsent:
		s.sessionMgr.UpdateUnresolvedCause(pinned, errors.New("settlement found no durable session row"))
		return false
	default:
		s.sessionMgr.UpdateUnresolvedCause(pinned, fmt.Errorf("settlement read ambiguous durable placement (state %d)", obs.State))
		return false
	}
}

// resolveUnresolvedPlacementBeforeDrainLocked consults the registry before the
// sticky planner runs for a disabled backend. It reports true when the
// registry implicated this backend, in which case the caller must not plan a
// forward move:
//
//   - a record whose source is this backend runs ONE bounded settlement pass;
//     when every relevant record clears, the accepted disable result carries
//     zero moved sessions and only the still-current connected source cohort as
//     stranded (partial accounting when nonzero);
//   - any remaining record, including a target-only record or retiring debt,
//     returns the typed uncertainty with no new drain effects.
func (s *Service) resolveUnresolvedPlacementBeforeDrainLocked(ctx context.Context, tunnel *models.BackendTunnel) (bool, error) {
	if s.sessionMgr == nil || tunnel == nil {
		return false, nil
	}
	records := s.sessionMgr.UnresolvedPlacementsForBackend(tunnel.ID, tunnel.ServerID)
	if len(records) == 0 {
		return false, nil
	}
	_, sourceCohort := s.liveFailoverStateLocked(tunnel.ID)
	budgetCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), unresolvedPlacementSettlementBudget)
	defer cancel()

	remaining := s.collectUnsettledSourceRecordsLocked(budgetCtx, records, tunnel)
	if len(remaining) > 0 {
		return true, unresolvedPlacementRefusal("backend drain", tunnel.ServerID, tunnel.ID, remaining)
	}
	// Every relevant record cleared: this recovery-only invocation reports the
	// accepted disable result with zero moved and the still-current connected
	// source cohort as stranded. No forward move is planned.
	s.notifyFailoverIfAny(tunnel, 0, s.strandedSourceSessionsLocked(tunnel.ID, sourceCohort))
	return true, nil
}

// collectUnsettledSourceRecordsLocked tries to settle every live-unresolved
// record whose source is the disabled backend and returns the records that
// remain, including target-only records and retiring debt. The supplied
// budgetCtx is the ONE shared SQL budget for the whole pass.
func (s *Service) collectUnsettledSourceRecordsLocked(ctx context.Context, records []session.UnresolvedPlacement, tunnel *models.BackendTunnel) []session.UnresolvedPlacement {
	remaining := make([]session.UnresolvedPlacement, 0, len(records))
	for _, rec := range records {
		isSource := rec.SourceTunnelID == tunnel.ID || rec.SourceServerID == tunnel.ServerID
		if !isSource || rec.Phase != session.UnresolvedPhaseLive {
			remaining = append(remaining, rec)
			continue
		}
		// Pin the exact record/session under its owner, recheck current
		// ownership, then settle within the one shared budget.
		if s.settleOneUnresolvedPlacementLocked(ctx, rec) {
			continue
		}
		remaining = append(remaining, rec)
	}
	return remaining
}

// claimServerForSweepLocked acquires the bounded destructive claim on one
// server's registration slot for its exact orphan row. Caller holds Service.mu.
// A concurrent delete cannot bypass or clear another caller's claim.
func (s *Service) claimServerForSweepLocked(serverID, tunnelID int64) (uint64, bool) {
	if s.sweepClaims == nil {
		s.sweepClaims = make(map[int64]sweepClaim)
	}
	if _, held := s.sweepClaims[serverID]; held {
		return 0, false
	}
	s.sweepClaimSeq++
	token := s.sweepClaimSeq
	s.sweepClaims[serverID] = sweepClaim{token: token, serverID: serverID, tunnelID: tunnelID}
	return token, true
}

func (s *Service) releaseSweepClaimLocked(serverID int64, token uint64) {
	claim, ok := s.sweepClaims[serverID]
	if !ok || claim.token != token {
		return
	}
	delete(s.sweepClaims, serverID)
}

func (s *Service) sweepClaimHeldLocked(serverID int64) bool {
	_, held := s.sweepClaims[serverID]
	return held
}

func (s *Service) anySweepClaimHeldLocked() bool {
	return len(s.sweepClaims) > 0
}
