package vpn

import (
	"context"
	"fmt"
	"log"
	"sync"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

var (
	sweepPreLookupHookMu    sync.RWMutex
	sweepPreLookupHook      func()
	sweepPostDecisionHookMu sync.RWMutex
	sweepPostDecisionHookFn func()
)

// SetSweepPreLookupHookForTest sets a test hook invoked during
// sweepLeftoverBackendLocked after s.mu is released and before querying
// leftover rows.
func (s *Service) SetSweepPreLookupHookForTest(fn func()) {
	sweepPreLookupHookMu.Lock()
	defer sweepPreLookupHookMu.Unlock()
	sweepPreLookupHook = fn
}

func getSweepPreLookupHook() func() {
	sweepPreLookupHookMu.RLock()
	defer sweepPreLookupHookMu.RUnlock()
	return sweepPreLookupHook
}

// SetSweepPostDecisionHookForTest sets a test hook invoked after the leftover
// sweep has made its final orphan decision and claimed the server slot, while
// the bounded destructive SQL runs with Service.mu released. It proves that a
// concurrent registration cannot adopt the claimed row and that adoption and
// the final reassignment/DELETE cannot both win.
func (s *Service) SetSweepPostDecisionHookForTest(fn func()) {
	sweepPostDecisionHookMu.Lock()
	defer sweepPostDecisionHookMu.Unlock()
	sweepPostDecisionHookFn = fn
}

func getSweepPostDecisionHook() func() {
	sweepPostDecisionHookMu.RLock()
	defer sweepPostDecisionHookMu.RUnlock()
	return sweepPostDecisionHookFn
}

func (s *Service) isLivePoolTunnel(serverID int64, tunnelID int64) bool {
	if s == nil || s.pool == nil {
		return false
	}
	if liveTun, err := s.pool.GetTunnel(serverID); err == nil && liveTun != nil && liveTun.ID == tunnelID {
		return true
	}
	if tunByID, err := s.pool.GetTunnelByID(tunnelID); err == nil && tunByID != nil && tunByID.ServerID == serverID {
		return true
	}
	return false
}

// sweepLeftoverBackendLocked removes backend_tunnels rows for serverID that
// survived the primary removal (the row was recreated under another tunnel ID
// or the pool was re-synced from a stale snapshot).
//
// The caller holds Service.mu. The initial lookup runs with Service.mu
// released (an enable that wins before the lookup is preserved). Each exact
// orphan row then has its dead-row decision made under Service ownership:
// registry, live session/route references and both pool indexes are rechecked
// before the sweep claims the server slot. The bounded destructive SQL
// (conditional reassignment and exact-row DELETE) runs outside Service.mu with
// the claim held, and the claim is released on every exit.
func (s *Service) sweepLeftoverBackendLocked(ctx context.Context, serverID int64, excludedTunnelID int64, providerAbsent models.AbsentServerSet) error {
	if s.db == nil {
		return nil
	}

	// failoverTarget is a surviving ACTIVE pool tunnel (never the deleted
	// one): reassigning sessions onto the just-deleted row would only move
	// the orphan. Zero means no healthy target exists — HandleFailover
	// already hit the same terminal state and logged it.
	failoverTarget := int64(0)
	for _, tun := range withoutProviderAbsent(s.pool.GetActiveTunnels(), providerAbsent) {
		if tun.ID != excludedTunnelID {
			failoverTarget = tun.ID
			break
		}
	}

	// DB calls run without s.mu held (db methods take their own locks); the
	// decision for every row is re-made under Service ownership below.
	s.mu.Unlock()
	hook := getSweepPreLookupHook()
	if hook != nil {
		hook()
	}
	leftovers, dbErr := s.db.GetBackendTunnelsByServerID(ctx, serverID)
	s.mu.Lock()
	if dbErr != nil {
		log.Printf("[vpn] warning: delete backend %d: DB sweep lookup failed: %v", serverID, dbErr)
		return fmt.Errorf("failed to query leftover backend tunnels for server %d: %w", serverID, dbErr)
	}
	for i := range leftovers {
		if err := s.sweepLeftoverRowLocked(ctx, serverID, leftovers[i], failoverTarget); err != nil {
			return err
		}
	}
	return nil
}

// sweepLeftoverRowLocked decides and performs the bounded destructive part for
// one exact orphan row. The caller holds Service.mu, and it is held again on
// return.
func (s *Service) sweepLeftoverRowLocked(ctx context.Context, serverID int64, leftover models.BackendTunnel, failoverTarget int64) error {
	if s.isLivePoolTunnel(serverID, leftover.ID) {
		log.Printf("[vpn] defensive sweep: skipping leftover row %d matching live pool tunnel for server %d", leftover.ID, serverID)
		return nil
	}
	// The dead-row decision is made under Service ownership BEFORE any
	// conditional reassignment or DELETE: registry protection first, then the
	// live session/route authority.
	if err := s.refuseDeleteForUnresolvedPlacementLocked("leftover backend cleanup", serverID, leftover.ID); err != nil {
		return err
	}
	if err := s.ensureSourceUnreferenced(leftover.ID, serverID); err != nil {
		return err
	}
	token, claimed := s.claimServerForSweepLocked(serverID, leftover.ID)
	if !claimed {
		return fmt.Errorf("%w: server %d", ErrBackendCleanupClaimed, serverID)
	}
	// Barrier: the claim is held and Service.mu is released, so a concurrent
	// registration attempt can run now and must not adopt the claimed row.
	if hook := getSweepPostDecisionHook(); hook != nil {
		s.mu.Unlock()
		hook()
		s.mu.Lock()
	}
	s.mu.Unlock()
	sweepErr := s.performLeftoverSweepSQL(ctx, serverID, leftover, failoverTarget)
	s.mu.Lock()
	s.releaseSweepClaimLocked(serverID, token)
	return sweepErr
}

// performLeftoverSweepSQL runs the bounded destructive SQL for one claimed
// orphan row. It holds no Service.mu; the caller holds the server's sweep
// claim, so no Service admission or registration path can adopt the row while
// the reassignment and the exact-row DELETE run under the database writer.
func (s *Service) performLeftoverSweepSQL(ctx context.Context, serverID int64, leftover models.BackendTunnel, failoverTarget int64) error {
	if err := EnsureBackendProxyPeerPreservation(ctx, s.db, serverID, leftover.Protocol, leftover.ProtocolParams); err != nil {
		log.Printf("[vpn] warning: delete backend %d: failed to ensure peer preservation for leftover row %d: %v", serverID, leftover.ID, err)
		return fmt.Errorf("failed to ensure peer preservation for leftover row %d: %w", leftover.ID, err)
	}
	if err := s.reassignSessionsOffLeftover(ctx, serverID, leftover.ID, failoverTarget); err != nil {
		return err
	}
	if err := s.db.DeleteBackendTunnelIfServer(ctx, leftover.ID, serverID); err != nil {
		log.Printf("[vpn] warning: delete backend %d: failed to delete leftover backend_tunnels row %d: %v", serverID, leftover.ID, err)
		return fmt.Errorf("failed to delete leftover backend tunnel row %d: %w", leftover.ID, err)
	}
	return nil
}

// reassignSessionsOffLeftover moves connected sessions that still name the
// exact orphan row onto the surviving active target, marking them draining
// (issue #29: no orphaned vpn_sessions row may reference a deleted
// backend_tunnels row). GetActiveVPNSessions returns ONLY status='connected'
// rows, so the sweep covers exactly those; sessions already marked draining
// stay terminal per issue #44. The conditional UPDATE never overwrites a row
// that no longer names this orphan.
func (s *Service) reassignSessionsOffLeftover(ctx context.Context, serverID, leftoverID, failoverTarget int64) error {
	sessions, sessErr := s.db.GetActiveVPNSessions(ctx)
	if sessErr != nil {
		log.Printf("[vpn] warning: delete backend %d: orphan-session sweep lookup failed: %v", serverID, sessErr)
		return fmt.Errorf("failed to query active vpn sessions during sweep for server %d: %w", serverID, sessErr)
	}
	for j := range sessions {
		if sessions[j].BackendTunnelID != leftoverID {
			continue
		}
		if failoverTarget == 0 {
			log.Printf("[vpn] warning: delete backend %d: no healthy backend left to reassign session %s (leftover row %d deleted, session left draining)", serverID, sessions[j].ID, leftoverID)
			continue
		}
		reassigned, err := s.db.ReassignConnectedSessionOffBackend(ctx, sessions[j].ID, leftoverID, failoverTarget)
		if err != nil {
			log.Printf("[vpn] warning: delete backend %d: could not reassign session %s off leftover row %d: %v", serverID, sessions[j].ID, leftoverID, err)
			return fmt.Errorf("failed to reassign session %s off leftover row %d: %w", sessions[j].ID, leftoverID, err)
		}
		if !reassigned {
			log.Printf("[vpn] defensive sweep: session %s no longer names leftover row %d; reassignment skipped", sessions[j].ID, leftoverID)
			continue
		}
		log.Printf("[vpn] delete backend %d: reassigned session %s off leftover backend_tunnels row %d onto backend %d (draining)", serverID, sessions[j].ID, leftoverID, failoverTarget)
	}
	return nil
}
