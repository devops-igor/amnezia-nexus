package session

import (
	"sort"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// UnresolvedPlacementPhase is the lifetime phase of one unresolved placement
// record. A live-unresolved record owns the still-connected session whose
// durable row may sit on a backend the live session never moved to. A retiring
// record survives the live session: its old route and gauge count must be
// retired and its exact durable row row must be proven gone before it is
// dropped.
type UnresolvedPlacementPhase string

const (
	// UnresolvedPhaseLive is a still-live connected session whose durable
	// placement could not be proven.
	UnresolvedPhaseLive UnresolvedPlacementPhase = "live-unresolved"
	// UnresolvedPhaseRetiring is a closed session whose route/gauge cleanup and
	// exact durable close are still outstanding.
	UnresolvedPhaseRetiring UnresolvedPlacementPhase = "retiring"
)

// UnresolvedPlacement is the per-session record of an administrative (or
// explicit/health) connected migration attempt whose durable outcome could not
// be established while the live placement never moved. It is identified by the
// exact session ID plus the observed session generation, peer key and source
// identity it was recorded against.
//
// SourceTunnelID is the live placement A. TargetTunnelID is the attempted
// target B, a possible durable target and never proven placement.
// ProtectedDurableTunnelIDs/ServerIDs carry the target plus any unexpected
// durable owner observed later; they are protected from destructive cleanup.
type UnresolvedPlacement struct {
	SessionID      string
	Generation     uint64
	PeerPublicKey  string
	SourceTunnelID int64
	SourceServerID int64
	TargetTunnelID int64
	TargetServerID int64
	// ProtectedDurableTunnelIDs and ProtectedDurableServerIDs hold the target
	// and any additional durable owner (e.g. an observed unexpected third
	// tunnel) that must not be deleted while this record exists.
	ProtectedDurableTunnelIDs []int64
	ProtectedDurableServerIDs []int64
	RecordedAt                time.Time
	Cause                     error
	// SettlementCause is the latest bounded-settlement diagnostic; Cause stays
	// the original uncertainty cause, so neither is overwritten.
	SettlementCause error
	Phase           UnresolvedPlacementPhase
	// Retirement completion flags. The record is dropped only when the exact
	// durable row is proven gone and the old route and gauge count are retired.
	RouteRetired       bool
	GaugeRetired       bool
	DurableCloseProven bool
}

// clone returns a deep copy of the record so callers outside the manager lock
// cannot alias the registry's slices.
func (p UnresolvedPlacement) clone() UnresolvedPlacement {
	out := p
	if p.ProtectedDurableTunnelIDs != nil {
		out.ProtectedDurableTunnelIDs = append([]int64(nil), p.ProtectedDurableTunnelIDs...)
	}
	if p.ProtectedDurableServerIDs != nil {
		out.ProtectedDurableServerIDs = append([]int64(nil), p.ProtectedDurableServerIDs...)
	}
	return out
}

// sameRecordIdentity reports whether two copies describe the same record for
// the same session generation and placement pair. It is the token a later
// update or clear checks so a stale caller never mutates a successor.
func (p UnresolvedPlacement) sameRecordIdentity(other UnresolvedPlacement) bool {
	return p.SessionID == other.SessionID &&
		p.Generation == other.Generation &&
		p.PeerPublicKey == other.PeerPublicKey &&
		p.SourceTunnelID == other.SourceTunnelID &&
		p.TargetTunnelID == other.TargetTunnelID &&
		p.RecordedAt.Equal(other.RecordedAt)
}

// implicatesTunnel reports whether this record protects a destructive
// operation on the exact tunnel identity.
func (p UnresolvedPlacement) implicatesTunnel(tunnelID int64) bool {
	return tunnelID != 0 && (p.SourceTunnelID == tunnelID || p.TargetTunnelID == tunnelID || containsInt64(p.ProtectedDurableTunnelIDs, tunnelID))
}

// implicatesServer reports whether this record protects a destructive
// operation on the owning server identity.
func (p UnresolvedPlacement) implicatesServer(serverID int64) bool {
	return serverID != 0 && (p.SourceServerID == serverID || p.TargetServerID == serverID || containsInt64(p.ProtectedDurableServerIDs, serverID))
}

// implicatesTunnelServer reports whether this record protects a destructive
// operation on the given tunnel or server identity.
func (p UnresolvedPlacement) implicatesTunnelServer(tunnelID, serverID int64) bool {
	return p.implicatesTunnel(tunnelID) || p.implicatesServer(serverID)
}

// normalized fills the phase and the protected durable identity defaults for a
// new or updated record.
func (p UnresolvedPlacement) normalized() UnresolvedPlacement {
	if p.Phase == "" {
		p.Phase = UnresolvedPhaseLive
	}
	if len(p.ProtectedDurableTunnelIDs) == 0 && p.TargetTunnelID != 0 {
		p.ProtectedDurableTunnelIDs = []int64{p.TargetTunnelID}
	}
	if len(p.ProtectedDurableServerIDs) == 0 && p.TargetServerID != 0 {
		p.ProtectedDurableServerIDs = []int64{p.TargetServerID}
	}
	return p
}

// recordUnresolvedLocked installs or updates the record for one session. Caller
// holds sm.mu. A first record for a live session and any change that alters the
// joined placement/debt projection advances the placement epoch.
func (sm *SessionManager) recordUnresolvedLocked(rec UnresolvedPlacement) {
	if sm.unresolved == nil {
		sm.unresolved = make(map[string]UnresolvedPlacement)
	}
	rec = rec.normalized()
	prev, existed := sm.unresolved[rec.SessionID]
	sm.unresolved[rec.SessionID] = rec.clone()
	if !existed || prev.Phase != rec.Phase || prev.TargetTunnelID != rec.TargetTunnelID {
		sm.placementVersion.Add(1)
	}
}

// UnresolvedPlacement returns a copy of the record for sessionID.
func (sm *SessionManager) UnresolvedPlacement(sessionID string) (UnresolvedPlacement, bool) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	rec, ok := sm.unresolved[sessionID]
	if !ok {
		return UnresolvedPlacement{}, false
	}
	return rec.clone(), true
}

// UnresolvedPlacements returns copies of every record, sorted by session ID.
func (sm *SessionManager) UnresolvedPlacements() []UnresolvedPlacement {
	sm.mu.RLock()
	out := make([]UnresolvedPlacement, 0, len(sm.unresolved))
	for _, rec := range sm.unresolved {
		out = append(out, rec.clone())
	}
	sm.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].SessionID < out[j].SessionID })
	return out
}

// UnresolvedPlacementsForBackend returns copies of every record that implicates
// the given tunnel or server identity.
func (sm *SessionManager) UnresolvedPlacementsForBackend(tunnelID, serverID int64) []UnresolvedPlacement {
	sm.mu.RLock()
	out := make([]UnresolvedPlacement, 0, len(sm.unresolved))
	for _, rec := range sm.unresolved {
		if rec.implicatesTunnelServer(tunnelID, serverID) {
			out = append(out, rec.clone())
		}
	}
	sm.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].SessionID < out[j].SessionID })
	return out
}

// SessionPlacementUnresolved reports whether sessionID has a still-live
// unresolved placement record.
func (sm *SessionManager) SessionPlacementUnresolved(sessionID string) bool {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	rec, ok := sm.unresolved[sessionID]
	return ok && rec.Phase == UnresolvedPhaseLive
}

// ClearUnresolvedPlacementIfMatch drops the record only when the currently
// stored entry is the pinned record and it is still in the live phase. It
// advances the placement epoch on success.
func (sm *SessionManager) ClearUnresolvedPlacementIfMatch(pinned UnresolvedPlacement) bool {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	cur, ok := sm.unresolved[pinned.SessionID]
	if !ok || cur.Phase != UnresolvedPhaseLive || !cur.sameRecordIdentity(pinned) {
		return false
	}
	delete(sm.unresolved, pinned.SessionID)
	sm.placementVersion.Add(1)
	return true
}

// AddProtectedDurableReference retains an additional durable tunnel/server
// identity (an unexpected third tunnel observed by settlement) on the pinned
// record. It never overwrites the record's target identity.
func (sm *SessionManager) AddProtectedDurableReference(pinned UnresolvedPlacement, tunnelID, serverID int64) bool {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	cur, ok := sm.unresolved[pinned.SessionID]
	if !ok || !cur.sameRecordIdentity(pinned) {
		return false
	}
	tunnels, changedTunnel := mergedProtectedInt64(cur.ProtectedDurableTunnelIDs, tunnelID)
	servers, changedServer := mergedProtectedInt64(cur.ProtectedDurableServerIDs, serverID)
	if !changedTunnel && !changedServer {
		return false
	}
	cur.ProtectedDurableTunnelIDs = tunnels
	cur.ProtectedDurableServerIDs = servers
	sm.unresolved[pinned.SessionID] = cur
	sm.placementVersion.Add(1)
	return true
}

// mergedProtectedInt64 appends add to the protected list when it is non-zero
// and not already retained.
func mergedProtectedInt64(list []int64, add int64) ([]int64, bool) {
	if add == 0 || containsInt64(list, add) {
		return list, false
	}
	return append(append([]int64(nil), list...), add), true
}

// UpdateUnresolvedCause records the latest settlement diagnostic on the pinned
// record. The original uncertainty cause is kept in Cause. A cause change does
// not alter the joined placement projection, so it leaves the placement epoch
// alone.
func (sm *SessionManager) UpdateUnresolvedCause(pinned UnresolvedPlacement, cause error) bool {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	cur, ok := sm.unresolved[pinned.SessionID]
	if !ok || !cur.sameRecordIdentity(pinned) {
		return false
	}
	cur.SettlementCause = cause
	sm.unresolved[pinned.SessionID] = cur
	return true
}

// markUnresolvedRetiringLocked transitions a live record into its retiring
// phase when the runtime session closes. Caller holds sm.mu. durableProven
// reports whether the exact durable row was deleted by this close.
func (sm *SessionManager) markUnresolvedRetiringLocked(sessionID string, durableProven bool) {
	rec, ok := sm.unresolved[sessionID]
	if !ok || rec.Phase == UnresolvedPhaseRetiring {
		return
	}
	rec.Phase = UnresolvedPhaseRetiring
	rec.DurableCloseProven = durableProven
	sm.unresolved[sessionID] = rec
	sm.placementVersion.Add(1)
}

// NoteRetirementCleanup records that the existing retirement owner finished
// retiring the old route and settling the gauge count for a retiring record.
// The record is dropped only once both are done and the exact durable row is
// proven gone; an owed durable close keeps the record alive until
// RetryDurableCloses proves the row absent.
func (sm *SessionManager) NoteRetirementCleanup(sessionID string, routeRetired, gaugeRetired bool) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	rec, ok := sm.unresolved[sessionID]
	if !ok || rec.Phase != UnresolvedPhaseRetiring {
		return
	}
	if routeRetired {
		rec.RouteRetired = true
	}
	if gaugeRetired {
		rec.GaugeRetired = true
	}
	sm.unresolved[sessionID] = rec
	if rec.RouteRetired && rec.GaugeRetired && rec.DurableCloseProven {
		delete(sm.unresolved, sessionID)
		sm.placementVersion.Add(1)
	}
}

// ResetUnresolvedPlacementsForRestart drops every unresolved record after the
// restart invalidation of the durable session table succeeded. The process
// owns no old runtime incarnation afterwards: the durable rows are gone and the
// restart reset already zeroed the persisted gauges, so no gauge is decremented
// again for these records.
func (sm *SessionManager) ResetUnresolvedPlacementsForRestart() int {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	n := len(sm.unresolved)
	if n == 0 {
		return 0
	}
	sm.unresolved = nil
	sm.placementVersion.Add(1)
	return n
}

// ActiveSessionsSnapshotWithPlacement returns the live session snapshot
// together with the lifecycle and placement epochs read under the same manager
// lock, so a viewer seed binds one immutable cohort to the epochs that describe
// it.
func (sm *SessionManager) ActiveSessionsSnapshotWithPlacement() ([]models.VPNSession, uint64, uint64) {
	sm.mu.RLock()
	out := make([]models.VPNSession, 0, len(sm.sessionsByID))
	for _, s := range sm.sessionsByID {
		out = append(out, *s)
	}
	lifecycle := sm.lifecycleVersion.Load()
	placement := sm.placementVersion.Load()
	sm.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		if !out[i].ConnectedAt.Equal(out[j].ConnectedAt) {
			return out[i].ConnectedAt.After(out[j].ConnectedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, lifecycle, placement
}

// GaugeJoinLocked returns the live session snapshot and every unresolved record
// for the gauge reconciler. The caller must hold the manager lifecycle lock
// (LockLifecycle).
func (sm *SessionManager) GaugeJoinLocked() ([]models.VPNSession, []UnresolvedPlacement) {
	live := make([]models.VPNSession, 0, len(sm.sessionsByID))
	for _, s := range sm.sessionsByID {
		live = append(live, *s)
	}
	recs := make([]UnresolvedPlacement, 0, len(sm.unresolved))
	for _, rec := range sm.unresolved {
		recs = append(recs, rec.clone())
	}
	return live, recs
}

func containsInt64(list []int64, v int64) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}
