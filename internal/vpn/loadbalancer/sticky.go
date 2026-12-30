package loadbalancer

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// StickyStore is the DB surface HandleFailover needs. It exists so the
// failover path can be tested with wrapped/failing DB handles without
// changing the concrete database.DB type anywhere else.
//
// ListProviderAbsentServerIDs is part of this surface on purpose: the failover destination
// decision must consult the provider-absence marks at the moment it chooses, not from the
// candidate snapshot its caller built. A store that cannot answer cannot be wired in, so a
// future caller cannot quietly skip the re-read.
type StickyStore interface {
	GetActiveVPNSessions(ctx context.Context) ([]models.VPNSession, error)
	// CommitPeerAffinityDestination checks destination eligibility under the
	// inventory writer lock and then publishes an idle peer hint. It never
	// creates or updates a durable session row.
	CommitPeerAffinityDestination(ctx context.Context, targetID int64, publish func()) error
	ListProviderAbsentServerIDs(ctx context.Context) ([]int64, error)
}

type affinityRecord struct {
	tunnelID int64
	lastSeen time.Time
}

// DefaultAffinityTTL is the fallback duration for sticky session affinity.
const DefaultAffinityTTL = 30 * time.Minute

// StickySessionManager manages session affinity and handles automatic failover.
type StickySessionManager struct {
	mu           sync.RWMutex
	db           StickyStore
	baseBalancer LoadBalancer
	caps         CapacityConfig
	affinityTTL  time.Duration
	nowFunc      func() time.Time
	userAffinity map[string]affinityRecord // userID -> affinityRecord
	peerAffinity map[string]affinityRecord // peerPublicKey -> affinityRecord

	// skipCounter counts peers whose migration was skipped during failover
	// (backend selection failed for them). Issue #85: skips must never be
	// silent - this counter plus the SkippedPeers result field make stranding
	// observable so callers can retry or alert.
	skipCounter atomic.Int64

	// candidateHookForTest runs between the candidate snapshot and the destination
	// re-read, so a test can commit a mark at exactly that boundary.
	candidateHookForTest func()

	// absentReadErrForTest forces the destination re-read to fail, so the unknown state is
	// testable without racing a store.
	absentReadErrForTest error
}

// NewStickySessionManager creates a new StickySessionManager wrapping a base load balancer.
func NewStickySessionManager(db StickyStore, baseBalancer LoadBalancer, caps CapacityConfig) *StickySessionManager {
	ttl := caps.AffinityTTL
	if ttl <= 0 {
		ttl = DefaultAffinityTTL
	}
	return &StickySessionManager{
		db:           db,
		baseBalancer: baseBalancer,
		caps:         caps,
		affinityTTL:  ttl,
		userAffinity: make(map[string]affinityRecord),
		peerAffinity: make(map[string]affinityRecord),
	}
}

// SetNowFunc overrides the time source used for TTL calculations (used in tests).
func (sm *StickySessionManager) SetNowFunc(fn func() time.Time) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.nowFunc = fn
}

// now returns the current time, using nowFunc if set.
// Note: caller should hold sm.mu (Lock or RLock).
func (sm *StickySessionManager) now() time.Time {
	if sm.nowFunc != nil {
		return sm.nowFunc()
	}
	return time.Now().UTC()
}

// SkippedMigrationsTotal returns how many peer migrations have been skipped
// across all failovers (issue #85: no silent stranding - every skip is
// counted here, logged at skip time, and reported per-failover in the result).
func (sm *StickySessionManager) SkippedMigrationsTotal() int64 {
	return sm.skipCounter.Load()
}

// GetOrAssignBackend retrieves the sticky backend for a request or assigns an optimal healthy backend.
func (sm *StickySessionManager) GetOrAssignBackend(ctx context.Context, req *RoutingRequest) (*models.BackendTunnel, bool, error) {
	if req == nil {
		return nil, false, fmt.Errorf("routing request is nil")
	}

	sm.mu.Lock()
	defer sm.mu.Unlock()

	now := sm.now()

	// Check existing affinity by peerPublicKey first, then by userID
	var targetTunnelID int64
	var hasAffinity bool

	if req.PeerPublicKey != "" {
		if rec, ok := sm.peerAffinity[req.PeerPublicKey]; ok {
			if now.Sub(rec.lastSeen) > sm.affinityTTL {
				delete(sm.peerAffinity, req.PeerPublicKey)
			} else {
				targetTunnelID = rec.tunnelID
				hasAffinity = true
			}
		}
	}
	if !hasAffinity && req.UserID != "" {
		if rec, ok := sm.userAffinity[req.UserID]; ok {
			if now.Sub(rec.lastSeen) > sm.affinityTTL {
				delete(sm.userAffinity, req.UserID)
			} else {
				targetTunnelID = rec.tunnelID
				hasAffinity = true
			}
		}
	}

	// Verify if the sticky backend is still active and within capacity.
	// Issue #713: Do NOT evict pinned client sessions from handshake_blocked backends!
	// Keep established sessions pinned to the backend as long as the data plane is viable.
	if hasAffinity {
		for _, t := range req.AvailableTunnels {
			isViable := strings.EqualFold(t.Status, models.TunnelStatusActive) || strings.EqualFold(t.Status, models.TunnelStatusHandshakeBlocked)
			if t.ID == targetTunnelID && t.Enabled && isViable {
				if sm.caps.MaxPeersPerBackend <= 0 || t.ActiveConnections < sm.caps.MaxPeersPerBackend {
					// Sticky affinity preserved: refresh lastSeen
					rec := affinityRecord{tunnelID: targetTunnelID, lastSeen: now}
					if req.PeerPublicKey != "" {
						sm.peerAffinity[req.PeerPublicKey] = rec
					}
					if req.UserID != "" {
						sm.userAffinity[req.UserID] = rec
					}
					return t, false, nil
				}
			}
		}
	}

	// Affinity missed or assigned backend degraded -> select new backend
	selected, err := sm.baseBalancer.SelectBackend(ctx, req)
	if err != nil {
		return nil, false, err
	}

	rec := affinityRecord{tunnelID: selected.ID, lastSeen: now}
	if req.UserID != "" {
		sm.userAffinity[req.UserID] = rec
	}
	if req.PeerPublicKey != "" {
		sm.peerAffinity[req.PeerPublicKey] = rec
	}

	return selected, true, nil
}

// AssignAffinity records an explicit affinity for a user.
func (sm *StickySessionManager) AssignAffinity(userID string, tunnelID int64) {
	if userID == "" {
		return
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.userAffinity[userID] = affinityRecord{tunnelID: tunnelID, lastSeen: sm.now()}
}

// AssignPeerAffinity records an explicit affinity for a peer public key.
func (sm *StickySessionManager) AssignPeerAffinity(peerKey string, tunnelID int64) {
	if peerKey == "" {
		return
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.peerAffinity[peerKey] = affinityRecord{tunnelID: tunnelID, lastSeen: sm.now()}
}

// ClearAffinity removes sticky affinity for a user.
func (sm *StickySessionManager) ClearAffinity(userID string) {
	if userID == "" {
		return
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	delete(sm.userAffinity, userID)
}

// ClearPeerAffinity removes sticky affinity for a peer public key.
func (sm *StickySessionManager) ClearPeerAffinity(peerKey string) {
	if peerKey == "" {
		return
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()
	delete(sm.peerAffinity, peerKey)
}

// GetAffinity returns the assigned backend tunnel ID for a user. If the affinity
// record is expired, it is physically pruned from memory and (0, false) is returned.
func (sm *StickySessionManager) GetAffinity(userID string) (int64, bool) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	rec, ok := sm.userAffinity[userID]
	if !ok {
		return 0, false
	}
	if sm.now().Sub(rec.lastSeen) > sm.affinityTTL {
		delete(sm.userAffinity, userID)
		return 0, false
	}
	return rec.tunnelID, true
}

// GetPeerAffinity returns the assigned backend tunnel ID for a peer public key.
// If the affinity record is expired, it is physically pruned from memory and (0, false) is returned.
func (sm *StickySessionManager) GetPeerAffinity(peerKey string) (int64, bool) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	rec, ok := sm.peerAffinity[peerKey]
	if !ok {
		return 0, false
	}
	if sm.now().Sub(rec.lastSeen) > sm.affinityTTL {
		delete(sm.peerAffinity, peerKey)
		return 0, false
	}
	return rec.tunnelID, true
}

// PruneExpired scans all user and peer affinity records, removing those that have
// exceeded affinityTTL. It returns the total number of pruned records.
func (sm *StickySessionManager) PruneExpired() int {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	now := sm.now()
	pruned := 0

	for uID, rec := range sm.userAffinity {
		if now.Sub(rec.lastSeen) > sm.affinityTTL {
			delete(sm.userAffinity, uID)
			pruned++
		}
	}
	for pKey, rec := range sm.peerAffinity {
		if now.Sub(rec.lastSeen) > sm.affinityTTL {
			delete(sm.peerAffinity, pKey)
			pruned++
		}
	}

	return pruned
}

// AffinityCount returns the current count of user and peer affinity records in memory.
func (sm *StickySessionManager) AffinityCount() (userCount, peerCount int) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return len(sm.userAffinity), len(sm.peerAffinity)
}

// FailoverMigration describes one session migrated off a degraded tunnel.
type FailoverMigration struct {
	PeerPublicKey      string
	UserID             string
	NewBackendTunnelID int64
}

// FailoverSkippedPeer describes a peer that could NOT be migrated off the
// degraded backend during failover (issue #85). Skips are never silent: each
// one is logged, counted in SkippedMigrationsTotal, and reported here so the
// caller can retry or alert. The session remains routed to the disabled
// backend - that is exactly the state this reporting makes explicit.
type FailoverSkippedPeer struct {
	PeerPublicKey string
	UserID        string
	Reason        string
}

// FailoverResult is the outcome of one HandleFailover run.
type FailoverResult struct {
	// Migrations lists the sessions successfully moved off the degraded
	// backend, sorted by peer public key (stable contract preserved).
	Migrations []FailoverMigration
	// Skipped lists the peers left behind, each with the reason. Empty list
	// means every degraded-backend peer was migrated.
	Skipped []FailoverSkippedPeer
}

// ErrSessionNotCurrent reports that a proposed connected-session transfer is no
// longer current: the session was retired, replaced, moved or lost its connected
// status. A stale proposal is terminal for its plan and must not be retried or
// downgraded to an affinity-only move.
var ErrSessionNotCurrent = errors.New("failover session proposal is no longer current")

// FailoverTransfer carries the immutable source row observed in the planning
// read and the selected destination tunnel (identity and expected StateVersion)
// to the service-owned guarded migration commit. The source row is never
// rewritten in the plan; the committer decides from live identity.
type FailoverTransfer struct {
	Source models.VPNSession
	Target *models.BackendTunnel
}

// FailoverCommitter accepts one connected-session transfer and returns nil only
// after the guarded migration commit succeeded.
type FailoverCommitter func(ctx context.Context, transfer FailoverTransfer) error

// FailoverHooks carries the service-owned inputs of one failover plan. The
// production caller supplies the guarded committer and the peers that hold a
// live session; test callers may leave both zero when the plan cannot touch
// connected rows.
type FailoverHooks struct {
	CommitTransfer FailoverCommitter
	LivePeers      map[string]bool
}

// stickyPeerTarget pairs an in-memory peer affinity snapshot entry with the
// user ID the failover should attribute the migration to.
type stickyPeerTarget struct {
	peerKey string
	userID  string
}

// HandleFailover migrates all sessions assigned to degradedTunnelID to healthy available backends.
//
// Structure (issue #85): SNAPSHOT in-memory state under sm.mu, RELEASE the
// mutex, then do all DB I/O and backend selection against the snapshot, then
// APPLY the computed new affinities under a short re-lock with a re-check.
// GetAffinity readers are never blocked behind failover DB latency, and no
// DB call runs while sm.mu is held.
//
// Concurrency contract: the primary caller (Service.disableBackendLocked)
// holds Service.mu, serializing failovers against each other; concurrent
// peers may re-assign their own affinity between snapshot and apply. The
// apply phase therefore only overwrites entries whose value is still the
// degraded backend - a peer that moved on in the meantime keeps its newer
// assignment.
//
// No silent stranding: peers whose backend selection or persistence fails
// are counted and returned in Result.Skipped. A durable write must succeed
// before the affinity or route is published; provider absence selects another
// candidate rather than retrying the refused placement.
type failoverSnapshot struct {
	degradedUsers []string
	expiredUsers  []string
	degradedPeers []stickyPeerTarget
	expiredPeers  []string
}

func (sm *StickySessionManager) snapshotFailoverTargets(degradedTunnelID int64, availableTunnels []*models.BackendTunnel) ([]*models.BackendTunnel, failoverSnapshot, error) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	healthy := FilterHealthy(availableTunnels, sm.caps.MaxPeersPerBackend)
	if len(healthy) == 0 {
		return nil, failoverSnapshot{}, ErrNoActiveBackends
	}

	nowSnap := sm.now()
	var snap failoverSnapshot
	for uID, rec := range sm.userAffinity {
		if rec.tunnelID == degradedTunnelID {
			if nowSnap.Sub(rec.lastSeen) > sm.affinityTTL {
				snap.expiredUsers = append(snap.expiredUsers, uID)
			} else {
				snap.degradedUsers = append(snap.degradedUsers, uID)
			}
		}
	}
	sort.Strings(snap.degradedUsers)

	for pKey, rec := range sm.peerAffinity {
		if rec.tunnelID == degradedTunnelID {
			if nowSnap.Sub(rec.lastSeen) > sm.affinityTTL {
				snap.expiredPeers = append(snap.expiredPeers, pKey)
			} else {
				snap.degradedPeers = append(snap.degradedPeers, stickyPeerTarget{peerKey: pKey})
			}
		}
	}
	// Stable ordering: failover output must be deterministic run to run
	// (redirected forwarder routes, connection-count moves).
	sort.Slice(snap.degradedPeers, func(i, j int) bool {
		return snap.degradedPeers[i].peerKey < snap.degradedPeers[j].peerKey
	})

	return healthy, snap, nil
}

// pruneFailoverAffinities runs the independent cleanup arm: expired source
// hints and the disabled-source user fallback are pruned. It never chooses a
// destination and never publishes an active placement.
func (sm *StickySessionManager) pruneFailoverAffinities(degradedTunnelID int64, snap failoverSnapshot) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.pruneTunnelAffinity(sm.userAffinity, degradedTunnelID, snap.expiredUsers)
	sm.pruneTunnelAffinity(sm.peerAffinity, degradedTunnelID, snap.expiredPeers)
	sm.pruneTunnelAffinity(sm.userAffinity, degradedTunnelID, snap.degradedUsers)
}

func (sm *StickySessionManager) pruneTunnelAffinity(records map[string]affinityRecord, tunnelID int64, keys []string) {
	for _, key := range keys {
		if rec, exists := records[key]; exists && rec.tunnelID == tunnelID {
			delete(records, key)
		}
	}
}

func (sm *StickySessionManager) recordSkip(result *FailoverResult, peerKey, userID, reason string) {
	sm.skipCounter.Add(1)
	log.Printf("[vpn] sticky failover: peer %s (user %s): %s", peerKey, userID, reason)
	result.Skipped = append(result.Skipped, FailoverSkippedPeer{
		PeerPublicKey: peerKey, UserID: userID, Reason: reason,
	})
}

func (sm *StickySessionManager) selectFailoverTarget(ctx context.Context, userID, peerKey string, candidates []*models.BackendTunnel) (*models.BackendTunnel, error) {
	return sm.baseBalancer.SelectBackend(ctx, &RoutingRequest{
		UserID: userID, PeerPublicKey: peerKey, AvailableTunnels: candidates,
	})
}

func (sm *StickySessionManager) appendMigration(result *FailoverResult, peerKey, userID string, targetID int64) {
	result.Migrations = append(result.Migrations, FailoverMigration{
		PeerPublicKey: peerKey, UserID: userID, NewBackendTunnelID: targetID,
	})
}

// callCommitTransfer preserves the existing one-retry policy for a transient
// store or eligibility failure. Provider absence is answered by selecting the
// next candidate against the full fence, and a stale-session refusal is terminal.
func (sm *StickySessionManager) callCommitTransfer(ctx context.Context, commit FailoverCommitter, transfer FailoverTransfer) error {
	err := commit(ctx, transfer)
	if err == nil || errors.Is(err, database.ErrDestinationProviderAbsent) || errors.Is(err, ErrSessionNotCurrent) {
		return err
	}
	log.Printf("[vpn] sticky failover: destination commit failed, retrying once: %v", err)
	return commit(ctx, transfer)
}

// commitConnectedMove hands one connected-session proposal to the service
// committer. Only a typed provider-absence refusal selects the next eligible
// candidate; a stale-session refusal is terminal for this plan.
func (sm *StickySessionManager) commitConnectedMove(ctx context.Context, dm dbMove, candidates []*models.BackendTunnel, result *FailoverResult, commit FailoverCommitter) error {
	remaining := candidates
	target := dm.target
	for {
		err := sm.callCommitTransfer(ctx, commit, FailoverTransfer{Source: dm.sess, Target: target})
		if err == nil {
			sm.appendMigration(result, dm.sess.PeerPublicKey, dm.sess.UserID, target.ID)
			return nil
		}
		if !errors.Is(err, database.ErrDestinationProviderAbsent) {
			return err
		}
		remaining = excludeFailoverDestination(remaining, target.ID)
		if len(remaining) == 0 {
			return fmt.Errorf("no destination remains after provider absence refusal: %w", err)
		}
		next, selErr := sm.selectFailoverTarget(ctx, dm.sess.UserID, dm.sess.PeerPublicKey, remaining)
		if selErr != nil {
			return fmt.Errorf("backend selection failed after destination refusal: %w", selErr)
		}
		target = next
	}
}

// commitAffinityMove moves a pre-existing nonexpired source hint for an idle
// peer. It publishes only the hint: no durable row, route, pool delta or
// lifecycle change. The hint's source is rechecked before it is replaced.
func (sm *StickySessionManager) commitAffinityMove(ctx context.Context, sourceID int64, mv peerMove, candidates []*models.BackendTunnel, result *FailoverResult) error {
	remaining := candidates
	target := mv.target
	for {
		if !sm.peerHintOnSource(mv.peerKey, sourceID) {
			return nil
		}
		var applied bool
		err := sm.persistAffinityDestination(ctx, target.ID, func() {
			applied = sm.replaceSourcePeerHint(sourceID, mv.peerKey, target.ID)
		})
		if err == nil {
			if applied {
				sm.appendMigration(result, mv.peerKey, mv.userID, target.ID)
			}
			return nil
		}
		if !errors.Is(err, database.ErrDestinationProviderAbsent) {
			return err
		}
		remaining = excludeFailoverDestination(remaining, target.ID)
		if len(remaining) == 0 {
			return fmt.Errorf("no destination remains after provider absence refusal: %w", err)
		}
		next, selErr := sm.selectFailoverTarget(ctx, mv.userID, mv.peerKey, remaining)
		if selErr != nil {
			return fmt.Errorf("backend selection failed after destination refusal: %w", selErr)
		}
		target = next
	}
}

func (sm *StickySessionManager) peerHintOnSource(peerKey string, sourceID int64) bool {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	rec, ok := sm.peerAffinity[peerKey]
	if !ok || rec.tunnelID != sourceID {
		return false
	}
	return sm.now().Sub(rec.lastSeen) <= sm.affinityTTL
}

// replaceSourcePeerHint rechecks the source hint under the map lock and
// replaces it only while it still points at the degraded source and has not
// expired. It reports whether a replacement was published.
func (sm *StickySessionManager) replaceSourcePeerHint(sourceID int64, peerKey string, targetID int64) bool {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	now := sm.now()
	rec, ok := sm.peerAffinity[peerKey]
	if !ok || rec.tunnelID != sourceID {
		return false
	}
	if now.Sub(rec.lastSeen) > sm.affinityTTL {
		delete(sm.peerAffinity, peerKey)
		return false
	}
	sm.peerAffinity[peerKey] = affinityRecord{tunnelID: targetID, lastSeen: now}
	return true
}

// excludeFailoverDestination returns a fresh candidate slice so a refusal
// cannot mutate another peer's plan or retry the same destination indefinitely.
func excludeFailoverDestination(candidates []*models.BackendTunnel, refusedID int64) []*models.BackendTunnel {
	remaining := make([]*models.BackendTunnel, 0, len(candidates))
	for _, candidate := range candidates {
		if candidate.ID != refusedID {
			remaining = append(remaining, candidate)
		}
	}
	return remaining
}

// HandleFailover plans and applies session moves off degradedTunnelID. Connected
// rows are transferred only through hooks.CommitTransfer, the service-owned
// guarded migration commit; the planner itself never writes a connected row.
// A pre-existing nonexpired source hint for an idle peer may move as an
// affinity-only hint. Peers seen active at any planning step (live session or
// connected row) never take the idle arm, and an unsuccessful active-row read
// is unknown rather than idle.
func (sm *StickySessionManager) HandleFailover(ctx context.Context, degradedTunnelID int64, availableTunnels []*models.BackendTunnel, hooks FailoverHooks, sourceProto ...string) (*FailoverResult, error) {
	// Issue #713: Do NOT evict pinned client sessions from handshake_blocked backends!
	// Keep established sessions pinned to the backend as long as the data plane is viable.
	// Only truly disabled (or non-handshake_blocked degraded) backends trigger failover moves.
	if failoverHandshakeBlocked(degradedTunnelID, availableTunnels) {
		return &FailoverResult{}, nil
	}
	filtered, err := filterFailoverFamily(availableTunnels, sourceProto)
	if err != nil {
		return nil, err
	}
	healthy, snap, err := sm.snapshotFailoverTargets(degradedTunnelID, filtered)
	if err != nil {
		return nil, err
	}

	// The candidate list above is a SNAPSHOT taken by the caller before it took its own
	// service lock. An independent inventory cycle writes absence under the database lock
	// only, so a mark can commit between that snapshot and the choice below. The decision is
	// therefore re-made here, immediately before selection, and the available alternative is
	// simply the next eligible candidate.
	//
	// A failed re-read is UNKNOWN, not "nothing is absent": the move is refused rather than
	// allowed on stale information. That is deliberately different from emptying the fleet -
	// the peers stay where they are and the outcome is reported as skipped, so an operator
	// sees why nothing moved.
	if sm.candidateHookForTest != nil {
		sm.candidateHookForTest()
	}
	healthy, known := sm.revalidateDestinations(ctx, healthy)
	if !known {
		return sm.skipSnapshotFailover(snap, "destination eligibility unknown: provider absence could not be re-read"), nil
	}
	if len(healthy) == 0 {
		// Every candidate is confirmed absent: the peer keeps its current backend rather than
		// being moved onto a deleted one.
		return sm.skipSnapshotFailover(snap, "no destination remains after excluding provider-confirmed absent backends"), nil
	}
	return sm.applyFailoverPlan(ctx, degradedTunnelID, healthy, snap, hooks), nil
}

func failoverHandshakeBlocked(degradedTunnelID int64, availableTunnels []*models.BackendTunnel) bool {
	for _, t := range availableTunnels {
		if t != nil && t.ID == degradedTunnelID && strings.EqualFold(t.Status, models.TunnelStatusHandshakeBlocked) {
			return true
		}
	}
	return false
}

func filterFailoverFamily(availableTunnels []*models.BackendTunnel, sourceProto []string) ([]*models.BackendTunnel, error) {
	family := models.ProtocolAWG
	if len(sourceProto) > 0 && sourceProto[0] != "" {
		family = models.NormalizeTunnelProtocol(sourceProto[0])
	}
	filtered := models.FilterTunnelsByProtocol(availableTunnels, family)
	if len(filtered) == 0 {
		return nil, ErrNoActiveBackends
	}
	return filtered, nil
}

func (sm *StickySessionManager) skipSnapshotFailover(snap failoverSnapshot, reason string) *FailoverResult {
	result := &FailoverResult{}
	for _, dp := range sm.snapshotPeers(snap) {
		sm.recordSkip(result, dp.peerKey, dp.userID, reason)
	}
	sort.SliceStable(result.Skipped, func(i, j int) bool {
		return result.Skipped[i].PeerPublicKey < result.Skipped[j].PeerPublicKey
	})
	return result
}

func (sm *StickySessionManager) applyFailoverPlan(ctx context.Context, degradedTunnelID int64, healthy []*models.BackendTunnel, snap failoverSnapshot, hooks FailoverHooks) *FailoverResult {
	result := &FailoverResult{}
	// --- COMPUTE: active-row read + backend selection, mutex NOT held. ---
	seenActive, activeSessions, activeRowsKnown := sm.planFailoverActivity(ctx, &snap, hooks.LivePeers)

	// Expired-hint and disabled-source user fallback cleanup is independent of
	// destination publication.
	sm.pruneFailoverAffinities(degradedTunnelID, snap)

	// Every connected row on the degraded backend is transferred only through
	// the service-owned guarded commit; the planner never writes the row.
	handledPeers := sm.transferConnectedRows(ctx, degradedTunnelID, healthy, activeSessions, hooks.CommitTransfer, result)

	// Idle affinity-only arm: only a pre-existing nonexpired source hint for a
	// peer with no live session and no connected row in a successful planning
	// read may move. A peer seen active at any planning step is suppressed.
	sm.transferIdleHints(ctx, degradedTunnelID, healthy, snap, activeRowsKnown, seenActive, handledPeers, result)

	// Stable contract: records are returned sorted by peer public key.
	sort.SliceStable(result.Migrations, func(i, j int) bool {
		return result.Migrations[i].PeerPublicKey < result.Migrations[j].PeerPublicKey
	})
	return result
}

// planFailoverActivity performs the active-row read and records which peers
// were seen active at any planning step: service-supplied live peers plus every
// connected row in a successful read. A failed read leaves activeRowsKnown
// false so the idle affinity arm cannot treat unknown peers as idle.
func (sm *StickySessionManager) planFailoverActivity(ctx context.Context, snap *failoverSnapshot, live map[string]bool) (seenActive map[string]bool, activeSessions []models.VPNSession, activeRowsKnown bool) {
	seenActive = make(map[string]bool, len(live))
	for peer := range live {
		seenActive[peer] = true
	}
	activeRowsKnown = sm.db == nil
	if sm.db == nil {
		return seenActive, nil, activeRowsKnown
	}
	sessions, readErr := sm.db.GetActiveVPNSessions(ctx)
	if readErr != nil {
		// A failed active-row read is unknown, not idle: the connected
		// transfer arm cannot run and the idle affinity arm is suppressed.
		log.Printf("[vpn] sticky failover: DB session lookup failed, active peer state unknown: %v", readErr)
		return seenActive, nil, false
	}
	activeRowsKnown = true
	activeSessions = sessions
	sessionByPeer := make(map[string]string, len(sessions))
	for i := range sessions {
		sessionByPeer[sessions[i].PeerPublicKey] = sessions[i].UserID
		seenActive[sessions[i].PeerPublicKey] = true
	}
	for i := range snap.degradedPeers {
		snap.degradedPeers[i].userID = sessionByPeer[snap.degradedPeers[i].peerKey]
	}
	return seenActive, activeSessions, activeRowsKnown
}

func (sm *StickySessionManager) transferConnectedRows(ctx context.Context, degradedTunnelID int64, healthy []*models.BackendTunnel, activeSessions []models.VPNSession, commit FailoverCommitter, result *FailoverResult) map[string]bool {
	handled := make(map[string]bool, len(activeSessions))
	for i := range activeSessions {
		sess := activeSessions[i]
		if sess.BackendTunnelID != degradedTunnelID {
			continue
		}
		handled[sess.PeerPublicKey] = true
		sm.transferConnectedRow(ctx, sess, healthy, commit, result)
	}
	return handled
}

func (sm *StickySessionManager) transferConnectedRow(ctx context.Context, sess models.VPNSession, healthy []*models.BackendTunnel, commit FailoverCommitter, result *FailoverResult) {
	if commit == nil {
		sm.recordSkip(result, sess.PeerPublicKey, sess.UserID, "connected session transfer requires a service committer")
		return
	}
	target, selErr := sm.selectFailoverTarget(ctx, sess.UserID, sess.PeerPublicKey, healthy)
	if selErr != nil {
		sm.recordSkip(result, sess.PeerPublicKey, sess.UserID, fmt.Sprintf("backend selection failed: %v", selErr))
		return
	}
	if err := sm.commitConnectedMove(ctx, dbMove{sess: sess, target: target}, healthy, result, commit); err != nil {
		sm.recordSkip(result, sess.PeerPublicKey, sess.UserID, err.Error())
	}
}

func (sm *StickySessionManager) transferIdleHints(ctx context.Context, degradedTunnelID int64, healthy []*models.BackendTunnel, snap failoverSnapshot, activeRowsKnown bool, seenActive, handled map[string]bool, result *FailoverResult) {
	for _, dp := range snap.degradedPeers {
		if handled[dp.peerKey] {
			continue
		}
		if !activeRowsKnown {
			sm.recordSkip(result, dp.peerKey, dp.userID, "active session lookup failed: peer state unknown")
			continue
		}
		if seenActive[dp.peerKey] {
			continue
		}
		target, selErr := sm.selectFailoverTarget(ctx, dp.userID, dp.peerKey, healthy)
		if selErr != nil {
			sm.recordSkip(result, dp.peerKey, dp.userID, fmt.Sprintf("backend selection failed: %v", selErr))
			continue
		}
		if err := sm.commitAffinityMove(ctx, degradedTunnelID, peerMove{peerKey: dp.peerKey, userID: dp.userID, target: target}, healthy, result); err != nil {
			sm.recordSkip(result, dp.peerKey, dp.userID, err.Error())
		}
	}
}

// peerMove pairs one degraded-peer affinity snapshot entry with its selected
// target backend.
type peerMove struct {
	peerKey string
	userID  string
	target  *models.BackendTunnel
}

// dbMove pairs one connected DB session on the degraded backend with its
// selected destination tunnel (identity and expected StateVersion).
type dbMove struct {
	sess   models.VPNSession
	target *models.BackendTunnel
}

// persistAffinityDestination runs the affinity-only destination gate with the
// existing one-retry policy for a transient store failure.
func (sm *StickySessionManager) persistAffinityDestination(ctx context.Context, targetID int64, publish func()) error {
	if sm.db == nil {
		publish()
		return nil
	}
	commitCtx, cancel := context.WithTimeout(ctx, failoverAbsenceReadTimeout)
	defer cancel()
	err := sm.db.CommitPeerAffinityDestination(commitCtx, targetID, publish)
	if err == nil || errors.Is(err, database.ErrDestinationProviderAbsent) {
		return err
	}
	log.Printf("[vpn] sticky failover: destination commit failed, retrying once: %v", err)
	return sm.db.CommitPeerAffinityDestination(commitCtx, targetID, publish)
}
