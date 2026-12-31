package session

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/ipam"
)

var (
	ErrSessionNotFound = errors.New("vpn session not found")
)

// ReplacementHook is invoked when CreateSession replaces an existing session
// for the same peer (client rekey/reconnect). old is the removed session; new
// is the replacement, or nil when the replacement itself failed to persist.
// The VPN service registers a hook that migrates the pool connection counter
// off the old backend (issue #78): without it every rekey leaked +1 on the
// old backend's ActiveConnections gauge.
type ReplacementHook func(ctx context.Context, old, new *models.VPNSession)

// ReplacementPoolDelta reports the backend pool-counter movement the
// replacement hook performed for ONE CreateSessionWithDelta call (issue #388
// rework D). It lets a caller that applies its own backend accounting mirror
// the hook exactly: Replaced is true whenever an existing session was
// replaced (the hook decremented DecBackendID, the OLD session's backend),
// and HasInc is additionally true when the replacement moved the peer to a
// different backend (the hook also incremented IncBackendID, the NEW
// backend). The zero value reports "no replacement ran; the hook moved
// nothing" — the caller then owns the new backend's increment itself. The
// delta is part of the call result, not shared manager state, so it is
// unambiguously THIS call's even when other CreateSession callers run
// concurrently.
type ReplacementPoolDelta struct {
	Replaced     bool
	DecBackendID int64
	IncBackendID int64
	HasInc       bool
}

// SessionMetrics instruments the session-lifecycle paths so counter-leak
// paths are distinguishable in production (issue #78 direction item 2):
// replacements_total counts session replacements, and the paired
// counter-migration / teardown-error counters show whether each replacement
// actually moved the pool gauge or left drift behind.
//
//nolint:revive // Stutter is permitted to strictly adhere to task specification
type SessionMetrics struct {
	ReplacementsTotal                 atomic.Int64
	ReplacementCounterMigrationsTotal atomic.Int64
	ReplacementDBTeardownErrorsTotal  atomic.Int64
	ReplacementsPersistFailedTotal    atomic.Int64
}

// snapshot returns a plain map copy of the counters for stats exposure.
func (m *SessionMetrics) snapshot() map[string]int64 {
	return map[string]int64{
		"replacements_total":                   m.ReplacementsTotal.Load(),
		"replacement_counter_migrations_total": m.ReplacementCounterMigrationsTotal.Load(),
		"replacement_db_teardown_errors_total": m.ReplacementDBTeardownErrorsTotal.Load(),
		"replacements_persist_failed_total":    m.ReplacementsPersistFailedTotal.Load(),
	}
}

// SessionManager tracks active VPN peer sessions in memory and SQLite.
//
//nolint:revive // Stutter is permitted to strictly adhere to task specification
type SessionManager struct {
	mu               sync.RWMutex
	db               *database.DB
	ipam             *ipam.IPAM
	sessionsByPeer   map[string]*models.VPNSession // peerPublicKey -> session
	sessionsByID     map[string]*models.VPNSession // sessionID -> session
	activeCount      atomic.Int64
	lifecycleVersion atomic.Uint64
	// placementVersion advances on a durable session placement change that is
	// NOT a live publication: the ambiguous-migration settlement moving a
	// connected row back to its source. lifecycleVersion alone cannot fence
	// that change, because no live session moved; the maintenance gauge
	// reconciler captures this epoch with lifecycleVersion and rejects a
	// snapshot spanning either change.
	placementVersion atomic.Uint64
	metrics          SessionMetrics
	replacementHook  ReplacementHook
	// pendingDurableCloses maps a session row that could not be deleted when
	// its runtime session closed to the exact evidence of that row (issue #408
	// F408-02B): the peer key that owned it and the address its lease held. The
	// evidence is exact — the session ID is what the delete needs — so a later
	// retry deletes THE row the teardown failed on instead of looking the peer
	// up again (which no longer has a live session). The address is recorded
	// because the obligation outlives the KEY: once the lease moves to a
	// different credential, the successor's address is what must stay withheld
	// until the row is absent. An entry is cleared only when the delete
	// succeeds, i.e. when durable absence is verified. Guarded by mu; the
	// delete itself runs outside it.
	pendingDurableCloses map[string]owedDurableClose
	// unresolved holds the session-owned unresolved-placement records
	// (unresolved_placement.go). It is lazy and keyed by exact session ID; the
	// record is the single truth for a durable placement that could not be
	// proven while the live placement never moved. Guarded by mu.
	unresolved map[string]UnresolvedPlacement
}

// owedDurableClose is the immutable evidence for one session row whose durable
// deletion failed: the peer key that owned it and the assigned address its
// lease held at that moment.
type owedDurableClose struct {
	peerKey    string
	assignedIP string
}

// NewSessionManager initializes a new VPN Session Manager.
func NewSessionManager(db *database.DB, ipam *ipam.IPAM) *SessionManager {
	return &SessionManager{
		db:                   db,
		ipam:                 ipam,
		sessionsByPeer:       make(map[string]*models.VPNSession),
		sessionsByID:         make(map[string]*models.VPNSession),
		pendingDurableCloses: make(map[string]owedDurableClose),
	}
}

// SetReplacementHook registers the session-replacement callback (issue #78).
// Must be called before Start accepts traffic; the hook runs while sm.mu is
// held, so it must only touch the pool counter and DB - never re-enter the
// session manager.
func (sm *SessionManager) SetReplacementHook(fn ReplacementHook) {
	sm.mu.Lock()
	sm.replacementHook = fn
	sm.mu.Unlock()
}

// MetricsSnapshot returns a copy of the session lifecycle counters so the
// leak paths (issue #78) stay distinguishable in production telemetry.
func (sm *SessionManager) MetricsSnapshot() map[string]int64 {
	return sm.metrics.snapshot()
}

// LifecycleVersion returns the monotonically increasing session lifecycle version.
func (sm *SessionManager) LifecycleVersion() uint64 {
	return sm.lifecycleVersion.Load()
}

// PlacementVersion returns the epoch of durable session-placement changes that
// happened without a live publication (an ambiguous migration commit that
// settlement restored to its source). It is compared for equality by snapshot
// consumers, together with LifecycleVersion.
func (sm *SessionManager) PlacementVersion() uint64 {
	return sm.placementVersion.Load()
}

// BumpLifecycleVersion manually increments and returns the session lifecycle version.
func (sm *SessionManager) BumpLifecycleVersion() uint64 {
	return sm.lifecycleVersion.Add(1)
}

// LockLifecycle acquires an exclusive lock on the session manager to fence
// lifecycle mutations against atomic operations like gauge reconciliation.
func (sm *SessionManager) LockLifecycle() {
	sm.mu.Lock()
}

// UnlockLifecycle releases the exclusive lock on the session manager.
func (sm *SessionManager) UnlockLifecycle() {
	sm.mu.Unlock()
}

// CreateSession allocates a new VPN session and persists it. When a session
// already exists for the same peer (client rekey/reconnect), the old session
// is fully replaced: removed from memory, its DB row closed, and the
// replacement hook fires so the caller can migrate the pool counter and
// redirect live routes (issue #78 - every rekey previously leaked +1 on the
// old backend's ActiveConnections gauge because neither the pool decrement
// nor a teardown for the old ID ever ran).
// connectionName is the user-facing config name resolved by the caller's
// authentication lookup; it is stored on the session (memory + DB row) and
// deliberately carried onto every replacement of the same peer (a rekey
// re-authenticates the same user_connection, so the fresh name is passed in).
//
// Compatibility wrapper for legacy callers that do not need the replacement
// delta (issue #388 rework D): behavior is identical to before — same
// session result, same error — only the pool-counter movement of this exact
// call is discarded. Admissions that maintain their own backend accounting
// must call CreateSessionWithDelta instead.
func (sm *SessionManager) CreateSession(ctx context.Context, userID, peerPublicKey, assignedIP string, backendTunnelID int64, connectionName string, generation ...uint64) (*models.VPNSession, error) {
	sess, _, err := sm.CreateSessionWithDelta(ctx, userID, peerPublicKey, assignedIP, backendTunnelID, connectionName, generation...)
	return sess, err
}

// CreateSessionWithDelta is CreateSession with the replacement accounting
// delivered as part of the call result (issue #388 rework D). The returned
// ReplacementPoolDelta reports exactly what THIS call's replacement hook
// moved on the backend pool counters — there is no shared state, so no
// serialization between concurrent CreateSession callers is required to
// attribute the delta to the right call.
func (sm *SessionManager) CreateSessionWithDelta(ctx context.Context, userID, peerPublicKey, assignedIP string, backendTunnelID int64, connectionName string, generation ...uint64) (*models.VPNSession, ReplacementPoolDelta, error) {
	return sm.CreateSessionWithDeltaAndSource(ctx, userID, peerPublicKey, assignedIP, backendTunnelID, connectionName, models.SessionAdmissionIngress, generation...)
}

// CreateSessionWithDeltaAndSource is CreateSessionWithDelta with explicit
// admission provenance populated at construction time (issue #390). Setting
// AdmittedVia inside createSessionLocked ensures the provenance field is
// fully initialized before the pointer is published to sm.sessionsByPeer and
// sm.sessionsByID, eliminating publication data races with concurrent
// readers (e.g. GetSessionSnapshotByPeer).
func (sm *SessionManager) CreateSessionWithDeltaAndSource(ctx context.Context, userID, peerPublicKey, assignedIP string, backendTunnelID int64, connectionName, source string, generation ...uint64) (*models.VPNSession, ReplacementPoolDelta, error) {
	if userID == "" || peerPublicKey == "" || assignedIP == "" {
		return nil, ReplacementPoolDelta{}, errors.New("missing required session fields")
	}

	var gen uint64
	if len(generation) > 0 {
		gen = generation[0]
	}

	sm.mu.Lock()
	defer sm.mu.Unlock()

	return sm.createSessionLocked(ctx, userID, peerPublicKey, assignedIP, backendTunnelID, connectionName, source, gen)
}

func (sm *SessionManager) createSessionLocked(ctx context.Context, userID, peerPublicKey, assignedIP string, backendTunnelID int64, connectionName, source string, gen uint64) (*models.VPNSession, ReplacementPoolDelta, error) {
	// If session already exists for this peer, close it before creating a new
	// one. The DB row is deleted here (same primitive the clean-disconnect
	// path uses) so no orphan row for a dead session ID survives - a later
	// DisconnectSession(oldID) would otherwise return ErrSessionNotFound and
	// its mirror-decrement would never run.
	var replaced *models.VPNSession
	if oldSess, ok := sm.sessionsByPeer[peerPublicKey]; ok {
		replaced = oldSess
		delete(sm.sessionsByID, oldSess.ID)
		delete(sm.sessionsByPeer, peerPublicKey)
		sm.activeCount.Add(-1)
		sm.lifecycleVersion.Add(1)
		sm.metrics.ReplacementsTotal.Add(1)
		replacedCloseProven := true
		if sm.db != nil {
			// Same teardown primitive as CloseSession: the row must go, or
			// the gauge reconcile (issue #54/#78) would keep counting it.
			if err := sm.db.CloseVPNSession(ctx, oldSess.ID); err != nil {
				sm.metrics.ReplacementDBTeardownErrorsTotal.Add(1)
				replacedCloseProven = false
				log.Printf("[endpoint] warning: session replacement teardown for peer %s: failed to close old DB session %s: %v", peerPublicKey, oldSess.ID, err)
			}
		}
		// A replaced session that carried an unresolved record moves that
		// record into its retiring phase; the successor owns its own state.
		sm.markUnresolvedRetiringLocked(oldSess.ID, replacedCloseProven)
		// NOTE: the old session's IPAM allocation is intentionally NOT
		// released here - the replacement reuses the same peer IP (the
		// caller re-resolved the allocation just before CreateSession), so
		// releasing would drop a still-valid reservation.
	}

	uuidBytes := make([]byte, 16)
	_, _ = rand.Read(uuidBytes)
	uuidBytes[6] = (uuidBytes[6] & 0x0f) | 0x40
	uuidBytes[8] = (uuidBytes[8] & 0x3f) | 0x80
	sessionID := fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		uuidBytes[0:4], uuidBytes[4:6], uuidBytes[6:8], uuidBytes[8:10], uuidBytes[10:16])

	now := time.Now().UTC()
	sess := &models.VPNSession{
		ID:              sessionID,
		UserID:          userID,
		BackendTunnelID: backendTunnelID,
		PeerPublicKey:   peerPublicKey,
		AssignedIP:      assignedIP,
		ConnectedAt:     now,
		LastSeen:        now,
		RxBytes:         0,
		TxBytes:         0,
		Status:          "connected",
		ConnectionName:  connectionName,
		Generation:      gen,
		AdmittedVia:     source,
	}

	if sm.db != nil {
		if err := sm.db.CreateVPNSession(ctx, sess); err != nil {
			if replaced != nil {
				// The replacement is lost; keep the leak observable - the
				// caller's pool counter for the old backend is still holding
				// the previous session's count and the hook below will not
				// run with a usable new session.
				sm.metrics.ReplacementsPersistFailedTotal.Add(1)
				log.Printf("[endpoint] error: session replacement for peer %s: failed to persist replacement session: %v", peerPublicKey, err)
			}
			return nil, ReplacementPoolDelta{}, fmt.Errorf("failed to persist vpn session: %w", err)
		}
	}

	sm.sessionsByPeer[peerPublicKey] = sess
	sm.sessionsByID[sessionID] = sess
	sm.activeCount.Add(1)
	sm.lifecycleVersion.Add(1)

	// Fire the replacement hook AFTER the new session is fully registered so
	// the caller sees a consistent old→new transition. The hook migrates the
	// pool connection counter (decrement old backend, increment new) and
	// updates forwarder/sticky state; it must not re-enter this manager.
	// Issue #388 rework D: the pool-counter movement of THIS call is part of
	// the call result — the caller owning the new backend's increment EXACTLY
	// once increments only when the hook did not (fresh creation, or a
	// same-backend replacement where the hook only released the old count on
	// the same backend). No shared field: concurrent CreateSession callers
	// can never observe each other's delta.
	var delta ReplacementPoolDelta
	if replaced != nil && sm.replacementHook != nil {
		sm.metrics.ReplacementCounterMigrationsTotal.Add(1)
		sm.replacementHook(ctx, replaced, sess)
		delta = ReplacementPoolDelta{
			Replaced:     true,
			DecBackendID: replaced.BackendTunnelID,
			IncBackendID: sess.BackendTunnelID,
			HasInc:       sess.BackendTunnelID != replaced.BackendTunnelID,
		}
	}

	return sess, delta, nil
}

// GetSession retrieves a session by peer public key.
func (sm *SessionManager) GetSession(peerPublicKey string) (*models.VPNSession, bool) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	sess, ok := sm.sessionsByPeer[peerPublicKey]
	return sess, ok
}

// GetSessionSnapshotByPeer returns a copy so callers can inspect session state
// without racing activity updates or a concurrent idle sweep.
func (sm *SessionManager) GetSessionSnapshotByPeer(peerPublicKey string) (models.VPNSession, bool) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	sess, ok := sm.sessionsByPeer[peerPublicKey]
	if !ok || sess == nil {
		return models.VPNSession{}, false
	}
	return *sess, true
}

// AdvanceLiveSessionGeneration reserves a handshake generation without
// replacing the logical session. The identity check fences an idle sweep or
// replacement that may have occurred since the caller inspected the session.
// A handshake alone does not refresh LastSeen: only authenticated transport does.
func (sm *SessionManager) AdvanceLiveSessionGeneration(peerKey, sessionID, userID string, generation uint64) (*models.VPNSession, bool) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sess, ok := sm.sessionsByPeer[peerKey]
	if !ok || sess == nil || sess.ID != sessionID || sess.UserID != userID || sess.Status != "connected" || generation <= sess.Generation {
		return nil, false
	}
	sess.Generation = generation
	copySess := *sess
	return &copySess, true
}

// AdoptSessionForIngress atomically verifies that a live session for peerKey
// exists, has matching sessionID, and has "connected" status. If valid, it
// marks AdmittedVia = models.SessionAdmissionIngress and refreshes LastSeen to
// time.Now().UTC() under sm.mu.Lock() (issue #390). Returns a value copy of
// the adopted session and true on success, or an empty VPNSession and false if
// the session was not found, had a mismatched ID, or was not connected.
func (sm *SessionManager) AdoptSessionForIngress(peerKey, sessionID string) (models.VPNSession, bool) {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sess, ok := sm.sessionsByPeer[peerKey]
	if !ok || sess == nil || sess.ID != sessionID || sess.Status != "connected" {
		return models.VPNSession{}, false
	}
	sess.AdmittedVia = models.SessionAdmissionIngress
	sess.LastSeen = time.Now().UTC()
	return *sess, true
}

// GetSessionByPeer retrieves an active session by peer public key.
func (sm *SessionManager) GetSessionByPeer(ctx context.Context, peerPublicKey string) (*models.VPNSession, error) {
	if sm == nil {
		return nil, errors.New("nil session manager")
	}
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	sess, ok := sm.sessionsByPeer[peerPublicKey]
	if !ok || sess == nil {
		return nil, ErrSessionNotFound
	}
	return sess, nil
}

// GetSessionByID retrieves a session by session ID.
func (sm *SessionManager) GetSessionByID(sessionID string) (*models.VPNSession, bool) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	sess, ok := sm.sessionsByID[sessionID]
	return sess, ok
}

// GetSessionSnapshotByID retrieves a copy of the session for a session ID.
// Unlike GetSessionByID (which exposes the live *VPNSession pointer and is
// racy for readers that inspect the struct after unlock), the returned
// value is copied under sm.mu.RLock, mirroring ListActiveSessions' convention.
// Use this for any code that reads session fields outside the manager's lock.
func (sm *SessionManager) GetSessionSnapshotByID(sessionID string) (models.VPNSession, bool) {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	sess, ok := sm.sessionsByID[sessionID]
	if !ok {
		return models.VPNSession{}, false
	}
	return *sess, true
}

// GetSessionsByUserID retrieves all active sessions belonging to a user ID.
func (sm *SessionManager) GetSessionsByUserID(userID string) []*models.VPNSession {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	var result []*models.VPNSession
	for _, sess := range sm.sessionsByID {
		if sess.UserID == userID && sess.Status == "connected" {
			result = append(result, sess)
		}
	}
	return result
}

// UpdateActivity updates traffic counters and last seen timestamp for a session in memory.
func (sm *SessionManager) UpdateActivity(peerPublicKey string, rxBytes, txBytes int64) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	if sess, ok := sm.sessionsByPeer[peerPublicKey]; ok {
		sess.RxBytes += rxBytes
		sess.TxBytes += txBytes
		sess.LastSeen = time.Now().UTC()
	}
}

// TouchSession refreshes the last seen timestamp of a session.
func (sm *SessionManager) TouchSession(peerPublicKey string) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	if sess, ok := sm.sessionsByPeer[peerPublicKey]; ok {
		sess.LastSeen = time.Now().UTC()
	}
}

// SetSessionLastSeen sets the last seen timestamp of a session.
func (sm *SessionManager) SetSessionLastSeen(peerPublicKey string, t time.Time) {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	if sess, ok := sm.sessionsByPeer[peerPublicKey]; ok {
		sess.LastSeen = t
	}
}

// CloseSession ends a session. Its persisted client address stays reserved
// until the client connection is removed, including across idle disconnects.
//
// The runtime session is removed whether or not the durable row could be
// deleted: the peer's routing state must stop either way. A failed delete is
// NOT a successful teardown, though — it is returned, and the exact session ID
// is kept as an owed-deletion obligation (issue #408 F408-02B). Without that,
// reconciliation consumed the nil as proof the predecessor was gone, cleared
// its retry obligation and published the successor while the row stayed visible
// to the active-session and backend consumers.
func (sm *SessionManager) CloseSession(ctx context.Context, sessionID string, status string) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	sess, ok := sm.sessionsByID[sessionID]
	if !ok {
		return ErrSessionNotFound
	}

	if status == "" {
		status = "disconnected"
	}

	sess.Status = status
	sess.LastSeen = time.Now().UTC()

	var durableErr error
	if sm.db != nil {
		if err := sm.db.CloseVPNSession(ctx, sess.ID); err != nil {
			durableErr = fmt.Errorf("close persisted vpn session %s: %w", sess.ID, err)
			sm.recordDurableCloseOwed(sess.ID, sess.PeerPublicKey, sess.AssignedIP)
		}
	}
	// An unresolved record follows the exact closed session into its retiring
	// phase. The live event of the route retirement and the gauge settlement
	// arrive later through NoteRetirementCleanup; a failed durable close keeps
	// the record until RetryDurableCloses proves the row gone.
	sm.markUnresolvedRetiringLocked(sess.ID, durableErr == nil)
	sm.releaseUnpersistedLease(ctx, sess.PeerPublicKey)

	delete(sm.sessionsByID, sessionID)
	delete(sm.sessionsByPeer, sess.PeerPublicKey)
	sm.activeCount.Add(-1)
	sm.lifecycleVersion.Add(1)

	return durableErr
}

// recordDurableCloseOwed remembers the exact session row whose deletion failed,
// together with the peer key and assigned address it held at that moment.
// Caller holds sm.mu.
func (sm *SessionManager) recordDurableCloseOwed(sessionID, peerKey, assignedIP string) {
	if sm.pendingDurableCloses == nil {
		sm.pendingDurableCloses = make(map[string]owedDurableClose)
	}
	sm.pendingDurableCloses[sessionID] = owedDurableClose{peerKey: peerKey, assignedIP: assignedIP}
}

// DurableCloseOwed reports whether a session row this manager closed is still
// owed a durable delete for the given peer. It is the predicate a teardown
// reports to its caller so a successor is not published over the row.
func (sm *SessionManager) DurableCloseOwed(peerKey string) bool {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	for _, close := range sm.pendingDurableCloses {
		if close.peerKey == peerKey {
			return true
		}
	}
	return false
}

// OwedCloseAddresses reports every assigned address whose predecessor session
// row is still owed a durable delete, deduplicated and sorted. It is the
// ADDRESS-scoped projection of the teardown obligation (issue #408 F408-02B): a
// reconciler withholds publication for these addresses until the row is
// verifiably gone, even when the lease has already moved to a different peer
// key, and for no other address.
func (sm *SessionManager) OwedCloseAddresses() []string {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	seen := make(map[string]struct{}, len(sm.pendingDurableCloses))
	out := make([]string, 0, len(sm.pendingDurableCloses))
	for _, close := range sm.pendingDurableCloses {
		if close.assignedIP == "" {
			continue
		}
		if _, dup := seen[close.assignedIP]; dup {
			continue
		}
		seen[close.assignedIP] = struct{}{}
		out = append(out, close.assignedIP)
	}
	sort.Strings(out)
	return out
}

// RetryDurableCloses retries the durable delete of every owed session row for
// peerKey (every peer when peerKey is empty) and reports the failures still
// outstanding. The delete runs outside the manager lock; an entry is cleared
// only after the row is verifiably gone.
func (sm *SessionManager) RetryDurableCloses(ctx context.Context, peerKey string) []error {
	if sm == nil || sm.db == nil {
		return nil
	}
	sm.mu.RLock()
	ids := make([]string, 0, len(sm.pendingDurableCloses))
	for id, close := range sm.pendingDurableCloses {
		if peerKey == "" || close.peerKey == peerKey {
			ids = append(ids, id)
		}
	}
	sm.mu.RUnlock()
	if len(ids) == 0 {
		return nil
	}
	sort.Strings(ids)
	var failures []error
	for _, id := range ids {
		if err := sm.db.CloseVPNSession(ctx, id); err != nil {
			failures = append(failures, fmt.Errorf("retry close persisted vpn session %s: %w", id, err))
			continue
		}
		sm.mu.Lock()
		delete(sm.pendingDurableCloses, id)
		sm.finalizeRetiringAfterDurableCloseLocked(id)
		sm.mu.Unlock()
	}
	return failures
}

// finalizeRetiringAfterDurableCloseLocked completes the retiring record of an
// exact session ID once its owed durable close is proven gone. Both the owed
// close map and the registry are keyed by that exact ID, so a different session
// ID at the same address is never touched. Caller holds sm.mu.
func (sm *SessionManager) finalizeRetiringAfterDurableCloseLocked(id string) {
	rec, ok := sm.unresolved[id]
	if !ok || rec.Phase != UnresolvedPhaseRetiring {
		return
	}
	rec.DurableCloseProven = true
	sm.unresolved[id] = rec
	if rec.RouteRetired && rec.GaugeRetired {
		delete(sm.unresolved, id)
	}
	sm.placementVersion.Add(1)
}

// UpdateSessionBackend safely updates a session's backend tunnel ID and status in memory (issue #289).
// It returns the previous backend tunnel ID, peer public key, and previous status.
func (sm *SessionManager) UpdateSessionBackend(sessionID string, newBackendTunnelID int64, newStatus string) (oldBackendID int64, peerKey string, oldStatus string, err error) {
	if sm == nil {
		return 0, "", "", errors.New("nil session manager")
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()

	sess, ok := sm.sessionsByID[sessionID]
	if !ok || sess == nil {
		return 0, "", "", ErrSessionNotFound
	}

	oldBackendID = sess.BackendTunnelID
	peerKey = sess.PeerPublicKey
	oldStatus = sess.Status

	sess.BackendTunnelID = newBackendTunnelID
	if newStatus != "" {
		sess.Status = newStatus
	}
	sm.lifecycleVersion.Add(1)
	return oldBackendID, peerKey, oldStatus, nil
}

// RollbackSessionBackend safely restores a session's previous backend tunnel ID and status in memory (issue #289).
func (sm *SessionManager) RollbackSessionBackend(sessionID string, oldBackendTunnelID int64, oldStatus string) error {
	if sm == nil {
		return errors.New("nil session manager")
	}
	sm.mu.Lock()
	defer sm.mu.Unlock()

	sess, ok := sm.sessionsByID[sessionID]
	if !ok || sess == nil {
		return ErrSessionNotFound
	}

	sess.BackendTunnelID = oldBackendTunnelID
	if oldStatus != "" {
		sess.Status = oldStatus
	} else {
		sess.Status = "connected"
	}
	sm.lifecycleVersion.Add(1)
	return nil
}

// CheckTimeouts checks for sessions that have exceeded the idleTimeout and closes them.
func (sm *SessionManager) CheckTimeouts(ctx context.Context, idleTimeout time.Duration) ([]*models.VPNSession, error) {
	if idleTimeout <= 0 {
		return nil, nil
	}

	sm.mu.Lock()
	var timedOut []*models.VPNSession
	now := time.Now().UTC()

	for _, sess := range sm.sessionsByID {
		if now.Sub(sess.LastSeen) > idleTimeout {
			timedOut = append(timedOut, sess)
		}
	}

	for _, sess := range timedOut {
		sess.TimedOutAt = now
		sess.Status = "disconnected"
		closeProven := true
		if sm.db != nil {
			if err := sm.db.CloseVPNSession(ctx, sess.ID); err != nil {
				// The row survives the runtime close: keep it as an owed
				// durable deletion so a later pass retries THIS row instead
				// of leaving a connected row for a session that is gone
				// (issue #408 F408-02B).
				sm.recordDurableCloseOwed(sess.ID, sess.PeerPublicKey, sess.AssignedIP)
				closeProven = false
			}
		}
		sm.markUnresolvedRetiringLocked(sess.ID, closeProven)
		sm.releaseUnpersistedLease(ctx, sess.PeerPublicKey)
		delete(sm.sessionsByID, sess.ID)
		delete(sm.sessionsByPeer, sess.PeerPublicKey)
		sm.activeCount.Add(-1)
	}
	if len(timedOut) > 0 {
		sm.lifecycleVersion.Add(1)
	}
	sm.mu.Unlock()

	return timedOut, nil
}

// releaseUnpersistedLease keeps configured addresses reserved even when a
// session ends; standalone sessions without a durable connection still free
// their temporary lease. Called with sm.mu held.
func (sm *SessionManager) releaseUnpersistedLease(ctx context.Context, peerKey string) {
	if sm.ipam == nil {
		return
	}
	if sm.db != nil {
		conn, err := sm.db.GetConnectionByClientID(ctx, peerKey, 0)
		if err != nil {
			log.Printf("[endpoint] preserving lease for peer %s: cannot check durable assignment: %v", peerKey, err)
			return
		}
		if conn != nil {
			if ip, ok := sm.ipam.GetAssignedIP(peerKey); ok && conn.ClientParams["assigned_ip"] == ip.String() {
				return
			}
		}
	}
	_ = sm.ipam.Release(peerKey)
}

// Drain marks all active sessions as draining.
func (sm *SessionManager) Drain(ctx context.Context, timeout time.Duration) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	for _, sess := range sm.sessionsByID {
		sess.Status = "draining"
		if sm.db != nil {
			_ = sm.db.CreateVPNSession(ctx, sess)
		}
	}
	if len(sm.sessionsByID) > 0 {
		sm.lifecycleVersion.Add(1)
	}
	return nil
}

// ListActiveSessions returns a copy of all active sessions.
func (sm *SessionManager) ListActiveSessions() []*models.VPNSession {
	sm.mu.RLock()
	defer sm.mu.RUnlock()

	var result []*models.VPNSession
	for _, s := range sm.sessionsByID {
		copySess := *s
		result = append(result, &copySess)
	}
	return result
}

// ListActiveSessionsSnapshot returns value copies of all active sessions,
// taken under sm.mu.RLock and sorted deterministically:
// Primary: ConnectedAt DESC (newer sessions first).
// Secondary tie-breaker: ID ASC (lexicographical on session ID).
// Lock contention is minimized by releasing sm.mu.RLock before sorting.
// Unlike ListActiveSessions (pointers to copies - safe from manager
// mutation, but callers still share one struct per entry), each element
// here is an independent copy, so the slice can be enriched and rendered
// without any aliasing against the live set. This is the source of truth
// for the memory-authoritative admin session table (issue #189 improvement
// round): the card count and the table rows are derived from the same
// in-memory set by construction.
func (sm *SessionManager) ListActiveSessionsSnapshot() []models.VPNSession {
	sm.mu.RLock()
	result := make([]models.VPNSession, 0, len(sm.sessionsByID))
	for _, s := range sm.sessionsByID {
		result = append(result, *s)
	}
	sm.mu.RUnlock()

	sort.Slice(result, func(i, j int) bool {
		if !result[i].ConnectedAt.Equal(result[j].ConnectedAt) {
			return result[i].ConnectedAt.After(result[j].ConnectedAt)
		}
		return result[i].ID < result[j].ID
	})
	return result
}

// ActiveCount returns the number of active sessions.
func (sm *SessionManager) ActiveCount() int {
	return int(sm.activeCount.Load())
}
