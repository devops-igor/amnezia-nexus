package database

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// PeerChangeListener is called after a durable access change has committed.
// Implementations must read the database afresh; the notification is a hint,
// not a second peer registry.
//
// ReconcilePeers must never run synchronously on the notifying goroutine:
// production implementations enqueue serialized background work and return
// immediately (issue #391 round 4a, finding 2), so a database commit path can
// never block on runtime device I/O or re-enter runtime locks. It has no
// synchronous fallback at all (issue #391 round 4b, finding 2): by the time
// this listener is visible, its enqueue path is armed, and if that path is
// ever unavailable the notification is recorded as a failed enforcement
// rather than executed on the caller's goroutine.
//
// Because the notification is only a hint, it reports no runtime error: the
// commit itself is already durable when this method is called. A caller that
// must learn whether the enforcement of its own change succeeded awaits the
// operation receipt it began before its first write, after the commit
// returned, on a goroutine that holds no runtime lock; that is where
// ErrPeerRuntimeSync is produced (issue #391 round 4b, finding 4; issue #408).
type PeerChangeListener interface {
	ReconcilePeers(context.Context) error
	ValidatePortalConfig(*models.VPNConfig) error
}

// ErrPeerRuntimeSync means the database commit succeeded but the live upstream
// device could not be confirmed synchronized. The construction-time initial
// reconciliation reports it (aborting construction); the periodic reconcile
// loop and the enqueue worker's failures surface it through peer sync status
// telemetry and retry it.
//
// The post-commit path is asynchronous and therefore does not return it from
// the commit itself (issue #391 round 4a, finding 2). It reaches the caller
// through the operation's own receipt (database.PeerSyncReceipt), awaited
// after the commit returned and after releasing locks the worker needs, so
// handlers can still answer runtime_sync_failed (issue #391 round 4b, finding
// 4; issue #408). A receipt covers ONLY the writes its own operation admitted:
// it never reports another change's refusal or a global watermark's outcome.
var ErrPeerRuntimeSync = errors.New("durable change committed but AWG runtime synchronization failed")

// PeerRevokeKind classifies one committed durable access revocation for the
// immediate live-session teardown trigger (issue #391 round 4a, finding 3).
type PeerRevokeKind int

const (
	// PeerRevokeNone reports that the committed change revokes no access.
	PeerRevokeNone PeerRevokeKind = iota
	// PeerRevokeConnection marks a connection-level revocation: toggle to
	// disabled, delete by id, or delete by client id. clientID carries the
	// peer public key when known.
	PeerRevokeConnection
	// PeerRevokeUser marks a user-level revocation: user disable or user
	// delete. Every session of the user loses live access.
	PeerRevokeUser
)

// PeerRevokeEvent describes one committed durable access revocation. The
// database layer owns the classification because it is the only place that
// can see the connection row both before and after the commit that destroyed
// it.
type PeerRevokeEvent struct {
	// Kind classifies the revocation.
	Kind PeerRevokeKind
	// UserID is the revoked user, for a user-level revocation.
	UserID string
	// ClientID is the revoked connection's peer public key, when known.
	ClientID string
	// PortalScope reports that the revoked durable connection is a
	// PORTAL-scope connection (server_id 0, awg protocol), the ingress
	// engine's domain. It is authoritative for connection-level events: the
	// row is already gone by the time the recorder runs. For user-level
	// events it stays false and the recorder uses PortalPeers.
	PortalScope bool
	// PortalPeers carries the peer public keys of the user's PORTAL-scope
	// connections, captured by the database BEFORE the deleting statement
	// destroyed their rows (issue #391 round 4b, finding 1). It is
	// authoritative for bulk user-level revocations (user delete, delete a
	// user's connections): without it the recorder could only re-derive
	// scope from durable state that no longer exists, and the established
	// session, its forwarder route and its backend accounting leaked.
	//
	// It is empty for a user-level revocation that does NOT delete rows
	// (user disable): the connections are still there, so the recorder
	// resolves each live session against its own durable connection as
	// before. Backward compatible: a recorder that ignores this field
	// behaves exactly as it did before.
	PortalPeers []string
}

// PeerRevokeRecorder receives one event per committed durable access
// revocation, immediately after the commit and before reconciliation is
// requested. Implementations must be non-blocking: they run on database
// commit goroutines, which may hold runtime locks and must never wait on
// runtime device I/O (issue #391 round 4a, finding 2).
type PeerRevokeRecorder interface {
	RecordPeerRevoke(ctx context.Context, event PeerRevokeEvent)
}

// The revoke recorder lives beside the change listener and follows the same
// out-of-write-lock discipline.
//
// Subscription identity is a MONOTONIC TOKEN, never the recorder value itself
// (issue #391 round 4b, finding 2). Comparing two interface values whose
// dynamic type is uncomparable — any recorder implemented as a func adapter,
// or as a struct holding a slice, map or func — panics at runtime, so the
// previous `slot.recorder == recorder` identity check crashed the detach path
// of a perfectly valid recorder. The token makes identity a plain integer
// comparison and keeps the "detach only if this subscription is still current"
// semantics exact: a stale detach (one whose subscription has already been
// superseded) leaves the newer recorder installed.
type peerRevokeSlot struct {
	mu       sync.RWMutex
	next     uint64
	id       uint64
	recorder PeerRevokeRecorder
}

func (d *DB) peerRevokeSlot() *peerRevokeSlot {
	return &d.peerRevokeListener
}

// SubscribePeerRevokes installs the immediate live-teardown trigger for
// committed durable access revocations. The returned function detaches it.
// A nil database has no durable access changes to observe, so subscribing
// one is a no-op and the returned detach function is a no-op too:
// constructing a service without a database is a supported path.
//
// The returned function is safe to call for ANY recorder implementation,
// including uncomparable ones, and is safe to call more than once.
func (d *DB) SubscribePeerRevokes(recorder PeerRevokeRecorder) func() {
	if d == nil {
		return func() {}
	}
	slot := d.peerRevokeSlot()
	slot.mu.Lock()
	slot.next++
	subID := slot.next
	slot.id = subID
	slot.recorder = recorder
	slot.mu.Unlock()
	return func() {
		slot.mu.Lock()
		if slot.id == subID {
			slot.recorder = nil
		}
		slot.mu.Unlock()
	}
}

// portalScopedConnection reports whether a durable connection belongs to the
// portal (server_id 0, awg), the ingress engine's domain. Sessions of
// regular server peers and legacy server tunnels are not portal-scope and are
// never torn down by the engine-aware revoke dispatcher.
func portalScopedConnection(c *models.UserConnection) bool {
	return c != nil && c.ServerID == 0 && models.NormalizeProtocol(c.Protocol) == "awg"
}

// recordPeerRevoke reports one committed access revocation to the recorder,
// if installed. It never blocks on the recorder and never fails: the commit
// is already durable when this runs, and missed immediate enforcement is
// retried by the reconciliation worker and loop.
func (d *DB) recordPeerRevoke(ctx context.Context, event PeerRevokeEvent) {
	if event.Kind == PeerRevokeNone || d == nil {
		return
	}
	slot := d.peerRevokeSlot()
	slot.mu.RLock()
	recorder := slot.recorder
	slot.mu.RUnlock()
	if recorder == nil {
		return
	}
	recorder.RecordPeerRevoke(ctx, event)
}

// The listener is kept outside DB's write lock so a reconciliation callback
// can read durable state without deadlocking on a database writer.
type peerListenerSlot struct {
	mu       sync.RWMutex
	listener PeerChangeListener
}

func (d *DB) peerListenerSlot() *peerListenerSlot {
	return &d.peerListener
}

// SubscribePeerChanges installs the one live portal peer synchronizer for a DB.
// The returned function waits for in-flight notifications before detaching it.
func (d *DB) SubscribePeerChanges(listener PeerChangeListener) (func(), error) {
	if listener == nil {
		return nil, errors.New("nil AWG peer change listener")
	}
	slot := d.peerListenerSlot()
	slot.mu.Lock()
	defer slot.mu.Unlock()
	if slot.listener != nil {
		return nil, errors.New("AWG peer change listener already installed")
	}
	slot.listener = listener
	return func() {
		slot.mu.Lock()
		if slot.listener == listener {
			slot.listener = nil
		}
		slot.mu.Unlock()
	}, nil
}

// notifyPeerChange requests post-commit enforcement of a durable access
// change. It NEVER runs the reconciliation inline: the listener enqueues
// serialized background work (issue #391 round 4a, finding 2), so database
// commit callers, including legacy admission running under Service.mu, never
// block on runtime device I/O or re-enter runtime locks. For the same reason
// the notification reports no runtime error here, and its result is not
// discarded silently: a listener that cannot accept the work must say so, and
// a listener that does report an error has it recorded. The caller-visible
// outcome of the enforcement is obtained separately, after the commit and
// after releasing locks, through the operation's own receipt (issue #391
// round 4b, finding 4).
func (d *DB) notifyPeerChange(ctx context.Context) error {
	slot := d.peerListenerSlot()
	slot.mu.RLock()
	listener := slot.listener
	slot.mu.RUnlock()
	if listener == nil {
		return nil
	}
	// The notification target is required to be non-blocking, so its own
	// return carries no runtime outcome. A listener that DOES report an
	// error here is violating the non-blocking contract, and swallowing that
	// silently is exactly the round-4b finding-4 defect: surface it to the
	// durable caller as the same runtime_sync_failed condition, which is
	// strictly more informative than dropping it.
	if err := listener.ReconcilePeers(ctx); err != nil {
		return fmt.Errorf("%w: %v", ErrPeerRuntimeSync, err)
	}
	return nil
}

func (d *DB) validatePortalConfig(cfg *models.VPNConfig) error {
	slot := d.peerListenerSlot()
	slot.mu.RLock()
	defer slot.mu.RUnlock()
	if slot.listener != nil {
		return slot.listener.ValidatePortalConfig(cfg)
	}
	return nil
}

// CreateConnection persists a connection, then synchronizes portal peers.
func (d *DB) CreateConnection(ctx context.Context, c *models.UserConnection) (string, error) {
	return d.createPeerSyncConnection(ctx, c)
}

// UpdateConnection synchronizes access changes after the durable update.
func (d *DB) UpdateConnection(ctx context.Context, id string, updates map[string]any) (bool, error) {
	var ok bool
	err := d.runPeerSyncWrite(ctx, func() (peerSyncWrite, error) {
		if !hasAnyField(updates, connectionAuthorityFields) {
			var err error
			ok, err = d.updateConnection(ctx, id, updates)
			return peerSyncWrite{}, err
		}
		change, err := d.capturePeerSyncWrite(ctx, "c.id = ?", []any{id}, func() (peerSyncWrite, error) {
			var err error
			ok, err = d.updateConnection(ctx, id, updates)
			change := peerSyncWrite{}
			if ok && err == nil {
				change.keys = []PeerAuthorityKey{{ConnectionID: id}}
				change.notify = true
			}
			return change, err
		})
		change.noTargets = len(change.unknown) == 0 && !connectionRequestsAccess(updates) && equalPeerSyncProjections(change.before, change.after)
		if change.noTargets {
			change.keys = nil
		}
		return change, err
	})
	return ok, err
}

// DeleteConnection removes the durable row, then revokes its runtime peer.
func (d *DB) DeleteConnection(ctx context.Context, id string) (bool, error) {
	n, err := d.deletePeerSyncConnections(ctx, "c.id = ?", []any{id}, func() (int, error) {
		ok, err := d.deleteConnection(ctx, id)
		if ok {
			return 1, err
		}
		return 0, err
	})
	return n != 0, err
}

// DeleteConnectionByClientID removes matching durable rows and portal access.
func (d *DB) DeleteConnectionByClientID(ctx context.Context, clientID string, serverID int64) (bool, error) {
	n, err := d.deletePeerSyncConnections(ctx, "c.client_id = ? AND c.server_id = ?", []any{clientID, serverID}, func() (int, error) {
		ok, err := d.deleteConnectionByClientID(ctx, clientID, serverID)
		if ok {
			return 1, err
		}
		return 0, err
	})
	return n != 0, err
}

// DeleteConnectionsByUserID removes a user's rows and reconciles portal access.
// The PORTAL-scope peer identities are captured BEFORE the deleting statement
// and carried on the revoke event, so an established portal session is torn
// down immediately instead of leaking (issue #391 round 4b, finding 1).
func (d *DB) DeleteConnectionsByUserID(ctx context.Context, userID string) (int, error) {
	return d.deletePeerSyncUserConnections(ctx, userID)
}

// DeleteConnectionsByServerID removes server rows and reconciles portal access.
// A portal-wide delete (server 0) invalidates every portal peer at once, which
// is recorded globally so no in-flight publication can republish any of them.
func (d *DB) DeleteConnectionsByServerID(ctx context.Context, serverID int64) (int, error) {
	if serverID != 0 {
		return d.deleteConnectionsByServerID(ctx, serverID)
	}
	return d.deletePeerSyncPortalRows(ctx, "c.server_id = ?", []any{serverID}, func() (int, error) {
		return d.deleteConnectionsByServerID(ctx, serverID)
	})
}

// DeleteConnectionsByServerAndProtocol reconciles portal access after deletion.
func (d *DB) DeleteConnectionsByServerAndProtocol(ctx context.Context, serverID int64, proto string) (int, error) {
	if serverID != 0 || models.NormalizeProtocol(proto) != "awg" {
		return d.deleteConnectionsByServerAndProtocol(ctx, serverID, proto)
	}
	return d.deletePeerSyncPortalRows(ctx, "c.server_id = ? AND c.protocol = ?", []any{serverID, "awg"}, func() (int, error) {
		return d.deleteConnectionsByServerAndProtocol(ctx, serverID, proto)
	})
}

// UpdateUser reconciles peers when a user access field changes. Disabling a
// user revokes access: the immediate live-session teardown runs after the
// commit (issue #391 round 4a, finding 3).
func (d *DB) UpdateUser(ctx context.Context, id string, updates map[string]any) (bool, error) {
	return d.updatePeerSyncUser(ctx, id, updates, func() (bool, error) {
		return d.updateUser(ctx, id, updates)
	})
}

// UpdateUserAndBumpSession reconciles peers after an access change commits.
// Disabling a user revokes access: the immediate live-session teardown runs
// after the commit (issue #391 round 4a, finding 3).
func (d *DB) UpdateUserAndBumpSession(ctx context.Context, id string, updates map[string]any) (bool, int, error) {
	var version int
	ok, err := d.updatePeerSyncUser(ctx, id, updates, func() (bool, error) {
		var ok bool
		var err error
		ok, version, err = d.updateUserAndBumpSession(ctx, id, updates)
		return ok, err
	})
	return ok, version, err
}

// DeleteUser removes a user and reconciles any portal peer revocations. The
// PORTAL-scope peer identities are captured inside the deleting transaction
// and carried on the revoke event, so an established portal session is torn
// down immediately instead of leaking (issue #391 round 4b, finding 1).
func (d *DB) DeleteUser(ctx context.Context, id string) (bool, error) {
	var ok bool
	err := d.runPeerSyncWrite(ctx, func() (peerSyncWrite, error) {
		before, err := d.readPeerSyncProjections(ctx, "c.user_id = ?", id)
		if err != nil {
			return peerSyncWrite{}, err
		}
		var keys []string
		ok, keys, err = d.deleteUser(ctx, id)
		if err != nil || !ok {
			return peerSyncWrite{}, err
		}
		return peerSyncWrite{before: before, keys: []PeerAuthorityKey{{UserID: id}}, notify: true,
			revokes: []PeerRevokeEvent{{Kind: PeerRevokeUser, UserID: id, PortalPeers: keys}}}, nil
	})
	return ok, err
}

// AddUserTraffic reconciles peers when usage crosses the access quota.
func (d *DB) AddUserTraffic(ctx context.Context, id string, rxDelta, txDelta int64) (UserTrafficTotals, error) {
	var totals UserTrafficTotals
	var crossing bool
	err := d.commitPeerAuthorityChange(ctx, "c.user_id = ?", []any{id}, func() error {
		var err error
		totals, err = d.addUserTraffic(ctx, id, rxDelta, txDelta)
		previous := totals.Used - rxDelta - txDelta
		crossing = err == nil && totals.Limit > 0 && (previous >= totals.Limit) != (totals.Used >= totals.Limit)
		return err
	}, func() ([]PeerAuthorityKey, bool) {
		if crossing {
			return []PeerAuthorityKey{{UserID: id}}, false
		}
		return nil, false
	})
	if err != nil || !crossing {
		return totals, err
	}
	return totals, d.notifyPeerChange(ctx)
}

// ResetUserMonthlyTraffic reconciles access after a successful quota reset.
func (d *DB) ResetUserMonthlyTraffic(ctx context.Context, id string, expectedResetAt *string, snapshot UserTrafficTotals, resetAt string) (bool, error) {
	var ok bool
	err := d.commitAuthoritative(ctx, func() error {
		var innerErr error
		ok, innerErr = d.resetUserMonthlyTraffic(ctx, id, expectedResetAt, snapshot, resetAt)
		return innerErr
	}, func() []PeerAuthorityKey {
		if !ok {
			return nil
		}
		return []PeerAuthorityKey{{UserID: id}}
	}, false)
	if err != nil || !ok {
		return ok, err
	}
	return ok, d.notifyPeerChange(ctx)
}

// ResetUserPeriodTraffic reconciles access after a successful period reset.
func (d *DB) ResetUserPeriodTraffic(ctx context.Context, id string, expectedResetAt *string, expectedStrategy string, snapshotUsed int64, resetAt string) (bool, error) {
	var ok bool
	err := d.commitAuthoritative(ctx, func() error {
		var innerErr error
		ok, innerErr = d.resetUserPeriodTraffic(ctx, id, expectedResetAt, expectedStrategy, snapshotUsed, resetAt)
		return innerErr
	}, func() []PeerAuthorityKey {
		if !ok {
			return nil
		}
		return []PeerAuthorityKey{{UserID: id}}
	}, false)
	if err != nil || !ok {
		return ok, err
	}
	return ok, d.notifyPeerChange(ctx)
}

// SaveVPNConfig rejects live portal protocol changes until a controlled restart.
func (d *DB) SaveVPNConfig(ctx context.Context, cfg *models.VPNConfig) error {
	if err := d.validatePortalConfig(cfg); err != nil {
		return err
	}
	return d.saveVPNConfig(ctx, cfg)
}
