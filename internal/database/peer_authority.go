package database

// Durable authority for portal peer publication (issue #408 F408-02A).
//
// A reconciliation pass reads durable intent, repairs the upstream device and
// then publishes the ownership map the resolver authorizes packets with. The
// repair takes long enough for an access change to commit in the middle, and
// the final in-memory swap is not instantaneous either: it drains every
// address's admission fence, which can wait for ordinary in-flight work. A
// publication that compared a snapshot taken before such a commit would then
// authorize a superseded owner and report success, and the next pass — or a
// loss/restoration pair that returns the SAME desired values — could leave the
// invalidated incarnation serving traffic.
//
// The fence here is a reader/writer exclusion between two short critical
// sections:
//
//	writer:   acquire write lock -> run the durable statement -> record which
//	          ownership identities it touched -> release
//	publisher: acquire read lock -> re-read durable intent -> compare every
//	          candidate against that read AND against the recorded identities
//	          -> swap the resolver map -> release
//
// Neither side holds a database transaction across the other, and no device
// I/O happens in either critical section: the slow half of a handoff (session
// teardown, upstream peer removal/join) runs outside. A commit that lands
// before the publisher's read lock is observed as a changed revision and the
// touched candidates are withheld; a commit that lands after it waits for the
// swap and then requests its own reconciliation pass. There is no interval in
// which a commit is durable, the publisher has read, and the swap may still
// proceed.
//
// Revisions are recorded per ownership identity (user, connection) rather than
// as a single global counter because a change to one user must not withhold an
// independently provisioned peer's publication (issue #408 F408-05). Changes
// that can affect every portal peer at once (a server-wide connection delete)
// are recorded globally.

import (
	"context"
	"sync"
)

// PeerAuthorityKey names one durable ownership identity a publication can be
// bound to. A portal peer's authorization is derived from its connection row
// and that row's user, so a committed change to either can supersede it.
type PeerAuthorityKey struct {
	UserID       string
	ConnectionID string
}

// PeerAuthorityBaseline is the revision state of the ownership identities a
// pass derived its desired map from. It is only meaningful together with
// LockPeerAuthorityRead, which excludes authoritative commits for the whole
// window between capturing it and publishing.
type PeerAuthorityBaseline struct {
	global uint64
	owners map[PeerAuthorityKey]uint64
}

// peerAuthorityState is the revision ledger. Its mutex is the publication
// exclusion; the maps are only touched under it.
type peerAuthorityState struct {
	mu      sync.RWMutex
	rev     uint64
	global  uint64
	userRev map[string]uint64
	connRev map[string]uint64
}

// LockPeerAuthorityRead excludes every authoritative portal-access commit until
// the returned release function is called, and returns the release function.
//
// It is the publication half of the fence documented at the top of this file:
// a caller that holds it observes one consistent view of durable intent, and a
// commit that would change that view either finished before the lock was
// acquired or waits until the caller is done. Callers must perform only the
// bounded durable re-read and the in-memory publication under it — never device
// I/O, a database transaction of their own, or an unbounded wait.
func (d *DB) LockPeerAuthorityRead() func() {
	d.authority.mu.RLock()
	return d.authority.mu.RUnlock
}

// PeerAuthorityRevision returns the revision of the last recorded authoritative
// portal-access commit, or zero when no access change has committed yet.
//
// It is the durable ordering a reconciliation COVERAGE WATERMARK is measured
// against (issue #408 F408-06D). A commit records its revision under the same
// write lock that runs its durable statement, so:
//
//   - every commit at or below a revision read here is already durable, and is
//     therefore reflected by any durable read taken afterwards;
//   - every commit that lands after it is strictly above it, even when the
//     reading pass's durable read happens to observe that commit's row.
//
// A pass therefore knows which changes its coverage includes without having to
// guess from the notification counter, which advances after the commit instead
// of inside it.
func (d *DB) PeerAuthorityRevision() uint64 {
	state := &d.authority
	state.mu.RLock()
	defer state.mu.RUnlock()
	return state.rev
}

// PeerAuthorityRevisions reports, for each key, the latest revision that touched
// either of its ownership identities — the later of the user and connection
// revision — or zero for an identity no authoritative commit has touched yet.
//
// It answers "when did the durable state that decides this peer's eligibility
// and owner last change?", which is the cause attribution a reconciliation pass
// needs: a refusal whose cause is above the pass's coverage watermark belongs to
// a commit the pass did not cover and must not consume (issue #408 F408-06D).
func (d *DB) PeerAuthorityRevisions(keys []PeerAuthorityKey) map[PeerAuthorityKey]uint64 {
	state := &d.authority
	state.mu.RLock()
	defer state.mu.RUnlock()
	revisions := make(map[PeerAuthorityKey]uint64, len(keys))
	for _, key := range keys {
		revision := state.userRev[key.UserID]
		if conn := state.connRev[key.ConnectionID]; conn > revision {
			revision = conn
		}
		revisions[key] = revision
	}
	return revisions
}

// PeerAuthorityBaseline captures the current revision of each key. Callers MUST
// hold LockPeerAuthorityRead across both this call and the publication it
// guards; outside that window the answer is only advisory.
func (d *DB) PeerAuthorityBaseline(keys []PeerAuthorityKey) PeerAuthorityBaseline {
	state := &d.authority
	baseline := PeerAuthorityBaseline{
		global: state.global,
		owners: make(map[PeerAuthorityKey]uint64, len(keys)),
	}
	for _, key := range keys {
		baseline.owners[key] = state.ownerRevLocked(key)
	}
	return baseline
}

// PeerAuthoritySuperseded reports whether an authoritative commit since
// baseline touched this key's identities, or invalidated every portal peer.
// Callers MUST hold LockPeerAuthorityRead (see PeerAuthorityBaseline).
func (d *DB) PeerAuthoritySuperseded(baseline PeerAuthorityBaseline, key PeerAuthorityKey) bool {
	state := &d.authority
	if state.global != baseline.global {
		return true
	}
	recorded, tracked := baseline.owners[key]
	if !tracked {
		// A candidate the baseline never saw cannot be bound to it; treat it
		// as superseded rather than publishing it unverified.
		return true
	}
	return state.ownerRevLocked(key) != recorded
}

// ownerRevLocked is the key's combined revision. Both components only ever
// increase, so an unchanged sum means neither identity changed; a sum that
// moved means at least one did.
func (state *peerAuthorityState) ownerRevLocked(key PeerAuthorityKey) uint64 {
	return state.userRev[key.UserID] + state.connRev[key.ConnectionID]
}

// recordLocked advances the ledger for one committed change. Caller holds the
// write lock.
func (state *peerAuthorityState) recordLocked(keys []PeerAuthorityKey, global bool) {
	state.rev++
	if state.userRev == nil {
		state.userRev = make(map[string]uint64)
	}
	if state.connRev == nil {
		state.connRev = make(map[string]uint64)
	}
	if global {
		state.global = state.rev
	}
	for _, key := range keys {
		if key.UserID != "" {
			state.userRev[key.UserID] = state.rev
		}
		if key.ConnectionID != "" {
			state.connRev[key.ConnectionID] = state.rev
		}
	}
}

// commitAuthoritative runs one durable access write under the fence's write
// lock and, when it committed, records the ownership identities it can affect.
// keys is evaluated after a successful write because some rows (a freshly
// created connection) only have their identity by then.
//
// A failed write records nothing: nothing changed, so nothing is invalidated.
// The write itself must already be atomic; this wrapper adds no transaction.
func (d *DB) commitAuthoritative(ctx context.Context, fn func() error, keys func() []PeerAuthorityKey, global bool) error {
	return d.commitAuthoritativeConditional(ctx, fn, func() ([]PeerAuthorityKey, bool) {
		return keys(), global
	})
}

// commitAuthoritativeConditional is commitAuthoritative for a write whose
// affected identities — or whether it invalidates every portal peer at all —
// are only known after it ran. record reports both, and a write that changed
// nothing records nothing.
func (d *DB) commitAuthoritativeConditional(ctx context.Context, fn func() error, record func() ([]PeerAuthorityKey, bool)) error {
	return d.commitPeerAuthorityChange(ctx, "1 = 1", nil, fn, record)
}

// Background authority writers have no receipt members, but must invalidate
// incompatible unresolved intent under the same write exclusion.
func (d *DB) commitPeerAuthorityChange(ctx context.Context, where string, args []any, fn func() error, record func() ([]PeerAuthorityKey, bool)) error {
	state := &d.authority
	state.mu.Lock()
	defer state.mu.Unlock()
	before, err := d.readPeerSyncProjections(ctx, where, args...)
	if err != nil {
		return err
	}
	if err := fn(); err != nil {
		return err
	}
	keys, global := record()
	if len(keys) == 0 && !global {
		return nil
	}
	state.recordLocked(keys, global)
	after, err := d.readPeerSyncProjections(context.WithoutCancel(ctx), where, args...)
	change := peerSyncWrite{before: before, after: after}
	if err == nil {
		d.supersedePeerSyncTargets(change.incompatible)
	} else {
		change.unknown = []PeerSyncTarget{{}}
		d.failUnknownPeerSyncTargets(change)
	}
	return nil
}

// hasAnyField reports whether updates changes at least one of fields.
func hasAnyField(updates map[string]any, fields []string) bool {
	for _, field := range fields {
		if _, ok := updates[field]; ok {
			return true
		}
	}
	return false
}

// userAuthorityFields are the user columns portal peer eligibility is derived
// from (see peerSynchronizer.desired / eligiblePeer). A commit that changes one
// of them can change who may be authorized.
var userAuthorityFields = []string{"enabled", "traffic_limit", "traffic_used", "expires_at", "expiration_date"}

// connectionAuthorityFields are the connection columns that decide which
// ownership a portal peer carries.
var connectionAuthorityFields = []string{"user_id", "server_id", "protocol", "client_id", "client_params"}
