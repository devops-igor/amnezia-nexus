package database

import (
	"sort"
	"sync"
)

// PeerSyncObserver is a DB-owned worker-generation token.
type PeerSyncObserver struct {
	owner      *peerSyncCoordinator
	generation PeerSyncGeneration
	kick       func() bool
}

// PeerSyncObligationID is monotonically allocated within a DB.
type PeerSyncObligationID uint64

// PeerSyncEffectKind is the disposition requested by an authoritative write.
type PeerSyncEffectKind uint8

const (
	PeerSyncEffectUnknown PeerSyncEffectKind = iota
	PeerSyncEffectPresent
	PeerSyncEffectAbsent
	PeerSyncEffectInvalid
)

// PeerSyncTarget is an internal matching projection, never caller error detail.
type PeerSyncTarget struct {
	UserID        string
	ConnectionID  string
	PeerPublicKey string
	AssignedIP    string
	Kind          PeerSyncEffectKind
}

// PeerSyncObligation freezes one exact committed effect and worker generation.
type PeerSyncObligation struct {
	ID         PeerSyncObligationID
	Revision   uint64
	Generation PeerSyncGeneration
	Target     PeerSyncTarget
}

// PeerSyncSettlement carries evidence established under the authority fence.
type PeerSyncSettlement struct {
	ID                    PeerSyncObligationID
	Revision              uint64
	Generation            PeerSyncGeneration
	Result                PeerSyncResult
	UseRetainedRetirement bool // Confirmed only if this Absent member owns prior proof
}

// All observation state has one mutex. No SQL, external lock acquisition or
// callback runs while it is held. Dispatch and publication duties outlive
// receipt abandonment and are removed only by their finite writer calls.
type peerSyncCoordinator struct {
	mu            sync.Mutex
	required      bool
	nextGen       PeerSyncGeneration
	nextID        PeerSyncObligationID
	nextDispatch  uint64
	current       *PeerSyncObserver
	pending       map[PeerSyncObligationID]*peerSyncMember
	publications  map[PeerSyncObligationID]*PeerSyncObserver
	dispatches    map[uint64]PeerRevokeEvent
	stops         []func() bool
	awaitTimeouts uint64
}

// RequirePeerRuntimeSync monotonically disables legacy no-observer semantics.
func (d *DB) RequirePeerRuntimeSync() {
	if d == nil {
		return
	}
	c := &d.peerSync
	c.mu.Lock()
	c.required = true
	c.unlock()
}

// AttachPeerRuntimeSync requires an already-armed, nonblocking memory enqueue.
func (d *DB) AttachPeerRuntimeSync(kick func() bool) (*PeerSyncObserver, error) {
	if d == nil {
		return nil, ErrPeerRuntimeSync
	}
	c := &d.peerSync
	c.mu.Lock()
	defer c.unlock()
	c.required = true
	if kick == nil || c.current != nil {
		return nil, ErrPeerRuntimeSync
	}
	c.nextGen++
	o := &PeerSyncObserver{owner: c, generation: c.nextGen, kick: kick}
	c.current = o
	return o, nil
}

// Generation is immutable for the lifetime of an observer.
func (o *PeerSyncObserver) Generation() PeerSyncGeneration {
	if o == nil {
		return 0
	}
	return o.generation
}

// Snapshot returns copies of ready, covered obligations. Applicable outstanding
// revoke dispatch blocks presence proof even when its receipt was abandoned.
func (o *PeerSyncObserver) Snapshot(covered uint64) []PeerSyncObligation {
	if o == nil {
		return nil
	}
	c := o.owner
	c.mu.Lock()
	defer c.unlock()
	if c.current != o {
		return nil
	}
	var result []PeerSyncObligation
	for _, m := range c.pending {
		if m.ready && m.obligation.Generation == o.generation && m.obligation.Revision <= covered && !c.blocked(m.obligation.Target) {
			result = append(result, m.obligation)
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result
}

// RetainRetirements records nonterminal proof after the fenced publication.
// It matches exact predecessors on already registered, covered Absent members,
// including unready ones. It returns nothing and never settles or wakes work.
func (o *PeerSyncObserver) RetainRetirements(covered uint64, proved map[PeerSyncTarget]struct{}) {
	if o == nil || len(proved) == 0 {
		return
	}
	c := o.owner
	c.mu.Lock()
	defer c.unlock()
	if c.current != o {
		return
	}
	for _, m := range c.pending {
		if target := m.obligation.Target; target.Kind == PeerSyncEffectAbsent && m.obligation.Revision <= covered && m.obligation.Generation == o.generation {
			if _, ok := proved[target]; ok {
				m.retired = true
			}
		}
	}
}

// Settle accepts only exact, current-generation ready evidence. It must be
// called under the same authority-read fence as the final publication proof.
func (o *PeerSyncObserver) Settle(results []PeerSyncSettlement) {
	if o == nil {
		return
	}
	c := o.owner
	c.mu.Lock()
	defer c.unlock()
	if c.current != o {
		return
	}
	for _, result := range results {
		m := c.pending[result.ID]
		if m == nil || !m.ready || result.Generation != o.generation ||
			m.obligation.Generation != result.Generation || m.obligation.Revision != result.Revision || c.blocked(m.obligation.Target) {
			continue
		}
		kind := result.Result.Kind
		if kind == PeerSyncResultConfirmed && result.UseRetainedRetirement && !m.retired {
			kind = PeerSyncResultFailed
		}
		switch kind {
		case PeerSyncResultConfirmed, PeerSyncResultRefused, PeerSyncResultFailed, PeerSyncResultSuperseded:
			c.settle(m, peerSyncResult(kind, nil))
		}
	}
}

func (c *peerSyncCoordinator) settle(m *peerSyncMember, result PeerSyncResult) {
	r := m.receipt
	if result.Kind == PeerSyncResultConfirmed && m.obligation.Target.Kind == PeerSyncEffectPresent {
		if _, required := r.requiredGrants[m.obligation.Target.ConnectionID]; required {
			if r.provedGrants == nil {
				r.provedGrants = make(map[string]struct{})
			}
			r.provedGrants[m.obligation.Target.ConnectionID] = struct{}{}
		}
	}
	delete(c.pending, m.obligation.ID)
	m.obligation.Target = PeerSyncTarget{}
	m.retired = false
	m.result = result
	c.aggregate(r)
}

// Retire immediately terminates unresolved interest, without waiting for device
// drain. Already-proved open compounds retain their member outcomes for Seal.
func (o *PeerSyncObserver) Retire() {
	if o == nil {
		return
	}
	c := o.owner
	c.mu.Lock()
	defer c.unlock()
	if c.current != o {
		return
	}
	c.current = nil
	for _, m := range c.pending {
		if m.obligation.Generation == o.generation {
			c.freeze(m.receipt, peerSyncResult(PeerSyncResultStopped, nil))
		}
	}
}

// bindPeerSyncTargets is called after commit under authority write exclusion.
// The first relevant member pins the generation; an admitted SQL call can
// commit after cancellation but cannot add observation after lifecycle freeze.
func (d *DB) bindPeerSyncTargets(r *PeerSyncReceipt, revision uint64, targets []PeerSyncTarget) []PeerSyncObligationID {
	if r == nil || len(targets) == 0 || r.owner != &d.peerSync {
		return nil
	}
	c := &d.peerSync
	c.mu.Lock()
	defer c.unlock()
	if !r.writer || (!r.terminal && r.sealed) {
		return nil
	}
	o := c.bindWriterObserver(r)
	if o == nil {
		return nil
	}
	ids := make([]PeerSyncObligationID, 0, len(targets))
	for _, target := range targets {
		id := c.registerPublication(o)
		ids = append(ids, id)
		if r.terminal {
			// Abandonment drops observation, not the admitted writer's kick.
			continue
		}
		m := &peerSyncMember{receipt: r, obligation: PeerSyncObligation{
			ID: id, Revision: revision, Generation: r.generation, Target: target,
		}}
		r.members = append(r.members, m)
		c.pending[id] = m
	}
	return ids
}

// bindWriterObserver validates the pre-SQL admission snapshot under O. The
// first relevant write pins only its admitted generation, never a replacement.
// Required/unavailable is recorded as a member so earlier compound failures
// retain commit-order precedence without freezing later writer admissions.
func (c *peerSyncCoordinator) bindWriterObserver(r *PeerSyncReceipt) *PeerSyncObserver {
	o := r.writerObserver
	if !r.writerRequired {
		return nil // legacy at admission; later Attach cannot adopt this write
	}
	if !r.pinned && !r.terminal {
		r.pinned = true
		if o != nil {
			r.generation = o.generation
		}
	}
	if o == nil || c.current != o || (r.pinned && r.generation != o.generation) {
		if !r.terminal {
			r.members = append(r.members, &peerSyncMember{
				receipt: r, result: peerSyncResult(PeerSyncResultUnavailable, nil),
			})
		}
		return nil
	}
	if c.pending == nil {
		c.pending = make(map[PeerSyncObligationID]*peerSyncMember)
	}
	return o
}

// registerPublication retains only the immutable enqueue token. Caller holds O;
// publication survives cancellation but can never resolve the current slot anew.
func (c *peerSyncCoordinator) registerPublication(o *PeerSyncObserver) PeerSyncObligationID {
	if c.publications == nil {
		c.publications = make(map[PeerSyncObligationID]*PeerSyncObserver)
	}
	c.nextID++
	c.publications[c.nextID] = o
	return c.nextID
}

// supersedePeerSyncTargets compares frozen intent under authority write
// exclusion. The pure predicate runs outside O; the authority fence excludes
// competing bindings and proof, while lifecycle cleanup remains safe.
func (d *DB) supersedePeerSyncTargets(predicate func(PeerSyncTarget) bool) {
	if predicate == nil {
		return
	}
	c := &d.peerSync
	c.mu.Lock()
	candidates := make([]PeerSyncObligation, 0, len(c.pending))
	for _, m := range c.pending {
		candidates = append(candidates, m.obligation)
	}
	c.unlock()
	var ids []PeerSyncObligationID
	for _, candidate := range candidates {
		if predicate(candidate.Target) {
			ids = append(ids, candidate.ID)
		}
	}
	c.mu.Lock()
	for _, id := range ids {
		if m := c.pending[id]; m != nil {
			c.settle(m, peerSyncResult(PeerSyncResultSuperseded, nil))
		}
	}
	c.unlock()
}

// publishPeerSyncTargets marks ready exactly once after immediate revoke
// dispatch. The immutable observer token survives release/cancellation; no
// lookup of a replacement worker can adopt an old receipt's kick.
func (d *DB) publishPeerSyncTargets(ids []PeerSyncObligationID) {
	c := &d.peerSync
	c.mu.Lock()
	observers := make(map[*PeerSyncObserver]struct{})
	for _, id := range ids {
		if o := c.publications[id]; o != nil {
			observers[o] = struct{}{}
			delete(c.publications, id)
		}
		if m := c.pending[id]; m != nil {
			m.ready = true
		}
	}
	c.unlock()
	for o := range observers {
		o.enqueue()
	}
}

func (o *PeerSyncObserver) enqueue() {
	if o.kick() {
		return
	}
	c := o.owner
	c.mu.Lock()
	for _, m := range c.pending {
		if m.ready && m.obligation.Generation == o.generation {
			c.settle(m, peerSyncResult(PeerSyncResultUnavailable, nil))
		}
	}
	c.unlock()
}

// beginPeerSyncDispatch is independent of observation and runs under authority
// write exclusion for every revoking writer, including unscoped writes.
func (d *DB) beginPeerSyncDispatch(event PeerRevokeEvent) uint64 {
	if event.Kind == PeerRevokeNone || (event.Kind == PeerRevokeConnection && !event.PortalScope) {
		return 0
	}
	event.PortalPeers = append([]string(nil), event.PortalPeers...)
	c := &d.peerSync
	c.mu.Lock()
	defer c.unlock()
	if c.dispatches == nil {
		c.dispatches = make(map[uint64]PeerRevokeEvent)
	}
	c.nextDispatch++
	c.dispatches[c.nextDispatch] = event
	return c.nextDispatch
}

func peerSyncDispatchAffects(event PeerRevokeEvent, target PeerSyncTarget) bool {
	if target.Kind != PeerSyncEffectPresent {
		return false
	}
	if event.Kind == PeerRevokeConnection {
		return event.PortalScope && target.PeerPublicKey == event.ClientID
	}
	if len(event.PortalPeers) != 0 {
		for _, key := range event.PortalPeers {
			if key == target.PeerPublicKey {
				return true
			}
		}
		return false
	}
	return event.Kind == PeerRevokeUser && target.UserID == event.UserID
}

func (c *peerSyncCoordinator) blocked(target PeerSyncTarget) bool {
	for _, event := range c.dispatches {
		if peerSyncDispatchAffects(event, target) {
			return true
		}
	}
	return false
}

// finishPeerSyncDispatch must run after actual dispatch, even if observation
// was superseded/released. Completion re-arms newly provable ready grants.
func (d *DB) finishPeerSyncDispatch(id uint64) {
	c := &d.peerSync
	c.mu.Lock()
	event, exists := c.dispatches[id]
	delete(c.dispatches, id)
	var observer *PeerSyncObserver
	if exists && c.current != nil {
		for _, m := range c.pending {
			if m.ready && peerSyncDispatchAffects(event, m.obligation.Target) && !c.blocked(m.obligation.Target) {
				observer = c.current
				break
			}
		}
	}
	c.unlock()
	if observer != nil {
		observer.enqueue()
	}
}
