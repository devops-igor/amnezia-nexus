package vpn

// Receipt adaptation consumes actual repair evidence. It neither owns a worker
// nor borrows the staged legacy pass acknowledgement as an operation verdict.
import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/ingress"
)

func (s *peerSynchronizer) attachReceiptObserver(gen uint64) (*database.PeerSyncObserver, error) {
	if s.db == nil {
		return nil, nil
	}
	o, err := s.db.AttachPeerRuntimeSync(func() bool { return s.enqueueReceiptGeneration(gen) })
	if err != nil {
		return nil, err
	}
	s.lcMu.Lock()
	s.observer = o
	s.lcMu.Unlock()
	return o, nil
}

func (s *peerSynchronizer) receiptObserver() *database.PeerSyncObserver {
	if s == nil {
		return nil
	}
	s.lcMu.Lock()
	defer s.lcMu.Unlock()
	return s.observer
}

func (s *peerSynchronizer) retireReceiptObserver() { s.receiptObserver().Retire() }

// Same accounting and capacity-one channel as general notifications. A captured
// generation cannot wake a replacement worker. No runtime I/O or observer lock.
func (s *peerSynchronizer) enqueueReceiptGeneration(gen uint64) bool {
	s.lcMu.Lock()
	defer s.lcMu.Unlock()
	if !s.enqueueGenerationLocked(gen) {
		s.enqueueFails.Add(1)
		s.lastEnqueueEr.Store("peer sync receipt worker generation unavailable")
		return false
	}
	return true
}

// Acceptance, accounting and the memory-only capacity-one send share L. Both
// public notification and pinned receipt kicks use this exact admission path.
func (s *peerSynchronizer) enqueueGenerationLocked(gen uint64) bool {
	if gen != s.lcGen || !s.lcState.armed || s.lcState.kick == nil {
		return false
	}
	s.pending.Add(1)
	s.lcState.kick()
	return true
}

type receiptPassEvidence struct {
	observer                 *database.PeerSyncObserver
	covered                  uint64
	obligations              []database.PeerSyncObligation
	repair                   repairOutcome
	uncertain, cleanupFailed bool
	retirement               map[database.PeerSyncObligationID]bool
	joined                   map[database.PeerSyncTarget]struct{}
	finalRefused             map[string]error
	settled                  bool
}

func receiptSettlement(o database.PeerSyncObligation, kind database.PeerSyncResultKind) database.PeerSyncSettlement {
	return database.PeerSyncSettlement{ID: o.ID, Revision: o.Revision, Generation: o.Generation, Result: database.PeerSyncResult{Kind: kind}}
}

func receiptCleanupUnknown(failures []error) bool {
	for _, err := range failures {
		var unknown peerCleanupUnknown
		if errors.As(err, &unknown) {
			return true
		}
	}
	return false
}

// Any early read/status/publication failure terminates covered ready interest;
// dispatch-blocked members were omitted by Snapshot and retain their re-arm.
func (e *receiptPassEvidence) failUnsettled(db *database.DB) {
	if e.settled || len(e.obligations) == 0 {
		return
	}
	results := make([]database.PeerSyncSettlement, 0, len(e.obligations))
	for _, o := range e.obligations {
		results = append(results, receiptSettlement(o, database.PeerSyncResultFailed))
	}
	// Resolve a failed pass before another serialized pass can prove a
	// different outcome, and order the result against concurrent writers.
	release := db.LockPeerAuthorityRead()
	defer release()
	e.observer.Settle(results)
}

// Retirement includes explicit routing teardown even when BOTH durable and
// upstream rows disappeared before the pass. Missing desired alone proves none
// of this. Existing revoke implementations join routes and track owed closes.
func (e *receiptPassEvidence) prepareRetirements(ctx context.Context, s *peerSynchronizer) {
	if e.uncertain || e.cleanupFailed || len(e.obligations) == 0 {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	e.retirement = make(map[database.PeerSyncObligationID]bool)
	for _, o := range e.obligations {
		t := o.Target
		if t.Kind != database.PeerSyncEffectAbsent {
			continue
		}
		_, present := e.repair.present[t.PeerPublicKey]
		// A present key may belong to a successor. Never revoke it or use
		// the key alone as evidence of which predecessor was joined.
		if present {
			continue
		}
		if s.revokeSession != nil {
			if err := s.revokeSession(ctx, t.PeerPublicKey); err != nil {
				s.markRevokePending(t.PeerPublicKey)
				continue
			}
		}
		if s.revokePending(t.PeerPublicKey) || s.quiescePending(t.PeerPublicKey) {
			continue
		}
		ip, err := netip.ParseAddr(t.AssignedIP)
		if err != nil {
			continue
		}
		if _, owed := s.owedCloseAddresses()[ip]; owed {
			continue
		}
		e.retirement[o.ID] = true
	}
}

// Capture the exact predecessor from the existing handoff evidence before
// publication can replace or discard it. No additional work for unready members.
func (e *receiptPassEvidence) captureJoined(s *peerSynchronizer) {
	if e.observer == nil || e.uncertain || e.cleanupFailed {
		return
	}
	for key := range e.repair.quiesced {
		prev, ok := s.retainedOwners[key]
		if !ok || s.revokePending(key) || s.quiescePending(key) {
			continue
		}
		if _, owed := e.repair.owedAddresses[prev.IP]; owed {
			continue
		}
		if e.joined == nil {
			e.joined = make(map[database.PeerSyncTarget]struct{})
		}
		e.joined[retirementTarget(prev)] = struct{}{}
	}
}

func retirementTarget(owner ingress.PeerOwnership) database.PeerSyncTarget {
	return database.PeerSyncTarget{
		UserID: owner.UserID, ConnectionID: owner.ConnectionID, PeerPublicKey: owner.PeerPublicKey,
		AssignedIP: owner.IP.String(), Kind: database.PeerSyncEffectAbsent,
	}
}

// This final projection covers refusals and removals too, not just candidates.
// SQL is bounded and runs under the already-existing authority read exclusion;
// no device or routing calls are permitted here.
func (f *publicationFence) readReceiptTargets() (map[string]database.PeerSyncTarget, error) {
	targets := make(map[string]database.PeerSyncTarget)
	if f.receipts == nil || (len(f.receipts.obligations) == 0 && len(f.receipts.joined) == 0) {
		return targets, nil
	}
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	users, err := f.synchronizer.db.GetAllUsers(ctx)
	if err != nil {
		return nil, fmt.Errorf("read final receipt users: %w", err)
	}
	connections, err := f.synchronizer.db.GetAllConnections(ctx)
	if err != nil {
		return nil, fmt.Errorf("read final receipt connections: %w", err)
	}
	principals, err := f.synchronizer.db.GetPeerCredentialPrincipals(ctx)
	if err != nil {
		return nil, fmt.Errorf("read final receipt principal history: %w", err)
	}
	f.receipts.finalRefused = make(map[string]error)
	for _, o := range f.receipts.obligations {
		if principal, ok := principals[o.Target.PeerPublicKey]; ok && principal != o.Target.UserID {
			f.receipts.finalRefused[o.Target.PeerPublicKey] = database.ErrPeerRuntimeSync
		}
	}
	byID := make(map[string]int, len(users))
	for i := range users {
		byID[users[i].ID] = i
	}
	now := time.Now()
	for _, c := range connections {
		i, exists := byID[c.UserID]
		if !exists {
			continue
		}
		if target, ok := database.PeerSyncConnectionTarget(users[i], c, now); ok {
			targets[c.ID] = target
		}
	}
	return targets, nil
}

func sameReceiptOwner(t database.PeerSyncTarget, want desiredPeer) bool {
	return t.UserID == want.owner.UserID && t.ConnectionID == want.owner.ConnectionID && t.PeerPublicKey == want.owner.PeerPublicKey && t.AssignedIP == want.owner.IP.String()
}

// Called AFTER commit while the very same authority exclusion is still held.
func (f *publicationFence) settleReceipts(current map[string]desiredPeer, final map[string]database.PeerSyncTarget) {
	e := f.receipts
	if e == nil {
		return
	}
	for target := range e.joined {
		if !f.predecessorWithdrawn(target, final) {
			delete(e.joined, target)
		}
	}
	e.observer.RetainRetirements(e.covered, e.joined)
	selected := make(map[string]bool, len(f.selected))
	for _, i := range f.selected {
		selected[f.keys[i]] = true
	}
	results := make([]database.PeerSyncSettlement, 0, len(e.obligations))
	for _, o := range e.obligations {
		if o.Target.Kind == database.PeerSyncEffectAbsent {
			results = append(results, f.absentReceiptSettlement(o, final))
		} else {
			results = append(results, receiptSettlement(o, f.receiptVerdict(o, current, final, selected)))
		}
	}
	e.observer.Settle(results)
	e.settled = true
}

func (f *publicationFence) receiptVerdict(o database.PeerSyncObligation, current map[string]desiredPeer, final map[string]database.PeerSyncTarget, selected map[string]bool) database.PeerSyncResultKind {
	e, s, t := f.receipts, f.synchronizer, o.Target
	failed := database.PeerSyncResultFailed
	if e.uncertain || e.cleanupFailed {
		return failed
	}
	now, exists := final[t.ConnectionID]
	switch t.Kind {
	case database.PeerSyncEffectPresent:
		if !exists || now != t {
			return database.PeerSyncResultSuperseded
		}
		want, valid := current[t.PeerPublicKey]
		if !valid || !sameReceiptOwner(t, want) {
			return failed
		}
		if _, owed := e.repair.owedAddresses[want.owner.IP]; owed {
			return failed
		}
		if _, blocked := e.repair.blocked[want.owner.IP]; blocked {
			return failed
		}
		if _, refused := e.repair.refused[t.PeerPublicKey]; refused {
			if _, stillRefused := e.finalRefused[t.PeerPublicKey]; !stillRefused {
				return failed
			}
			// A known local refusal is not copied to independent targets.
			if _, present := e.repair.present[t.PeerPublicKey]; present || s.revokePending(t.PeerPublicKey) {
				return failed
			}
			return database.PeerSyncResultRefused
		}
		if _, refused := e.finalRefused[t.PeerPublicKey]; refused {
			return failed
		}

		if !selected[t.PeerPublicKey] || !assignmentPresent(e.repair.present, want) || s.quiescePending(t.PeerPublicKey) || s.revokePending(t.PeerPublicKey) {
			return failed
		}
		return database.PeerSyncResultConfirmed
	default:
		return failed
	}
}

func (f *publicationFence) absentReceiptSettlement(o database.PeerSyncObligation, final map[string]database.PeerSyncTarget) database.PeerSyncSettlement {
	e, t := f.receipts, o.Target
	if e.uncertain || e.cleanupFailed {
		return receiptSettlement(o, database.PeerSyncResultFailed)
	}
	if predecessorStillDesired(t, final) {
		return receiptSettlement(o, database.PeerSyncResultSuperseded)
	}
	if !f.predecessorWithdrawn(t, final) {
		return receiptSettlement(o, database.PeerSyncResultFailed)
	}
	result := receiptSettlement(o, database.PeerSyncResultConfirmed)
	result.UseRetainedRetirement = !e.retirement[o.ID]
	return result
}

func predecessorStillDesired(t database.PeerSyncTarget, final map[string]database.PeerSyncTarget) bool {
	now, ok := final[t.ConnectionID]
	if !ok || now.Kind == database.PeerSyncEffectAbsent {
		return false
	}
	now.Kind = database.PeerSyncEffectAbsent
	return now == t
}

func (f *publicationFence) predecessorWithdrawn(t database.PeerSyncTarget, final map[string]database.PeerSyncTarget) bool {
	if predecessorStillDesired(t, final) {
		return false
	}
	owner, ok := f.synchronizer.resolver.PeekOwnership(t.PeerPublicKey)
	return !ok || retirementTarget(owner) != t
}
