package vpn

// Ownership decisions and publication for the portal peer reconciler
// (issue #408): the predicates that decide whether a published authorization
// still matches durable intent, whether a reused credential may be republished
// across principals, and what a failed or superseded pass may publish. They
// live together so the two ends of a transition cannot drift.

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/ingress"
)

// publishCandidates reports which desired peers this pass may publish at all,
// and which it must keep closed.
//
// The decision is per peer on purpose (issue #408 F408-05). One peer's
// unresolved failure — a removal that keeps failing, a legitimate credential
// refusal, an upstream read that did not recover — must not withhold an
// independently verified owner. A candidate is a peer that is either STABLE
// (its published ownership already matches durable intent and nothing is
// pending for it) or whose exact assignment was verified present on the device
// after the repair. Everything else stays closed: it is not published, so its
// address resolves to nothing and its packets drop.
func (s *peerSynchronizer) publishCandidates(desired map[string]desiredPeer, repair repairOutcome) (map[string]desiredPeer, []string) {
	publishable := make(map[string]desiredPeer, len(desired))
	var withheld []string
	for key, want := range desired {
		if _, denied := repair.refused[key]; denied {
			withheld = append(withheld, key)
			continue
		}
		if s.quiescePending(key) || s.revokePending(key) {
			withheld = append(withheld, key)
			continue
		}
		if _, closed := repair.blocked[want.owner.IP]; closed {
			withheld = append(withheld, key)
			continue
		}
		if _, stable := repair.stable[key]; stable {
			publishable[key] = want
			continue
		}
		if assignmentPresent(repair.present, want) {
			publishable[key] = want
			continue
		}
		withheld = append(withheld, key)
	}
	sort.Strings(withheld)
	return publishable, withheld
}

// publishDesired installs the candidates this pass proved, with the durable
// authority check at the actual mutation boundary.
//
// The resolver holds every affected address's admission fence while the final
// durable re-read runs, and the database's authority read lock excludes any
// commit that could supersede that read, so no admission and no access change
// can interleave between the last durable read and the map swap. A candidate is
// withheld — and therefore closed, because the installed set does not contain
// it — when durable intent no longer matches it, or when an authoritative
// commit since this pass started touched its ownership identity. That is what
// stops a superseded owner (and a loss/restoration that returns the same
// desired values) from being republished under its previous incarnation.
//
// Every candidate's published record is retained as predecessor evidence
// first, so the next pass compares against what was actually authorized
// instead of treating a withheld peer as new. The returned set is exactly what
// this pass published; it is empty (with an error) when the decision could not
// be made at all, in which case the pass fails closed and withdraws what it
// would otherwise have authorized.
func (s *peerSynchronizer) publishDesired(ctx context.Context, candidates map[string]desiredPeer, baseline database.PeerAuthorityBaseline) (map[string]struct{}, error) {
	keys := sortedKeysOf(candidates)
	owners := s.retainCandidates(candidates, keys)

	fence := &publicationFence{synchronizer: s, ctx: ctx, keys: keys, candidates: candidates, baseline: baseline}
	if s.prePublishHook != nil {
		s.prePublishHook()
	}
	if publishErr := s.resolver.ReplaceFenced(owners, fence.decide); publishErr != nil {
		// The decision could not be made, so nothing this pass would have
		// published is justified. The published map itself is untouched by
		// an aborted decision, so withdraw explicitly (fail closed).
		s.withdrawOwners(candidates)
		return nil, publishErr
	}
	return publicationResult(keys, fence.withheld)
}

// retainCandidates keeps the record this engine had published for every
// candidate as predecessor evidence and returns the owners to install.
func (s *peerSynchronizer) retainCandidates(candidates map[string]desiredPeer, keys []string) []ingress.PeerOwnership {
	owners := make([]ingress.PeerOwnership, 0, len(keys))
	for _, key := range keys {
		if owner, tracked := s.resolver.PeekOwnership(key); tracked {
			s.retain(owner)
		}
		owners = append(owners, candidates[key].owner)
	}
	return owners
}

// publicationResult splits the candidates into what this pass published and
// reports the supersession failure when anything was withheld.
func publicationResult(keys, withheld []string) (map[string]struct{}, error) {
	held := make(map[string]struct{}, len(withheld))
	for _, key := range withheld {
		held[key] = struct{}{}
	}
	published := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		if _, ok := held[key]; !ok {
			published[key] = struct{}{}
		}
	}
	if len(withheld) == 0 {
		return published, nil
	}
	redacted := make([]string, 0, len(withheld))
	for _, key := range withheld {
		redacted = append(redacted, ingress.RedactKey(key))
	}
	return published, fmt.Errorf("durable ownership of %s changed during reconciliation; publication deferred", strings.Join(redacted, ", "))
}

// publicationFence is one fenced publication decision: the candidates, the
// durable-authority baseline the pass started from, and the candidates the
// final read withdrew.
type publicationFence struct {
	synchronizer *peerSynchronizer
	ctx          context.Context
	keys         []string
	candidates   map[string]desiredPeer
	baseline     database.PeerAuthorityBaseline
	withheld     []string
}

// decide runs inside the resolver's address fences: it re-reads durable intent
// under the database's authority read lock and reports which candidates may
// still be published, recording the rest as withheld.
func (f *publicationFence) decide() ([]int, error) {
	release := f.synchronizer.db.LockPeerAuthorityRead()
	defer release()
	current, _, err := f.synchronizer.readDesired(f.ctx)
	if err != nil {
		return nil, fmt.Errorf("re-read durable ownership before publication: %w", err)
	}
	keep := make([]int, 0, len(f.keys))
	for i, key := range f.keys {
		if f.stillAuthorized(current, key) {
			keep = append(keep, i)
			continue
		}
		f.withheld = append(f.withheld, key)
	}
	return keep, nil
}

// stillAuthorized reports whether this candidate matches durable intent and no
// authoritative commit since the pass's baseline touched its ownership.
func (f *publicationFence) stillAuthorized(current map[string]desiredPeer, key string) bool {
	want := f.candidates[key]
	now, stillDesired := current[key]
	if !stillDesired || now.peer.AllowedIP != want.peer.AllowedIP || !ownershipAgrees(now.owner, want.owner) {
		return false
	}
	identity := database.PeerAuthorityKey{UserID: want.owner.UserID, ConnectionID: want.owner.ConnectionID}
	return !f.synchronizer.db.PeerAuthoritySuperseded(f.baseline, identity)
}

// withdrawOwners removes every authorization this pass can no longer justify:
// the candidates it prepared and any record still published for a peer it is
// not publishing. Predecessor evidence is retained for each.
func (s *peerSynchronizer) withdrawOwners(candidates map[string]desiredPeer) {
	for _, owner := range s.resolver.Snapshot() {
		if _, keep := candidates[owner.PeerPublicKey]; keep {
			continue
		}
		s.retain(owner)
		s.resolver.Remove(owner.PeerPublicKey)
	}
	for key := range candidates {
		s.resolver.Remove(key)
	}
}

// desiredAuthorityKeys names the durable ownership identities a desired map was
// derived from, so publication can later ask whether any of them changed.
func desiredAuthorityKeys(desired map[string]desiredPeer) []database.PeerAuthorityKey {
	keys := make([]database.PeerAuthorityKey, 0, len(desired))
	for _, want := range desired {
		keys = append(keys, database.PeerAuthorityKey{
			UserID:       want.owner.UserID,
			ConnectionID: want.owner.ConnectionID,
		})
	}
	return keys
}

// retryDurableSessionCloses retries every session row whose durable deletion a
// failed teardown left owed (issue #408 F408-02B). A failure is reported, never
// swallowed: the row stays visible to the active-session and backend consumers
// that read it even though its runtime session is gone.
func (s *peerSynchronizer) retryDurableSessionCloses(ctx context.Context) []error {
	if s.retrySessionCloses == nil {
		return nil
	}
	return s.retrySessionCloses(ctx)
}

// ownershipAgrees reports whether a resolver record and a desired owner are
// the SAME authorization: same peer, same connection, same user, and —
// critically — the same assigned address.
//
// The assigned address is part of the answer, not decoration. A record is
// looked up by the address it authorizes, so a record whose address the
// durable state has since given to a DIFFERENT peer is not agreement even when
// key, connection and user all match: leaving it installed would keep
// authorizing a source IP the durable state has reassigned to someone else.
//
// Both ownership decision sites (the F1 classification and the F2
// fail-closed withdrawal) go through this one predicate on purpose. When they
// were written separately the withdrawal path compared user and connection
// only, and a peer whose address merely MOVED kept its authorization under a
// status failure — the same cross-user attribution F1 exists to prevent.
func ownershipAgrees(published, want ingress.PeerOwnership) bool {
	return published.PeerPublicKey == want.PeerPublicKey &&
		published.UserID == want.UserID &&
		published.ConnectionID == want.ConnectionID &&
		published.IP == want.IP
}

// ownershipUnchanged reports whether the resolver's currently published
// record for this peer's desired address already is the desired ownership
// (issue #391 round 4c, F1). The upstream device says nothing about
// ownership — a peer key and its AllowedIP are byte-identical across a user
// reassignment and across a connection-row recreation — so the resolver is
// the only place the PREVIOUS owner is still observable.
//
// A resolver MISS is NOT proof that the peer is new (issue #408 F408-02). The
// record may have been withdrawn by a pass that could not finish — a failed
// durable read, a failed upstream status, a failed removal — so the retained
// predecessor evidence answers instead. Only a key with no authorization
// history at all in this engine lifetime is treated as unchanged, which is the
// genuine first-install and post-restart case; "unchanged" there means "no
// previous owner to move away from", NOT "already verified".
func (s *peerSynchronizer) ownershipUnchanged(want ingress.PeerOwnership) bool {
	published, tracked := s.resolver.Lookup(want.IP)
	if !tracked {
		prev, retained := s.retainedOwners[want.PeerPublicKey]
		if !retained {
			return true
		}
		return ownershipAgrees(prev, want)
	}
	// A record for this address under a DIFFERENT peer key fails the
	// comparison inside ownershipAgrees: the address now answers for
	// someone else.
	return ownershipAgrees(published, want)
}

// failClosedWithoutStatus withdraws the authorization the durable state no
// longer supports, and retires the Nexus routing sessions that authorization
// backed, WITHOUT consulting the upstream device (issue #391 round 4c, F2).
// It is the fail-closed half of a pass whose Status read failed.
//
// Why this placement is fail-closed: the durable desired set is authoritative
// for WHO may be authorized, and it is available on this path — it is derived
// before the device is ever called. The upstream peer set is not available,
// and this function never guesses it: it makes no AddPeer, RemovePeer or
// verify call, so it cannot install, evict or mis-attribute anything it
// cannot see. Authorization is therefore narrowed to exactly what durable
// state still endorses, and every routing session belonging to a withdrawn or
// reassigned peer is revoked through the same revokeSession callback the
// success path uses (so accounting moves exactly once, under the same
// Service.mu discipline). Peers that remain durably eligible keep their
// ownership and their sessions: a status failure is not a reason to
// disconnect everyone.
//
// On the next successful pass the device converges normally: peers the
// durable state still desires are verified and republished, and the ones it
// no longer desires are removed upstream then. Nothing here needs undoing.
func (s *peerSynchronizer) failClosedWithoutStatus(ctx context.Context, desired map[string]desiredPeer) []error {
	// The installed set is exactly the set of peers that can still authorize
	// a source IP, and unlike the upstream peer set it is fully answerable
	// here. Every record in it that disagrees with the durable desired set is
	// authorization the durable state no longer endorses — either the peer is
	// not desired at all, or it is desired under a different owner — and both
	// are withdrawn.
	withdrawn := make([]string, 0)
	for _, published := range s.resolver.Snapshot() {
		want, stillDesired := desired[published.PeerPublicKey]
		// The SAME predicate the success path classifies with, so the two
		// can never disagree about who is authorized. The assigned address
		// is compared too: a record whose address the durable state has
		// given to another peer is not agreement.
		if stillDesired && ownershipAgrees(published, want.owner) {
			continue
		}
		withdrawn = append(withdrawn, published.PeerPublicKey)
	}
	sort.Strings(withdrawn)
	var failures []error
	for _, key := range withdrawn {
		if owner, tracked := s.resolver.PeekOwnership(key); tracked {
			// The status read failed, so the previous writer could
			// not be proven gone. Keep its authorization evidence and
			// record the retirement obligation, otherwise the next
			// pass would see no resolver entry and no obligation and
			// treat the still-running writer as stable (F408-02).
			s.retain(owner)
			s.markQuiescePending(key)
		}
		if _, tracked := s.resolver.Remove(key); !tracked {
			continue
		}
		if s.revokeSession == nil {
			continue
		}
		if err := s.revokeSession(ctx, key); err != nil {
			s.markRevokePending(key)
			failures = append(failures, fmt.Errorf("revoke session %s: %w", ingress.RedactKey(key), err))
		}
	}
	return failures
}

// crossPrincipalRefusals reports, per peer key, whether authorizing the durable
// peer would republish a credential this engine already issued to a DIFFERENT
// principal (issue #408 F408-03).
//
// The distinction matters: re-adding the same key separates old QUEUED work, it
// does not revoke a credential somebody else still holds. When the durable
// ownership of a key moves to another user, the previous user keeps the private
// key, so authorizing the new owner would hand the previous holder's traffic to
// the new principal — and the new principal's traffic to the previous holder.
// The rule is therefore to refuse the transfer and keep the address closed
// until a DIFFERENT credential is issued; only the same principal (a connection
// replacement or reopen) keeps the writer barrier and is re-authorized.
//
// The predecessor principal is read from the resolver's published record or the
// retained evidence, i.e. from what this engine actually authorized before —
// never inferred from the absence of a record.
func (s *peerSynchronizer) crossPrincipalRefusals(desired map[string]desiredPeer) map[string]error {
	refused := make(map[string]error)
	for key, want := range desired {
		prev, known := s.predecessorOwnership(key)
		if !known || prev.UserID == want.owner.UserID {
			continue
		}
		refused[key] = fmt.Errorf(
			"refusing to re-authorize peer %s for a different user: the credential was issued to the previous owner, which still holds it; issue a new client credential",
			ingress.RedactKey(key),
		)
	}
	return refused
}

// refusalErrors flattens the refusals into a deterministic error list.
func refusalErrors(refused map[string]error) []error {
	keys := make([]string, 0, len(refused))
	for key := range refused {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]error, 0, len(keys))
	for _, key := range keys {
		out = append(out, refused[key])
	}
	return out
}

// sortedKeysOf returns the map's keys in sorted order.
func sortedKeysOf[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
