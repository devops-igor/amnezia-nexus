package vpn

// Ownership decisions and publication for the portal peer reconciler
// (issue #408): the predicates that decide whether a published authorization
// still matches durable intent, whether a reused credential may be republished
// across principals, and what a failed or superseded pass may publish. They
// live together so the two ends of a transition cannot drift.

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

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
		if _, owed := repair.owedAddresses[want.owner.IP]; owed {
			// The predecessor session row at this address still owes a
			// durable delete. The obligation follows the ADDRESS, not the
			// key that was retired (issue #408 F408-02B): once the lease
			// moves to a different credential the successor would
			// otherwise be published while the old row still reads
			// connected to every durable consumer.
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
// The resolver holds every affected address's admission fence while the
// publication decision runs, and the decision holds the database's authority
// read lock across BOTH its final durable read and the map swap (the plan
// commits the swap before returning, so the swap is a continuation of that
// critical section). No admission and no access change can therefore interleave
// between the last durable read and the map it authorizes. A candidate is
// withheld — and therefore closed, because the installed set does not contain it
// — when durable intent no longer matches it.
//
// The incarnation a candidate continues under is bound to the authority of the
// publication that installed it, not to the pass that happens to run next: an
// authoritative commit since that publication forces a FRESH incarnation even
// when the durable values are identical again, so a disable/restore coalesced
// into a later pass cannot keep a token that was live across the invalidation.
//
// Every candidate's published record is retained as predecessor evidence first,
// so the next pass compares against what was actually authorized instead of
// treating a withheld peer as new. The returned set is exactly what this pass
// published; it is empty (with an error) when the decision could not be made at
// all, in which case the pass fails closed and withdraws what it would otherwise
// have authorized.
func (s *peerSynchronizer) publishDesired(ctx context.Context, candidates map[string]desiredPeer, evidence *receiptPassEvidence) (map[string]struct{}, error) {
	keys := sortedKeysOf(candidates)
	owners := s.retainCandidates(candidates, keys)

	fence := &publicationFence{synchronizer: s, ctx: ctx, keys: keys, candidates: candidates, receipts: evidence}
	if s.prePublishHook != nil {
		s.prePublishHook()
	}
	if publishErr := s.resolver.ReplaceFenced(owners, fence.plan); publishErr != nil {
		// The decision could not be made, so nothing this pass would have
		// published is justified. The published map itself is untouched by
		// an aborted decision, so withdraw explicitly (fail closed).
		s.withdrawOwners(candidates)
		return nil, publishErr
	}
	s.recordPublishedAuthority(fence)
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
// durable-authority state observed under the publication exclusion, and the
// candidates the final read withdrew.
type publicationFence struct {
	receipts     *receiptPassEvidence
	synchronizer *peerSynchronizer
	ctx          context.Context
	keys         []string
	candidates   map[string]desiredPeer
	withheld     []string
	// authorityNow is the ledger as of this publication, captured under the
	// same exclusion that still covers the map swap.
	authorityNow database.PeerAuthorityBaseline
	// selected is what this publication installed, recorded for the
	// per-identity binding the next pass compares against.
	selected []int
}

// plan is the publication decision. It runs inside the resolver's address
// fences AND holds the database's authority read lock from its final durable
// read until commit has installed the map, so the evidence and the map it
// authorizes are one critical section (issue #408 F408-02A).
func (f *publicationFence) plan(commit func(ingress.Publication) error) error {
	release := f.synchronizer.db.LockPeerAuthorityRead()
	defer release()
	ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
	defer cancel()
	current, _, err := f.synchronizer.readDesired(ctx)
	if err != nil {
		return fmt.Errorf("re-read durable ownership before publication: %w", err)
	}
	final, err := f.readReceiptTargets()
	if err != nil {
		return err
	}
	f.authorityNow = f.synchronizer.db.PeerAuthorityBaseline(desiredAuthorityKeys(f.candidates))
	if f.synchronizer.preSwapHook != nil {
		f.synchronizer.preSwapHook()
	}
	var selected, refresh []int
	for i, key := range f.keys {
		if !f.stillAuthorized(current, key) {
			f.withheld = append(f.withheld, key)
			continue
		}
		selected = append(selected, i)
		if f.invalidatedSincePublication(key) {
			refresh = append(refresh, i)
		}
	}
	if err := commit(ingress.Publication{Selected: selected, Refresh: refresh}); err != nil {
		return err
	}
	f.selected = selected
	f.settleReceipts(current, final)
	return nil
}

// stillAuthorized reports whether this candidate still matches the durable
// intent read under the publication exclusion.
func (f *publicationFence) stillAuthorized(current map[string]desiredPeer, key string) bool {
	want := f.candidates[key]
	now, stillDesired := current[key]
	return stillDesired && now.peer.AllowedIP == want.peer.AllowedIP && ownershipAgrees(now.owner, want.owner)
}

// invalidatedSincePublication reports whether an authoritative commit touched
// this candidate's ownership identity SINCE the publication that installed the
// authorization now in service.
//
// This, not a baseline captured at the start of the pass, is what binds a
// retained authorization to its own authority (issue #408 F408-02A). A pass
// baseline is captured after any earlier commit has already happened, so a
// disable/restore coalesced into this pass leaves the baseline holding the
// post-restore revision: value and revision both "match" the snapshot, and the
// incarnation that was live across the invalidation would be preserved. A
// baseline retained from the publication itself still carries the pre-loss
// revision, so the same comparison sees the invalidation.
//
// A candidate this engine has never published has no served incarnation to
// preserve — its token was minted when it was first installed in this lifetime
// (startup load) or is about to be — so there is nothing to invalidate.
func (f *publicationFence) invalidatedSincePublication(key string) bool {
	want := f.candidates[key]
	identity := database.PeerAuthorityKey{UserID: want.owner.UserID, ConnectionID: want.owner.ConnectionID}
	published, ok := f.synchronizer.publishedAuthority[identity]
	if !ok {
		return false
	}
	return f.synchronizer.db.PeerAuthoritySuperseded(published, identity)
}

// recordPublishedAuthority binds every identity this publication installed to
// the authority state it was installed under, so the NEXT publication can ask
// whether anything invalidated the authorization in service since (issue #408
// F408-02A). The set is exactly this pass's published identities: anything else
// is no longer installed, so it has no incarnation to carry forward.
func (s *peerSynchronizer) recordPublishedAuthority(f *publicationFence) {
	published := make(map[database.PeerAuthorityKey]database.PeerAuthorityBaseline, len(f.selected))
	for _, i := range f.selected {
		want := f.candidates[f.keys[i]]
		identity := database.PeerAuthorityKey{UserID: want.owner.UserID, ConnectionID: want.owner.ConnectionID}
		published[identity] = f.authorityNow
	}
	s.publishedAuthority = published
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

// owedCloseAddresses reports the addresses a failed durable session delete
// still holds (issue #408 F408-02B).
//
// The obligation is recorded against the ADDRESS as well as the row, because a
// lease can move to a different credential while the row that cannot be deleted
// still belongs to the retired key. Excluding only the retired KEY would then
// publish the successor at that address while the predecessor row still reads
// connected to every durable consumer. Excluding the address keeps exactly that
// address withheld — and nothing else — until the retry proves the row absent.
func (s *peerSynchronizer) owedCloseAddresses() map[netip.Addr]struct{} {
	if s.closeOwedAddresses == nil {
		return nil
	}
	owed := make(map[netip.Addr]struct{})
	for _, text := range s.closeOwedAddresses() {
		if ip, err := netip.ParseAddr(text); err == nil && ip.Is4() {
			owed[ip] = struct{}{}
		}
	}
	return owed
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
// The predecessor principal is read from the durable credential-principal
// record, the resolver's published record and the retained evidence — i.e. from
// what this installation actually issued the credential to, never inferred from
// the absence of a record (issue #408 F408-06). The durable record is what
// answers after the temporary teardown evidence has been settled, so a
// credential released by one principal is still refused for another long after
// its peer, session and connection rows are gone.
func (s *peerSynchronizer) crossPrincipalRefusals(desired map[string]desiredPeer, principals map[string]string) map[string]error {
	refused := make(map[string]error)
	for key, want := range desired {
		prev, known := s.predecessorOwnership(key)
		if !credentialConflictsPrincipal(key, want.owner.UserID, principals, prev, known) {
			continue
		}
		refused[key] = fmt.Errorf(
			"refusing to re-authorize peer %s for a different user: the credential was issued to the previous owner, which still holds it; issue a new client credential",
			ingress.RedactKey(key),
		)
	}
	return refused
}

// refusalErrors flattens the refusals into a deterministic error list, each
// carrying the quarantine marker so a startup path can tell a deliberate
// per-peer denial from an uncertain failure (issue #408).
func refusalErrors(refused map[string]error) []error {
	keys := make([]string, 0, len(refused))
	for key := range refused {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]error, 0, len(keys))
	for _, key := range keys {
		out = append(out, peerQuarantineError{err: refused[key]})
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
