package vpn

// Ownership decisions and publication for the portal peer reconciler
// (issue #408): the predicates that decide whether a published authorization
// still matches durable intent, whether a reused credential may be republished
// across principals, and what a failed or superseded pass may publish. They
// live together so the two ends of a transition cannot drift.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/ingress"
)

// publishDesired republishes the desired ownership map only while the durable
// intent behind it is still current. The pass reads durable state, repairs the
// upstream device and verifies it, which takes long enough for an access change
// to commit in the middle; publishing the snapshot captured at the start would
// then authorize an owner the durable state has already replaced, and the
// misplaced authorization would stand until the next pass.
//
// The re-read is deliberately a full re-derivation compared field by field, not
// a "did anything change?" flag: a change and a change-back inside the window
// must publish the state the durable store actually holds, while any surviving
// difference defers publication and leaves the affected addresses closed until
// the next pass (fail closed, never a partial publish).
//
// The residual window is the instant between this read and Replace. Closing it
// completely needs a durable revision compared inside the publishing
// transaction, which this surface does not have; the window is reduced from a
// whole reconciliation pass to a single in-memory swap, and a commit that lands
// inside it is repaired by the next pass while the interposed owner is never
// published.
func (s *peerSynchronizer) publishDesired(ctx context.Context, desired map[string]desiredPeer) error {
	current, _, err := s.readDesired(ctx)
	if err != nil {
		// The intent behind this pass can no longer be confirmed, so
		// nothing it would publish is justified. Close what it was about
		// to authorize and let the next pass re-establish it.
		s.closeSuperseded(desired, nil)
		return fmt.Errorf("re-read durable ownership before publication: %w", err)
	}
	if len(current) != len(desired) {
		s.closeSuperseded(desired, current)
		return errors.New("durable ownership changed during reconciliation; publication deferred")
	}
	for key, want := range desired {
		now, ok := current[key]
		if !ok || now.peer.AllowedIP != want.peer.AllowedIP || !ownershipAgrees(now.owner, want.owner) {
			s.closeSuperseded(desired, current)
			return fmt.Errorf("durable ownership of peer %s changed during reconciliation; publication deferred", ingress.RedactKey(key))
		}
	}
	owners := make([]ingress.PeerOwnership, 0, len(desired))
	for _, entry := range desired {
		owners = append(owners, entry.owner)
	}
	return s.resolver.Replace(owners)
}

// closeSuperseded withdraws the authorization for every address this pass can
// no longer justify, and keeps the withdrawn owner as predecessor evidence.
// current is the freshest durable intent (nil when it could not be re-read):
// a peer still desired under the same authorization and address keeps its
// published record and nothing else does.
func (s *peerSynchronizer) closeSuperseded(desired map[string]desiredPeer, current map[string]desiredPeer) {
	for key, want := range desired {
		now, stillDesired := current[key]
		if stillDesired && now.peer.AllowedIP == want.peer.AllowedIP && ownershipAgrees(now.owner, want.owner) {
			continue
		}
		if owner, tracked := s.resolver.PeekOwnership(key); tracked {
			s.retain(owner)
			s.resolver.Remove(key)
			continue
		}
		// The key may not be the one currently published on the address
		// (an address swap, or a key the pass never got to publish).
		for _, owner := range s.resolver.FilterIPs([]netip.Addr{want.owner.IP}) {
			s.retain(owner)
			s.resolver.Remove(owner.PeerPublicKey)
		}
	}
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
