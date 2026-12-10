package vpn

// Ownership-transition quiescence (issue #408). The reconciler must prove an
// old peer's WRITER is gone before its address may be authorized again, and it
// must remember that obligation across passes: the withdrawal step erases the
// resolver record, so a later pass cannot re-derive that a handoff is pending.
// Everything here is called with peerSync.mu held by reconcileNow.
//
// Two kinds of memory live here, and they are deliberately separate:
//
//   - pendingQuiesce: this key's predecessor writer (and, where it gates the
//     handoff, its routing session) is not yet PROVEN retired. An address with
//     a pending key must not be published.
//   - retainedOwners: the last authorization evidence for a key whose resolver
//     record was withdrawn. A resolver MISS is not proof that a peer is new —
//     the record may have been withdrawn by a pass that could not finish — so
//     this is what a later pass compares the durable intent against.
//
// Keeping the second is what stops a failed pass from turning a still-running
// predecessor into a "stable" peer on recovery (F408-02).

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sort"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/ingress"
)

// quiescePending reports whether the key has an outstanding predecessor
// obligation (issue #408): a previous pass began a handoff for it and did not
// prove the old writer gone.
func (s *peerSynchronizer) quiescePending(key string) bool {
	_, pending := s.pendingQuiesce[key]
	return pending
}

// markQuiescePending records the obligation before the removal is attempted,
// so a failed or interrupted pass cannot make a later one mistake the
// still-running old writer for a stable peer.
func (s *peerSynchronizer) markQuiescePending(key string) {
	if s.pendingQuiesce == nil {
		s.pendingQuiesce = make(map[string]struct{})
	}
	s.pendingQuiesce[key] = struct{}{}
}

// retain records the last authorization evidence for a peer whose record is
// about to leave the resolver. It says "this key was last authorized for THIS
// owner" and survives every withdrawal and failure path, so a later pass never
// has to treat a missing resolver entry as proof of a new peer.
func (s *peerSynchronizer) retain(owner ingress.PeerOwnership) {
	if owner.PeerPublicKey == "" {
		return
	}
	if s.retainedOwners == nil {
		s.retainedOwners = make(map[string]ingress.PeerOwnership)
	}
	s.retainedOwners[owner.PeerPublicKey] = owner
}

// retainOwners records predecessor evidence for a whole published snapshot.
func (s *peerSynchronizer) retainOwners(owners []ingress.PeerOwnership) {
	for _, owner := range owners {
		s.retain(owner)
	}
}

// predecessorOwnership answers "who was this key last authorized for?" from
// the two independent sources that can still answer after a withdrawal: the
// resolver's published record, and the retained evidence a previous pass left
// behind. It reports false only when the key has no authorization history at
// all in this engine lifetime, which is the genuine first-install and
// post-restart case.
func (s *peerSynchronizer) predecessorOwnership(key string) (ingress.PeerOwnership, bool) {
	if published, ok := s.resolver.PeekOwnership(key); ok {
		return published, true
	}
	prev, ok := s.retainedOwners[key]
	return prev, ok
}

// settleRetained drops the predecessor evidence this pass DISCHARGED. A key
// this pass PUBLISHED has just been installed after the upstream device was
// verified and, when the authorization differed, after the predecessor writer
// was removed and joined, so the evidence has served its purpose. A key that is
// no longer desired is dropped once it is verifiably absent upstream; while it
// is still on the device the removal is the proof and pendingQuiesce keeps the
// address closed until it lands.
//
// Evidence for a still-desired key this pass did NOT publish is kept: the peer
// may be closed because its repair is incomplete, and the next pass must still
// be able to tell "this key was authorized for that principal" from "this key
// is new" (issue #408 F408-05).
//
// Dropping the evidence here does NOT drop the credential's principal: what is
// settled is the WRITER-BARRIER evidence of a transition that is over. Which
// principal the credential was issued to is recorded durably and write-once at
// the point the pair is first read (peer_credential_principals, see
// peer_sync_credential.go), and teardown never removes it, so the
// cross-principal refusal still knows the previous principal after this map has
// forgotten it (issue #408 F408-06).
func (s *peerSynchronizer) settleRetained(desired map[string]desiredPeer, actual map[string]clientawg.PeerStatus, published map[string]struct{}) {
	for key := range s.retainedOwners {
		if _, ok := published[key]; ok {
			delete(s.retainedOwners, key)
			continue
		}
		if _, stillDesired := desired[key]; stillDesired {
			continue
		}
		if _, present := actual[key]; present {
			continue
		}
		delete(s.retainedOwners, key)
	}
}

// markRevokePending records that a key's routing session could not be retired.
// The session teardown gates the handoff, so the obligation has to outlive the
// pass that failed it (F408-02): a later pass retries it before publication.
func (s *peerSynchronizer) markRevokePending(key string) {
	if s.pendingRevoke == nil {
		s.pendingRevoke = make(map[string]struct{})
	}
	s.pendingRevoke[key] = struct{}{}
}

// revokePending reports whether the key still owes a routing-session teardown.
func (s *peerSynchronizer) revokePending(key string) bool {
	_, pending := s.pendingRevoke[key]
	return pending
}

// retryPendingRevokes retries every routing-session teardown an earlier pass
// could not complete. Each success clears the obligation; each failure is
// returned so the pass cannot publish over an unretired session.
func (s *peerSynchronizer) retryPendingRevokes(ctx context.Context) []error {
	if len(s.pendingRevoke) == 0 || s.revokeSession == nil {
		return nil
	}
	keys := make([]string, 0, len(s.pendingRevoke))
	for key := range s.pendingRevoke {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var failures []error
	for _, key := range keys {
		if err := s.revokeSession(ctx, key); err != nil {
			failures = append(failures, fmt.Errorf("retry revoke session %s: %w", ingress.RedactKey(key), err))
			continue
		}
		delete(s.pendingRevoke, key)
	}
	return failures
}

// settleQuiesce clears the obligations this pass actually discharged. An entry
// survives unless the pass proved the old writer gone (a successful removal, or
// verified absence from a status read that succeeded) AND — when the peer is
// still desired — that the REPLACEMENT for that same key is present in the
// verified upstream set. Everything else stays pending, which keeps the address
// closed.
//
// The replacement proof is per key, not a property of the whole set: a
// different peer's unresolved divergence must not hold this handoff open
// (issue #408 F408-05).
func (s *peerSynchronizer) settleQuiesce(quiesced map[string]struct{}, actual map[string]clientawg.PeerStatus, desired map[string]desiredPeer, present map[string]clientawg.PeerStatus) {
	if len(s.pendingQuiesce) == 0 {
		return
	}
	for key := range s.pendingQuiesce {
		if s.revokePending(key) {
			// The writer barrier may be proven, but the routing
			// session that gated the handoff was not retired and is
			// retried by a later pass: the obligation survives.
			continue
		}
		if _, gone := quiesced[key]; !gone {
			if _, stillPresent := actual[key]; stillPresent {
				// The peer is still on the device and this pass did
				// not remove it: the old writer is still running.
				continue
			}
		}
		if want, stillDesired := desired[key]; stillDesired && !assignmentPresent(present, want) {
			// Quiesced, but the replacement is not verified yet, so the
			// address must stay closed and the obligation must stay live
			// (the next pass re-adds and re-verifies).
			continue
		}
		delete(s.pendingQuiesce, key)
	}
}

// assignmentPresent reports whether the verified upstream set holds this peer
// with exactly the assignment durable state wants.
func assignmentPresent(present map[string]clientawg.PeerStatus, want desiredPeer) bool {
	have, ok := present[want.peer.PublicKey]
	return ok && have.AllowedIP == want.peer.AllowedIP
}

// blockedAddresses reports the addresses whose predecessor writer is NOT
// proven gone in this pass: the address the stale peer still occupies, and the
// address the desired peer is meant to take. Nothing may be added for such an
// address, so a failed removal can never be papered over by installing a
// replacement next to (or on top of) the writer it was supposed to replace.
func (s *peerSynchronizer) blockedAddresses(keys []string, actual map[string]clientawg.PeerStatus, desired map[string]desiredPeer, quiesced map[string]struct{}) map[netip.Addr]struct{} {
	blocked := make(map[netip.Addr]struct{})
	for _, key := range keys {
		if _, ok := quiesced[key]; ok {
			continue
		}
		if have, present := actual[key]; present {
			blocked[have.AllowedIP.Addr()] = struct{}{}
		}
		if want, ok := desired[key]; ok {
			blocked[want.owner.IP] = struct{}{}
		}
	}
	return blocked
}

// removeDriftedPeers retires the upstream peers whose writer must not outlive
// this pass: every key the caller classified as non-stable (not desired at
// all, desired with a different AllowedIP, or a same-key ownership handoff).
//
// For each key the Nexus routing session is revoked first (so nothing can be
// admitted or forwarded under the old authorization), then the upstream peer is
// removed. On the pinned engine, a successful RemovePeer stops and joins the
// peer's receive worker and zeroes its key material, so its return value is the
// WRITER BARRIER this fence needs: after it returns nil (or reports the peer
// already absent) the old writer can no longer emit plaintext into the portal
// queue. The returned map is exactly that proof, per key — the caller may not
// re-authorize an address whose key is not in it.
func (s *peerSynchronizer) removeDriftedPeers(ctx context.Context, keys []string, desired map[string]desiredPeer) ([]error, map[string]struct{}) {
	var failures []error
	quiesced := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		_, currentlyDesired := desired[key]
		if s.revokeSession != nil {
			if err := s.revokeSession(ctx, key); err != nil {
				failures = append(failures, fmt.Errorf("revoke session %s: %w", ingress.RedactKey(key), err))
				// The teardown gates the handoff, so the obligation
				// outlives this pass and a later one retries it.
				s.markRevokePending(key)
			} else {
				delete(s.pendingRevoke, key)
			}
		}
		err := s.portal.RemovePeer(key)
		if err != nil && errors.Is(err, clientawg.ErrPeerNotFound) {
			// The device no longer holds this peer: it was removed
			// earlier, which already joined its writers. Verified
			// absence is acceptable evidence; a real removal error is
			// not.
			err = nil
		}
		if err != nil {
			if currentlyDesired {
				s.status.UpdateFailures++
			} else {
				s.status.RemoveFailures++
			}
			failures = append(failures, fmt.Errorf("remove peer %s: %w", ingress.RedactKey(key), err))
			continue
		}
		quiesced[key] = struct{}{}
	}
	return failures, quiesced
}

// addMissingPeers installs every desired peer the device does not already hold
// with its exact assignment, re-adding the peers this pass removed for a
// same-key handoff (the re-add half of remove/join/re-add).
//
// It refuses any address in blocked: that set is the caller's statement that
// the predecessor writer for the address is not proven gone, and installing a
// replacement there would either fail upstream or leave the stale writer
// authorized for an address it must vacate. A peer in refused is never added:
// that credential belongs to another principal (issue #408 F408-03).
func (s *peerSynchronizer) addMissingPeers(actual map[string]clientawg.PeerStatus, desired map[string]desiredPeer, reAdd map[string]struct{}, blocked map[netip.Addr]struct{}, refused map[string]error) []error {
	var failures []error
	keys := make([]string, 0, len(desired))
	for key := range desired {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		want := desired[key]
		have, exists := actual[key]
		_, mustRestore := reAdd[key]
		_, denied := refused[key]
		_, closed := blocked[want.owner.IP]
		install, blocked := installDecision(have, exists, want, mustRestore, denied, closed)
		if blocked {
			failures = append(failures, fmt.Errorf("add peer %s: address %s still held by an unquiesced predecessor", ingress.RedactKey(key), want.owner.IP))
		}
		if !install {
			continue
		}
		if err := s.portal.AddPeer(want.peer); err != nil {
			if exists {
				s.status.UpdateFailures++
			} else {
				s.status.AddFailures++
			}
			failures = append(failures, fmt.Errorf("add peer %s: %w", ingress.RedactKey(key), err))
		}
	}
	return failures
}

// installDecision answers whether one desired peer must be installed and whether
// its address is closed. It is the whole policy of the add half in one place: an
// exact match is left alone, a refused credential is never installed, and an
// address whose predecessor is not proven gone stays closed and is reported
// (issue #408 D3, F408-03).
func installDecision(have clientawg.PeerStatus, exists bool, want desiredPeer, mustRestore, denied, closed bool) (install bool, blocked bool) {
	if exists && have.AllowedIP == want.peer.AllowedIP && !mustRestore {
		return false, false
	}
	if denied {
		return false, false
	}
	if closed {
		return false, true
	}
	return true, false
}
