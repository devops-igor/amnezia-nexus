package vpn

// Ownership-transition quiescence (issue #408). The reconciler must prove an
// old peer's WRITER is gone before its address may be authorized again, and it
// must remember that obligation across passes: the withdrawal step erases the
// resolver record, so a later pass cannot re-derive that a handoff is pending.
// Everything here is called with peerSync.mu held by reconcileNow.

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

// settleQuiesce clears the obligations this pass actually discharged. An entry
// survives unless the pass proved the old writer gone (a successful removal, or
// verified absence from a status read that succeeded) AND — when the peer is
// still desired — that the replacement is present in the VERIFIED upstream
// set. Everything else stays pending, which keeps the address closed.
func (s *peerSynchronizer) settleQuiesce(quiesced map[string]struct{}, actual map[string]clientawg.PeerStatus, desired map[string]desiredPeer, verifyFailures []error, countsRefreshed bool) {
	if len(s.pendingQuiesce) == 0 {
		return
	}
	verified := countsRefreshed && len(verifyFailures) == 0
	for key := range s.pendingQuiesce {
		if _, gone := quiesced[key]; !gone {
			if _, present := actual[key]; present {
				// The peer is still on the device and this pass did
				// not remove it: the old writer is still running.
				continue
			}
		}
		if _, stillDesired := desired[key]; stillDesired && !verified {
			// Quiesced, but the replacement is not verified yet, so the
			// address must stay closed and the obligation must stay live
			// (the next pass re-adds and re-verifies).
			continue
		}
		delete(s.pendingQuiesce, key)
	}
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
// authorized for an address it must vacate.
func (s *peerSynchronizer) addMissingPeers(actual map[string]clientawg.PeerStatus, desired map[string]desiredPeer, reAdd map[string]struct{}, blocked map[netip.Addr]struct{}) []error {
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
		if exists && have.AllowedIP == want.peer.AllowedIP && !mustRestore {
			continue
		}
		if _, closed := blocked[want.owner.IP]; closed {
			failures = append(failures, fmt.Errorf("add peer %s: address %s still held by an unquiesced predecessor", ingress.RedactKey(key), want.owner.IP))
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
