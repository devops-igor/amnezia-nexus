package vpn

// The mutating half of one reconciliation pass (issue #408): readiness and
// telemetry helpers, and the classify/withdraw/quiesce/re-add/verify sequence
// with its explicit outcome. It lives here rather than in peer_sync.go because
// that file is already over the review size ceiling.

import (
	"context"
	"log"
	"sort"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/clientawg"
)

// ready reports whether the synchronizer holds the collaborators every pass
// needs. s.portal is deliberately not part of it: it is read under s.mu because
// a test may swap it while a pass is running.
func (s *peerSynchronizer) ready() bool {
	return s != nil && s.db != nil && s.resolver != nil
}

// noteInvalidRows logs a change in the number of excluded durable rows, so
// silent filtering stays observable without re-logging the same count.
func (s *peerSynchronizer) noteInvalidRows(invalid int) {
	if invalid > 0 && invalid != s.status.InvalidRows {
		log.Printf("[vpn/peer-sync] excluded %d invalid or conflicting durable portal peer rows", invalid)
	}
}

// appendConfigDrift folds a portal configuration drift into the pass failures.
func appendConfigDrift(failures []error, drift error) []error {
	if drift == nil {
		return failures
	}
	return append(failures, drift)
}

// repairOutcome is what one pass's repair half established, and what the
// publication decision and the next pass's obligations need from it.
type repairOutcome struct {
	// removed lists the retired peer keys whose routing cleanup the caller
	// must still run.
	removed []string
	// quiesced is the set of keys this pass proved retired upstream.
	quiesced map[string]struct{}
	// verifyFailures is empty only when the upstream device matched the
	// durable desired set after the repair.
	verifyFailures []error
	// countsRefreshed reports whether the verification re-read actually
	// succeeded (it decides whether the divergence clock may be re-armed).
	countsRefreshed bool
	// failures collects every repair-side error, including credential
	// refusals, so the caller cannot publish over one.
	failures []error
}

// repairRuntime is the mutating half of a pass. It classifies the upstream peer
// set, withdraws the ownership of every address in transition BEFORE anything
// may be re-authorized, quiesces (revokes and removes) every non-stable peer,
// re-adds what the durable set wants and verifies the result. It never
// publishes: the caller publishes only when it returns no failures.
func (s *peerSynchronizer) repairRuntime(ctx context.Context, desired map[string]desiredPeer, actual map[string]clientawg.PeerStatus) repairOutcome {
	// Classify the upstream peer set, then withdraw the ownership of every
	// address in transition BEFORE any of it is re-authorized.
	refused := s.crossPrincipalRefusals(desired)
	stableActual, retireKeys, handoffKeys := s.classifyActual(actual, desired, refused)
	out := repairOutcome{removed: s.withdrawTransitionOwnership(retireKeys, desired, stableActual)}

	// Retire the previous owner's routing session for every handoff, then
	// quiesce every non-stable upstream peer BEFORE anything may be
	// re-authorized for its address (issue #408 D3): the upstream removal
	// joins the peer's receive worker, so after a successful RemovePeer the
	// old writer can no longer emit plaintext into the portal queue.
	//
	// The obligation is recorded BEFORE the attempt, because it must survive
	// a failed removal: the withdrawal above already erased the resolver
	// record, so the next pass would otherwise see "no previous owner" and
	// classify the still-running old writer as a stable peer.
	for _, key := range handoffKeys {
		s.markQuiescePending(key)
	}
	// A refused credential is retired like any other non-stable peer: its
	// session is revoked and its upstream peer removed, and it is never
	// re-added, so nothing keeps running for an authorization this pass
	// refuses to publish.
	quiesceKeys := append(append([]string(nil), retireKeys...), handoffKeys...)
	quiesceKeys = append(quiesceKeys, sortedKeysOf(refused)...)
	sort.Strings(quiesceKeys)
	removalFailures, quiesced := s.removeDriftedPeers(ctx, quiesceKeys, desired)
	out.quiesced = quiesced
	out.failures = refusalErrors(refused)
	out.failures = append(out.failures, removalFailures...)
	out.failures = append(out.failures, s.addMissingPeers(actual, desired, quiesced, s.blockedAddresses(quiesceKeys, actual, desired, quiesced), refused)...)

	// Verify the upstream device against the desired set (finding 1,
	// steps 5-6): only after verification may ownership be published.
	out.verifyFailures, out.countsRefreshed = s.verifyPeers(desired)
	out.failures = append(out.failures, out.verifyFailures...)
	return out
}
