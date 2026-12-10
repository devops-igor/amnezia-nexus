package vpn

// The mutating half of one reconciliation pass (issue #408): readiness and
// telemetry helpers, and the classify/withdraw/quiesce/re-add/verify sequence
// with its explicit outcome. It lives here rather than in peer_sync.go because
// that file is already over the review size ceiling.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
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

// The publication-window seams. They are setters rather than plain field
// writes because the notify worker may be inside reconcileNow (which holds s.mu
// for the whole pass) at any moment; each takes effect on the next pass. They
// live here, beside the pass's mutating half, to keep peer_sync.go from growing
// past its review ceiling.

// setPrePublishHookForTest installs the seam invoked immediately before the
// fenced publication (after the pass repaired the device, before the admission
// and authority fences are taken), so a test can commit a REAL durable change
// in exactly that window (issue #408 F408-04). Call it before the pass it
// should govern.
func (s *peerSynchronizer) setPrePublishHookForTest(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prePublishHook = fn
}

// setPreSwapHookForTest installs the seam invoked INSIDE the publication's
// durable-authority exclusion, between the decision's final durable read and
// the map swap, so a test can prove a writer cannot commit in that interval
// (issue #408 F408-04). Call it before the pass it should govern.
func (s *peerSynchronizer) setPreSwapHookForTest(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.preSwapHook = fn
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
	// refusals, so the publication decision cannot miss one.
	failures []error
	// stable is every upstream peer whose published ownership already
	// matched durable intent (no transition this pass), and present is the
	// post-repair upstream set when the verification read succeeded. They
	// are what the per-peer publication decision needs: a peer may be
	// (re)authorized when it is stable or when its exact assignment is
	// verified present, so one peer's failure never withholds another's
	// (issue #408 F408-05).
	stable  map[string]clientawg.PeerStatus
	present map[string]clientawg.PeerStatus
	// blocked is the set of addresses whose predecessor writer is not proven
	// gone; nothing on them may be published.
	blocked map[netip.Addr]struct{}
	// owedAddresses is the set of addresses whose predecessor SESSION ROW still
	// owes a durable delete (issue #408 F408-02B). The obligation is recorded
	// against the address because the lease can move to a different credential
	// while the row that cannot be deleted still belongs to the retired key.
	// Such an address may be installed upstream but must not be published, so
	// the successor stays unauthorized until the row is verifiably absent.
	owedAddresses map[netip.Addr]struct{}
	// refused is the set of credentials this pass refuses to republish for a
	// different principal.
	refused map[string]error
}

// repairRuntime is the mutating half of a pass. It classifies the upstream peer
// set, withdraws the ownership of every address in transition BEFORE anything
// may be re-authorized, quiesces (revokes and removes) every non-stable peer,
// re-adds what the durable set wants and verifies the result. It never
// publishes: the caller publishes only what this pass independently proved.
func (s *peerSynchronizer) repairRuntime(ctx context.Context, desired map[string]desiredPeer, actual map[string]clientawg.PeerStatus, principals map[string]string) repairOutcome {
	// Classify the upstream peer set, then withdraw the ownership of every
	// address in transition BEFORE any of it is re-authorized.
	refused := s.crossPrincipalRefusals(desired, principals)
	stableActual, retireKeys, handoffKeys := s.classifyActual(actual, desired, refused)
	out := repairOutcome{removed: s.withdrawTransitionOwnership(retireKeys, desired, stableActual), stable: stableActual, refused: refused}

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
	out.blocked = s.blockedAddresses(quiesceKeys, actual, desired, quiesced)
	out.failures = append(out.failures, s.addMissingPeers(actual, desired, quiesced, out.blocked, refused)...)

	// Verify the upstream device against the desired set (finding 1,
	// steps 5-6): only after verification may ownership be published.
	verify := s.verifyPeers(desired, refused)
	out.verifyFailures, out.countsRefreshed, out.present = verify.failures, verify.refreshed, verify.present
	out.failures = append(out.failures, out.verifyFailures...)
	return out
}

// verifyOutcome is what the post-repair device read established.
type verifyOutcome struct {
	// present is the upstream peer set from the re-read, when it succeeded.
	// It is the per-peer proof the publication decision and the handoff
	// settlement need.
	present map[string]clientawg.PeerStatus
	// refreshed reports whether the re-read SUCCEEDED, and therefore whether
	// s.status.ActualPeers was actually refreshed from the device (issue
	// #424 round 6, finding 1). A caller that maintains the divergence clock
	// must not re-evaluate it on a false here, because the counts it would
	// read were never refreshed.
	refreshed bool
	// failures lists the ways the upstream device still differs from the
	// durable desired set after the repair.
	failures []error
}

// verifyPeers re-reads the upstream device after the repair and compares it
// against the durable desired set.
//
// A credential this pass deliberately refused is EXCLUDED from the comparison:
// it is never installed, so requiring the device to hold it would turn one
// known per-peer quarantine into a whole-pass verification failure — which is
// what made a single refused peer fatal to startup (issue #408). A
// refused peer that is nonetheless still present is reported, because that
// means its removal did not take effect.
func (s *peerSynchronizer) verifyPeers(desired map[string]desiredPeer, refused map[string]error) verifyOutcome {
	after, err := s.portal.Status()
	if err != nil {
		return verifyOutcome{failures: []error{err}}
	}
	s.status.ActualPeers = len(after.Peers)
	present := make(map[string]clientawg.PeerStatus, len(after.Peers))
	for _, peer := range after.Peers {
		present[peer.PublicKey] = peer
	}
	var failures []error
	if len(after.Peers) != len(desired)-len(refused) {
		failures = append(failures, errors.New("upstream peer count differs from durable state"))
	}
	for _, peer := range after.Peers {
		if _, denied := refused[peer.PublicKey]; denied {
			failures = append(failures, errors.New("refused peer still present upstream after removal"))
			break
		}
		want, ok := desired[peer.PublicKey]
		if !ok || want.peer.AllowedIP != peer.AllowedIP {
			failures = append(failures, errors.New("upstream peer assignment differs from durable state"))
			break
		}
	}
	return verifyOutcome{present: present, refreshed: true, failures: failures}
}

// reconcileDivergenceAfterVerify re-evaluates the divergence clock once the
// post-repair counts are known. It is a method rather than an inline branch
// only so reconcileNow's cyclomatic complexity does not grow for what is a
// single lifecycle call; the behavior and the reasoning are exactly as
// documented at the call site.
func (s *peerSynchronizer) reconcileDivergenceAfterVerify(countsRefreshed bool) {
	if !countsRefreshed {
		return
	}
	s.noteDivergenceState(s.now())
}

// finishPass runs the settlement, cleanup and publication half of one pass and
// returns everything that failed. Publication is per peer (issue #408 F408-05):
// a peer this pass proved — stable and unchanged, or installed and verified —
// is published even when another peer's repair failed, and a peer whose
// transition is unresolved stays closed instead of stranding its siblings. The
// authority fence then re-checks each candidate against durable state at the
// mutation boundary before it may be installed (issue #408 F408-02A).
func (s *peerSynchronizer) finishPass(ctx context.Context, desired map[string]desiredPeer, actual map[string]clientawg.PeerStatus, repair repairOutcome, configDrift error) []error {
	failures := append(repair.failures, s.retryPendingRevokes(ctx)...)
	failures = append(failures, s.retryDurableSessionCloses(ctx)...)
	s.settleQuiesce(repair.quiesced, actual, desired, repair.present)

	// Desired-set-driven Nexus routing cleanup (finding 4): independent of
	// upstream peer presence. A missing upstream peer must never suppress
	// Nexus session/route/accounting cleanup.
	failures = append(failures, s.cleanupOrphanedRouting(ctx, desired, repair.removed)...)
	failures = appendConfigDrift(failures, configDrift)

	// The owed-close addresses are read AFTER the retry above, so a pass that
	// finally deleted the predecessor row publishes the successor in the same
	// pass, and one that did not keeps exactly that address unauthorized
	// (issue #408 F408-02B).
	repair.owedAddresses = s.owedCloseAddresses()
	candidates, withheld := s.publishCandidates(desired, repair)
	published, publishErr := s.publishDesired(ctx, candidates)
	if publishErr != nil {
		failures = append(failures, publishErr)
	}
	s.settleRetained(desired, actual, published)
	if len(withheld) != 0 && len(failures) == 0 {
		// A peer was withheld without any repair error explaining it: report
		// that rather than a success that silently left an address closed.
		failures = append(failures, fmt.Errorf("publication withheld for peers without independent verification: %v", withheld))
	}
	return failures
}
