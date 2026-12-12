package ingress

// The admission/operation fence (issue #408 F408-01).
//
// A per-address authorization token alone cannot fence an admission that
// already PASSED the read: a withdrawal that only deletes the map entry leaves
// a packet which read the old token free to finish admitting, registering,
// enqueueing, charging and refreshing liveness after the address closed.
//
// Every address therefore also owns an addrGate, and the two sides take it in
// the same order:
//
//	admission:  gate.RLock -> Authorize (map read) ... all effects ... release
//	withdrawal: gate.Lock  -> map mutation -> release
//
// EnterAuthorization is the admission side; Remove, Update and Replace take the
// exclusive side before they mutate. The gate defines the linearization point
// of an ownership transition: an admission that entered before it completes its
// effects before the transition commits, and every admission that starts after
// the mutation fails the fence and stops before any effect.
//
// The gate is per address, so a transition on one address never waits for
// another address's in-flight work. Mutations never perform I/O while holding
// it: the slow half of a handoff (revoking a session, joining the upstream
// writer) happens outside, in the reconciler.
//
// The gate is deliberately NOT taken by Authorize or by the write-boundary
// stamper: an I/O path that stamps a packet must never block on an in-flight
// dispatch. A packet stamped just before a withdrawal carries the retiring
// token and is dropped at admission, which is the intended outcome.

import (
	"net/netip"
	"sort"
	"sync"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/virtualtun"
)

// addrGate is one address's admission/operation fence: shared for the whole
// admission-to-dispatch path, exclusive for a withdrawal or a publication.
type addrGate struct {
	mu sync.RWMutex
}

// gateFor returns the address's fence, creating it on first use. Gates are
// never removed: the set is bounded by the addresses the resolver has ever
// published, which is the portal subnet, and dropping one would let a fresh
// gate exist while an admission still holds the old one's read side.
func (r *Resolver) gateFor(ip netip.Addr) *addrGate {
	r.gateMu.Lock()
	defer r.gateMu.Unlock()
	g := r.gates[ip]
	if g == nil {
		g = &addrGate{}
		r.gates[ip] = g
	}
	return g
}

// lockAddresses takes the exclusive admission/operation fence for every listed
// address (deduplicated, taken in address order so concurrent callers cannot
// deadlock) and returns the release function. It is the withdrawal/publication
// side of the fence; see EnterAuthorization.
func (r *Resolver) lockAddresses(addrs []netip.Addr) func() {
	uniq := make(map[netip.Addr]struct{}, len(addrs))
	ordered := make([]netip.Addr, 0, len(addrs))
	for _, ip := range addrs {
		if _, seen := uniq[ip]; seen {
			continue
		}
		uniq[ip] = struct{}{}
		ordered = append(ordered, ip)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Less(ordered[j]) })
	gates := make([]*addrGate, 0, len(ordered))
	for _, ip := range ordered {
		g := r.gateFor(ip)
		g.mu.Lock()
		gates = append(gates, g)
	}
	return func() {
		for i := len(gates) - 1; i >= 0; i-- {
			gates[i].mu.Unlock()
		}
	}
}

// EnterAuthorization is the admission side of the address fence: it takes the
// address's shared fence and returns the owner, incarnation and release
// function of ONE authorization read. The owner and token stay valid for as
// long as the caller holds the fence, and no withdrawal or publication for
// that address can commit until release is called — which is exactly the
// guarantee admission, registration, submission, accounting and the liveness
// refresh need (issue #408 F408-01).
//
// It reports false when the address is not currently authorized. A false does
// not take the fence: nothing may act on a miss.
//
// The release function must be called on every path, including errors. It is
// safe to call exactly once; callers use defer.
func (r *Resolver) EnterAuthorization(ip netip.Addr) (PeerOwnership, virtualtun.AuthorizationToken, func(), bool) {
	if !ip.IsValid() || !ip.Is4() {
		return PeerOwnership{}, 0, nil, false
	}
	g := r.gateFor(ip)
	g.mu.RLock()
	o, token, ok := r.Authorize(ip)
	if !ok {
		g.mu.RUnlock()
		return PeerOwnership{}, 0, nil, false
	}
	return o, token, g.mu.RUnlock, true
}
