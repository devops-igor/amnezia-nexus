package ingress

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/virtualtun"
)

// PeerOwnership is the durable ownership record for one assigned client IPv4.
type PeerOwnership struct {
	PeerPublicKey string
	ConnectionID  string
	UserID        string
	IP            netip.Addr // always 4-byte IPv4 (AddrFrom4), no zone
}

// Resolver is the in-memory assigned-IP -> ownership map built from durable
// state. Lookups take an RLock and are safe for concurrent use on the packet
// hot path; Update, Remove, and Reload serialize under the write lock. The
// zero value is not usable: construct with NewResolver or LoadResolver.
//
// # Authorization incarnations
//
// Each installed address also carries an opaque AuthorizationToken — the
// per-address authorization INCARNATION the outbound write boundary stamps on
// every packet it accepts (see virtualtun.Authorizer). The token is minted
// from one engine-scoped monotonic counter when an address becomes authorized
// and is never reused, so a retired incarnation can never be confused with a
// later one for the same address, even across a removal and recreation
// (A -> B -> A). Authorize reports the owner and the token from ONE read, so
// the two can never be observed from different incarnations.
//
// Publishing the SAME ownership again does not bump the token: routine rekey,
// roaming, backend migration and session reap refresh durable state and the
// resolver without invalidating queued packets or churning upstream peers.
//
// # The admission/operation fence
//
// A token alone cannot fence an admission that already PASSED the read, so
// every address also owns an addrGate that admission holds from the
// authorization read through its last effect while a withdrawal or
// publication takes it exclusively. See resolver_fence.go for the contract,
// the lock order and EnterAuthorization.
type Resolver struct {
	mu     sync.RWMutex
	byIP   map[netip.Addr]PeerOwnership
	byPeer map[string]netip.Addr
	// tokenByIP is written only inside the same critical section as byIP, so
	// a record and its incarnation always move together.
	tokenByIP map[netip.Addr]virtualtun.AuthorizationToken
	// tokenSeq is the engine-scoped monotonic allocator. It is never reset:
	// reuse within one engine lifetime would make a retired stamp valid
	// again.
	tokenSeq virtualtun.AuthorizationToken

	// gates holds the per-address admission/operation fence. The map is
	// append-only and its own mutex never nests with mu or with a gate, so a
	// goroutine always takes gateMu -> (gate) -> mu and no cycle exists.
	gates  map[netip.Addr]*addrGate
	gateMu sync.Mutex
}

// NewResolver returns an empty resolver.
func NewResolver() *Resolver {
	return &Resolver{
		byIP:      make(map[netip.Addr]PeerOwnership),
		byPeer:    make(map[string]netip.Addr),
		tokenByIP: make(map[netip.Addr]virtualtun.AuthorizationToken),
		gates:     make(map[netip.Addr]*addrGate),
	}
}

// LoadStats reports what one durable-state load observed. The skip counters
// exist so silent filtering stays observable: rows the loader refuses to
// treat as ownership are counted, never dropped unnoticed.
type LoadStats struct {
	// Loaded is the number of ownership entries installed.
	Loaded int `json:"loaded"`
	// SkippedNeedsMigration counts session-only legacy leases
	// (NeedsMigration=true: the IP exists only in vpn_sessions before
	// restart cleanup migrates it into client_params). Stale runtime
	// residue must never authorize a source IP, so these rows are skipped
	// and counted, never inserted. The legacy fallback itself stays with
	// startup reconciliation (reservePersistedClientIPs), which is not a
	// data-path authority.
	SkippedNeedsMigration int `json:"skipped_needs_migration"`
	// SkippedWithoutDurableIP counts portal rows with no assigned_ip at
	// all. Defensive: today's accessor filters empty-IP rows at the source
	// (readVPNClientIPAssignments appends only rows with a non-empty
	// AssignedIP), so this stays zero unless that guarantee changes.
	SkippedWithoutDurableIP int `json:"skipped_without_durable_ip"`
	// SkippedUnparseableIP counts rows whose assigned_ip is not a usable
	// 4-byte IPv4 address (corrupt or non-conforming durable data).
	SkippedUnparseableIP int `json:"skipped_unparseable_ip"`
}

// LoadResolver builds a resolver from durable portal client leases using
// database.DB.GetVPNClientIPAssignments — the same accessor the vpn service's
// startup IP reservation uses, so it observes exactly the durable state
// client leases come from. That accessor already restricts rows to portal
// connections (server_id 0) whose normalized protocol is awg and whose
// client_id (the peer public key) is set, and flags session-only legacy
// leases with NeedsMigration=true; LoadResolver is durable-only — it skips
// and counts those legacy rows plus rows without a durable assigned_ip,
// mirroring the /32-only epic decision, and collapses exact duplicate rows
// for one connection (the accessor's LEFT JOIN can surface one lease twice
// when legacy session rows linger).
//
// Load fails closed on durable conflicts: two different peers owning one IP,
// or one peer owning two different IPs, abort the load with an error naming
// the conflicting address. Peer keys in errors are redacted.
func LoadResolver(ctx context.Context, db *database.DB) (*Resolver, *LoadStats, error) {
	if db == nil {
		return nil, nil, fmt.Errorf("ingress: nil configuration database")
	}
	assignments, err := db.GetVPNClientIPAssignments(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("ingress: load client IP assignments: %w", err)
	}
	r := NewResolver()
	stats := &LoadStats{}
	seen := make(map[string]bool, len(assignments)) // connectionID+"|"+IP -> duplicated row
	for _, a := range assignments {
		if a.NeedsMigration {
			// Session-only legacy lease: runtime residue, not durable
			// ownership. Never authorize a source IP from it (#388).
			stats.SkippedNeedsMigration++
			continue
		}
		if a.AssignedIP == "" {
			stats.SkippedWithoutDurableIP++
			continue
		}
		if seen[a.ConnectionID+"|"+a.AssignedIP] {
			continue
		}
		seen[a.ConnectionID+"|"+a.AssignedIP] = true
		ip, err := netip.ParseAddr(a.AssignedIP)
		if err != nil || !ip.Is4() || ip.Unmap() != ip {
			stats.SkippedUnparseableIP++
			continue
		}
		if err := r.insert(PeerOwnership{
			PeerPublicKey: a.PeerKey,
			ConnectionID:  a.ConnectionID,
			UserID:        a.UserID,
			IP:            netip.AddrFrom4(ip.As4()),
		}); err != nil {
			return nil, nil, err
		}
		stats.Loaded++
	}
	return r, stats, nil
}

// RedactKey renders a peer public key safe for error text and counters: the
// first 8 characters plus an ellipsis, or full masking for shorter values.
//
// RedactKey is a DISPLAY form. It is deliberately lossy and therefore NOT an
// identifier: two distinct keys sharing their first 8 characters render
// identically, and every key leaks its first 8 characters verbatim. Never use
// it as a map key or any other place where distinct inputs must stay distinct;
// use PeerKeyFingerprint there.
func RedactKey(key string) string {
	if len(key) <= 8 {
		return strings.Repeat("*", len(key))
	}
	return key[:8] + "…"
}

// PeerKeyFingerprintBytes is how many bytes of the digest PeerKeyFingerprint
// keeps. 12 bytes (96 bits) keeps the identifier short enough to read in a
// table while leaving a collision probability far below any plausible
// deployment's birthday bound, even with a few thousand live peers.
const PeerKeyFingerprintBytes = 12

// PeerKeyFingerprint returns a STABLE, OPAQUE, COLLISION-RESISTANT identifier
// for a peer public key, suitable for use where distinct inputs must remain
// distinct: a JSON map key, a DOM id, a log correlation field.
//
// Format: "pk" + hex(SHA-256(key)[:12]) + "-" + decimal byte length, for
// example "pk3f9c1ab77de4e05b3c291a-44". The length suffix is redundant
// against a hash collision and exists so that two keys of different lengths
// can never be presented as the same identifier by a consumer that compares
// them as opaque strings, and so a reader can tell at a glance that this is
// a digest and not a truncated key.
//
// The function is pure and deterministic: the same key always yields the same
// fingerprint, within a process and across restarts, so an operator watching
// the dashboard does not see identifiers flicker between polls.
//
// SECURITY TRADE-OFF, stated plainly rather than claimed as irreversible:
//
//   - This is an UNSALTED truncated hash, so it is a CONFIRMATION oracle, not
//     a one-way secrecy boundary. Anyone who already holds a candidate key
//     (from a leaked config, a support bundle, or the same API under another
//     name) can hash it and learn whether that specific key is present in this
//     payload. That is the residual risk, and it is real.
//   - It is NOT a preimage risk. A peer public key is 32 bytes of curve25519
//     output, so recovering a key from its digest by brute force is infeasible.
//   - It discloses strictly LESS than the display form it replaces:
//     RedactKey ships the first 8 characters of the real key, which is both a
//     disclosure of key material and a collision hazard. The fingerprint ships
//     no characters of the key at all.
//   - A KEYED HMAC was considered and rejected. A stable HMAC needs a stable
//     secret, and every available source of one is worse than the problem: a
//     per-boot random key re-identifies every route on each restart and across
//     replicas, and persisting a secret adds rotation, backup and
//     "which instance minted this id" failure modes to a diagnostics field.
//     Confirmation-only risk, bounded as above, against zero key material, is
//     the right trade for an admin-only diagnostics surface. If this identifier
//     ever needs to gate access rather than correlate rows, it must move to a
//     keyed HMAC with a persisted secret, and this comment must change with it.
func PeerKeyFingerprint(key string) string {
	sum := sha256.Sum256([]byte(key))
	return "pk" + hex.EncodeToString(sum[:PeerKeyFingerprintBytes]) + "-" + strconv.Itoa(len(key))
}

// insert adds one ownership entry, failing closed on conflicts, and mints its
// authorization incarnation. Caller holds no locks; used by LoadResolver on a
// fresh resolver only (Replace/install assigns tokens from the live allocator
// instead).
func (r *Resolver) insert(o PeerOwnership) error {
	if old, ok := r.byIP[o.IP]; ok {
		return fmt.Errorf("ingress: assigned IP %s owned by conflicting peers %s and %s", o.IP, RedactKey(old.PeerPublicKey), RedactKey(o.PeerPublicKey))
	}
	if old, ok := r.byPeer[o.PeerPublicKey]; ok {
		return fmt.Errorf("ingress: peer %s owns conflicting assigned IPs %s and %s", RedactKey(o.PeerPublicKey), old, o.IP)
	}
	r.byIP[o.IP] = o
	r.byPeer[o.PeerPublicKey] = o.IP
	r.tokenSeq++
	r.tokenByIP[o.IP] = r.tokenSeq
	return nil
}

// sameOwnership reports whether two records name the same authorization for
// the same address. The address itself is the map key at every call site and
// is therefore not compared here.
func sameOwnership(a, b PeerOwnership) bool {
	return a.PeerPublicKey == b.PeerPublicKey &&
		a.ConnectionID == b.ConnectionID &&
		a.UserID == b.UserID
}

// Lookup returns the durable owner of an assigned IPv4. Non-IPv4 (or invalid)
// addresses yield a miss. Lock-cheap (RLock) — safe on the packet hot path.
func (r *Resolver) Lookup(ip netip.Addr) (PeerOwnership, bool) {
	if !ip.IsValid() || !ip.Is4() {
		return PeerOwnership{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	o, ok := r.byIP[ip]
	return o, ok
}

// Authorize resolves an assigned IPv4's owner AND its authorization
// incarnation in ONE read, which is what makes the fence a fence: the router
// compares a packet's stamp against the token returned here and then carries
// exactly this owner through admission and dispatch, so it can never compare
// one incarnation's token and route the packet as another's.
//
// It reports false when the address is not currently authorized, including a
// record that carries no incarnation.
//
// Authorize takes no admission fence: it is the point read a stamper or a
// caller that will not act on the answer needs. Anything that DOES act on the
// owner/token — anything that creates a session, registers a route, enqueues,
// charges or refreshes liveness — must go through EnterAuthorization instead,
// which holds the fence for the whole operation.
func (r *Resolver) Authorize(ip netip.Addr) (PeerOwnership, virtualtun.AuthorizationToken, bool) {
	if !ip.IsValid() || !ip.Is4() {
		return PeerOwnership{}, 0, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	o, ok := r.byIP[ip]
	if !ok {
		return PeerOwnership{}, 0, false
	}
	token := r.tokenByIP[ip]
	if token == 0 {
		// Authorization without an incarnation would authorize an
		// unstampable address: fail closed rather than minting one here,
		// where the read is not part of a publication.
		return PeerOwnership{}, 0, false
	}
	return o, token, true
}

// NewPacketStamper returns the write-boundary Authorizer for this resolver: it
// parses the packet's source address from the very buffer being written and
// captures the current authorization (owner and token) in one state read.
//
// This is the ONE definition of the stamping rule: the ingress engine installs
// it on the portal queue, and tests use the same constructor, so a test can
// never certify a stamping rule the production path does not apply.
func (r *Resolver) NewPacketStamper() virtualtun.Authorizer {
	return func(packet []byte) (virtualtun.AuthorizationToken, bool) {
		src, ok := ParseIPv4Source(packet)
		if !ok {
			return 0, false
		}
		_, token, ok := r.Authorize(src)
		if !ok {
			return 0, false
		}
		return token, true
	}
}

// LookupByPeer returns the durable assignment of a peer public key.
func (r *Resolver) LookupByPeer(peerPublicKey string) (netip.Addr, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ip, ok := r.byPeer[peerPublicKey]
	return ip, ok
}

// Len returns the number of tracked assignments.
func (r *Resolver) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.byIP)
}

// Update registers one assigned IPv4's ownership with replacement
// semantics: a peer whose durable lease moves to a different IP has its
// old mapping swapped atomically (the previous IP becomes unmapped, the
// new one maps to the peer), while concurrent lookups observe old-or-new,
// never a mixture. The load-time invariants still hold after the swap —
// one IP per peer, one peer per IP. Re-asserting a peer's exact current
// ownership is a no-op, so a #391 re-sync of an unchanged lease cannot
// fail. Updating an IP durably owned by a *different* peer remains a
// fail-closed conflict: replacement is scoped to a peer's own lease, it
// never repossesses someone else's address. The assignment must be a
// 4-byte IPv4 address and carry a peer key; anything else is rejected.
// Error strings name the conflicting address and redact peer keys.
func (r *Resolver) Update(o PeerOwnership) error {
	if err := validateAssignmentTarget(o); err != nil {
		return err
	}
	// The fence is taken for every address this update can mutate: the new
	// one, and the address the peer is moving away from. Both are drained
	// before either is written, so an admission in flight on either address
	// is complete before the swap (issue #408 F408-01). The read below only
	// LOCATES the peer's old address; the authoritative decision is repeated
	// under the map lock.
	addrs := []netip.Addr{o.IP}
	r.mu.RLock()
	if oldIP, tracked := r.byPeer[o.PeerPublicKey]; tracked && oldIP != o.IP {
		addrs = append(addrs, oldIP)
	}
	r.mu.RUnlock()
	release := r.lockAddresses(addrs)
	defer release()
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.rejectForeignAddressLocked(o); err != nil {
		return err
	}
	r.dropMovedAddressLocked(o)
	// The incarnation is preserved only when the address keeps the SAME
	// authorization: re-asserting an unchanged lease (a #391 re-sync, a
	// rekey, a routing re-admission) must not invalidate packets already
	// stamped under it. Any other change to who owns the address — another
	// peer, another connection, another user at the same key and address —
	// is a new incarnation.
	r.tokenByIP[o.IP] = r.incarnationLocked(o.IP, o, false)
	r.byIP[o.IP] = o
	r.byPeer[o.PeerPublicKey] = o.IP
	return nil
}

// validateAssignmentTarget rejects an assignment the resolver cannot install.
func validateAssignmentTarget(o PeerOwnership) error {
	if !o.IP.IsValid() || !o.IP.Is4() || o.IP.Unmap() != o.IP || o.IP == (netip.Addr{}) {
		return fmt.Errorf("ingress: assignment must be a nonzero 4-byte IPv4 address, got %v", o.IP)
	}
	if o.PeerPublicKey == "" {
		return fmt.Errorf("ingress: assignment for %s has no peer public key", o.IP)
	}
	return nil
}

// rejectForeignAddressLocked keeps replacement scoped to a peer's own lease: an
// address already published for a DIFFERENT peer is a fail-closed conflict, not
// something this update may repossess. Caller holds the map write lock.
func (r *Resolver) rejectForeignAddressLocked(o PeerOwnership) error {
	if old, ok := r.byIP[o.IP]; ok && old.PeerPublicKey != o.PeerPublicKey {
		return fmt.Errorf("ingress: assigned IP %s owned by conflicting peers %s and %s", o.IP, RedactKey(old.PeerPublicKey), RedactKey(o.PeerPublicKey))
	}
	return nil
}

// dropMovedAddressLocked retires the peer's previous address when its durable
// lease moved, inside the same critical section that installs the new one, so no
// concurrent Lookup observes a mixture. Caller holds the map write lock.
func (r *Resolver) dropMovedAddressLocked(o PeerOwnership) {
	oldIP, tracked := r.byPeer[o.PeerPublicKey]
	if !tracked || oldIP == o.IP {
		return
	}
	if cur, held := r.byIP[oldIP]; held && cur.PeerPublicKey == o.PeerPublicKey {
		delete(r.byIP, oldIP)
		delete(r.tokenByIP, oldIP)
	}
}

// incarnationLocked returns the authorization token to publish for owner at ip:
// the token already published there when the address keeps exactly the same
// authorization AND that authorization is still the one in service, and a fresh
// one from the monotonic allocator otherwise. refresh says the authorization
// previously served for this address has been invalidated since it was
// published (issue #408 F408-02A), so even an unchanged ownership must not
// continue under the old incarnation. A retired token is never reissued, so an
// address that is withdrawn and later authorized again for the same key,
// connection, user and address still gets a new incarnation.
//
// Caller holds the write lock, and must call this BEFORE installing the new
// record (it compares against the currently published one).
func (r *Resolver) incarnationLocked(ip netip.Addr, owner PeerOwnership, refresh bool) virtualtun.AuthorizationToken {
	if !refresh {
		if current, ok := r.byIP[ip]; ok && sameOwnership(current, owner) {
			if token := r.tokenByIP[ip]; token != 0 {
				return token
			}
		}
	}
	r.tokenSeq++
	return r.tokenSeq
}

// Remove drops one peer's assignment and reports the removed address when the
// peer was tracked. Removing an unknown peer is a no-op. The address's
// authorization incarnation is retired with it and is never reissued.
//
// The address's exclusive fence is taken before the mutation, so an admission
// that entered under the retiring incarnation finishes completely before this
// returns, and one that starts afterwards misses. That ordering is the
// withdrawal half of the issue #408 F408-01 fence.
func (r *Resolver) Remove(peerPublicKey string) (netip.Addr, bool) {
	r.mu.RLock()
	ip, tracked := r.byPeer[peerPublicKey]
	r.mu.RUnlock()
	if !tracked {
		return netip.Addr{}, false
	}
	release := r.lockAddresses([]netip.Addr{ip})
	defer release()
	r.mu.Lock()
	defer r.mu.Unlock()
	ip, tracked = r.byPeer[peerPublicKey]
	if !tracked {
		return netip.Addr{}, false
	}
	if o, ok := r.byIP[ip]; ok && o.PeerPublicKey == peerPublicKey {
		delete(r.byIP, ip)
		delete(r.tokenByIP, ip)
	}
	delete(r.byPeer, peerPublicKey)
	return ip, true
}

// Snapshot returns a copy of every ownership record currently installed,
// ordered by assigned address so a caller that acts on the result acts
// deterministically. It is the read side a fail-closed enforcement needs
// when it must decide what to withdraw from the durable state ALONE: the
// installed set is exactly the set of peers that can still authorize a
// source IP, and it remains answerable when the upstream device cannot be
// read. Mutating through the returned records is not possible; use
// Remove, Update or Replace.
func (r *Resolver) Snapshot() []PeerOwnership {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]PeerOwnership, 0, len(r.byIP))
	for _, o := range r.byIP {
		out = append(out, o)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].IP.Less(out[j].IP) })
	return out
}

// FilterIPs reports the ownership entries currently installed for the given
// addresses, in the same order as the input, skipping addresses with no
// tracked owner. Read-only snapshot for targeted withdrawal during fail-closed
// identity transitions: a caller removes the reported owners by key when the
// address must become unauthorized. Concurrent Replace or Update can swap the
// entries afterwards, so callers treat the result as a snapshot, not a lease.
func (r *Resolver) FilterIPs(ips []netip.Addr) []PeerOwnership {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]PeerOwnership, 0, len(ips))
	for _, ip := range ips {
		if o, ok := r.byIP[ip]; ok {
			out = append(out, o)
		}
	}
	return out
}

// Reload atomically replaces the resolver contents from durable state using
// the same durable-only eligibility and conflict rules as LoadResolver. On
// success the backing maps are swapped in one step: concurrent lookups
// observe either the old or the new contents, never a mixture. On error the
// previous contents are left untouched.
//
// Incarnations follow the same rule as Replace: an address whose authorization
// is unchanged keeps its token; every changed address gets a fresh one from
// the live allocator, so a reload can neither resurrect a retired token nor
// invalidate authorized in-flight work.
func (r *Resolver) Reload(ctx context.Context, db *database.DB) error {
	fresh, _, err := LoadResolver(ctx, db)
	if err != nil {
		return err
	}
	return r.Replace(fresh.Snapshot())
}

// Replace installs one validated desired ownership snapshot atomically. It is
// used with the exact durable peer set given to the upstream device, so a
// revoked peer cannot keep a stale plaintext route while removal is retried.
//
// Authorization incarnations: an address whose authorization is unchanged
// keeps the token already published for it (routine rekey, roaming, backend
// migration and session reap must not invalidate queued packets); every other
// address — new, moved, or handed to another principal — is minted a fresh
// token from the live monotonic allocator. A retired address is simply absent,
// so its token can never authorize anything again.
func (r *Resolver) Replace(owners []PeerOwnership) error {
	fresh, err := desiredResolver(owners)
	if err != nil {
		return err
	}
	nextByIP, nextByPeer := fresh.byIP, fresh.byPeer
	nextIPs := make([]netip.Addr, 0, len(nextByIP))
	for ip := range nextByIP {
		nextIPs = append(nextIPs, ip)
	}

	// Drain and fence every address whose authorization can change in this
	// publication: everything currently published plus everything about to
	// be. The set is taken exclusively BEFORE the map swap, so an admission
	// in flight on any of these addresses completes first and every later one
	// observes the new incarnation (issue #408 F408-01). Publication happens
	// once per reconcile pass, and the ingress engine consumes the queue with
	// one receive loop, so at most one dispatch is in flight behind it.
	release := r.lockAddresses(r.affectedAddresses(nextIPs))
	defer release()

	r.mu.Lock()
	defer r.mu.Unlock()
	r.swapLocked(nextByIP, nextByPeer, nil)
	return nil
}

// Publication is one fenced publication's decision: the candidate indexes this
// pass may authorize, and the subset that must be minted a FRESH incarnation
// even though its ownership is unchanged (issue #408 F408-02A).
//
// Refresh exists for the invalidation a value comparison cannot see. A DISABLE
// and a RE-ENABLE that returns the same desired values, coalesced into a single
// later pass, leave the ownership byte-identical, so preserving the token would
// keep authorizing packets stamped while the address was ineligible. The fresh
// durable read taken under the publication exclusion is what licenses the
// ownership again; Refresh says the incarnation serving that address is not the
// authorization that was in service at the read.
type Publication struct {
	Selected []int
	Refresh  []int
}

// ReplaceFenced installs exactly the subset of candidates the plan commits.
//
// plan runs with the EXCLUSIVE admission fence held on every address this
// publication can touch — everything currently published plus every candidate —
// so an admission in flight on one of them completes before plan starts and no
// admission can start until the map swap or the abort is done.
//
// plan must perform the WHOLE decision and hand it to commit before returning;
// commit performs the map swap. Inverting control this way is what makes a
// publication and its evidence inseparable (issue #408 F408-02A): a caller that
// holds its own exclusion across plan — the durable-authority read lock — still
// holds it when the map is installed, because the swap is a continuation of that
// critical section rather than a later, separately synchronized step. There is
// no interval in which a committed authorization change can separate the
// evidence from the map it authorizes, so no writer can be "after the read and
// before the swap".
//
// A plan that returns without committing, commits twice, or names a
// non-increasing, out-of-range, or unselected (for Refresh) index is refused and
// leaves the published map UNCHANGED. Callers that must fail closed withdraw
// explicitly.
func (r *Resolver) ReplaceFenced(candidates []PeerOwnership, plan func(commit func(Publication) error) error) error {
	if plan == nil {
		return fmt.Errorf("ingress: fenced publication requires a decision")
	}
	if _, err := desiredResolver(candidates); err != nil {
		return err
	}
	candidateIPs := make([]netip.Addr, 0, len(candidates))
	for _, owner := range candidates {
		candidateIPs = append(candidateIPs, owner.IP)
	}
	release := r.lockAddresses(r.affectedAddresses(candidateIPs))
	defer release()

	committed := false
	commit := func(pub Publication) error {
		if committed {
			return fmt.Errorf("ingress: fenced publication commits exactly once")
		}
		nextByIP, nextByPeer, refresh, err := selectPublication(candidates, pub)
		if err != nil {
			return err
		}
		r.mu.Lock()
		r.swapLocked(nextByIP, nextByPeer, refresh)
		r.mu.Unlock()
		committed = true
		return nil
	}
	if err := plan(commit); err != nil {
		return err
	}
	if !committed {
		return fmt.Errorf("ingress: fenced publication decision did not commit")
	}
	return nil
}

// selectPublication validates one decision and resolves it into the maps the
// swap installs, plus the addresses whose incarnation must not be preserved.
func selectPublication(candidates []PeerOwnership, pub Publication) (map[netip.Addr]PeerOwnership, map[string]netip.Addr, map[netip.Addr]bool, error) {
	nextByIP := make(map[netip.Addr]PeerOwnership, len(pub.Selected))
	nextByPeer := make(map[string]netip.Addr, len(pub.Selected))
	selected := make(map[int]struct{}, len(pub.Selected))
	last := -1
	for _, index := range pub.Selected {
		if index <= last || index >= len(candidates) {
			return nil, nil, nil, fmt.Errorf("ingress: fenced publication decision must name a strictly increasing subset of its candidates")
		}
		last = index
		selected[index] = struct{}{}
		owner := candidates[index]
		nextByIP[owner.IP] = owner
		nextByPeer[owner.PeerPublicKey] = owner.IP
	}
	refresh := make(map[netip.Addr]bool, len(pub.Refresh))
	last = -1
	for _, index := range pub.Refresh {
		if index <= last || index >= len(candidates) {
			return nil, nil, nil, fmt.Errorf("ingress: fenced publication refresh must name a strictly increasing subset of its candidates")
		}
		last = index
		if _, ok := selected[index]; !ok {
			return nil, nil, nil, fmt.Errorf("ingress: fenced publication cannot refresh a candidate it did not select")
		}
		refresh[candidates[index].IP] = true
	}
	return nextByIP, nextByPeer, refresh, nil
}

// desiredResolver validates one desired ownership set into a resolver-shaped
// map, so a publication refuses a set the load-time invariants reject.
func desiredResolver(owners []PeerOwnership) (*Resolver, error) {
	fresh := NewResolver()
	for _, owner := range owners {
		if !owner.IP.IsValid() || !owner.IP.Is4() || owner.PeerPublicKey == "" {
			return nil, fmt.Errorf("ingress: invalid desired peer ownership")
		}
		if err := fresh.insert(owner); err != nil {
			return nil, err
		}
	}
	return fresh, nil
}

// affectedAddresses is every address a publication of the given addresses can
// touch: the ones currently published and the ones about to be.
func (r *Resolver) affectedAddresses(next []netip.Addr) []netip.Addr {
	r.mu.RLock()
	addresses := make([]netip.Addr, 0, len(r.byIP)+len(next))
	for ip := range r.byIP {
		addresses = append(addresses, ip)
	}
	r.mu.RUnlock()
	return append(addresses, next...)
}

// swapLocked installs the new maps, minting, preserving or refreshing each
// address's incarnation against the map being replaced. Caller holds the map
// write lock and every affected address's exclusive fence.
func (r *Resolver) swapLocked(nextByIP map[netip.Addr]PeerOwnership, nextByPeer map[string]netip.Addr, refresh map[netip.Addr]bool) {
	tokens := make(map[netip.Addr]virtualtun.AuthorizationToken, len(nextByIP))
	for ip, owner := range nextByIP {
		tokens[ip] = r.incarnationLocked(ip, owner, refresh[ip])
	}
	r.byIP, r.byPeer, r.tokenByIP = nextByIP, nextByPeer, tokens
}

// PeekOwnership returns the ownership record published for a peer key, if any.
// It is the predecessor-evidence read a reconciler needs when it must decide
// whether a durable peer is the SAME authorization as the one currently
// published (or one it remembers having published) — the address-keyed Lookup
// cannot answer that once the address has moved or the record was withdrawn.
func (r *Resolver) PeekOwnership(peerPublicKey string) (PeerOwnership, bool) {
	if peerPublicKey == "" {
		return PeerOwnership{}, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	ip, ok := r.byPeer[peerPublicKey]
	if !ok {
		return PeerOwnership{}, false
	}
	o, ok := r.byIP[ip]
	if !ok || o.PeerPublicKey != peerPublicKey {
		return PeerOwnership{}, false
	}
	return o, true
}
