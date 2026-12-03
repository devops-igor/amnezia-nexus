package ingress

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/forwarder"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/loadbalancer"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/virtualtun"
)

// SessionHandle exposes the identity fields routing needs from the admitted
// session. Production wiring adapts *models.VPNSession; its ID and AssignedIP
// fields satisfy the interface through small adapter methods if necessary.
type SessionHandle interface {
	SessionID() string
	AssignedIP() string
}

// BackendHandle exposes the tunnel identity route registration needs from the
// selected backend. Production wiring adapts *models.BackendTunnel (ID field).
type BackendHandle interface {
	TunnelID() int64
}

// Admission is the lazily-evaluated admission seam. The production
// implementation is vpn.Service.EnsureBackendSessionForIngress (issue #388):
// a routing-session admission without handshake-era side effects. The
// implementation owns the WHOLE admission for the peer — durable
// authentication, live-session reuse, backend selection, session creation,
// route creation with rollback, and liveness refresh — under its own
// serialization (the service lock, issue #86). The router relies on the
// serialized check-then-allocate semantics and on rekey-stable live-session
// reuse; do not point it at an implementation without them.
type Admission interface {
	// EnsureSession admits the peer identified by the resolver's durable
	// ownership record: it returns the peer's (possibly already live)
	// session and the selected backend, or an error when the peer cannot
	// be admitted. Both handles must be non-nil on success, and the
	// session's assigned IP must equal the resolver's durable record for
	// the packet to route. Admission owns full rollback: on error, no
	// session, backend count, sticky assignment, or route created for this
	// attempt may survive.
	EnsureSession(ownership PeerOwnership) (SessionHandle, BackendHandle, error)
}

// AdmissionFunc adapts an ordinary function to the Admission interface.
type AdmissionFunc func(ownership PeerOwnership) (SessionHandle, BackendHandle, error)

// EnsureSession implements Admission.
func (f AdmissionFunc) EnsureSession(ownership PeerOwnership) (SessionHandle, BackendHandle, error) {
	return f(ownership)
}

// Liveness refreshes a peer's backend routing session on accepted plaintext
// traffic. The production implementation adapts SessionManager.TouchSession.
// Implementations MUST be cheap and SHOULD throttle internally (see
// LivenessRefresher); handshakes and rekeys never pass through here — the
// upstream engine owns them and Nexus never observes them.
type Liveness interface {
	Touch(peerPublicKey string)
}

// LivenessRefresher is implemented by Liveness implementations that throttle
// refreshes (the production SessionLiveness does): Touch throttled refreshes
// at most once per interval per peer, keeping the SessionManager mutex off the
// packet hot path.
type LivenessRefresher interface {
	// TouchThrottled refreshes liveness only when the peer's throttle
	// window has elapsed; high packet rates collapse to a few refreshes.
	TouchThrottled(peerPublicKey string)
}

// routeRegistrar is the forwarder surface the router depends on: CHECKED
// route registration (capacity exhaustion is an error, issue #388), route
// verification, and the client-to-backend submission bound to the EXACT
// admitted session. *forwarder.Forwarder implements it. Registration happens
// only when the live route does not already match the admitted identity —
// never per packet — because registration replaces the route generation
// (stopping the old pump), which must not churn on every datagram.
//
// RouteClientToBackendExact is deliberately session-addressed rather than
// key-addressed: a submission that resolved the route by peer key at dispatch
// would deliver a packet admitted under one incarnation onto a route
// re-registered for a later one that keeps the same key and address, which is
// exactly the attribution the ownership fence exists to prevent.
type routeRegistrar interface {
	TryRegisterSessionWithLimit(sessionID, connectionID, peerKey, assignedIP string, backendTunnelID int64, limitDownBps, limitUpBps int64) (forwarder.Retirement, error)
	RouteClientToBackendExact(peerKey, sessionID, connectionID, assignedIP string, backendTunnelID int64, packet []byte) error
	HasSessionRoute(peerKey, sessionID, connectionID, assignedIP string, backendTunnelID int64) bool
}

// Compile-time proof that the production forwarder satisfies the seam.
var _ routeRegistrar = (*forwarder.Forwarder)(nil)

// Stats is a point-in-time snapshot of the router's admission and ownership
// counters.
type Stats struct {
	// AdmittedSessions counts lazy admissions (first valid plaintext for a
	// peer without a live matching route), not per-packet events.
	AdmittedSessions      uint64 `json:"admitted_sessions"`
	MalformedPacketDrops  uint64 `json:"malformed_packet_drops"`
	UnmappedSourceIPDrops uint64 `json:"unmapped_source_ip_drops"`
	// OwnershipMismatchDrops counts the defense-in-depth admission check
	// (an admitted session whose assigned IP disagrees with the durable
	// record), not a packet-provenance loss.
	OwnershipMismatchDrops uint64 `json:"ownership_mismatch_drops"`
	// StaleOwnershipDrops counts packets whose authorization stamp no
	// longer matches the address's current authorization incarnation —
	// a queued packet that survived an ownership transition (issue #408).
	// It is the ONLY counter for this loss: the packet is classified once,
	// at admission, before any route, session or accounting effect.
	StaleOwnershipDrops uint64 `json:"stale_ownership_drops"`
	// NoActiveBackendDrops is a subset of AdmissionRejectedDrops. Diagnostics
	// subtract it from generic rejections before adding the specific cause.
	NoActiveBackendDrops    uint64 `json:"no_active_backend_drops"`
	AdmissionRejectedDrops  uint64 `json:"admission_rejected_drops"`
	RouteRegistrationErrors uint64 `json:"route_registration_errors"`
}

// admittedRoute is the memoized identity of one peer's admission: the exact
// tuple HasSessionRoute validates the live forwarder route against. It also
// carries the durable OWNER the admission ran under, because a routing
// session is attributed to a user, not just to a key: when the durable owner
// moves while key and assigned IP stay identical (issue #391 round 4c, F1),
// the memo must not certify the previous owner's session as the current
// owner's live route.
//
// token is the authorization incarnation (issue #408) the admission ran
// under. A memo may only serve packets stamped with that same incarnation, so
// an address that was withdrawn and re-authorized — even for the very same
// peer key, connection, user and IP (A -> B -> A) — cannot reuse the session
// the previous incarnation admitted.
type admittedRoute struct {
	sessionID    string
	connectionID string
	userID       string
	assignedIP   string
	backendID    int64
	token        virtualtun.AuthorizationToken
}

// Router turns one plaintext packet into a routed backend submission or a
// counted drop. Admission runs lazily: once per peer for as long as the
// admitted route stays live. Construct with NewRouter; a Router is
// safe for concurrent use.
type Router struct {
	resolver  *Resolver
	admission Admission
	forwarder routeRegistrar
	liveness  Liveness

	admittedSessions atomic.Uint64
	malformedDrops   atomic.Uint64
	unmappedDrops    atomic.Uint64
	mismatchDrops    atomic.Uint64
	staleDrops       atomic.Uint64
	rejectedDrops    atomic.Uint64
	noBackendDrops   atomic.Uint64
	routeRegErrors   atomic.Uint64

	// stateMu guards sessions and serializes admission. Fast packets (memo
	// hit) hold it only for the map read; admission holds it across the
	// callback so a first-packet burst cannot stampede the admission
	// implementation even if its own serialization were ever weakened,
	// and so exactly-once admission per burst is observable regardless of
	// the callback's internals (production admission additionally
	// serializes itself under the service lock — issue #86).
	stateMu sync.Mutex
	// sessions maps peer public key -> last admitted identity.
	sessions map[string]admittedRoute
}

// NewRouter constructs a Router. Resolver, admission and forwarder are
// required; a nil value for any of them is a programming error and panics.
// Liveness is optional (a nil Liveness refreshes nothing): when present,
// every ACCEPTED plaintext packet refreshes the peer's backend-session
// liveness through it — throttled when the implementation supports it —
// so active sessions survive the idle reaper (issue #388).
func NewRouter(resolver *Resolver, admission Admission, fwd *forwarder.Forwarder, liveness Liveness) *Router {
	if resolver == nil || admission == nil || fwd == nil {
		panic("ingress: NewRouter requires resolver, admission and forwarder")
	}
	return &Router{
		resolver:  resolver,
		admission: admission,
		forwarder: fwd,
		liveness:  liveness,
		sessions:  make(map[string]admittedRoute),
	}
}

// enterFence is the packet's provenance decision AND the admission fence. It
// parses the source, takes the address's shared admission/operation fence and
// resolves the address's CURRENT authorization (owner and incarnation) in one
// read under it, then requires the packet's own stamp to BE that incarnation.
//
// The returned release function holds the fence for the whole caller
// operation; it must be called on every non-error path. That is what makes the
// decision binding rather than advisory: a withdrawal or publication for this
// address cannot commit until the caller's effects are complete, so a packet
// that passed the fence can no longer be overtaken by one (issue #408
// F408-01), and a packet that arrives after it fails here before any effect.
//
// ONE read is also the point: comparing a token and then resolving the owner
// again would be two observations of a mutable incarnation.
func (r *Router) enterFence(pkt virtualtun.OutboundPacket) (PeerOwnership, virtualtun.AuthorizationToken, func(), error) {
	src, ok := ParseIPv4Source(pkt.Payload)
	if !ok {
		r.malformedDrops.Add(1)
		return PeerOwnership{}, 0, nil, dropError(ErrDropMalformed, ReasonMalformed)
	}
	owner, token, release, known := r.resolver.EnterAuthorization(src)
	if !known {
		if pkt.Stamped {
			// The address was authorized when this packet entered the
			// queue and is not any more: a retired incarnation.
			r.staleDrops.Add(1)
			return PeerOwnership{}, 0, nil, dropError(ErrDropStaleOwnership, ReasonStaleOwnership)
		}
		r.unmappedDrops.Add(1)
		return PeerOwnership{}, 0, nil, dropError(ErrDropUnmapped, ReasonUnmappedSource)
	}
	if !pkt.Stamped || pkt.Token != token {
		// Either no authorization was captured for the packet at the write
		// boundary, or it carries a different incarnation than the one in
		// force now. Both are unattributable provenance: fail closed.
		release()
		r.staleDrops.Add(1)
		return PeerOwnership{}, 0, nil, dropError(ErrDropStaleOwnership, ReasonStaleOwnership)
	}
	return owner, token, release, nil
}

// HandlePacket processes one plaintext packet taken from the portal queue. It
// carries the authorization stamp the TUN write boundary captured when the
// packet was accepted, and that stamp is the packet's provenance: the peer
// that authenticated it upstream is not observable here (the upstream engine
// owns that boundary and is not forked), so the panel fences ownership
// authorization instead — enterFence decides whether the packet may be
// served, then this method admits the owning peer lazily and dispatches to the
// exact admitted session while holding that decision's fence.
//
// A packet that does not carry the current incarnation is STALE: it was
// accepted before an ownership transition and must never be admitted,
// forwarded, charged or counted as liveness for the successor. It is dropped
// once, under the dedicated stale-ownership reason, before any effect.
//
// Liveness: only ACCEPTED traffic refreshes the peer's backend routing
// session — drops (malformed, unmapped, stale, mismatched, rejected) never do,
// and handshakes/rekeys never reach this path at all. Refreshes go through the
// Liveness seam and are throttled there.
//
// There is deliberately no packet-free or plain-[]byte entry point: a packet
// without a stamp is classified by enterFence (stale or unmapped), never
// resolved by looking its address's owner up again.
func (r *Router) HandlePacket(pkt virtualtun.OutboundPacket) error {
	owner, token, release, err := r.enterFence(pkt)
	if err != nil {
		return err
	}
	// The address fence is held until every effect of this packet — admission,
	// route registration, submission, accounting and the liveness refresh —
	// is complete. A withdrawal or publication for this address therefore
	// cannot interleave between the fence decision and those effects (issue
	// #408 F408-01), and it cannot return before this packet's effects are
	// visible.
	defer release()

	// Fast path: a previously admitted identity, admitted under THIS
	// incarnation, whose forwarder route is still live.
	if route, live := r.routeLive(owner, token); live {
		return r.submit(owner, route, pkt.Payload)
	}
	return r.admitAndDispatch(owner, token, pkt.Payload)
}

// admitAndDispatch is HandlePacket's slow path: admit the owning peer under the
// router's serialization lock, bind the memo to the exact incarnation, and
// dispatch. It runs with the address fence already held by HandlePacket.
func (r *Router) admitAndDispatch(owner PeerOwnership, token virtualtun.AuthorizationToken, packet []byte) error {
	r.stateMu.Lock()
	// Double-check after acquiring the lock: a concurrent first packet for
	// the same peer may have completed admission already.
	if route, live := r.routeLiveLocked(owner, token); live {
		r.stateMu.Unlock()
		return r.submit(owner, route, packet)
	}
	session, backend, err := r.admission.EnsureSession(owner)
	if err != nil {
		r.stateMu.Unlock()
		if errors.Is(err, loadbalancer.ErrNoActiveBackends) {
			r.noBackendDrops.Add(1)
		} else {
			r.rejectedDrops.Add(1)
		}
		return fmt.Errorf("%w: peer %s: %w", ErrAdmissionRejected, RedactKey(owner.PeerPublicKey), err)
	}
	if session == nil || backend == nil {
		r.stateMu.Unlock()
		r.rejectedDrops.Add(1)
		return fmt.Errorf("%w: peer %s: nil session or backend handle", ErrAdmissionContract, RedactKey(owner.PeerPublicKey))
	}

	// Defense-in-depth ownership check at admission time: the admitted
	// session's assigned IP must equal the resolver's durable record.
	// Divergence means the resolver and the session store disagree (a
	// #391 sync gap, a manual DB edit); the packet is dropped and counted,
	// never routed. Admission has already rolled its own state back
	// (issue #388 contract), so nothing leaks here either.
	assigned := session.AssignedIP()
	if assigned != owner.IP.String() {
		r.stateMu.Unlock()
		r.mismatchDrops.Add(1)
		return dropError(ErrDropMismatch, ReasonOwnershipMismatch)
	}

	route := admittedRoute{
		sessionID:    session.SessionID(),
		connectionID: owner.ConnectionID,
		userID:       owner.UserID,
		assignedIP:   assigned,
		backendID:    backend.TunnelID(),
		token:        token,
	}
	retirement, regErr := r.registerLocked(owner, route)
	if regErr != nil {
		r.stateMu.Unlock()
		return regErr
	}
	r.sessions[owner.PeerPublicKey] = route
	r.stateMu.Unlock()
	// Join any replaced route's in-flight device writes only after
	// releasing stateMu, mirroring HandleIncomingPeer's unlock-then-wait
	// ordering so a slow client write cannot stall other peers' ingress.
	retirement.Wait()
	r.admittedSessions.Add(1)

	return r.submit(owner, route, packet)
}

// routeLive reports whether the memoized admission for the owner still matches
// a live forwarder route AND was made under the same authorization
// incarnation.
func (r *Router) routeLive(o PeerOwnership, token virtualtun.AuthorizationToken) (admittedRoute, bool) {
	r.stateMu.Lock()
	defer r.stateMu.Unlock()
	return r.routeLiveLocked(o, token)
}

// routeLiveLocked is routeLive; stateMu must be held.
func (r *Router) routeLiveLocked(o PeerOwnership, token virtualtun.AuthorizationToken) (admittedRoute, bool) {
	route, ok := r.sessions[o.PeerPublicKey]
	if !ok {
		return admittedRoute{}, false
	}
	// The memo belongs to exactly one authorization incarnation. An address
	// withdrawn and re-authorized (even for the same key, connection, user
	// and IP) must not reuse the session the previous incarnation admitted.
	if route.token != token {
		return admittedRoute{}, false
	}
	// The memo must agree with the resolver's durable record in every field
	// that names an owner; divergence (a #391 revocation after admission, or
	// a routing-ownership transition to another user or connection) forces
	// re-admission. Comparing only IP and connection id let a reassigned
	// peer's memo keep certifying the PREVIOUS owner's session as this
	// owner's live route (issue #391 round 4c, F1).
	if route.assignedIP != o.IP.String() || route.connectionID != o.ConnectionID || route.userID != o.UserID {
		return admittedRoute{}, false
	}
	if !r.forwarder.HasSessionRoute(o.PeerPublicKey, route.sessionID, route.connectionID, route.assignedIP, route.backendID) {
		return admittedRoute{}, false
	}
	return route, true
}

// registerLocked installs the route when the forwarder does not already hold
// a matching one and reports the retirement of any replaced route. The
// assigned IP always comes from the resolver's durable record — never from
// the packet — so srcIP == route.assignedIP by construction and the
// forwarder's issue-#89 rebind branch cannot trigger on this path.
// Registration is CHECKED (issue #388): capacity exhaustion returns an error
// so the caller observes the refusal instead of inferring it from an absent
// route. stateMu must be held.
func (r *Router) registerLocked(o PeerOwnership, route admittedRoute) (forwarder.Retirement, error) {
	if r.forwarder.HasSessionRoute(o.PeerPublicKey, route.sessionID, route.connectionID, route.assignedIP, route.backendID) {
		return forwarder.Retirement{}, nil
	}
	retirement, err := r.forwarder.TryRegisterSessionWithLimit(route.sessionID, route.connectionID, o.PeerPublicKey, route.assignedIP, route.backendID, 0, 0)
	if err != nil {
		r.routeRegErrors.Add(1)
		return forwarder.Retirement{}, fmt.Errorf("ingress: route registration for peer %s: %w", RedactKey(o.PeerPublicKey), err)
	}
	return retirement, nil
}

// submit hands the packet to the forwarder's client->backend path bound to the
// EXACT route this packet was admitted under. It is deliberately not a
// key-addressed re-lookup: the forwarder must refuse the submission if the
// live route for that peer is no longer this session/connection/address/
// backend tuple (a route re-registered for a later incarnation that keeps the
// same key and address), because delivering it there would attribute one
// owner's validated packet to another. Success refreshes the peer's
// routing-session liveness through the Liveness seam (throttled when
// supported); failures never touch liveness.
func (r *Router) submit(o PeerOwnership, route admittedRoute, packet []byte) error {
	if err := r.forwarder.RouteClientToBackendExact(o.PeerPublicKey, route.sessionID, route.connectionID, route.assignedIP, route.backendID, packet); err != nil {
		// Forwarder-level rejections (queue full, rate limit, backend
		// missing, route replaced) are already counted on the forwarder's
		// own counters; surface the cause to the caller.
		return fmt.Errorf("ingress: forward packet for peer %s: %w", RedactKey(o.PeerPublicKey), err)
	}
	r.touchLiveness(o.PeerPublicKey)
	return nil
}

// touchLiveness refreshes the peer's backend-session LastSeen through the
// Liveness seam. Only accepted plaintext reaches this point (see
// HandlePacket). Throttling is the implementation's job (LivenessRefresher);
// the router itself never blocks on it.
func (r *Router) touchLiveness(peerPublicKey string) {
	switch lv := r.liveness.(type) {
	case nil:
		return
	case LivenessRefresher:
		lv.TouchThrottled(peerPublicKey)
	default:
		lv.Touch(peerPublicKey)
	}
}

// StatsSnapshot returns the current counter values.
func (r *Router) StatsSnapshot() Stats {
	// Producer counters are disjoint; derive the compatibility total from the
	// same no-backend observation used by its subset, so consumers can subtract safely.
	noBackend := r.noBackendDrops.Load()
	return Stats{
		AdmittedSessions:        r.admittedSessions.Load(),
		NoActiveBackendDrops:    noBackend,
		MalformedPacketDrops:    r.malformedDrops.Load(),
		UnmappedSourceIPDrops:   r.unmappedDrops.Load(),
		OwnershipMismatchDrops:  r.mismatchDrops.Load(),
		StaleOwnershipDrops:     r.staleDrops.Load(),
		AdmissionRejectedDrops:  r.rejectedDrops.Load() + noBackend,
		RouteRegistrationErrors: r.routeRegErrors.Load(),
	}
}
