package vpn

// Desired-set-driven Nexus routing cleanup (issue #391 round 4b, S1). It lives
// in its own file because peer_sync.go is at the review size ceiling.

import (
	"context"
	"fmt"
	"sort"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/ingress"
)

// Enumeration failure leaves the cleanup domain unknown; local revoke errors
// instead retain the exact pendingRevoke key for independent receipt evidence.
type peerCleanupUnknown struct{ error }

func (e peerCleanupUnknown) Unwrap() error { return e.error }

// cleanupOrphanedRouting runs the routing-only teardown for live
// portal-scope routing sessions whose peer is no longer desired, exactly
// once per session lifecycle, through the same revokeSession callback the
// upstream removal path uses (issue #391 round 4a, finding 4). It runs
// regardless of upstream peer presence: a peer that already vanished from
// the upstream device must not keep its Nexus session, forwarder route,
// or backend accounting alive. Only portal-scope sessions are considered:
// sessions of regular server peers and legacy server tunnels are not this
// engine's domain.
//
// The reconciliation is between the LIVE sessions in the SessionManager and
// the desired durable peers, NOT between user_connections and the desired set
// (issue #391 round 4b, S1). A DELETED connection has no user_connections
// row left, so a durable-row-driven enumeration never saw its peer key, and
// with the upstream peer also gone removeDriftedPeers never saw it either:
// neither path revoked, so the session, its forwarder route and the backend
// ActiveConnections counter leaked while reconciliation reported success.
// A missing upstream peer AND a missing durable row must never suppress
// exactly-once Nexus-side teardown, so live sessions are enumerated in their
// own right here.
//
// Portal scope of a live session is resolved without the durable row when the
// row can no longer answer: an ingress-admitted session is by construction an
// ingress-engine peer, and a direct-admitted session is classified against
// its durable connection (server_id 0, awg) exactly as before. A direct
// session whose durable row is gone is NOT revoked here: it belongs to the
// post-commit revoke path, which captured the identity before the delete
// (issue #391 round 4b, finding 1).
func (s *peerSynchronizer) cleanupOrphanedRouting(ctx context.Context, desired map[string]desiredPeer, alreadyRevoked []string) []error {
	if s.revokeSession == nil {
		return nil
	}
	// The durable portal-key set still contributes: it covers a live session
	// whose peer is no longer desired while its row is still present (the
	// toggle-to-disabled case) and keeps the classification authoritative
	// for direct-admitted sessions.
	portalKeys := make(map[string]struct{})
	if s.db != nil {
		assignments, err := s.db.GetVPNClientIPAssignments(ctx)
		if err != nil {
			return []error{peerCleanupUnknown{fmt.Errorf("enumerate portal client assignments: %w", err)}}
		}
		for _, a := range assignments {
			if a.PeerKey == "" {
				continue
			}
			portalKeys[a.PeerKey] = struct{}{}
		}
	}
	// The live session set is the other side of the reconciliation and is
	// independent of the durable rows.
	liveKeys, err := s.livePortalSessionKeys(ctx, portalKeys)
	if err != nil {
		return []error{peerCleanupUnknown{err}}
	}
	for key := range liveKeys {
		portalKeys[key] = struct{}{}
	}
	revoked := make(map[string]struct{}, len(alreadyRevoked))
	for _, key := range alreadyRevoked {
		revoked[key] = struct{}{}
	}
	keys := make([]string, 0, len(portalKeys))
	for key := range portalKeys {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var failures []error
	for _, key := range keys {
		if _, ok := desired[key]; ok {
			continue
		}
		if _, done := revoked[key]; done {
			continue
		}
		if err := s.revokeSession(ctx, key); err != nil {
			// The teardown gates any later publication for this peer and
			// must survive the pass that failed it (issue #408 F408-02).
			s.markRevokePending(key)
			failures = append(failures, fmt.Errorf("revoke session %s: %w", ingress.RedactKey(key), err))
		}
	}
	return failures
}

// livePortalSessionKeys returns the peer keys of the currently live sessions
// that are this engine's domain. It is the live-session side of
// cleanupOrphanedRouting's reconciliation (issue #391 round 4b, S1) and is
// what makes a DELETED connection's session visible to cleanup at all.
//
// A session is in scope when it is connected, has a peer key, and either
// already appears in known (a portal durable connection is present) or is
// ingress-admitted (the ingress engine only ever admits its own portal
// peers, so this needs no durable row). Every other session — a regular
// server peer, a legacy server tunnel, a direct session whose row is gone
// — is left to its own lifecycle.
func (s *peerSynchronizer) livePortalSessionKeys(ctx context.Context, known map[string]struct{}) (map[string]struct{}, error) {
	if s.listActiveSessions == nil {
		return nil, nil
	}
	keys := make(map[string]struct{})
	for _, sess := range s.listActiveSessions() {
		if sess.Status != "connected" || sess.PeerPublicKey == "" {
			continue
		}
		if _, ok := known[sess.PeerPublicKey]; ok {
			keys[sess.PeerPublicKey] = struct{}{}
			continue
		}
		if sess.AdmittedVia == models.SessionAdmissionIngress {
			keys[sess.PeerPublicKey] = struct{}{}
			continue
		}
		// Direct-admitted with no known portal row: classify against
		// durable state, which is still authoritative for rows that exist.
		if s.db == nil {
			continue
		}
		conn, err := s.db.GetConnectionByClientID(ctx, sess.PeerPublicKey, 0)
		if err != nil || conn == nil {
			continue
		}
		if conn.ServerID == 0 && models.NormalizeProtocol(conn.Protocol) == "awg" {
			keys[sess.PeerPublicKey] = struct{}{}
		}
	}
	return keys, nil
}
