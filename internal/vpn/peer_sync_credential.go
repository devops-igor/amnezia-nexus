package vpn

// Durable credential principal history for the portal peer reconciler
// (issue #408 F408-06).
//
// The cross-principal refusal (peer_sync_ownership.go) needs to know which
// principal a credential was issued to. Re-adding a peer key separates that
// key's queued work; it does not revoke a private key the previous holder still
// has. So a key that was authorized for one user must never be re-authorized
// for another, and the answer has to survive everything teardown removes.
//
// Two sources can answer, and they are deliberately different facts:
//
//   - the resolver's published record / retained predecessor evidence: what
//     THIS engine lifetime authorized, and for how long the writer barrier must
//     stay closed. It is settled as soon as the transition it gated is
//     discharged (settleRetained), because its purpose ends there.
//   - the durable credential-principal record (peer_credential_principals): the
//     principal the credential was first authorized for, written once, never
//     replaced and never expired. Teardown does not touch it, so a peer that is
//     disabled, removed upstream, torn down and forgotten for weeks still
//     refuses its credential for a different principal afterwards.
//
// The durable record is written by readPassIntent, at the moment a pass reads
// durable intent, which is the first instant the pairing is known and the
// moment before any authorization derived from it can be torn down again. It
// lives for the lifetime of the credential in this installation: there is no
// delete path, because an inactive period long enough to expire it is exactly
// the window this record exists to close.

import (
	"context"
	"fmt"

	"github.com/devops-igor/amnezia-nexus/internal/vpn/ingress"
)

// readPassIntent reads the durable intent a pass acts on: the desired peer map
// and the credential-principal history that decides whether any of those
// credentials is being transferred across principals.
//
// A failure to read the history is a failure of the pass, like a failure to
// read the desired set: without it the pass cannot tell a new credential from
// one being reassigned to a different user, and authorizing on that basis is
// exactly the bypass this record exists to prevent (issue #408 F408-06).
func (s *peerSynchronizer) readPassIntent(ctx context.Context) (map[string]desiredPeer, int, map[string]string, error) {
	desired, invalid, err := s.readDesired(ctx)
	if err != nil {
		return nil, 0, nil, err
	}
	principals, err := s.db.GetPeerCredentialPrincipals(ctx)
	if err != nil {
		return nil, 0, nil, fmt.Errorf("read credential principal history: %w", err)
	}
	if err := s.recordCredentialPrincipals(ctx, desired, principals); err != nil {
		return nil, 0, nil, err
	}
	return desired, invalid, principals, nil
}

// recordCredentialPrincipals records the principal each desired credential is
// authorized for, for every credential the history does not know yet, and
// merges those new bindings into the history this pass decides with.
//
// Recording here rather than at publication is deliberate: a credential the
// durable state issues to a principal is that principal's from this instant,
// including when this pass then fails to install it. The write is write-once,
// so recording can never be used to transfer a binding, and a pass that finds
// every credential already recorded writes nothing.
func (s *peerSynchronizer) recordCredentialPrincipals(ctx context.Context, desired map[string]desiredPeer, principals map[string]string) error {
	missing := make(map[string]string, len(desired))
	for key, want := range desired {
		if _, known := principals[key]; known {
			continue
		}
		missing[key] = want.owner.UserID
	}
	if len(missing) == 0 {
		return nil
	}
	if err := s.db.RecordPeerCredentialPrincipals(ctx, missing); err != nil {
		return fmt.Errorf("record credential principal history: %w", err)
	}
	for key, userID := range missing {
		principals[key] = userID
	}
	return nil
}

// credentialConflictsPrincipal reports whether this credential is known to have
// been authorized for a principal OTHER than userID.
//
// Both sources are consulted and ANY disagreement refuses: the durable record
// covers the teardown that erased the in-memory evidence, and the in-memory
// evidence covers an installation whose durable record has not recorded this
// key yet. A credential neither source knows is genuinely new to this engine,
// which is the first-install case.
func credentialConflictsPrincipal(key, userID string, principals map[string]string, previous ingress.PeerOwnership, hasPrevious bool) bool {
	if recorded, known := principals[key]; known && recorded != userID {
		return true
	}
	return hasPrevious && previous.UserID != userID
}
