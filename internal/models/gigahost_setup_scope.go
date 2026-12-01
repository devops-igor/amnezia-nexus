package models

// Which attempt may change an order-scoped backend.
//
// A Gigahost order's backend belongs to the order's setup, and two lifecycles can act
// on that setup at the same time: the immediate request an administrator submits from
// the order panel, and the supervised installer working a durable approval. Neither is
// serialized with the other, and each one's real work spans network waits - an SSH
// pool checkout, a protocol installation, a traffic qualification - so no read taken
// before that work speaks for the moment the next write commits.
//
// The write therefore carries the identity of the attempt that is making it, and the
// store decides at the commit whether that attempt still owns the order. The identity
// is the setup job's install generation - the fencing token the saved installer writes
// on every claim - plus the kind of attempt, because the two kinds are entitled by
// different facts:
//
//   - the saved installer by its claim: a row in `installing` at the generation it
//     claimed. Anything else means the claim is gone, taken over or completed.
//   - the immediate request by the absence of any claim beyond the one it observed:
//     a row still in `installing` belongs to a saved attempt, and a generation that
//     moved since this request took the order is another attempt's.
//
// Both kinds are refused once the panel records the order's onboarding as completed,
// because that is the fact that transfers the backend to the attempt that finished it.

import (
	"context"
	"strings"
)

// SetupAttemptScope is the durable identity of the attempt that is about to change an
// order-scoped backend, carried from the moment the attempt took the order to every
// write it commits.
type SetupAttemptScope struct {
	// OrderID is the order whose backend the attempt is changing.
	OrderID string
	// Generation is the setup job's install generation this attempt observed when it
	// took the order. Zero when the order has no setup job.
	Generation int64
	// HasJob records whether a setup job existed when this attempt took the order, so
	// a job that appeared afterwards is visible as another attempt's.
	HasJob bool
	// Saved marks the supervised installer's own claimed attempt. Its entitlement is
	// the claim itself: the installing state at the generation it claimed.
	Saved bool
}

type setupAttemptScopeContextKey struct{}

// WithSetupAttemptScope carries the attempt's identity to the writes it commits.
func WithSetupAttemptScope(ctx context.Context, scope SetupAttemptScope) context.Context {
	return context.WithValue(ctx, setupAttemptScopeContextKey{}, scope)
}

// SetupAttemptScopeFrom reads the identity this call is made under. A context without
// one is a caller that is not acting for an order's setup - a generic VPN operation, a
// health pass, an administrative revocation - and those are not fenced by this rule.
func SetupAttemptScopeFrom(ctx context.Context) (SetupAttemptScope, bool) {
	if ctx == nil {
		return SetupAttemptScope{}, false
	}
	scope, ok := ctx.Value(setupAttemptScopeContextKey{}).(SetupAttemptScope)
	return scope, ok
}

// GigahostDeployStepReady is the ledger step the deploy path journals when it enables
// the backend. It is the immediate path's completion record, and it is named here so the
// completion predicate and the constant it reads cannot drift apart.
const GigahostDeployStepReady = "ready"

// GigahostOnboardingCompleted reports whether the panel's own records show a completed
// onboarding for this order.
//
// Two producers journal completion and either can be the one that ran, so both are
// consulted: the order row's step is the immediate path's journal, and the saved job's
// state and admission phase are its own. Neither is the provider's status word - a
// provider that calls a running VPS `ready` says nothing about whether this panel
// finished installing a backend on it.
//
// It is the one definition of that answer: the orders response withholds the setup action
// from it, and the store's backend-mutation gate refuses a superseded attempt with it.
func GigahostOnboardingCompleted(orderStep string, intent *GigahostSetupIntent) bool {
	if equalFoldTrim(orderStep, GigahostDeployStepReady) {
		return true
	}
	if intent == nil {
		return false
	}
	return equalFoldTrim(intent.State, SetupStateReady) ||
		equalFoldTrim(intent.InstallPhaseDone, SetupPhaseEnabled)
}

// equalFoldTrim compares a stored value with a constant, ignoring the whitespace and
// case the ledger's writers have always tolerated.
func equalFoldTrim(value, want string) bool {
	return strings.EqualFold(strings.TrimSpace(value), want)
}
