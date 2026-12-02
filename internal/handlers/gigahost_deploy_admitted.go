package handlers

// Refusal of immediate setup for an order whose onboarding already completed.
//
// Both routes that reach the immediate path - POST /deploy and POST /orders/{order_id}/setup -
// share one preamble, so the refusal lives there rather than in either route.
//
// A page cannot know what happened after it read. A control rendered while saved setup was still
// running stays on screen until the next refresh (or while a protocol prompt is open), and the
// installer can finish in between: the intent durably records `ready` and the backend is enabled
// and serving. Submitting that control walks the immediate path, whose first effect is to disable
// that backend before reinstalling it - the withdrawal #1024 exists to prevent on a live,
// registered server. Client-side fixes cannot close this: the page's answer is always a snapshot,
// and the guarantee has to sit at the mutation.
//
// The question is therefore asked here, from the same predicate the orders response answers from -
// gigahostOrderSetupAction, whose "withheld" is exactly "onboarding completed" - so the endpoint
// and the page cannot disagree about what "already set up" means. It is asked before any provider
// read, journal write, SSH dial or disable, so a refusal leaves nothing behind.
//
// It is asked again immediately before the disable. The entry answer is a snapshot and the saved
// installer is not serialized with an immediate attempt, so completion can land during this
// attempt's own SSH work; the irreversible effect takes the freshest answer available to it.
//
// What this deliberately does NOT refuse: an order with no ledger row (no onboarding record, which
// is a legitimate first-time deployment), an install that registered a server and never finished
// (the resume path #995 established), and a recorded failure that never completed.

import (
	"context"
	"errors"
	"fmt"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// ErrOrderAlreadySetUp reports that the order's onboarding already completed, so the immediate
// setup the request describes is a stale offer rather than work to do. Nothing is attempted: no
// provider read, no journal step and no backend disable.
var ErrOrderAlreadySetUp = errors.New("order already set up")

// orderAlreadySetUpCode is the closed-set code this refusal answers with, so a caller can tell
// "already set up, refresh" from every other conflict on the route.
const orderAlreadySetUpCode = "order_already_set_up"

// ErrSetupSuperseded reports that another attempt has taken this order's setup since this attempt
// read it. Nothing may be written or changed by the attempt that lost it: the work is being done,
// or has been done, elsewhere.
var ErrSetupSuperseded = errors.New("another setup attempt owns this order")

// setupSupersededCode is the closed-set code this refusal answers with.
const setupSupersededCode = "setup_superseded"

// deployOwnership is the durable owning-attempt identity this attempt observed when it took the
// order.
//
// It is the setup job's install generation - the fencing token the saved installer already writes
// on every claim - plus whether a job existed at all. A saved attempt that claims this order during
// the immediate attempt's long work advances it, and that advance is exactly the instant the
// immediate attempt stopped owning the order's setup. Comparing it is a compare against the record
// the other attempt writes, not a second opinion about the order's state.
type deployOwnership struct {
	orderID    string
	hasJob     bool
	generation int64
}

type deployOwnershipContextKey struct{}

// withDeployOwnership carries the token to every effect this attempt performs.
func withDeployOwnership(ctx context.Context, own deployOwnership) context.Context {
	return context.WithValue(ctx, deployOwnershipContextKey{}, own)
}

// captureDeployOwnership records the owning-attempt identity this attempt takes, and returns the
// context that carries it to the effects below.
//
// It runs once, under the per-order lock, immediately after the preamble: that is the instant this
// attempt takes the order, so it is the value every later comparison is against.
func (h *Handlers) captureDeployOwnership(ctx context.Context, orderID string) (context.Context, error) {
	own := deployOwnership{orderID: orderID}
	if h != nil && h.db != nil {
		intent, found, err := h.db.GetGigahostSetupIntent(ctx, orderID)
		if err != nil {
			return ctx, fmt.Errorf("failed to read the setup job for order %s: %w", orderID, err)
		}
		if found && intent != nil {
			own.hasJob = true
			own.generation = intent.InstallGeneration
		}
	}
	// The identity also travels to every backend write this attempt commits, so the
	// mutation itself can refuse an attempt that has been superseded, instead of each
	// effect trusting a read its caller took before its own network work began.
	return models.WithSetupAttemptScope(withDeployOwnership(ctx, own), own.scope()), nil
}

// scope is the durable form of this attempt's identity, which the store decides on at
// each backend write.
func (o deployOwnership) scope() models.SetupAttemptScope {
	return models.SetupAttemptScope{
		OrderID:    o.orderID,
		Generation: o.generation,
		HasJob:     o.hasJob,
	}
}

// requireDeployOwnership returns the refusal to report when this attempt may no longer write or
// change anything for its order, and nil while it still owns it.
//
// Two durable facts decide it, both read at the moment of the effect: the order's onboarding may
// have completed, which transfers the backend to the attempt that finished it, and another attempt
// may have claimed the setup job since this one took it. The completed order answers first because
// it is the fact that actually happened.
//
// A read that cannot answer is an error rather than consent. It is asked before every destructive
// step and before every journal write of a failure, because a check taken once cannot speak for the
// work this attempt does after it.
func (h *Handlers) requireDeployOwnership(ctx context.Context, orderID string) error {
	if completed := h.refuseAdmittedOnboarding(ctx, orderID); completed != nil {
		return completed
	}
	own, ok := deployOwnershipFrom(ctx)
	if !ok {
		return nil
	}
	superseded, err := h.setupJobClaimedElsewhere(ctx, own)
	if err != nil {
		return err
	}
	if superseded {
		return fmt.Errorf("%w: order %s is being set up by another attempt; refresh the page to see it",
			ErrSetupSuperseded, orderID)
	}
	return nil
}

// setupJobClaimedElsewhere reports whether another attempt has claimed this order's setup job since
// this attempt took it.
//
// The claim is the generation bump the saved installer performs when it starts, so an attempt whose
// token no longer matches is one whose order is being set up by somebody else.
func (h *Handlers) setupJobClaimedElsewhere(ctx context.Context, own deployOwnership) (bool, error) {
	if h == nil || h.db == nil {
		return false, nil
	}
	intent, found, err := h.db.GetGigahostSetupIntent(ctx, own.orderID)
	if err != nil {
		return false, fmt.Errorf("failed to read the setup job for order %s: %w", own.orderID, err)
	}
	if found != own.hasJob {
		return true, nil
	}
	if intent == nil {
		return false, nil
	}
	return intent.InstallGeneration != own.generation, nil
}

// deployOwnershipFrom reads the token this attempt captured.
func deployOwnershipFrom(ctx context.Context) (deployOwnership, bool) {
	if ctx == nil {
		return deployOwnership{}, false
	}
	own, ok := ctx.Value(deployOwnershipContextKey{}).(deployOwnership)
	return own, ok
}

// refuseAdmittedOnboarding returns the refusal to report when this order's onboarding already
// completed, and nil when the attempt may proceed.
//
// The refusal is the orders response's own answer: gigahostOrderOnboardingCompleted asks the
// predicate that withholds `setup_action`, at this instant. A read that cannot answer is an error
// rather than consent - the caller is about to perform an irreversible disable, and "could not ask"
// must not authorize it.
func (h *Handlers) refuseAdmittedOnboarding(ctx context.Context, orderID string) error {
	if h == nil || h.db == nil {
		return nil
	}
	completed, err := h.gigahostOrderOnboardingCompleted(ctx, orderID)
	if err != nil || !completed {
		return err
	}
	return fmt.Errorf("%w: order %s has finished onboarding; refresh the page to see it",
		ErrOrderAlreadySetUp, orderID)
}

// gigahostOrderOnboardingCompleted answers whether the panel's records show a completed onboarding
// for this order, from the same evidence the orders response serves.
//
// The question is only about completion: a registered server whose install never finished is the
// resume path this must keep working, so registration alone is not an answer here.
func (h *Handlers) gigahostOrderOnboardingCompleted(ctx context.Context, orderID string) (bool, error) {
	order, found, err := h.db.GetGigahostOrder(ctx, orderID)
	if err != nil {
		return false, fmt.Errorf("failed to read order %s: %w", orderID, err)
	}
	// No ledger row is no onboarding record, never "already set up": a first-time deployment may
	// legitimately have none, which is the same absence rule the retirement refusal follows.
	if !found || order == nil {
		return false, nil
	}
	if intent, intentFound, intentsErr := h.db.GetGigahostSetupIntent(ctx, orderID); intentsErr != nil {
		return false, fmt.Errorf("failed to read whether order %s is already set up: %w", orderID, intentsErr)
	} else if !intentFound {
		return models.GigahostOnboardingCompleted(order.Step, nil), nil
	} else {
		return models.GigahostOnboardingCompleted(order.Step, intent), nil
	}
}
