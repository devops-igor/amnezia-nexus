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
)

// ErrOrderAlreadySetUp reports that the order's onboarding already completed, so the immediate
// setup the request describes is a stale offer rather than work to do. Nothing is attempted: no
// provider read, no journal step and no backend disable.
var ErrOrderAlreadySetUp = errors.New("order already set up")

// orderAlreadySetUpCode is the closed-set code this refusal answers with, so a caller can tell
// "already set up, refresh" from every other conflict on the route.
const orderAlreadySetUpCode = "order_already_set_up"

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
	intent, intentFound, intentsErr := h.db.GetGigahostSetupIntent(ctx, orderID)
	if intentsErr != nil {
		return false, fmt.Errorf("failed to read whether order %s is already set up: %w", orderID, intentsErr)
	}
	if !intentFound {
		intent = nil
	}
	return gigahostOrderSetupAction(*order, intent, true) == gigahostSetupActionWithheld, nil
}
