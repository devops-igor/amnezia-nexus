package handlers

// The endpoint's answer when the store refuses a backend mutation because this attempt no
// longer owns the order.
//
// The refusal is raised inside the transaction that would have committed the change - the
// enrollment, the administrative state, the promotion, the installed metadata - because a
// read taken before the effect cannot speak for the moment it commits: each of those
// effects follows or spans network work the other attempt can use to take the order.
//
// It is therefore the store's refusal rather than this package's, and it has to become the
// same closed-set answer the pre-effect checks give: "the order is already set up, refresh"
// or "another attempt owns it". Translating it here, once, keeps the two sources of the
// same refusal from producing two different responses.

import (
	"errors"
	"fmt"

	"github.com/devops-igor/amnezia-nexus/internal/database"
)

// setupAttemptRefusal returns the refusal to answer with when err is the store's
// backend-mutation refusal, and nil for every other error (including the order-ended
// refusal, which keeps its own established handling).
func setupAttemptRefusal(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, database.ErrSetupAlreadyAdmitted):
		return fmt.Errorf("%w: %v", ErrOrderAlreadySetUp, err)
	case errors.Is(err, database.ErrSetupAttemptSuperseded):
		return fmt.Errorf("%w: %v", ErrSetupSuperseded, err)
	default:
		return nil
	}
}
