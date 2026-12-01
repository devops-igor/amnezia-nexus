package database

// The one decision every write of an order-scoped backend asks.
//
// Two lifecycles change the same backend: the immediate request an administrator
// submits, and the supervised installer working a durable approval. A read taken before
// an effect cannot decide which of them may commit, because each one's real work spans
// network waits - an SSH pool checkout, a protocol installation, a traffic
// qualification - and the other attempt can take the order inside that wait. Two rounds
// of placing the read closer to the effect left the window inside the mutation.
//
// So the question is asked HERE, by the write, in the same critical section that commits
// it: the attempt's identity travels in the context it carries, and every store function
// that changes an order-scoped backend evaluates this predicate under the database write
// mutex immediately before its own statement. A superseded attempt is therefore refused
// by the mutation itself, in the transaction that would otherwise have replaced the
// backend the winner admitted.
//
// The writers that ask it are the backend row's create and re-enrollment, the
// administrative enable/disable, the promotion commit and the installed-protocol
// metadata. Generic callers - a health pass, an administrator's VPN operation, an
// administrative revocation - carry no attempt identity and keep their behavior.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

var (
	// ErrSetupAlreadyAdmitted reports that the order's onboarding completed, so its
	// backend belongs to the attempt that finished it. A later setup attempt may not
	// re-enroll, re-enable or withdraw it.
	ErrSetupAlreadyAdmitted = errors.New("the order's onboarding has already completed; its backend belongs to the attempt that finished it")
	// ErrSetupAttemptSuperseded reports that another setup attempt owns this order since
	// the caller took it. Nothing may be written by the attempt that lost it.
	ErrSetupAttemptSuperseded = errors.New("another setup attempt owns this order")
)

// SetupAttemptAdmitsBackendMutation answers the ownership question for a caller that is
// about to change an order-scoped backend outside one of the writers above - it is the
// same decision under the same mutex, exposed so a caller can refuse before doing
// collateral work (a service epoch bump, for example) rather than only at its commit.
//
// A context without an attempt identity is not acting for an order's setup, and is
// admitted.
func (d *DB) SetupAttemptAdmitsBackendMutation(ctx context.Context) error {
	if d == nil || d.sqlDB == nil {
		return nil
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	return d.setupAttemptAdmitsBackendWriteLocked(ctx, d.sqlDB)
}

// setupAttemptAdmitsBackendWriteLocked is the decision, taken by the writer that is about
// to commit. The caller holds the database write mutex and passes the queryer its own
// statement will use - its open transaction when it has one - so the state this reads is
// the state that statement is applied to, and the read never waits on the connection the
// transaction already holds.
func (d *DB) setupAttemptAdmitsBackendWriteLocked(ctx context.Context, q gigahostOrderQueryer) error {
	scope, ok := models.SetupAttemptScopeFrom(ctx)
	if !ok || d == nil || d.sqlDB == nil {
		return nil
	}
	orderID := strings.TrimSpace(scope.OrderID)
	if orderID == "" {
		return nil
	}
	step, intent, intentFound, err := setupAdmissionStateLocked(ctx, q, orderID)
	if err != nil {
		return err
	}
	return setupAttemptKindAdmits(scope, step, intent, intentFound)
}

// setupAdmissionStateLocked reads the two durable facts the decision is about: the order
// ledger's own step and the setup job's state, admission phase and generation.
//
// The order's ending outranks everything: an ended order owes nothing to any attempt, so
// it is refused here. A completed onboarding is the other terminal fact, and it is decided
// by the one model predicate the orders response also uses, so the page and the mutation
// cannot disagree about what "already set up" means.
func setupAdmissionStateLocked(
	ctx context.Context, q gigahostOrderQueryer, orderID string,
) (step string, intent *models.GigahostSetupIntent, intentFound bool, err error) {
	order, found, err := gigahostOrderFrom(ctx, q, orderID)
	if err != nil {
		return "", nil, false, err
	}
	if found && order != nil {
		if order.Retired() {
			return "", nil, false, fmt.Errorf("%w: order %s", ErrOrderEnded, orderID)
		}
		step = order.Step
	}
	state, phaseDone, generation, intentFound, err := setupOwnershipFrom(ctx, q, orderID)
	if err != nil {
		return "", nil, false, err
	}
	if intentFound {
		intent = &models.GigahostSetupIntent{
			State:             state,
			InstallPhaseDone:  phaseDone,
			InstallGeneration: generation,
		}
	}
	if models.GigahostOnboardingCompleted(step, intent) {
		return "", nil, false, fmt.Errorf("%w: order %s", ErrSetupAlreadyAdmitted, orderID)
	}
	return step, intent, intentFound, nil
}

// setupAttemptKindAdmits applies the entitlement of the attempt's own kind.
func setupAttemptKindAdmits(
	scope models.SetupAttemptScope, step string, intent *models.GigahostSetupIntent, intentFound bool,
) error {
	if scope.Saved {
		return savedAttemptAdmits(scope, intent, intentFound)
	}
	return immediateAttemptAdmits(scope, intent, intentFound)
}

// savedAttemptAdmits decides for the supervised installer. Its entitlement is its claim:
// the job must still be installing at the generation it claimed, which is the same fence
// every journal write of that attempt uses. A takeover, a pause, a revocation and the
// terminal success all fail it.
func savedAttemptAdmits(scope models.SetupAttemptScope, intent *models.GigahostSetupIntent, intentFound bool) error {
	if !intentFound || intent.InstallGeneration != scope.Generation || !intent.IsInstalling() {
		return fmt.Errorf("%w: order %s is no longer held by this install attempt", ErrSetupAttemptSuperseded, scope.OrderID)
	}
	return nil
}

// immediateAttemptAdmits decides for the administrator's request. It owns the setup only
// while no saved attempt holds a claim and no claim appeared or advanced since it took the
// order. A row still in `installing` is a live saved attempt even when it was claimed
// before this request started: the request then never owned the work it is about to redo.
func immediateAttemptAdmits(scope models.SetupAttemptScope, intent *models.GigahostSetupIntent, intentFound bool) error {
	if intentFound && intent.IsInstalling() {
		return fmt.Errorf("%w: order %s is being set up by another attempt", ErrSetupAttemptSuperseded, scope.OrderID)
	}
	if intentFound != scope.HasJob {
		return fmt.Errorf("%w: order %s", ErrSetupAttemptSuperseded, scope.OrderID)
	}
	if intentFound && intent.InstallGeneration != scope.Generation {
		return fmt.Errorf("%w: order %s", ErrSetupAttemptSuperseded, scope.OrderID)
	}
	return nil
}

// setupOwnershipFrom reads the setup job's ownership columns through q, which is either
// the pool or the transaction the caller is about to commit. A missing row and a database
// that has never created the table both answer "no job": the panel holds no approval for
// this order, which is a legitimate first-time deployment rather than an unknown.
func setupOwnershipFrom(
	ctx context.Context, q gigahostOrderQueryer, orderID string,
) (state, phaseDone string, generation int64, found bool, err error) {
	row := q.QueryRowContext(ctx,
		`SELECT state, install_phase_done, install_generation
		   FROM gigahost_setup_intents WHERE order_id = ?`, orderID)
	scanErr := row.Scan(&state, &phaseDone, &generation)
	if scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) || containsFold(scanErr.Error(), "no such table") {
			return "", "", 0, false, nil
		}
		return "", "", 0, false, fmt.Errorf("failed to read setup ownership for order %q: %w", orderID, scanErr)
	}
	return state, phaseDone, generation, true, nil
}
