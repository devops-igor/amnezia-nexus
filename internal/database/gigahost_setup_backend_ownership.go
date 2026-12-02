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
// administrative enable/disable, the promotion commit, the installed-protocol metadata and
// the deployment journal. The journal is the one writer whose own refusal must not be read
// as permission to continue narrating, so its commit answers the question with
// setupAttemptAdmitsJournalWriteLocked below. Generic callers - a health pass, an
// administrator's VPN operation, an administrative revocation, the provider status
// refresh - carry no attempt identity and keep their behavior.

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
	scope, orderID, facts, asked, err := d.setupAttemptStateLocked(ctx, q)
	if !asked {
		return err
	}
	// The order's ending outranks everything: an ended order owes nothing to any attempt.
	if facts.order != nil && facts.order.Retired() {
		return fmt.Errorf("%w: order %s", ErrOrderEnded, orderID)
	}
	// A completed onboarding is the other terminal fact, and it is decided by the one
	// model predicate the orders response also uses, so the page and the mutation cannot
	// disagree about what "already set up" means.
	if models.GigahostOnboardingCompleted(facts.step, facts.intent) {
		return fmt.Errorf("%w: order %s", ErrSetupAlreadyAdmitted, orderID)
	}
	return setupAttemptKindAdmits(scope, facts.intent, facts.intentFound)
}

// setupAttemptAdmitsJournalWriteLocked is the same ownership decision, asked by the commit
// that writes the deployment journal.
//
// The journal narrates a deployment: the step, status, diagnosis and identity it records
// are the panel's own account of the attempt that wrote them. A report from an attempt
// that has lost the order would therefore not merely add a line - it would replace the
// winner's record, and every later reader (including the fences that protect the backend)
// would truthfully observe the step the losing attempt had reached.
//
// Two answers differ from the backend question, both because of what this writer is:
//
//   - The ending is read from the two facts the panel recorded for itself, not from the
//     derived provider-final failure reading. That reading is "a failure with no
//     onboarding journal behind it", and this writer is the thing that supplies the
//     journal: asking it here would refuse the first honest failure report of a
//     deployment, because the row it is about to make journal-backed currently reads as
//     derived-final.
//   - The attempt that RECORDED the completion may still write the entry that records it.
//     The supervised installer admits its job and then mirrors that admission onto the
//     ledger; by then the onboarding is complete, so the backend question correctly
//     refuses it any further backend mutation, but the ready row it writes IS the
//     completion and belongs to it. A later or superseded attempt has a different
//     generation and gets no such answer.
func (d *DB) setupAttemptAdmitsJournalWriteLocked(ctx context.Context, q gigahostOrderQueryer) error {
	scope, orderID, facts, asked, err := d.setupAttemptStateLocked(ctx, q)
	if !asked {
		return err
	}
	if facts.order != nil && gigahostOrderEndingRecorded(facts.order) {
		return fmt.Errorf("%w: order %s", ErrOrderEnded, orderID)
	}
	if models.GigahostOnboardingCompleted(facts.step, facts.intent) {
		if recordsOwnCompletion(scope, facts.intent, facts.intentFound) {
			return nil
		}
		return fmt.Errorf("%w: order %s", ErrSetupAlreadyAdmitted, orderID)
	}
	return setupAttemptKindAdmits(scope, facts.intent, facts.intentFound)
}

// setupAttemptStateLocked resolves the attempt the context carries and reads the durable
// facts the ownership questions are about.
//
// asked=false means this call is not acting for an order's setup at all - a generic caller,
// or a store that holds no order - which both decisions answer by admitting the write. A
// read failure is returned with asked=false, so every caller treats "could not ask" as the
// refusal it is rather than as consent.
func (d *DB) setupAttemptStateLocked(
	ctx context.Context, q gigahostOrderQueryer,
) (scope models.SetupAttemptScope, orderID string, facts setupAttemptFacts, asked bool, err error) {
	scope, scoped := models.SetupAttemptScopeFrom(ctx)
	if !scoped || d == nil || d.sqlDB == nil {
		return scope, "", facts, false, nil
	}
	orderID = strings.TrimSpace(scope.OrderID)
	if orderID == "" {
		return scope, "", facts, false, nil
	}
	facts, err = setupAttemptFactsLocked(ctx, q, orderID)
	if err != nil {
		return scope, orderID, setupAttemptFacts{}, false, err
	}
	return scope, orderID, facts, true, nil
}

// recordsOwnCompletion reports whether this attempt is the saved claim whose own admission
// recorded the completion the journal entry states.
//
// The claim is the job's install generation, which every claim advances, so exactly one
// attempt can answer yes for a given completion. An administrator's request never does,
// even when it captured the same generation: it did not perform the work the row records.
func recordsOwnCompletion(
	scope models.SetupAttemptScope, intent *models.GigahostSetupIntent, intentFound bool,
) bool {
	return scope.Saved && intentFound && intent != nil && intent.InstallGeneration == scope.Generation
}

// setupAttemptFacts are the durable state the ownership questions are asked about: the
// order ledger's own step and life, and the setup job's state, admission phase and
// generation.
type setupAttemptFacts struct {
	order       *models.GigahostOrder
	step        string
	intent      *models.GigahostSetupIntent
	intentFound bool
}

// setupAttemptFactsLocked reads those facts through q, which is either the pool or the
// transaction the caller is about to commit.
func setupAttemptFactsLocked(
	ctx context.Context, q gigahostOrderQueryer, orderID string,
) (setupAttemptFacts, error) {
	var facts setupAttemptFacts
	order, found, err := gigahostOrderFrom(ctx, q, orderID)
	if err != nil {
		return facts, err
	}
	if found && order != nil {
		facts.order = order
		facts.step = order.Step
	}
	state, phaseDone, generation, intentFound, err := setupOwnershipFrom(ctx, q, orderID)
	if err != nil {
		return setupAttemptFacts{}, err
	}
	if intentFound {
		facts.intent = &models.GigahostSetupIntent{
			State:             state,
			InstallPhaseDone:  phaseDone,
			InstallGeneration: generation,
		}
		facts.intentFound = true
	}
	return facts, nil
}

// setupAttemptKindAdmits applies the entitlement of the attempt's own kind.
func setupAttemptKindAdmits(
	scope models.SetupAttemptScope, intent *models.GigahostSetupIntent, intentFound bool,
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
