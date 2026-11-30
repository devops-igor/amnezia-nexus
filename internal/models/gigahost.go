package models

import (
	"strings"
	"time"
)

// GigahostOrder is one persisted Gigahost hourly order attempt.
//
// It is the durable record of an order and of the price the provider
// contracted for it (price id, provider monthly ceiling, hourly rate,
// currency). Those price fields are recorded history: nothing in the panel
// compares them against a configured spending limit. A record created before
// that identity was persisted has zero values there, which means "not
// recorded", never "zero cost".
//
// Records are never deleted.
type GigahostOrder struct {
	ID             int64     `json:"id"`
	OrderID        string    `json:"order_id"`
	ServerID       int64     `json:"server_id"`
	Status         string    `json:"status"` // pending, deploying, ready, failed, unknown
	PlanID         int       `json:"plan_id"`
	RegionID       int       `json:"region_id"`
	HourlyPriceNOK float64   `json:"hourly_price_nok"`
	AssignedIP     string    `json:"assigned_ip"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`

	// LiveRepairedAt is the affirmative inventory observation that contradicted a
	// recorded deletion, recorded as the instant that observation was requested - never
	// the moment an answer was processed, which the listing cannot speak for.
	// Nil means no repair is known, not an inferred repair.
	// It is internal evidence, independent of the onboarding journal and provider spelling.
	LiveRepairedAt *time.Time `json:"-"`

	// NexusServerID is the panel server this order registered, as mirrored onto the
	// ledger by the onboarding journal. A saved setup can journal it on the intent
	// instead, so zero means "not mirrored here", never "registered nothing".
	// It is read for identity resolution - an existence question has to name the row
	// it is about - and is not part of the response shape.
	NexusServerID int64 `json:"-"`

	// PriceID is the catalog price id the order was placed with. It is the
	// order-time selection key and is preserved because the provider does not
	// return it on later reads.
	PriceID int `json:"price_id"`
	// MonthlyCapNOK is the monthly ceiling the provider reported for the
	// ordered product. Zero means "not recorded", never "a zero ceiling".
	MonthlyCapNOK float64 `json:"monthly_cap_nok"`
	// Currency is the order's billing currency. Empty means "not recorded"
	// and is treated as NOK, the pre-existing assumption.
	Currency string `json:"currency"`
	// Step is the onboarding journal's last recorded step for this order, as the
	// journal writer stored it. It is the panel's own execution record, never a
	// provider observation, and it is served so a row whose status is no longer
	// asked about still shows the step that was reached.
	Step string `json:"step,omitempty"`

	// PurchaseOrigin records who created this row, and is the only evidence the
	// setup pipeline accepts that this panel actually purchased the order. See
	// PurchaseOrigin*: only the pre-purchase intent writer stamps it, so a row the
	// deploy-status mirror created - however plausible its plan and credential
	// happen to look - reads as PurchaseOriginNone forever.
	PurchaseOrigin string `json:"purchase_origin,omitempty"`
	// PurchaseRecordedAt is when the purchase intent was committed. It is recorded
	// with the stamp in the same INSERT so the two cannot disagree.
	PurchaseRecordedAt time.Time `json:"purchase_recorded_at,omitempty"`

	// ProviderAccountID is the provider account that owns the order. The purchase
	// writer records it when the order is placed, so it is a fact about this order
	// rather than something re-derived from whichever credential is configured now.
	//
	// A record created before this column existed, and one whose provider account the
	// panel could not identify at purchase time, carry the empty value. Empty means
	// unknown, and an unknown association may never justify a durable absence,
	// because one account's listing says nothing about another account's orders. A
	// provider answer that names this order, the server it registered, or an
	// administrator's one-time association may still supply it.
	ProviderAccountID string `json:"-"`

	// ProviderAbsentAt records when a successful, complete provider inventory read
	// omitted this order, as an RFC3339 UTC timestamp. Empty means no such
	// observation: the provider still lists it, or no successful read has judged it.
	// It is an observation about the provider's view of one order, never a deletion
	// of the ledger row, and it is what lets an order that never registered a panel
	// server be retired rather than polled forever.
	ProviderAbsentAt string `json:"-"`

	// ProviderAccountStatedBy records the administrator who stated, by hand, which
	// provider account owns this order, and ProviderAccountStatedAt when, RFC3339 UTC.
	//
	// These two are HISTORY, not current attribution. They are written once, with the
	// statement that recorded the account, and no later write clears them: a provider
	// answer that names the order outranks the statement - see ProviderAccountStatement -
	// but it does not erase who made the decision or when, because that decision is what
	// a later reader audits.
	ProviderAccountStatedBy string `json:"-"`
	ProviderAccountStatedAt string `json:"-"`
	// ProviderAccountWithdrawnBy records the administrator who reversed a statement, and
	// ProviderAccountWithdrawnAt when. Like the statement above, these are history: they
	// survive the reversal and a later statement, so the row says an owner was once stated
	// and withdrawn rather than that nobody ever stated one. The account the reversal took
	// back is in the decision record beside it, which is why the row does not need to keep a
	// second copy here. A withdrawal writes no existence record, so a retirement an omission
	// already performed under the statement remains.
	ProviderAccountWithdrawnBy string `json:"-"`
	ProviderAccountWithdrawnAt string `json:"-"`
	// ProviderAccountStatement is the lifecycle of the CURRENT attribution, and the one
	// value that answers both "may this owner be withdrawn?" and "was a statement withdrawn
	// and not since replaced?". It is one of the GigahostAccountStatement* constants below.
	// The history columns above are separate, so this value changing never destroys the
	// decision it describes.
	ProviderAccountStatement string `json:"-"`

	// ProviderAbsentAccountID records which provider account the listing that
	// produced the absence observation answered for. It is written and cleared with
	// the observation, so a later credential change is visible rather than silent.
	ProviderAbsentAccountID string `json:"-"`

	// ProviderObservedAt is the instant the last complete provider inventory
	// observation about this order was requested, in either direction: a listing that
	// named it, or one that omitted it. The record it belongs to is the existence
	// columns above, and the instant is what orders two reads against each other.
	//
	// A read describes the instant it was requested, not the moment its answer was
	// applied, and two reads can complete in either order. Without a recorded instant
	// the last writer wins, so an older omission could retire a deployment a newer
	// listing had just confirmed - and retirement now closes saved approvals and blocks
	// registration, so the stale answer would be more than a presentation defect.
	// Empty means no observation has been recorded, which predates every observation
	// rather than equalling one.
	ProviderObservedAt string `json:"-"`
}

// ProviderAccountKnown reports whether the row records the provider account that owns
// it. Empty means unknown, which is a different state from "belongs to the configured
// account": an unknown ownership may never justify a durable absence, because one
// account's listing says nothing about another account's orders.
func (o GigahostOrder) ProviderAccountKnown() bool {
	return strings.TrimSpace(o.ProviderAccountID) != ""
}

// The lifecycle of an order's CURRENT attribution. It is declared as data because two
// decisions read it - "may this owner be withdrawn?" and "was a statement withdrawn and
// not since replaced?" - and a second spelling of either answer is how the writer that
// records a withdrawal and the reader that honors it come to disagree.
const (
	// GigahostAccountStatementNone is a current owner nobody stated: the purchase wrote
	// it, a provider answer named it, or the owner is unknown. It is the zero value, so
	// every row that predates this column reads as it should.
	GigahostAccountStatementNone = ""
	// GigahostAccountStatementStated is a current owner an administrator stated, and the
	// only value that may be withdrawn.
	GigahostAccountStatementStated = "stated"
	// GigahostAccountStatementWithdrawn is a statement an administrator took back, with
	// nothing since replacing it. It is what keeps a withdrawn decision from being
	// re-derived from a neighboring row: the operator said the attribution they gave was
	// wrong, and an inference must not reinstate it.
	GigahostAccountStatementWithdrawn = "withdrawn"
)

// ProviderAccountStated reports whether the recorded owner is an administrator's own
// statement rather than a fact the panel observed.
//
// It is the precondition for reversal, and it is the reason reversal cannot be a general
// way to clear an owner: an account read from a provider answer that named this order is
// the provider's statement about a deployment that existed, and withdrawing it would
// return a row to unknown after the panel had established the fact. Only a value some
// person stated may be un-stated.
// It is read from the statement column rather than from the actor, because the actor is
// history: a provider answer supersedes the statement's authority without erasing who
// made it, and an actor that outlived its authority would offer a withdrawal the endpoint
// must refuse.
func (o GigahostOrder) ProviderAccountStated() bool {
	return strings.TrimSpace(o.ProviderAccountStatement) == GigahostAccountStatementStated && o.ProviderAccountKnown()
}

// ProviderAccountWithdrawn reports whether an administrator withdrew a statement about
// this order and nothing has replaced it.
//
// It is the state a reader of the attribution consults. A withdrawn statement says the
// operator disowned the account they named, so no neighboring row - in particular the
// panel server this order registered - may attribute the order again. Resolving the owner
// from that server row after a withdrawal would honor the correction where it is written
// and ignore it where the omission is decided, which is the same defect twice.
func (o GigahostOrder) ProviderAccountWithdrawn() bool {
	return strings.TrimSpace(o.ProviderAccountStatement) == GigahostAccountStatementWithdrawn
}

// ProviderAbsent reports whether a successful provider inventory read has
// recorded that this order is gone. A failed or unanswered read never writes the
// column, so an empty value is the only "not absent" answer the panel holds.
func (o GigahostOrder) ProviderAbsent() bool {
	return strings.TrimSpace(o.ProviderAbsentAt) != ""
}

// gigahostOrderEndedSpellings are the recorded statuses that end an order's life
// as an outcome of the order itself. The provider spells a cancellation both ways
// in different fields, so both are matched literally.
//
//nolint:misspell // "cancelled" is the provider's own spelling, accepted beside "canceled"
var gigahostOrderEndedSpellings = []string{"cancelled", "canceled", "deleted", "terminated"}

// IsGigahostOrderEndedStatus reports a recorded status that ends the order.
//
// `failed` is deliberately absent: a failure is only final when nothing local
// records an install attempt - see FailureIsProviderFinal. Listing it here would
// make a recoverable setup-journal failure indistinguishable from an order the
// provider ended.
func IsGigahostOrderEndedStatus(status string) bool {
	return matchesGigahostOrderSpelling(gigahostOrderEndedSpellings, status)
}

// gigahostOrderDeletedSpellings are the recorded endings that claim the *server* is
// gone, as opposed to an order that ended while its VPS could still be running.
//
// The distinction decides whether a later affirmative inventory listing may correct
// the record: a deletion is the panel's copy of an observation about the server, so a
// listing that names that server again contradicts it, while a cancellation is the
// order's own outcome, which no inventory read can decide and must not overwrite.
//
// The two spellings are declared once here and every consumer derives from them - the
// provider-observation repair path in the handlers and the store's own overwrite
// decision - because a second copy of this vocabulary is how the reader that repairs a
// deletion and the writer that guards one come to disagree.
var gigahostOrderDeletedSpellings = []string{"deleted", "terminated"}

// IsGigahostOrderDeletedStatus reports a recorded ending that claims the deployed server
// is gone. It is always a subset of IsGigahostOrderEndedStatus - see the test that pins
// that - so a spelling added to one list without the other cannot make an inventory read
// the authority over an order the provider ended by cancellation.
func IsGigahostOrderDeletedStatus(status string) bool {
	return matchesGigahostOrderSpelling(gigahostOrderDeletedSpellings, status)
}

// matchesGigahostOrderSpelling reports whether status is one of these recorded spellings.
// Case and surrounding whitespace come from the ledger rather than from a claim, so both
// are normalised before the comparison.
func matchesGigahostOrderSpelling(spellings []string, status string) bool {
	s := strings.ToLower(strings.TrimSpace(status))
	for _, spelling := range spellings {
		if s == spelling {
			return true
		}
	}
	return false
}

// IsGigahostOrderFailedStatus reports the recorded spellings that mean "this order
// failed" without yet saying whose failure it was.
func IsGigahostOrderFailedStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "failed", "error":
		return true
	default:
		return false
	}
}

// HasSetupJournalEvidence reports whether the panel's own onboarding journal recorded
// progress for this order: a recorded step, or the panel server registration it mirrors
// onto the ledger.
//
// Both are written only by the onboarding path, which is what makes them provenance
// rather than a guess. The status column is shared - the provider refresh writes it too
// - and ServerID is the provider's numeric id, not the panel's, so neither is evidence
// that an install was attempted.
func (o GigahostOrder) HasSetupJournalEvidence() bool {
	return strings.TrimSpace(o.Step) != "" || o.NexusServerID > 0
}

// FailureIsProviderFinal reports a recorded failure that no onboarding journal
// accompanies: the order ended at the provider before any panel setup work began, so
// there is no recoverable setup outcome behind the word.
//
// The distinction decides every downstream affordance. A provider-final failure is over
// - nothing can be retried onto a deployment that was never provisioned - while a
// journal-backed failure is execution the operator ran and may retry.
func (o GigahostOrder) FailureIsProviderFinal() bool {
	if !IsGigahostOrderFailedStatus(o.Status) {
		return false
	}
	return !o.HasSetupJournalEvidence()
}

// Retired reports whether the panel's own durable records say this order's life has
// ended, in either of the two ways it can end:
//
//   - a recorded provider absence, which is the inventory answer for this order's own
//     account saying the deployment is gone;
//   - a recorded ending: a cancellation, deletion or termination, or a failure no
//     onboarding journal accompanies.
//
// It is the one predicate every consumer of an order's life consults - the grid, the
// history view, saved setup approvals and the background workers - so an order cannot
// read as finished on one surface and as actionable on another.
func (o GigahostOrder) Retired() bool {
	return o.ProviderAbsent() || IsGigahostOrderEndedStatus(o.Status) || o.FailureIsProviderFinal()
}

// GigahostOrderAccountDecision is one account decision taken about an order, as the panel
// recorded it at the moment it was made.
//
// It is history rather than current attribution: the ledger row says who owns the order
// now, and this says who decided that and when. Nothing updates a decision - a correction
// appends another one - so a series of rows is the whole audit trail of an association,
// including the decisions later writes replaced.
type GigahostOrderAccountDecision struct {
	ID      int64  `json:"id"`
	OrderID string `json:"order_id"`
	// Action is one of the GigahostAccountDecision* values: stated, withdrawn, observed.
	Action string `json:"action"`
	// AccountID is the account the decision named. On a withdrawal it is the account the
	// reversal took back, which is why it stays readable after the current owner is gone.
	AccountID string `json:"account_id"`
	// Actor is the administrator who made the decision, empty for a provider answer.
	Actor string `json:"actor"`
	// RecordedAt is the instant the decision was made, as its caller supplied it.
	RecordedAt time.Time `json:"recorded_at"`
}

// GigahostOrderCredential is the managed SSH credential attached to one order
// attempt.
//
// It exists so a purchase and the access to the purchased server are one
// durable unit: the public key is registered with the provider before the order,
// and the private material needed to log in afterwards is stored against the same
// order. PrivateKey holds plaintext in memory only; the database layer encrypts
// it on write and decrypts it on read, exactly as it does for the server table.
type GigahostOrderCredential struct {
	OrderID       string
	PrivateKey    string
	PublicKey     string
	ProviderKeyID int64
}
