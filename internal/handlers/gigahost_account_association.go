package handlers

// The one-time association of existing provider-provisioned rows with the
// account that owns them.
//
// Two populations are left out of every inventory read because the panel does not know
// who owns them, and both are covered here for the same reason:
//
//   - a server row the panel registered before it recorded the hosting account, which
//     carries an empty provider_account_id;
//   - an order row the panel bought before it recorded the account it bought under, or
//     whose provider account could not be identified at purchase time.
//
// Empty means unknown, and an unknown association is never treated as a match: every
// inventory read skips such a row, so the provider's view of it is never recorded -
// including for a server the provider has already deleted, which is the case the issue
// exists for.
//
// This file adds one deliberate, administrator-initiated action that states that
// association once, for exactly those rows, using the two answers the provider
// already gives:
//
//   - the configured account's inventory listing names the servers that account
//     holds, and every entry in it belongs to that account;
//   - a per-server read names the account the provider says owns that server.
//
// A row either answer names is associated with the account it names. A row the
// provider refuses to show, answers about without naming an account, or cannot be
// asked about stays unknown: nothing here guesses an account for a row the provider
// speaks against or says nothing about.
//
// The one remaining case is a SERVER row the provider answers "no such server" for. The
// provider has no such server, so there is no account to read off it, and the panel
// cannot tell a deleted server from one another account owns - the provider's answer
// is identical. That row is therefore associated only when the administrator asks
// for it explicitly, and the preview states the consequence first: the next
// inventory read of this account does not list the server, so the row is recorded
// absent. That is the deliberate decision this action exists for, and it is the only
// place where a row's account is stated by the administrator rather than by the
// provider.
//
// An ORDER row is deliberately not offered that option. An order id is not a server the
// provider can be asked about, so "no such order" is exactly the answer another
// account's key would give too; treating it as evidence would invite the retirement of a
// live deployment on the strength of a credential change. An order this account's
// listing does not name therefore stays unknown, and keeps being managed.
//
// Nothing here decides existence. It writes one column, only onto a row that records
// no account, and never a status, a health verdict, a credential or an absence
// observation.

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// gigahostAssociationTimeout bounds the whole association pass, not one provider
// call: the reads exist to state an association the administrator asked for, and a
// provider that stops answering must end the pass with the rows it had decided
// rather than hold the request open.
const gigahostAssociationTimeout = 60 * time.Second

// gigahostAssociationReason says why a row was left without an association. The
// tokens are returned to the administrator, so they are part of this file's
// contract with the settings surface.
type gigahostAssociationReason string

const (
	// gigahostAssociationRefused: the provider refused to show the server. A refusal
	// says the key may not see it, which is not an answer about who owns it.
	gigahostAssociationRefused gigahostAssociationReason = "provider_refused"
	// gigahostAssociationUnanswered: the read failed for any other reason - a
	// timeout, a network error, a malformed answer. Nothing was learnt.
	gigahostAssociationUnanswered gigahostAssociationReason = "provider_unanswered"
	// gigahostAssociationUnnamed: the provider answered with the server but did not
	// name the account it belongs to.
	gigahostAssociationUnnamed gigahostAssociationReason = "provider_unnamed"
	// gigahostAssociationWriteFailed: the row's association could not be stored.
	gigahostAssociationWriteFailed gigahostAssociationReason = "write_failed"
	// gigahostAssociationAuthorityChanged: the confirmation's authority stopped being
	// current before this row could be written (a newer preview, or a provider key
	// saved mid-batch). The row still records no account.
	gigahostAssociationAuthorityChanged gigahostAssociationReason = "authority_changed"
	// gigahostAssociationNotConfirmed: the row is one the account no longer lists,
	// and the administrator did not authorize that consequence for this preview. It
	// still records no account, so reconciliation still skips it.
	gigahostAssociationNotConfirmed gigahostAssociationReason = "unlisted_not_confirmed"
	// gigahostAssociationOrderUnnamed: an order whose owning account is unknown, which
	// this account's listing does not name. It stays unknown, which is the safe state:
	// no inventory read may judge it, so it keeps being managed.
	gigahostAssociationOrderUnnamed gigahostAssociationReason = "order_not_listed"
)

// undecidedCount is the number of candidate rows this pass left unknown.
func (p gigahostAccountPlan) undecidedCount() int {
	total := 0
	for _, n := range p.undecided {
		total += n
	}
	return total
}

// reasonPayload renders an unknown-row tally as a stable, sorted list, so a response
// is comparable across runs and a test can assert the exact reasons.
func reasonPayload(reasons map[gigahostAssociationReason]int) []map[string]any {
	names := make([]string, 0, len(reasons))
	for reason := range reasons {
		names = append(names, string(reason))
	}
	sort.Strings(names)
	out := make([]map[string]any, 0, len(names))
	for _, name := range names {
		out = append(out, map[string]any{
			"reason": name,
			"count":  reasons[gigahostAssociationReason(name)],
		})
	}
	return out
}

// previewPayload is what the administrator is shown before confirming. Every count
// is the count the action will apply, because both come from the same plan.
//
// previewID is the token the confirmation must present. It stands for the account
// that answered and the unlisted rows below, so a confirmation cannot be carried to
// a different account or to a preview that never showed those rows.
func (p gigahostAccountPlan) previewPayload(previewID string) map[string]any {
	return map[string]any{
		"preview_id": previewID,
		// account is the identity the provider answered as. It is disclosed so the
		// administrator can see which account the rows would be associated with
		// before any of them is written; a preview that named no account would let a
		// screen for one account be confirmed against another.
		"account":          p.account,
		"candidates":       p.candidates,
		"already_bound":    p.alreadyBound,
		"order_candidates": p.orderCandidates,
		// The ledger rows this check offered to settle by naming the account. They are
		// the ones a listing cannot settle, and each one is listed so the administrator
		// approves a set rather than a count.
		"unstated_orders": p.unstatedOrders,
		"attributable":    len(p.attributed),
		"unlisted":        len(p.unlisted),
		"unattributed":    p.undecidedCount(),
		"reasons":         reasonPayload(p.undecided),
	}
}

// GigahostAccountAssociationPreviewHandler reports what the one-time association
// would do, without writing anything.
//
// It reads the provider, so it is the step that shows the administrator how many
// rows can be associated before any of them is changed.
func (h *Handlers) GigahostAccountAssociationPreviewHandler(w http.ResponseWriter, r *http.Request) {
	if !h.gigahostAssociationAdmin(w, r) {
		return
	}
	plan, config, err := h.planGigahostAccountAssociation(r.Context(), r)
	if err != nil {
		h.JSONError(w, http.StatusServiceUnavailable, "gigahost_association_unavailable", err.Error())
		return
	}
	previewID, err := h.issueGigahostAssociationPreview(r.Context(), h.gigahostAssociationAdminID(r), plan, config)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "gigahost_association_unavailable",
			"the preview could not be recorded, so nothing may be confirmed from it")
		return
	}
	h.JSON(w, http.StatusOK, plan.previewPayload(previewID))
}

// gigahostAssociationAdminID names the administrator whose authority a preview
// creates, and whose statement an association records. One administrator holds one
// consent at a time, so a second tab's preview retires the first tab's rather than
// leaving two confirmable screens alive.
//
// It resolves the identity the audit log records rather than the one the consent is
// keyed on, so "who associated this order" is a name a reader can act on. A session
// without a username still yields an identity - the user id, or the literal fallback -
// because a statement that records nobody is not the audit trail this action owes.
func (h *Handlers) gigahostAssociationAdminID(r *http.Request) string {
	sess := middleware.GetSession(r.Context())
	if sess == nil {
		return gigahostAssociationAnonymousActor
	}
	if actor := strings.TrimSpace(sess.Username); actor != "" {
		return actor
	}
	if strings.TrimSpace(sess.UserID) != "" {
		return sess.UserID
	}
	return gigahostAssociationAnonymousActor
}

// gigahostAssociationAnonymousActor is the identity recorded when the request carries a
// session but no name at all. It mirrors the audit log's own fallback, so the row and the
// event beside it never disagree about who acted.
const gigahostAssociationAnonymousActor = "administrator"

// gigahostAssociationConfirmation is the administrator's answer to the preview.
//
// PreviewID names the preview this answer was given for. It is required: the counts
// the administrator saw belong to one account and one set of unlisted rows, and a
// confirmation that does not name them could be applied to whichever account the
// configured key happens to belong to by the time it arrives.
//
// IncludeUnlisted is the authorisation for the rows the provider says it does not
// have. It is a named field rather than an inference from the request, so a client
// that does not send it can never associate one of those rows by accident.
type gigahostAssociationConfirmation struct {
	PreviewID       string `json:"preview_id"`
	IncludeUnlisted bool   `json:"include_unlisted"`
	// IncludeUnstatedOrders is the authorisation for the ledger orders this account's
	// listing does not name. It is a named field for the same reason the unlisted one is:
	// a client that does not send it can never state an owner for a legacy order by
	// accident, and stating one is a decision an administrator has to make out loud.
	IncludeUnstatedOrders bool `json:"include_unstated_orders"`
	// OrderIDs is the administrator's explicit selection from the ledger orders the
	// preview offered. A preview that shows a bare count takes bulk consent for rows the
	// administrator has not read; naming the ones that are theirs is what lets an order
	// belonging to another account be left untouched.
	//
	// An empty list keeps the bulk meaning of IncludeUnstatedOrders. A non-empty list is
	// refused whole when any id is not one the preview offered, or when an offered id has
	// stopped being a candidate, so a stale or invented identifier can never be associated.
	OrderIDs []string `json:"order_ids"`
}

// gigahostAssociationApplication is what one application of the plan wrote.
type gigahostAssociationApplication struct {
	associated int
	unlisted   int
	// statedOrders are the ledger rows this run actually wrote, so the response and the
	// audit event report the decision it made rather than the one it planned.
	statedOrders   []string
	boundElsewhere int
	// refused counts the rows the batch did not write because the authority stopped
	// being current. They are reported as still needing an answer.
	refused int
	reasons map[gigahostAssociationReason]int
}

// gigahostAssociationRefusal says why the commit path wrote nothing.
type gigahostAssociationRefusal int

const (
	// gigahostAssociationCommitted: the bindings were applied.
	gigahostAssociationCommitted gigahostAssociationRefusal = iota
	// gigahostAssociationLostAuthority: a newer preview retired this consent while
	// the confirmation was deciding.
	gigahostAssociationLostAuthority
	// gigahostAssociationConfigMoved: the effective provider configuration changed
	// after the preview this confirmation answers.
	gigahostAssociationConfigMoved
	// gigahostAssociationCommitUnavailable: the configuration could not be re-read,
	// so the fence could not be established.
	gigahostAssociationCommitUnavailable
)

// applyGigahostAssociation writes every binding, one conditional row update each.
//
// Before the first write it establishes two facts from live state rather than from
// the request's own earlier reads:
//
//   - this consent is still the administrator's live authority, so a newer preview
//     that arrived while this one was deciding cannot be overtaken by the older
//     answer;
//   - the effective provider configuration is the one the preview was produced from,
//     re-resolved here, so a confirmation that predates a key change never writes.
//
// One row's failure does not stop the rest: the association is per-row and
// idempotent, and the count reports what happened. A row another writer bound first
// is counted as already bound rather than as a change of this run, which is what
// makes a repeated run report "nothing further associated".
func (h *Handlers) applyGigahostAssociation(
	ctx context.Context,
	authority database.GigahostAssociationAuthority,
	bindings []gigahostAccountBinding,
	reasons map[gigahostAssociationReason]int,
) (gigahostAssociationApplication, gigahostAssociationRefusal) {
	application := gigahostAssociationApplication{reasons: reasons}
	if len(bindings) == 0 {
		// Nothing to write: a repeated confirmation or an account whose rows all
		// record themselves. There is no write to fence, and requiring a resolvable
		// key to answer "nothing further" would turn a true all-clear into an error.
		return application, gigahostAssociationCommitted
	}
	for index, binding := range bindings {
		written, err := h.bindGigahostAccount(ctx, binding, authority)
		if err != nil {
			slog.Warn("Provider account association could not record a row",
				"server_id", binding.serverID, "order_id", binding.orderID, "error", err)
			application.reasons[gigahostAssociationWriteFailed]++
			continue
		}
		if written {
			application.associated++
			// Only a row whose binding carries a statement author was stated by a
			// person. An order the provider's own listing named is associated from
			// an observation, and reporting it as a statement would put a decision in
			// the audit trail that no administrator made - the count and the event
			// would both claim one.
			if binding.isOrderRow() && binding.statedBy != "" {
				application.statedOrders = append(application.statedOrders, binding.orderID)
			}
			if binding.unlisted {
				application.unlisted++
			}
			if h.associationBindingHook != nil {
				h.associationBindingHook(binding.serverID)
			}
			continue
		}

		// The row was not written. Either someone else bound it first, or this
		// authority is no longer current - a newer preview, or a provider key saved
		// after the batch began. The statement decided both questions together; this
		// read only chooses which answer to report.
		current, err := h.gigahostAssociationHoldsAuthority(ctx, authority)
		if err != nil {
			return application, gigahostAssociationCommitUnavailable
		}
		if current {
			application.boundElsewhere++
			continue
		}
		// Every row left in the batch is unbindable under this authority, and nothing
		// may land from it. Count them as still needing an answer and stop.
		remaining := len(bindings) - index
		application.reasons[gigahostAssociationAuthorityChanged] += remaining
		application.refused = remaining
		return application, gigahostAssociationLostAuthority
	}
	return application, gigahostAssociationCommitted
}

// bindGigahostAccount writes one binding to the row it names, under the authority the
// confirmation carries.
//
// A binding names either a panel server row or a ledger order row, and each has its own
// write-once, authority-fenced statement in the store. The decision is made here, once,
// rather than at every caller, so the two populations cannot drift apart on which fence
// they carry.
func (h *Handlers) bindGigahostAccount(
	ctx context.Context, binding gigahostAccountBinding, authority database.GigahostAssociationAuthority,
) (bool, error) {
	now := time.Now()
	if binding.isOrderRow() {
		return h.db.BindGigahostOrderProviderAccountUnderAuthority(
			ctx, binding.orderID, binding.accountID, binding.statedBy, authority, h.catalogCache().currentGeneration(), now)
	}
	return h.db.BindServerProviderAccountUnderAuthority(
		ctx, binding.serverID, binding.accountID, authority, h.catalogCache().currentGeneration(), now)
}

// GigahostAccountAssociationHandler applies the plan the preview showed.
//
// It writes one column and only onto rows that record no account. It sets no
// absence mark, changes no status and touches no credential: the ordinary
// reconciliation decides existence on its next pass, exactly as it does for a row
// registered with its account.
func (h *Handlers) GigahostAccountAssociationHandler(w http.ResponseWriter, r *http.Request) {
	if !h.gigahostAssociationAdmin(w, r) {
		return
	}
	confirmation, ok := h.decodeGigahostAssociationConfirmation(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	admin := h.gigahostAssociationAdminID(r)

	consent, ok := h.authorizeGigahostAssociationConfirmation(w, ctx, admin, confirmation.PreviewID)
	if !ok {
		return
	}
	batch, ok := h.planGigahostAssociationBatch(w, r, consent, confirmation)
	if !ok {
		return
	}
	// The ledger statements are applied through the same per-row, authority-fenced writes
	// as the server rows: one binding list, one fence, one place that can drift.
	batch.bindings = append(batch.bindings,
		gigahostOrderStatementBindings(batch.orderStatements, consent.Account, admin)...)

	applied, refusal := h.applyGigahostAssociation(ctx, consent, batch.bindings, batch.reasons)
	if !h.reportGigahostAssociationOutcome(w, ctx, admin, refusal, applied) {
		return
	}

	unattributed := 0
	for _, count := range applied.reasons {
		unattributed += count
	}

	// The audit event covers the order rows this run actually wrote, so it never claims a
	// decision the store refused.
	stated := h.recordGigahostOrderStatements(r, applied.statedOrders, consent.Account, admin)

	slog.Info("Provider account association recorded",
		"associated", applied.associated,
		"unlisted", applied.unlisted,
		"order_statements", stated["count"],
		"already_bound", batch.alreadyBound+applied.boundElsewhere,
		"unattributed", unattributed,
		"refused", applied.refused,
		"write_failures", applied.reasons[gigahostAssociationWriteFailed])

	h.JSON(w, http.StatusOK, map[string]any{
		"associated":       applied.associated,
		"unlisted":         applied.unlisted,
		"order_statements": stated["count"],
		"already_bound":    batch.alreadyBound + applied.boundElsewhere,
		"order_candidates": batch.orderCandidates,
		"unattributed":     unattributed,
		"reasons":          reasonPayload(applied.reasons),
	})
}

// decodeGigahostAssociationConfirmation reads the administrator's answer. An absent or
// empty body is a body with no preview, which the caller refuses; an unreadable one is
// refused too, so a malformed confirmation can never be read as consent.
func (h *Handlers) decodeGigahostAssociationConfirmation(w http.ResponseWriter, r *http.Request) (gigahostAssociationConfirmation, bool) {
	confirmation := gigahostAssociationConfirmation{}
	if r.Body != nil {
		if err := h.DecodeJSON(r, &confirmation); err != nil && !errors.Is(err, io.EOF) {
			h.JSONError(w, http.StatusBadRequest, "invalid_body", err.Error())
			return gigahostAssociationConfirmation{}, false
		}
	}
	return confirmation, true
}

// authorizeGigahostAssociationConfirmation answers the request when the named preview
// is not this administrator's live authority. It writes the refusal itself.
func (h *Handlers) authorizeGigahostAssociationConfirmation(
	w http.ResponseWriter, ctx context.Context, admin, previewID string,
) (database.GigahostAssociationAuthority, bool) {
	if strings.TrimSpace(previewID) == "" {
		h.JSONError(w, http.StatusConflict, "gigahost_association_preview_required",
			"check again before associating: the confirmation must name the preview it was given for, and nothing was changed")
		return database.GigahostAssociationAuthority{}, false
	}
	consent, status, err := h.gigahostAssociationConsent(ctx, admin, previewID)
	if err != nil {
		h.JSONError(w, http.StatusServiceUnavailable, "gigahost_association_unavailable",
			"the authorization for that check could not be read, so nothing was changed")
		return database.GigahostAssociationAuthority{}, false
	}
	switch status {
	case gigahostAssociationConsentSuperseded:
		// A newer check replaced the screen this answer came from. It is refused
		// outright: the batch the administrator is looking at now is a different one.
		h.JSONError(w, http.StatusConflict, "gigahost_association_preview_superseded",
			"a newer check has replaced that one; confirm from the check you are looking at, and nothing was changed")
		return database.GigahostAssociationAuthority{}, false
	case gigahostAssociationConsentCurrent:
		return consent, true
	default:
		h.JSONError(w, http.StatusConflict, "gigahost_association_preview_stale",
			"that check is no longer available; check again and confirm from the fresh counts, and nothing was changed")
		return database.GigahostAssociationAuthority{}, false
	}
}

// gigahostAssociationBatch is what one confirmation would write, and what it would
// leave needing an answer.
type gigahostAssociationBatch struct {
	bindings        []gigahostAccountBinding
	reasons         map[gigahostAssociationReason]int
	alreadyBound    int
	orderCandidates int
	// orderStatements are the ledger rows this confirmation states an owner for. They
	// are kept apart from bindings only so the response and the audit event can name
	// them: the batch applies both populations through the same per-row statements.
	orderStatements []string
}

// planGigahostAssociationBatch re-reads the provider and returns the rows this
// confirmation covers, refusing the request when the account or the configuration is no
// longer the one the preview was produced under.
func (h *Handlers) planGigahostAssociationBatch(
	w http.ResponseWriter, r *http.Request,
	consent database.GigahostAssociationAuthority, confirmation gigahostAssociationConfirmation,
) (gigahostAssociationBatch, bool) {
	ctx := r.Context()
	plan, config, err := h.planGigahostAccountAssociation(ctx, r)
	if err != nil {
		h.JSONError(w, http.StatusServiceUnavailable, "gigahost_association_unavailable", err.Error())
		return gigahostAssociationBatch{}, false
	}

	// The account that answers now must be the account the administrator previewed.
	// An empty plan account means the pass had no candidate rows to ask the provider
	// about, so this request can only be a no-op and cannot mismatch anything.
	if plan.account != "" && plan.account != consent.Account {
		_ = h.forgetGigahostAssociationPreview(ctx, h.gigahostAssociationAdminID(r))
		h.JSONError(w, http.StatusConflict, "gigahost_association_account_changed",
			"the configured account changed since that check; check again and confirm under the account you reviewed, and nothing was changed")
		return gigahostAssociationBatch{}, false
	}

	previewed := make(map[int64]struct{}, len(consent.Unlisted))
	for _, id := range consent.Unlisted {
		previewed[id] = struct{}{}
	}
	if confirmation.IncludeUnlisted && len(previewed) == 0 {
		h.JSONError(w, http.StatusConflict, "gigahost_association_preview_stale",
			"that check did not offer any servers the account no longer lists; check again before confirming, and nothing was changed")
		return gigahostAssociationBatch{}, false
	}

	batch := gigahostAssociationBatch{
		reasons:         make(map[gigahostAssociationReason]int, len(plan.undecided)+1),
		alreadyBound:    plan.alreadyBound,
		orderCandidates: plan.orderCandidates,
	}
	for reason, count := range plan.undecided {
		batch.reasons[reason] = count
	}

	// Every row that still needs an answer is counted, including the ones this
	// confirmation excludes: a row left unknown is still skipped by reconciliation, so
	// a result that wrote nothing must not look like an all-clear.
	excluded := 0
	batch.bindings = append(batch.bindings, plan.attributed...)
	for _, binding := range plan.unlisted {
		if _, wasPreviewed := previewed[binding.serverID]; confirmation.IncludeUnlisted && wasPreviewed {
			batch.bindings = append(batch.bindings, binding)
			continue
		}
		excluded++
	}
	var selectionRefusal string
	batch.orderStatements, excluded, selectionRefusal = gigahostOrderStatementSelection(
		consent, plan, confirmation, excluded)
	if selectionRefusal != "" {
		// The selection is refused whole, before any row of it is written: one row
		// named from another screen means the administrator is answering a set this
		// preview never showed, and writing the rest would report a decision for it.
		_ = h.forgetGigahostAssociationPreview(ctx, h.gigahostAssociationAdminID(r))
		h.JSONError(w, http.StatusConflict, selectionRefusal,
			"the selected orders are not the ones that check offered; check again and select from the fresh list, and nothing was changed")
		return gigahostAssociationBatch{}, false
	}
	if excluded > 0 {
		batch.reasons[gigahostAssociationNotConfirmed] += excluded
	}

	// The configuration that produced the preview must still be the one in effect.
	// This is a cheap refusal for a screen that is already obsolete; the binding
	// statement itself carries the same requirement, so a change that lands after this
	// point still cannot authorize a write.
	expected := gigahostAssociationConfig{
		epoch:      consent.ConfigEpoch,
		generation: consent.ConfigGeneration,
		scope:      consent.ConfigScope,
	}
	if len(batch.bindings) > 0 && config != expected {
		_ = h.forgetGigahostAssociationPreview(ctx, h.gigahostAssociationAdminID(r))
		h.JSONError(w, http.StatusConflict, "gigahost_association_configuration_changed",
			"the provider configuration changed since that check; check again under the current key, and nothing was changed")
		return gigahostAssociationBatch{}, false
	}
	return batch, true
}

// gigahostOrderStatementSelection resolves the ledger half of one confirmation: which of
// the orders the preview offered this administrator selected, and how many were left
// needing an answer.
//
// It validates a selection against two sets before anything is written. Every id must be
// one the preview itself offered, so a token cannot name a row the screen never showed;
// and every offered id must still be a candidate, so a row that recorded an owner between
// the preview and this answer is refused rather than reported as a statement this run did
// not make. A selection that fails either check is refused WHOLE: writing the rest would
// report a decision for the row that moved.
//
// An answer that names no ids keeps the bulk semantics the field was written for - "every
// order this check offers" - where a row that moved is not a contradiction of the
// administrator's statement and is simply already answered.
func gigahostOrderStatementSelection(
	consent database.GigahostAssociationAuthority, plan gigahostAccountPlan,
	confirmation gigahostAssociationConfirmation, excluded int,
) (stating []string, leftAlone int, refusal string) {
	if len(consent.UnstatedOrders) == 0 {
		return nil, excluded, ""
	}
	pending := make(map[string]struct{}, len(plan.unstatedOrders))
	for _, id := range plan.unstatedOrders {
		pending[id] = struct{}{}
	}
	if len(confirmation.OrderIDs) == 0 {
		if !confirmation.IncludeUnstatedOrders {
			// The count of rows the administrator excluded is part of the answer: they
			// stay unknown, so reporting an all-clear would be false.
			return nil, excluded + len(consent.UnstatedOrders), ""
		}
		// Only the rows still unowned are written. An order bound between the preview
		// and this confirmation records an owner already, and its statement is not this
		// run's act: it is neither written nor counted as a row left needing an answer.
		stating = make([]string, 0, len(consent.UnstatedOrders))
		for _, id := range consent.UnstatedOrders {
			if _, still := pending[id]; still {
				stating = append(stating, id)
			}
		}
		return stating, excluded, ""
	}

	selected, offered := gigahostOrderSelectionOffered(consent.UnstatedOrders, confirmation.OrderIDs)
	if !offered {
		return nil, excluded, "gigahost_association_order_not_offered"
	}
	for _, id := range selected {
		if _, still := pending[id]; !still {
			return nil, excluded, "gigahost_association_order_changed"
		}
	}
	// Every offered row the administrator did not select keeps being managed, which is
	// the state the disclosure exists to make visible.
	return selected, excluded + len(consent.UnstatedOrders) - len(selected), ""
}

// gigahostOrderSelectionOffered narrows a submitted selection to the orders the preview
// itself offered, reporting false when any named id is not one of them.
//
// The comparison is against the preview's own record rather than against a fresh read,
// which is what makes an invented identifier - or one carried over from a different
// screen - a refusal instead of an association.
func gigahostOrderSelectionOffered(offered, requested []string) ([]string, bool) {
	names := make(map[string]struct{}, len(offered))
	for _, id := range offered {
		names[id] = struct{}{}
	}
	selected := make([]string, 0, len(requested))
	seen := make(map[string]struct{}, len(requested))
	for _, raw := range requested {
		id := strings.TrimSpace(raw)
		if _, duplicate := seen[id]; duplicate {
			continue
		}
		seen[id] = struct{}{}
		if _, ok := names[id]; !ok {
			return nil, false
		}
		selected = append(selected, id)
	}
	return selected, true
}

// reportGigahostAssociationOutcome answers the request when the batch could not be
// applied as a whole. It reports true when the caller should send the outcome.
func (h *Handlers) reportGigahostAssociationOutcome(
	w http.ResponseWriter, ctx context.Context, admin string,
	refusal gigahostAssociationRefusal, applied gigahostAssociationApplication,
) bool {
	switch refusal {
	case gigahostAssociationLostAuthority:
		if applied.associated == 0 {
			h.JSONError(w, http.StatusConflict, "gigahost_association_authority_lost",
				"the authorization for that check stopped being current before any row was written; check again, and nothing was changed")
			return false
		}
		// Some rows were written under an authority that was still current when they
		// committed; the rest are reported as still needing an answer rather than
		// silently dropped.
		return true
	case gigahostAssociationConfigMoved:
		_ = h.forgetGigahostAssociationPreview(ctx, admin)
		h.JSONError(w, http.StatusConflict, "gigahost_association_configuration_changed",
			"the provider configuration changed while that confirmation was being applied; check again under the current key, and nothing was changed")
		return false
	case gigahostAssociationCommitUnavailable:
		h.JSONError(w, http.StatusServiceUnavailable, "gigahost_association_unavailable",
			"the authorization could not be revalidated while that confirmation was being applied, so nothing was changed")
		return false
	default:
		return true
	}
}

// gigahostAssociationAdmin answers the request itself when the caller is not an
// administrator, and reports whether the caller may continue.
//
// The route is already admin-only; this is the same check at the handler, so the
// action cannot be reached by a request that arrived through another route or a
// future registration that forgot the middleware.
func (h *Handlers) gigahostAssociationAdmin(w http.ResponseWriter, r *http.Request) bool {
	sess := middleware.GetSession(r.Context())
	if sess == nil || sess.Role != models.RoleAdmin {
		h.JSONError(w, http.StatusForbidden, "forbidden", "Admin privileges required")
		return false
	}
	return true
}
