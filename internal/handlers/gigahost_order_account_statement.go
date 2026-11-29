package handlers

// The administrator's explicit statement of which hosting account owns a legacy order,
// and its reversal.
//
// The purchase records the account it bought under, so an order this build bought needs
// nothing here. A record written before that column existed, or a purchase whose provider
// account the panel could not identify, carries no owner - and no owner is unknown, which is
// the state no inventory read may judge. A deployment the provider has since deleted
// therefore stays listed as live, and the panel cannot say otherwise without inventing the
// association the omission does not prove.
//
// The statement itself is made through the association path the hosting surface already
// has, not through a second mechanism: the preview enumerates the rows it can settle, and
// the confirmation applies exactly the rows it showed. The ledger half of that consent is
// this file's contribution - the ids of the orders the answering account does not list,
// which is the population a legacy order is in, because the account's listing cannot name a
// deployment the provider has already removed.
//
// Reversal is the one thing the existing path has no form for, and it is deliberately not
// another mode of the bulk confirmation: withdrawing is inherently about one order and has
// to name the account it takes back, or a stale screen becomes a way to un-state somebody
// else's later decision. It is its own route, addressed by order id, and it refuses every
// row that does not hold an administrator's statement.
//
// Neither direction touches a status, a credential or a retirement fence. The ordinary
// reconciliation decides existence on its next pass, exactly as it does for an order that
// recorded its account at purchase.

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
)

// The audit events these actions write. They name the account, the order and the actor, so
// a reader can answer "who said this order belonged to that account, and when was it taken
// back" from the log alone - which matters most for the rows whose owner was wrong.
const (
	gigahostOrderAccountStatedEvent    = "gigahost.order_account_stated"
	gigahostOrderAccountWithdrawnEvent = "gigahost.order_account_withdrawn"
)

// gigahostOrderWithdrawalRequest is the administrator's reversal of one statement.
//
// AccountID names the account being withdrawn. It is required and it is compared against
// the one the row records: a withdrawal that does not say which statement it reverses could
// take back a decision made after the screen it came from, which is the one thing this
// action must never do.
type gigahostOrderWithdrawalRequest struct {
	AccountID string `json:"account_id"`
}

// decodeGigahostOrderWithdrawal reads the administrator's answer. A malformed body is
// refused rather than read as consent, because the zero value of this request would
// otherwise be a withdrawal of no account at all.
func (h *Handlers) decodeGigahostOrderWithdrawal(
	w http.ResponseWriter, r *http.Request,
) (gigahostOrderWithdrawalRequest, bool) {
	request := gigahostOrderWithdrawalRequest{}
	if r.Body != nil {
		if err := h.DecodeJSON(r, &request); err != nil && !errors.Is(err, io.EOF) {
			h.JSONError(w, http.StatusBadRequest, "invalid_body", err.Error())
			return gigahostOrderWithdrawalRequest{}, false
		}
	}
	request.AccountID = strings.TrimSpace(request.AccountID)
	if request.AccountID == "" {
		h.JSONError(w, http.StatusBadRequest, "gigahost_order_withdrawal_account_required",
			"the withdrawal must name the account it takes back, and nothing was changed")
		return gigahostOrderWithdrawalRequest{}, false
	}
	return request, true
}

// gigahostOrderForWithdrawal loads the row one request is about, answering the request
// itself when there is no such order: a withdrawal about an order the panel does not hold
// would be recorded against nothing.
func (h *Handlers) gigahostOrderForWithdrawal(w http.ResponseWriter, r *http.Request) (*models.GigahostOrder, bool) {
	orderID := strings.TrimSpace(chi.URLParam(r, "order_id"))
	if orderID == "" {
		h.JSONError(w, http.StatusBadRequest, "invalid_order_id", "the request names no order")
		return nil, false
	}
	return h.gigahostOrderByIDForStatement(w, r, orderID)
}

// gigahostOrderByIDForStatement answers the read the two statement routes share: the order with
// this id, or the refusal that names why nothing was changed.
func (h *Handlers) gigahostOrderByIDForStatement(
	w http.ResponseWriter, r *http.Request, orderID string,
) (*models.GigahostOrder, bool) {
	if h.db == nil {
		h.JSONError(w, http.StatusServiceUnavailable, "gigahost_order_unavailable", "database not available")
		return nil, false
	}
	order, found, err := h.db.GetGigahostOrder(r.Context(), orderID)
	if err != nil {
		h.JSONError(w, http.StatusServiceUnavailable, "gigahost_order_unavailable",
			"the order could not be read, so nothing was changed")
		return nil, false
	}
	if !found || order == nil {
		h.JSONError(w, http.StatusNotFound, "gigahost_order_not_found",
			"this panel holds no order with that id, so nothing was changed")
		return nil, false
	}
	return order, true
}

// GigahostOrderAccountWithdrawalHandler reverses one administrator's statement.
//
// It refuses an order whose owner the provider named, or the purchase wrote: those are
// observations about a deployment, and withdrawing one would return the panel to not knowing
// something it had established. It refuses as well when the account named in the request is
// not the one recorded, so a stale screen cannot withdraw a statement made after it.
//
// The order keeps every existence record it holds. A retirement an omission performed while
// the statement stood remains a retirement; what the withdrawal stops is the next omission
// counting.
func (h *Handlers) GigahostOrderAccountWithdrawalHandler(w http.ResponseWriter, r *http.Request) {
	if !h.gigahostAssociationAdmin(w, r) {
		return
	}
	request, ok := h.decodeGigahostOrderWithdrawal(w, r)
	if !ok {
		return
	}
	order, ok := h.gigahostOrderForWithdrawal(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	admin := h.gigahostAssociationAdminID(r)

	if !h.withdrawalIsAboutTheRecordedStatement(w, order, request.AccountID) {
		return
	}

	withdrawn, err := h.db.WithdrawGigahostOrderProviderAccount(
		ctx, order.OrderID, request.AccountID, admin, time.Now())
	if err != nil {
		h.JSONError(w, http.StatusServiceUnavailable, "gigahost_order_unavailable",
			"the withdrawal could not be recorded, so nothing was changed")
		return
	}
	if !withdrawn {
		h.JSONError(w, http.StatusConflict, "gigahost_order_statement_lapsed",
			"the statement changed before this withdrawal was applied, so nothing was changed")
		return
	}
	h.audit(r, gigahostOrderAccountWithdrawnEvent, map[string]any{
		"order_id":     order.OrderID,
		"account":      request.AccountID,
		"withdrawn_by": admin,
	})
	h.JSON(w, http.StatusOK, gigahostOrderWithdrawalPayload(h.withdrawalResult(ctx, order)))
}

// withdrawalResult is the row as the withdrawal left it. It reloads rather than patching the copy
// this request loaded, so the caller presents the state the store recorded - including the
// lifecycle, the actor and the decision history - instead of the one that was read before the
// write. A reload that fails is answered from the loaded row with the owner cleared, which is
// still what the accepted withdrawal did.
func (h *Handlers) withdrawalResult(
	ctx context.Context, order *models.GigahostOrder,
) *models.GigahostOrder {
	updated, found, err := h.db.GetGigahostOrder(ctx, order.OrderID)
	if err == nil && found {
		return updated
	}
	stale := *order
	stale.ProviderAccountID = ""
	return &stale
}

// withdrawalIsAboutTheRecordedStatement answers the request when the row holds nothing that may
// be taken back, and reports whether the withdrawal may proceed.
//
// Two refusals live here because they are the same question: is the value this request names a
// decision of this row? An unknown owner has nothing to withdraw, an owner the provider named is
// a fact rather than a decision, and an account that is not the recorded one is a statement made
// after the screen this request came from.
func (h *Handlers) withdrawalIsAboutTheRecordedStatement(
	w http.ResponseWriter, order *models.GigahostOrder, accountID string,
) bool {
	if !order.ProviderAccountStated() {
		h.JSONError(w, http.StatusConflict, "gigahost_order_statement_absent",
			"this order records no administrator statement about its owning account, so there is nothing to withdraw and nothing was changed")
		return false
	}
	if order.ProviderAccountID != accountID {
		h.JSONError(w, http.StatusConflict, "gigahost_order_statement_account_changed",
			"this order records a different owning account than the one named, so nothing was changed")
		return false
	}
	return true
}

// gigahostOrderWithdrawalPayload reports the row as the withdrawal left it, so the caller
// presents the state it just produced rather than the one it loaded.
//
// provider_absent and retired are reported beside the ownership answer on purpose: a
// withdrawal does not un-retire anything, and the caller has to be able to say so from this
// response instead of assuming the row is live again.
func gigahostOrderWithdrawalPayload(order *models.GigahostOrder) map[string]any {
	return map[string]any{
		"order_id":         order.OrderID,
		"provider_account": order.ProviderAccountID,
		"ownership_known":  order.ProviderAccountKnown(),
		"ownership_stated": order.ProviderAccountStated(),
		"stated_by":        order.ProviderAccountStatedBy,
		"stated_at":        order.ProviderAccountStatedAt,
		"withdrawn_by":     order.ProviderAccountWithdrawnBy,
		"withdrawn_at":     order.ProviderAccountWithdrawnAt,
		"provider_absent":  order.ProviderAbsent(),
		"retired":          order.Retired(),
	}
}

// GigahostStatedOrderAccountsHandler reports the legacy orders this panel retired by an
// administrator's own statement, so the section that offers the statement can also offer its
// reversal.
//
// It is a read of the panel's records, not of the provider: the statement's actor and instant
// are on the row, and the existence record beside them is what an omission already wrote. The
// retired flag travels with each row because withdrawing a statement does not un-retire an
// order, and an operator about to correct a decision needs to see that before making it.
func (h *Handlers) GigahostStatedOrderAccountsHandler(w http.ResponseWriter, r *http.Request) {
	if !h.gigahostAssociationAdmin(w, r) {
		return
	}
	if h.db == nil {
		h.JSONError(w, http.StatusServiceUnavailable, "gigahost_order_unavailable", "database not available")
		return
	}
	orders, err := h.db.ListGigahostOrders(r.Context())
	if err != nil {
		h.JSONError(w, http.StatusServiceUnavailable, "gigahost_order_unavailable",
			"the ledger could not be read")
		return
	}
	rows, historyRows, err := h.statementReadRows(r.Context(), orders)
	if err != nil {
		h.JSONError(w, http.StatusServiceUnavailable, "gigahost_order_unavailable",
			"the account decision record could not be read")
		return
	}
	h.JSONOK(w, map[string]any{
		"stated_orders":     rows,
		"count":             len(rows),
		"historical_orders": historyRows,
		"history_count":     len(historyRows),
	})
}

// statementReadRows splits the ledger into the two populations this read serves: the statements
// still withdrawable, and the orders whose decisions are history because nothing current can be
// withdrawn any more.
//
// The second population is what the active list used to hide - a statement a provider answer
// superseded, or one withdrawn and not replaced - and hiding it made the panel unable to say
// afterwards that an association was ever made. An order with no decisions at all is in
// neither: nothing was ever stated about it.
func (h *Handlers) statementReadRows(
	ctx context.Context, orders []models.GigahostOrder,
) (active []map[string]any, historical []map[string]any, err error) {
	active = make([]map[string]any, 0, len(orders))
	historical = make([]map[string]any, 0)
	for i := range orders {
		order := &orders[i]
		decisions, readErr := h.db.ListGigahostOrderAccountDecisions(ctx, order.OrderID)
		if readErr != nil {
			return nil, nil, readErr
		}
		history := accountDecisionPayload(decisions)
		switch {
		case order.ProviderAccountStated():
			active = append(active, statedOrderRowPayload(order, history))
		case len(history) > 0:
			historical = append(historical, withdrawnOrderRowPayload(order, history))
		}
	}
	return active, historical, nil
}

// statedOrderRowPayload is one row the reversal control can be offered for: the statement that
// is current, with the history behind it.
func statedOrderRowPayload(order *models.GigahostOrder, history []map[string]any) map[string]any {
	return map[string]any{
		"order_id":         order.OrderID,
		"provider_account": order.ProviderAccountID,
		"stated_by":        order.ProviderAccountStatedBy,
		"stated_at":        order.ProviderAccountStatedAt,
		"provider_absent":  order.ProviderAbsent(),
		"retired":          order.Retired(),
		"history":          history,
	}
}

// withdrawnOrderRowPayload is one row whose decisions are history rather than a control: the
// current attribution is no longer withdrawable, and what the reader needs is that a decision
// was taken, by whom, and what it named.
func withdrawnOrderRowPayload(order *models.GigahostOrder, history []map[string]any) map[string]any {
	return map[string]any{
		"order_id":         order.OrderID,
		"provider_account": order.ProviderAccountID,
		"withdrawn_by":     order.ProviderAccountWithdrawnBy,
		"withdrawn_at":     order.ProviderAccountWithdrawnAt,
		"provider_absent":  order.ProviderAbsent(),
		"retired":          order.Retired(),
		"history":          history,
	}
}

// accountDecisionPayload renders one order's decision record for the interface. The account,
// the actor and the instant are carried as recorded, so a reader can attribute every decision
// even after later writes replaced the ownership it named.
func accountDecisionPayload(decisions []models.GigahostOrderAccountDecision) []map[string]any {
	rows := make([]map[string]any, 0, len(decisions))
	for _, decision := range decisions {
		rows = append(rows, map[string]any{
			"action":      decision.Action,
			"account":     decision.AccountID,
			"actor":       decision.Actor,
			"recorded_at": decision.RecordedAt.UTC().Format(time.RFC3339),
		})
	}
	return rows
}

// gigahostOrderStatementCandidates returns the ledger rows one preview offers to settle by
// hand: orders whose owning account the panel does not know, which the answering account's
// listing does not name.
//
// The listing is consulted only to leave out the orders it *does* name, and it is read
// through inventoryServerForOrder - the one identity rule the reconciliation and the
// attribution half of this pass already use - so the two halves of one plan cannot disagree
// about whether an entry named an order. An order the listing omits is exactly the population
// this exists for, and being omitted is not treated as evidence of anything: the
// administrator names the account, and the panel records that somebody did.
func gigahostOrderStatementCandidates(
	unowned []models.GigahostOrder, inventory []gigahost.ServerInfo,
) []string {
	if len(unowned) == 0 {
		return nil
	}
	ids := make([]string, 0, len(unowned))
	for i := range unowned {
		order := unowned[i]
		if !isRefreshableOrderID(strings.TrimSpace(order.OrderID)) {
			continue
		}
		if _, named := inventoryServerForOrder(inventory, &order); named {
			continue
		}
		ids = append(ids, order.OrderID)
	}
	sort.Strings(ids)
	return ids
}

// gigahostOrderStatementBindings turns the order ids one confirmation approved into the
// bindings the batch writes.
//
// Every binding here is an administrator's statement, so it carries the actor and marks the
// row as the statement it is; the store records both in the same statement that records the
// account, and that record is what makes the value withdrawable at all. A binding with no
// actor would be an account read from a provider answer, which is a different fact about a
// different situation.
func gigahostOrderStatementBindings(orderIDs []string, accountID, statedBy string) []gigahostAccountBinding {
	bindings := make([]gigahostAccountBinding, 0, len(orderIDs))
	for _, orderID := range orderIDs {
		id := strings.TrimSpace(orderID)
		if id == "" {
			continue
		}
		bindings = append(bindings, gigahostAccountBinding{
			orderID:   id,
			accountID: accountID,
			statedBy:  statedBy,
		})
	}
	return bindings
}

// recordGigahostOrderStatements audits the ledger rows one confirmation settled, and
// reports the count the response quotes.
//
// orderIDs are the rows the store actually accepted, so the event and the response describe
// what happened rather than what was planned: a row another writer bound first records that
// writer's act, and claiming it here would put a decision in the log that this run did not
// make. The ids are named so a reader can find the rows without a second query, and the list
// is bounded so a log line never grows with the ledger.
func (h *Handlers) recordGigahostOrderStatements(
	r *http.Request, orderIDs []string, accountID, statedBy string,
) map[string]any {
	if len(orderIDs) == 0 {
		return map[string]any{"count": 0}
	}
	const maxNamed = 20
	named := orderIDs
	truncated := false
	if len(named) > maxNamed {
		named = named[:maxNamed]
		truncated = true
	}
	h.audit(r, gigahostOrderAccountStatedEvent, map[string]any{
		"account":   accountID,
		"stated_by": statedBy,
		"order_ids": strings.Join(named, ","),
		"count":     len(orderIDs),
		"truncated": truncated,
	})
	return map[string]any{"count": len(orderIDs)}
}

// loadGigahostOrderStatementCandidates reads the ledger rows a preview offers to settle by
// hand, and returns them with the full rows the caller needs to decide identity.
//
// It is one read of the column the reconciliation consults, so the population the preview
// shows and the population the existence pass skips cannot be different sets.
func (h *Handlers) loadGigahostOrderStatementCandidates(ctx context.Context) ([]models.GigahostOrder, error) {
	if h == nil || h.db == nil {
		return nil, errors.New("database not available")
	}
	orderIDs, err := h.db.ListGigahostOrderIDsWithoutProviderAccount(ctx)
	if err != nil {
		return nil, err
	}
	if len(orderIDs) == 0 {
		return nil, nil
	}
	wanted := make(map[string]struct{}, len(orderIDs))
	for _, id := range orderIDs {
		wanted[id] = struct{}{}
	}
	orders, err := h.db.ListGigahostOrders(ctx)
	if err != nil {
		return nil, err
	}
	unowned := make([]models.GigahostOrder, 0, len(orderIDs))
	for i := range orders {
		if _, candidate := wanted[orders[i].OrderID]; candidate {
			unowned = append(unowned, orders[i])
		}
	}
	return unowned, nil
}
