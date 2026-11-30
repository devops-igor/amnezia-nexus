package handlers

// What the association pass decides, before anything is written.
//
// The pass reads the two answers the provider gives - the identity of the account
// that answered, and the servers that account lists - and classifies every
// provider-provisioned row that records no account. It writes nothing; the handler
// returns the plan, and the action endpoint applies the part the administrator
// confirmed.
//
// The listing wins over the per-server read because it is the authoritative
// enumeration of the account: an entry in it is the provider stating that this
// account holds that server.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
)

// gigahostDetailOutcome is what one per-server read established.
type gigahostDetailOutcome int

const (
	// gigahostDetailNamed: the provider answered with the server.
	gigahostDetailNamed gigahostDetailOutcome = iota
	// gigahostDetailMissing: the provider answered that it has no such server.
	gigahostDetailMissing
	// gigahostDetailRefused: the key may not see the server.
	gigahostDetailRefused
	// gigahostDetailUnanswered: anything else - a failure, a timeout, an answer
	// that could not be read.
	gigahostDetailUnanswered
)

// gigahostDetailOutcomeFor classifies one per-server read.
//
// The two failure kinds are kept apart on purpose: the provider documents "not
// found" as the resource being gone and an authorization refusal as the key not
// being allowed to see it, and only the first is an answer about the server at all.
func gigahostDetailOutcomeFor(server *gigahost.ServerInfo, err error) (gigahostDetailOutcome, string) {
	switch {
	case err == nil && server != nil:
		if account := strings.TrimSpace(server.CustID.String()); account != "" {
			return gigahostDetailNamed, account
		}
		return gigahostDetailNamed, ""
	case err == nil:
		return gigahostDetailUnanswered, ""
	case errors.Is(err, gigahost.ErrNotFound):
		return gigahostDetailMissing, ""
	case errors.Is(err, gigahost.ErrUnauthorized):
		return gigahostDetailRefused, ""
	default:
		return gigahostDetailUnanswered, ""
	}
}

// gigahostAccountBinding is one row to associate, with the account to record.
type gigahostAccountBinding struct {
	// serverID names a panel server row. It is zero for a binding that associates a
	// ledger order row instead, which is the case of an order purchased before the
	// panel recorded the account it bought under.
	serverID int64
	// orderID names a ledger order row, and is empty for a server-row binding. Exactly
	// one of serverID and orderID identifies a binding.
	orderID   string
	accountID string
	// statedBy is the administrator whose statement this binding is, and is empty for a
	// binding the provider's own answer named. It decides whether the value the store
	// records is withdrawable: an observed owner is a fact, a stated one is a decision.
	statedBy string
	// unlisted marks a row the provider says it does not have, so the caller can
	// count the rows whose association the next inventory read will mark absent.
	unlisted bool
}

// gigahostBindingTarget names the row this binding writes, for the preview's own rows
// and for the action's hook. Exactly one of serverID and orderID identifies a binding,
// because the two live in different tables.
func (b gigahostAccountBinding) isOrderRow() bool {
	return b.serverID == 0 && b.orderID != ""
}

// gigahostAccountPlan is what one association pass decided, before anything is
// written. The preview endpoint returns it and the action endpoint applies it, so
// what the administrator is shown and what the action does cannot drift.
type gigahostAccountPlan struct {
	// account is the identifier the provider said it answered as. The confirmation
	// is bound to it: a plan built under a different account must never apply a
	// consent given for this one.
	account string
	// candidates are the provider-provisioned rows that record no account.
	candidates int
	// alreadyBound are the provider-provisioned rows that already record one.
	alreadyBound int
	// orderCandidates are the ledger order rows whose owning provider account the
	// panel does not know. They are a separate population from the server rows above
	// because the ledger, not the servers table, is where an order boundary lives: an
	// order that has not registered a server yet exists only here.
	orderCandidates int
	// unstatedOrders are the candidate orders this account's listing does not name.
	// They are the ones a repeated listing could never settle, so the administrator is
	// offered them by hand; the consent records exactly this set, which is what keeps
	// the confirmation from being applied to whatever is unlisted by the time it
	// arrives.
	unstatedOrders []string
	// attributed are the rows the provider named an account for.
	attributed []gigahostAccountBinding
	// unlisted are the rows the provider says it does not have.
	unlisted []gigahostAccountBinding
	// undecided counts the rows left unknown, by reason.
	undecided map[gigahostAssociationReason]int
}

// decideGigahostAssociation classifies one row against one provider answer.
//
// The listing wins over the per-server read because it is the authoritative
// enumeration of the account: an entry in it is the provider stating that this
// account holds that server.
func decideGigahostAssociation(
	row providerBackedServer,
	listed map[int64]struct{},
	answerAccount string,
	outcome gigahostDetailOutcome,
	namedAccount string,
) gigahostAccountBinding {
	if _, ok := listed[row.providerServerID]; ok {
		return gigahostAccountBinding{serverID: row.serverID, accountID: answerAccount}
	}
	switch outcome {
	case gigahostDetailNamed:
		if namedAccount == "" {
			// The answer states that the server exists and names no account, so
			// there is nothing to associate it with.
			return gigahostAccountBinding{serverID: row.serverID}
		}
		return gigahostAccountBinding{serverID: row.serverID, accountID: namedAccount}
	case gigahostDetailMissing:
		// The provider has no such server. There is no account to read off it, so
		// the association can only come from the administrator's confirmation.
		return gigahostAccountBinding{serverID: row.serverID, accountID: answerAccount, unlisted: true}
	default:
		return gigahostAccountBinding{serverID: row.serverID}
	}
}

// gigahostAssociationReasonFor names why an undecided row stayed unknown, so the
// administrator can read a reason rather than a bare count.
func gigahostAssociationReasonFor(outcome gigahostDetailOutcome) gigahostAssociationReason {
	switch outcome {
	case gigahostDetailRefused:
		return gigahostAssociationRefused
	case gigahostDetailNamed:
		return gigahostAssociationUnnamed
	default:
		return gigahostAssociationUnanswered
	}
}

// gigahostAssociationCandidates splits the server rows into the ones the provider
// can judge and the ones that already record their account.
func gigahostAssociationCandidates(servers []models.Server) ([]providerBackedServer, int) {
	var rows []providerBackedServer
	alreadyBound := 0
	for _, s := range servers {
		providerServerID, ok := providerBackedServerID(s.Protocols)
		if !ok {
			continue
		}
		account := strings.TrimSpace(s.ProviderAccountID)
		if account != "" {
			alreadyBound++
			continue
		}
		rows = append(rows, providerBackedServer{
			serverID:         s.ID,
			providerServerID: providerServerID,
			accountID:        account,
			absentAt:         s.ProviderAbsentAt,
		})
	}
	return rows, alreadyBound
}

// gigahostOrderAssociationCandidates classifies the ledger order rows whose owning
// provider account the panel does not know, against one inventory answer.
//
// The identity rule is the one the rest of the reconciliation uses
// (inventoryServerForOrder): the listing names an order when an entry carries that
// order's id or the provider server id reservation recorded for it. An order the
// listing names is associated with the account that answered, because that entry is the
// provider stating that this account holds it.
//
// Everything else stays unknown, and so does every order the listing does not name:
// omission is not evidence of ownership. An order id is not a server the provider can be
// asked about either, so "no such order" is exactly the answer another account's key
// would give; treating it as evidence is the inference this file exists to avoid.
func gigahostOrderAssociationCandidates(
	orderIDs []string, answerAccount string, inventory []gigahost.ServerInfo, orders []GigahostOrderRecord,
) []gigahostAccountBinding {
	if answerAccount == "" {
		return nil
	}
	byID := make(map[string]GigahostOrderRecord, len(orders))
	for _, order := range orders {
		byID[order.OrderID] = order
	}
	var attributed []gigahostAccountBinding
	for _, orderID := range orderIDs {
		order, held := byID[orderID]
		if !held {
			continue
		}
		if _, listed := inventoryServerForOrder(inventory, &order); listed {
			attributed = append(attributed, gigahostAccountBinding{orderID: orderID, accountID: answerAccount})
		}
	}
	return attributed
}

// gigahostAssociationAnswer reads the two answers the association is decided from:
// the identity of the account that answered, and the servers that account lists.
//
// Both are required together. An answer that cannot be attributed to an account
// proves nothing about any row, and a listing that could not be read cannot say which
// rows the account holds, so either failure refuses the pass rather than associating
// from a partial read.
func gigahostAssociationAnswer(ctx context.Context, client gigahost.Client) (map[int64]struct{}, []gigahost.ServerInfo, string, error) {
	account, err := client.GetAccount(ctx)
	if err != nil {
		return nil, nil, "", fmt.Errorf("gigahost account identity unavailable; no server row changed: %w", err)
	}
	answerAccount := gigahostAccountIdentity(account)
	if answerAccount == "" {
		return nil, nil, "", errors.New(
			"gigahost GET /account answered without a usable account identifier; no server row changed")
	}
	inventory, err := client.GetServers(ctx)
	if err != nil {
		return nil, nil, "", fmt.Errorf("gigahost inventory read failed; no server row changed: %w", err)
	}
	listed, err := gigahostIdentifiedServerIDs(inventory)
	if err != nil {
		return nil, nil, "", err
	}
	return listed, inventory, answerAccount, nil
}

// gigahostAssociationBindings classifies every candidate row against one answer.
//
// The per-server read is made only for a row the listing does not contain: the
// listing already answered for the rest, and a second answer could only contradict
// the enumeration this pass is decided from.
func gigahostAssociationBindings(
	ctx context.Context,
	client gigahost.Client,
	rows []providerBackedServer,
	listed map[int64]struct{},
	answerAccount string,
) (attributed, unlisted []gigahostAccountBinding, undecided map[gigahostAssociationReason]int) {
	undecided = make(map[gigahostAssociationReason]int)
	for _, row := range rows {
		outcome, namedAccount := gigahostDetailUnanswered, ""
		if _, isListed := listed[row.providerServerID]; !isListed {
			outcome, namedAccount = gigahostDetailOutcomeFor(client.GetServer(ctx, row.providerServerID))
		}
		binding := decideGigahostAssociation(row, listed, answerAccount, outcome, namedAccount)
		switch {
		case binding.unlisted:
			unlisted = append(unlisted, binding)
		case binding.accountID != "":
			attributed = append(attributed, binding)
		default:
			undecided[gigahostAssociationReasonFor(outcome)]++
		}
	}
	return attributed, unlisted, undecided
}

// planGigahostAccountAssociation reads the provider and decides, per row, which
// account to record. It writes nothing.
//
// It returns the provider configuration the plan was produced from, so a preview can
// bind its consent to it and a confirmation can refuse a screen that predates a
// change of that configuration. Every provider read that fails refuses the whole pass,
// so a partial answer can never associate a row.
func (h *Handlers) planGigahostAccountAssociation(ctx context.Context, r *http.Request) (gigahostAccountPlan, gigahostAssociationConfig, error) {
	plan := gigahostAccountPlan{undecided: make(map[gigahostAssociationReason]int)}
	if h == nil || h.db == nil {
		return plan, gigahostAssociationConfig{}, errors.New("database not available")
	}

	servers, err := h.db.GetAllServers(ctx)
	if err != nil {
		return plan, gigahostAssociationConfig{}, fmt.Errorf("failed to read servers for the provider account association: %w", err)
	}
	rows, alreadyBound := gigahostAssociationCandidates(servers)
	plan.candidates, plan.alreadyBound = len(rows), alreadyBound

	// The ledger's own population: orders purchased before the panel recorded the
	// account they were bought under. They are read from the same column the
	// existence reconciliation consults, so what the preview counts and what the
	// action writes cannot be different sets.
	orderIDs, err := h.db.ListGigahostOrderIDsWithoutProviderAccount(ctx)
	if err != nil {
		return plan, gigahostAssociationConfig{}, fmt.Errorf("failed to read orders for the provider account association: %w", err)
	}
	plan.orderCandidates = len(orderIDs)

	if len(rows) == 0 && len(orderIDs) == 0 {
		// Every provider-provisioned row already records its account, so there is
		// nothing to ask the provider and nothing to associate. The configuration is
		// still resolved, because the preview must be bound to the one in effect.
		resolution, err := h.resolveGigahostClient(ctx, r)
		if err != nil {
			return plan, gigahostAssociationConfig{}, nil
		}
		epoch, err := h.db.GigahostConfigEpoch(ctx)
		if err != nil {
			return plan, gigahostAssociationConfig{}, nil
		}
		return plan, gigahostAssociationConfigOf(resolution, epoch), nil
	}

	resolution, err := h.resolveGigahostClient(ctx, r)
	if err != nil {
		return plan, gigahostAssociationConfig{}, fmt.Errorf("gigahost account association skipped; no server row changed: %w", err)
	}
	client := resolution.client

	callCtx, cancel := context.WithTimeout(ctx, gigahostAssociationTimeout)
	defer cancel()

	listed, inventory, answerAccount, err := gigahostAssociationAnswer(callCtx, client)
	if err != nil {
		return plan, gigahostAssociationConfig{}, err
	}
	plan.account = answerAccount
	plan.attributed, plan.unlisted, plan.undecided = gigahostAssociationBindings(callCtx, client, rows, listed, answerAccount)

	// The order half is decided from the same answers: an order this account's listing
	// names is associated with it, and an order it does not name stays unknown rather
	// than being retired from its omission.
	if len(orderIDs) > 0 {
		orders, err := h.db.ListGigahostOrders(ctx)
		if err != nil {
			return plan, gigahostAssociationConfig{}, fmt.Errorf("failed to read the order ledger for the provider account association: %w", err)
		}
		attributedOrders := gigahostOrderAssociationCandidates(orderIDs, answerAccount, inventory, orders)
		plan.attributed = append(plan.attributed, attributedOrders...)
		// The remaining candidates are the ones a listing cannot settle, because the
		// deployment they named is gone. They are offered to the administrator by hand:
		// this is the population the issue exists for, and naming the account is the only
		// way the panel may ever judge them.
		unowned, err := h.loadGigahostOrderStatementCandidates(ctx)
		if err != nil {
			return plan, gigahostAssociationConfig{}, fmt.Errorf("failed to read the order ledger for the provider account association: %w", err)
		}
		plan.unstatedOrders = gigahostOrderStatementCandidates(unowned, inventory)
		// What is left unknown is what could not even be offered: a ledger placeholder the
		// provider can never be asked about. The offered orders are not counted here -
		// they are reported as the rows the administrator may settle, and counting them
		// twice would report one order as two unattributed ones.
		if unknownOrders := len(orderIDs) - len(attributedOrders) - len(plan.unstatedOrders); unknownOrders > 0 {
			plan.undecided[gigahostAssociationOrderUnnamed] += unknownOrders
		}
	}

	epoch, err := h.db.GigahostConfigEpoch(ctx)
	if err != nil {
		return plan, gigahostAssociationConfig{}, fmt.Errorf("the provider configuration version could not be read: %w", err)
	}
	return plan, gigahostAssociationConfigOf(resolution, epoch), nil
}
