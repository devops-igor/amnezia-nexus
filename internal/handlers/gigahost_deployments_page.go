package handlers

// Deployments on the Servers page.
//
// The Servers grid is built from the servers table, and a Gigahost deployment acquires a
// row there only when setup registers one (see registerDeployServer). A deployment that
// exists at the provider but has had no setup requested therefore has no card of its own,
// even though it is the state an operator most needs to see: it costs money and it cannot
// carry traffic yet.
//
// This file decides which ledger rows the one grid also lists, and what state each one is
// presented with. The state is the row's own recorded status plus the panel's durable
// existence record - never a derived guess, and never a claim that a provider was read
// while this page was rendered (this page performs no provider call).
//
// An order whose life has ended is NOT listed here. The section exists to manage servers
// that can carry traffic, and such an order has no panel server and offers no control, so
// an administrator had a card they could not remove and nothing to act on. The record is
// not dropped: Recent Deployments reads the same ledger through the same model and renders
// the order in its DELETED state, which is where that history belongs. The filter lives
// here, at the decision that owns THIS surface, and never on the shared ledger read - a
// narrowed read would re-classify the order for the history surface rather than hide it
// from this one.

import (
	"context"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// The state a deployment card is presented with. This vocabulary is the same one the
// order-status view module uses for the same rows (gigahost_order_status_model.js maps a
// provider spelling to a stage and presents a cancellation as a deletion), because the
// grid and the deployment list describe one order and must not disagree about it.
//
// A listed card is never a finished order: gigahostDeploymentsForServers drops an order
// whose life has ended before this decision is asked, so the section has no terminal
// presentation to get wrong. The DELETED label the record deserves belongs to Recent
// Deployments, which keeps every order and renders it in the shared stage vocabulary.
//
// gigahostDeploymentStageDeleted names that terminal word, so the association and
// withdrawal regressions can assert that a live order is never classified as the deletion
// it is not. It is deliberately unreachable here - the filter below removes every order it
// could describe - and naming it is what lets those cases state the negative direction.
const (
	gigahostDeploymentStageDeleted = "deleted"
	gigahostDeploymentStageReady   = "ready"
	gigahostDeploymentStageFailed  = "failed"
	// gigahostDeploymentStageRequested is an accepted order whose deployment has not
	// started yet.
	gigahostDeploymentStageRequested = "requested"
	gigahostDeploymentStageDeploying = "deploying"
	gigahostDeploymentStageUnknown   = "unknown"
)

// The actions a deployment card can name. A card with no action is not a state this
// section renders: every listed deployment is live, so it is either waiting for setup or
// retryable.
//
// Both values stay in the vocabulary even though the filter below now removes every order
// the retry could describe. The card renders the action its state allows, so if the rule
// were ever narrowed again a failed deployment would come back with its Retry rather than
// wearing Setup - and Recent Deployments reads the same two words for the same states.
const (
	gigahostDeploymentActionSetup = "setup"
	gigahostDeploymentActionRetry = "retry"
)

// gigahostDeploymentRow is one ledger row prepared for the Servers grid. It carries only
// what the page displays, so the template cannot accidentally read a field this page has
// no basis for.
type gigahostDeploymentRow struct {
	OrderID string
	// Name follows the name setup gives the server when it registers it, so the card
	// keeps its identity once the deployment becomes a server.
	Name string
	// Status is the recorded state, verbatim: the panel's copy of the last provider
	// answer or the setup journal's outcome. It is evidence beside the card's state
	// label, not the label itself.
	Status string
	// Address is the provider-assigned address, empty until one exists.
	Address string
	// Stage is the presented state, decided here so the template renders a decision
	// rather than making one.
	Stage string
	// StageKey is the translated label for that state. It is the same stage vocabulary
	// the deployment list uses, so one word change reaches every surface.
	StageKey string
	// OwnershipUnknown marks an order whose owning provider account the panel does not
	// know. It is deliberately a separate field from Stage: the deployment is not
	// retired, and presenting it as anything other than live would be the wrong
	// direction of failure. What the reader has to be told is the limit - no inventory
	// read may judge this order, so a deletion the provider really performed will not
	// be reflected until someone states the association.
	OwnershipUnknown bool
	// Action names the one control this state allows. It is never empty, because a listed
	// card is a live deployment that has not failed, and such a card is waiting for the
	// setup that finishes it. The retry value stays in the vocabulary for the failed state
	// this section refuses; the history renders that control on the same order.
	Action string
}

// IsFailed reports a deployment whose last recorded outcome was a failure. It keeps the
// retry its state allows.
func (r gigahostDeploymentRow) IsFailed() bool {
	return r.Stage == gigahostDeploymentStageFailed
}

// IsDeploying reports a deployment still working, which is drawn with the in-flight
// badge rather than as something settled.
func (r gigahostDeploymentRow) IsDeploying() bool {
	return r.Stage == gigahostDeploymentStageDeploying
}

// gigahostDeploymentStage maps one ledger row to the state the interface presents.
//
// An order whose life has ended never reaches here: gigahostDeploymentsForServers drops it
// before this decision is asked, because the section that manages usable servers does not
// list it at all. What is left is a live order, so the recorded status decides the word -
// and a failure the panel's own onboarding journal accompanies stays its own state, because
// it is execution the operator ran and keeps the retry its state allows.
func gigahostDeploymentStage(order models.GigahostOrder) string {
	return gigahostDeploymentStageForStatus(order.Status)
}

// gigahostDeploymentStageByStatus is the status vocabulary as data: each recorded spelling
// maps to the state it presents.
//
// It is a table rather than an if-chain because the chain had to be re-read to answer "which
// spellings exist", and a spelling nobody listed fell through to the in-flight state - the
// one wrong answer for a newly added provider ending. The vocabulary is also read by
// gigahostDeploymentStageForStatus for the unlisted remainder, so there is one place to
// extend.
var gigahostDeploymentStageByStatus = map[string]string{
	"ready":   gigahostDeploymentStageReady,
	"active":  gigahostDeploymentStageReady,
	"failed":  gigahostDeploymentStageFailed,
	"error":   gigahostDeploymentStageFailed,
	"pending": gigahostDeploymentStageRequested,
	"waiting": gigahostDeploymentStageRequested,
	"":        gigahostDeploymentStageUnknown,
	"unknown": gigahostDeploymentStageUnknown,
	// Remaining spellings a provider uses for an accepted, queued order.
	"pending_payment": gigahostDeploymentStageRequested,
	"pending_order":   gigahostDeploymentStageRequested,
}

// gigahostDeploymentStageForStatus presents one recorded status. An unlisted spelling is a
// deployment the panel has no vocabulary for, which it reports as in flight rather than
// inventing a state.
func gigahostDeploymentStageForStatus(status string) string {
	if stage, known := gigahostDeploymentStageByStatus[strings.ToLower(strings.TrimSpace(status))]; known {
		return stage
	}
	return gigahostDeploymentStageDeploying
}

// gigahostDeploymentAction names the one control a presented state allows: a failed
// deployment offers the retry its state allows, and anything else offers the setup that is
// the reason the card exists.
//
// The failed branch is unreachable from the grid, because gigahostDeploymentsForServers
// refuses every failed order. It is kept so the two surfaces cannot disagree if that
// filter is ever narrowed: a failed card would come back offering Retry, which is the
// control the deployment history offers for the same state today.
func gigahostDeploymentAction(stage string) string {
	if stage == gigahostDeploymentStageFailed {
		return gigahostDeploymentActionRetry
	}
	return gigahostDeploymentActionSetup
}

// gigahostDeploymentsForServers returns the deployments the one Servers grid must list
// because no panel server represents them yet.
//
// This function is the ONE decision about which deployment cards that section renders,
// and it is deliberately not applied to the ledger read itself: Recent Deployments
// consumes the same orders and keeps every one of them, so narrowing the read would
// re-classify an order for the history surface instead of hiding it from this one.
//
// An order the panel purchased but the provider never acknowledged (a ledger
// placeholder) is not a deployment and is left out: nothing exists to show. A deployment
// that already has a server card is left out too, matched by the provider server id
// registration stores or by the address the server was created with, so one deployment is
// never shown twice. A deployment whose order has ended is left out as well: the section
// exists to manage servers that can carry traffic, and a card with no control on it that
// an administrator cannot remove was the reported defect. Its record is not lost, because
// Recent Deployments still renders it as the deletion it is.
//
// A recorded failure is left out by the same argument, through its own predicate rather
// than through Retired(): a journal-backed failure is deliberately not retired (the
// operator's install may still be retried), so it reached this section despite having no
// panel server, no working address and no control this section could not also offer
// elsewhere. The retry it allows is not lost, because the deployment history lists the
// order and offers it from the same model - see gigahostOrderStatusCardRetires in
// web/static/js/gigahost_order_status_model.js, which applies this rule to a card already
// on the page. The two are asserted together so neither can be changed alone.
//
// Nothing that can carry traffic is hidden by this rule: a server row is decided by
// serversListedOnServersPage, never here, and a deployment that registered one is already
// out of this list by the check above.
func gigahostDeploymentsForServers(orders []models.GigahostOrder, servers []models.Server) []gigahostDeploymentRow {
	rows := make([]gigahostDeploymentRow, 0, len(orders))
	for i := range orders {
		order := orders[i]
		if !isRefreshableOrderID(order.OrderID) {
			continue
		}
		// The predicate every other consumer of an order's life consults - the history
		// view, the saved approvals, the polling decisions and the store's overwrite
		// guard - so an order cannot read as finished on one surface and as a live
		// deployment on another.
		if order.Retired() {
			continue
		}
		// A failure is not a server that can be worked with, whatever the panel's journal
		// recorded about the install. The history keeps the order and its Retry.
		if models.IsGigahostOrderFailedStatus(order.Status) {
			continue
		}
		if gigahostDeploymentHasServer(order, servers) {
			continue
		}
		// An empty status column is not a state, and the deployment list reads it as
		// unknown too; showing an empty badge would state nothing at all.
		status := strings.TrimSpace(order.Status)
		if status == "" {
			status = "unknown"
		}
		stage := gigahostDeploymentStage(order)
		rows = append(rows, gigahostDeploymentRow{
			OrderID:  order.OrderID,
			Name:     "Gigahost-" + order.OrderID,
			Status:   status,
			Address:  strings.TrimSpace(order.AssignedIP),
			Stage:    stage,
			StageKey: "gigahost_status_stage_" + stage,
			// An unknown owner is reported, not acted on: the deployment is still
			// live and still offers the action its stage allows. The panel simply
			// cannot decide its existence from any inventory read.
			OwnershipUnknown: !order.ProviderAccountKnown(),
			Action:           gigahostDeploymentAction(stage),
		})
	}
	return rows
}

// gigahostDeploymentHasServer reports whether a panel server already represents this
// deployment. The provider server id is the link registration records; the address is
// the fallback for a row whose provider id was never recorded.
func gigahostDeploymentHasServer(order models.GigahostOrder, servers []models.Server) bool {
	for i := range servers {
		if gigahostServerRepresentsDeployment(servers[i], order) {
			return true
		}
	}
	return false
}

// gigahostServerRepresentsDeployment is the one place that decides whether one server
// row is the panel's record of one deployment.
//
// A provider server id is identity. When the deployment recorded one, only the server
// registered from that same id represents it, and the address is not consulted at all:
// two deployments with different provider ids are two deployments, whatever addresses
// they report. Sharing an address would otherwise merge them, and the one that gained no
// server would vanish from this page while the other kept the card.
//
// The address is a fallback for exactly one case: a ledger row that never recorded a
// provider id. There it is the only evidence the panel holds, and without it such a row
// would be listed twice once setup had registered its server.
func gigahostServerRepresentsDeployment(server models.Server, order models.GigahostOrder) bool {
	if order.ServerID > 0 {
		return gigahostServerMatchesProviderID(server, order)
	}
	return gigahostServerSharesAddress(server, order)
}

// gigahostServerSharesAddress is the fallback for a deployment whose provider id was
// never recorded.
func gigahostServerSharesAddress(server models.Server, order models.GigahostOrder) bool {
	return order.AssignedIP != "" && strings.EqualFold(strings.TrimSpace(server.Host), order.AssignedIP)
}

// gigahostServerMatchesProviderID reports a server registered from this deployment's
// provider server id. Registration writes both the provider name and that id into the
// server's protocols, so both must agree before the match is claimed.
func gigahostServerMatchesProviderID(server models.Server, order models.GigahostOrder) bool {
	if order.ServerID <= 0 || server.Protocols == nil {
		return false
	}
	provider, ok := server.Protocols["provider"].(string)
	if !ok || !strings.EqualFold(provider, "gigahost") {
		return false
	}
	return matchProviderServerID(server.Protocols["provider_server_id"], order.ServerID)
}

// gigahostDeploymentsForServersPage reads the ledger for the Servers page.
//
// A read failure is reported as no deployments rather than as an error page: the operator
// asked for their servers, and the pre-existing grid still renders. The deployment cards
// are then simply absent, which invents nothing; a panel-wide notice for a ledger read is
// a separate change and is not part of this one.
func (h *Handlers) gigahostDeploymentsForServersPage(ctx context.Context, servers []models.Server) []gigahostDeploymentRow {
	if h.db == nil {
		return nil
	}
	orders, err := h.db.ListGigahostDeployments(ctx)
	if err != nil {
		return nil
	}
	return gigahostDeploymentsForServers(orders, servers)
}
