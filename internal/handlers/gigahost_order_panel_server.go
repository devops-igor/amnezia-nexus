package handlers

// Whether an order has a panel server, decided once on the server and stated to the page.
//
// The browser used to work this out from what it happened to hold, and every attempt produced a
// way to offer Setup Backend to an order that already had one: a missing panel server id in the
// order list, then a missing completion flag when the per-order read failed, then a successful
// per-order read whose best-effort ledger mirror had failed even though the backend had been
// admitted. Each arrangement was an inference over an incomplete source, and none of them could
// be correct, because none of them was the record that owns the fact.
//
// The fact is decided here instead, from the records that do own it, and the orders response
// carries the answer as `panel_server`. The page reads it; it no longer derives it.
//
// The sources, and which one wins:
//
//   - the servers table is the record that owns the server's existence, so a server row that
//     represents this order decides it. Representation is the same predicate the Servers section
//     uses to decide an order has a server card (gigahostServerRepresentsDeployment): the
//     provider server id registration stored, or the address when the ledger never recorded that
//     id. This is what makes the section and the history row describe one order the same way.
//   - the onboarding journal mirrors the panel server id onto the order row, and a saved approval
//     keeps it on the setup intent, because the ledger mirror is written best-effort and can fail
//     after the install was durably admitted. Either id naming a row that still exists is
//     registration, which covers an order whose server row lost the linkage (an edited address or
//     protocol record) and the admitted-saved-setup case that has no ledger mirror at all.
//   - an id naming a row that no longer exists is NOT registration: the server was deleted, the
//     deployment has no server, and the section lists it as a deployment card again.
//   - a record that could not be read is `unknown`, never `none`. An unread record is not evidence
//     of absence, and the page offers nothing on an unknown answer - the harmless direction, since
//     the action a wrong `none` enables disables a live backend before reinstalling it.
//
// The answer is total for every order the response carries: each one is registered, none, or
// explicitly unknown, and the client treats only `none` as actionable.

import (
	"context"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// The three states the orders response may report for one order.
const (
	// gigahostPanelServerRegistered means the panel holds a server for this order.
	gigahostPanelServerRegistered = "registered"
	// gigahostPanelServerNone means every record that could answer was read, and none of them
	// names a server for this order.
	gigahostPanelServerNone = "none"
	// gigahostPanelServerUnknown means a record that could answer could not be read.
	gigahostPanelServerUnknown = "unknown"
)

// The answers the orders response may carry for the setup action.
//
// Registration alone cannot answer this one: #995 requires a registered install that never
// finished to keep the setup action, because resuming it is how that install continues, while an
// install whose backend was admitted must never be offered it - that action disables the backend
// before reinstalling, which is how a serving server is lost. The panel's own completion records
// decide between those two, and they are read here for the same reason registration is: the page
// holds neither.
const (
	// gigahostSetupActionOffered means the page may offer Setup (and the saved approval beside
	// it): nothing the panel recorded shows onboarding completed.
	gigahostSetupActionOffered = "offered"
	// gigahostSetupActionWithheld means the panel recorded a completed onboarding, so the setup
	// action would re-enter the deploy path on an admitted backend.
	gigahostSetupActionWithheld = "withheld"
	// gigahostSetupActionUnknown means a record that would decide completion could not be read.
	gigahostSetupActionUnknown = "unknown"
)

// gigahostOrderSetupAction answers whether the page may offer the setup action for one order.
//
// "Withheld" requires positive evidence of a completed onboarding: the immediate path journals
// step=ready when it enables the backend, and a saved job reaches state=ready (its admission
// journal records the enabled phase). Anything else keeps the action, because an install that
// never finished is resumed through it - and a deployment with no server at all needs it.
func gigahostOrderSetupAction(
	order GigahostOrderRecord,
	intent *models.GigahostSetupIntent,
	intentsKnown bool,
) string {
	complete, completeKnown := gigahostOrderOnboardingComplete(order, intent, intentsKnown)
	if complete {
		return gigahostSetupActionWithheld
	}
	if !completeKnown {
		return gigahostSetupActionUnknown
	}
	return gigahostSetupActionOffered
}

// gigahostOrderOnboardingComplete reports whether the panel's own records show a completed
// onboarding, and whether they could answer at all.
//
// Two producers journal completion and either can be the one that ran, so both are consulted: the
// order row's step is the immediate path's journal, and the saved job's state and admission phase
// are its own. Neither is the provider's status word - a provider that calls a running VPS `ready`
// says nothing about whether this panel finished installing a backend on it.
func gigahostOrderOnboardingComplete(
	order GigahostOrderRecord,
	intent *models.GigahostSetupIntent,
	intentsKnown bool,
) (complete bool, known bool) {
	if strings.EqualFold(strings.TrimSpace(order.Step), DeployStatusReady) {
		return true, true
	}
	if !intentsKnown {
		return false, false
	}
	if intent == nil {
		return false, true
	}
	if strings.EqualFold(strings.TrimSpace(intent.State), models.SetupStateReady) {
		return true, true
	}
	if strings.EqualFold(strings.TrimSpace(intent.InstallPhaseDone), models.SetupPhaseEnabled) {
		return true, true
	}
	return false, true
}

// gigahostOrderPanelServerState answers, for one order, whether a panel server exists for it.
//
// serversKnown and intentsKnown report whether those reads answered; a failed read is what turns
// a would-be `none` into `unknown`.
func gigahostOrderPanelServerState(
	order GigahostOrderRecord,
	servers []models.Server,
	intent *models.GigahostSetupIntent,
	serversKnown, intentsKnown bool,
) string {
	// The servers table is the record that owns the server's existence, and this is the same
	// predicate the Servers section uses to decide the order has a server card.
	if serversKnown && gigahostDeploymentHasServer(order, servers) {
		return gigahostPanelServerRegistered
	}
	// Registration journals the panel server id it created. Naming one whose row still exists is
	// registration even when the row is no longer linked to this order's ledger fields.
	if journalID, journalKnown := gigahostOrderJournalServerID(order, intent, intentsKnown); journalKnown && journalID > 0 {
		// An unread servers table cannot say the row is gone, and claiming registration is the
		// safe direction: it suppresses an action, it never enables one.
		if !serversKnown || gigahostServerIDExists(servers, journalID) {
			return gigahostPanelServerRegistered
		}
	}
	if !serversKnown || !intentsKnown {
		return gigahostPanelServerUnknown
	}
	return gigahostPanelServerNone
}

// gigahostOrderJournalServerID returns the panel server id this order's own records journal, and
// whether those records could be read at all.
//
// The ledger mirror is read first because it is the order's own row; the saved approval is
// consulted when the mirror is empty, which is exactly the state a failed mid-install mirror
// leaves behind.
func gigahostOrderJournalServerID(
	order GigahostOrderRecord,
	intent *models.GigahostSetupIntent,
	intentsKnown bool,
) (int64, bool) {
	if order.NexusServerID > 0 {
		return order.NexusServerID, true
	}
	if !intentsKnown {
		return 0, false
	}
	if intent != nil && intent.NexusServerID > 0 {
		return intent.NexusServerID, true
	}
	return 0, true
}

// gigahostServerIDExists reports whether the panel still holds one server row.
func gigahostServerIDExists(servers []models.Server, serverID int64) bool {
	for i := range servers {
		if servers[i].ID == serverID {
			return true
		}
	}
	return false
}

// gigahostOrderAnswers reads the records that own registration for one order and asks both
// decisions of them.
//
// The orders list states the same two answers once per refresh. This exists so a later read in
// that same refresh - the per-order status request - can state them again, from records read at
// that later instant: a saved setup can finish between the list call and this one, and the page
// applies the later answer over the earlier one. It decides nothing here beyond what the two
// predicates decide.
func (h *Handlers) gigahostOrderAnswers(ctx context.Context, orderID string) (panelServer, setupAction string) {
	if h == nil || h.db == nil || strings.TrimSpace(orderID) == "" {
		return gigahostPanelServerUnknown, gigahostSetupActionUnknown
	}
	order, found, err := h.db.GetGigahostOrder(ctx, orderID)
	if err != nil || !found || order == nil {
		return gigahostPanelServerUnknown, gigahostSetupActionUnknown
	}
	servers, serversErr := h.db.GetAllServers(ctx)
	intent, intentFound, intentsErr := h.db.GetGigahostSetupIntent(ctx, orderID)
	intentsKnown := intentsErr == nil
	if intentsErr != nil || !intentFound {
		intent = nil
	}
	return gigahostOrderPanelServerState(*order, servers, intent, serversErr == nil, intentsKnown),
		gigahostOrderSetupAction(*order, intent, intentsKnown)
}

// gigahostOrderRow is one ledger row as the orders response serves it: the row itself, plus the
// registration decision the page acts on. The row's fields are promoted, so a consumer that
// ignores the new key sees exactly the previous response.
type gigahostOrderRow struct {
	GigahostOrderRecord
	// PanelServer is one of gigahostPanelServerRegistered, gigahostPanelServerNone and
	// gigahostPanelServerUnknown: whether the panel holds a server for this order.
	PanelServer string `json:"panel_server"`
	// SetupAction is one of gigahostSetupActionOffered, gigahostSetupActionWithheld and
	// gigahostSetupActionUnknown: whether the page may offer the setup action for it.
	SetupAction string `json:"setup_action"`
}

// gigahostOrderRowsWithPanelServer builds the response rows for one orders read.
//
// The newest saved approval per order is the one consulted, matching the intent list's own order
// (newest first): an order can have several attempts, and the latest is the one that owns the
// registration it reached.
func gigahostOrderRowsWithPanelServer(
	orders []GigahostOrderRecord,
	servers []models.Server,
	intents []models.GigahostSetupIntent,
	serversKnown, intentsKnown bool,
) []gigahostOrderRow {
	intentsByOrder := make(map[string]*models.GigahostSetupIntent, len(intents))
	for i := range intents {
		orderID := strings.TrimSpace(intents[i].OrderID)
		if orderID == "" {
			continue
		}
		if _, seen := intentsByOrder[orderID]; !seen {
			intentsByOrder[orderID] = &intents[i]
		}
	}
	rows := make([]gigahostOrderRow, 0, len(orders))
	for i := range orders {
		orderID := strings.TrimSpace(orders[i].OrderID)
		intent := intentsByOrder[orderID]
		rows = append(rows, gigahostOrderRow{
			GigahostOrderRecord: orders[i],
			PanelServer:         gigahostOrderPanelServerState(orders[i], servers, intent, serversKnown, intentsKnown),
			SetupAction:         gigahostOrderSetupAction(orders[i], intent, intentsKnown),
		})
	}
	return rows
}
