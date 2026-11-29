package handlers

// The order-level existence reconciliation.
//
// The provider's server inventory is the panel's only durable evidence that a
// deployment still exists. The server-row half of that evidence lives in
// gigahost_inventory.go; this file keeps the same fact on the ledger row, because
// an order that never registered a panel server has no server row to mark, and an
// order the provider no longer lists must stop being refreshed and stop being
// offered for setup.
//
// The fail-safe direction is the whole rule. Absence is written only when ALL of
// the following held for one read:
//
//   - the inventory read succeeded, and every entry in it named a usable provider
//     server id, so the answer is a complete enumeration rather than a partial one;
//   - the account that answered it could be identified, because one account's
//     listing says nothing about another account's orders;
//   - the order was observed under that same account, from a provider answer that
//     named it or the server it registered;
//   - the order's recorded state says a deployment exists to be listed (the
//     provider named a server for it, or the last status was ready).
//
// A failed, timed-out or unattributable read, an unknown account association and an
// order that has not deployed yet all change nothing. An order a later listing names
// has its record cleared, and clearing needs none of the above: presence is positive
// evidence on its own.
//
// This file performs no provider call of its own beyond the account identity that
// attributes the listing it is handed, and it never deletes a ledger row.

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
)

// gigahostOrderNeedsExistenceCheck reports whether one order is one the provider's
// inventory is expected to account for.
//
// An order still being placed is not absent from a listing, it is simply not
// deployed yet, and a purchase the provider never acknowledged has no deployment at
// all. Judging either would record a deletion the provider never performed. An
// order the provider gave a server id for, or whose last confirmed state was ready,
// is the population this record exists for.
func gigahostOrderNeedsExistenceCheck(order *GigahostOrderRecord) bool {
	if order == nil || !isRefreshableOrderID(strings.TrimSpace(order.OrderID)) {
		return false
	}
	if isPendingOrInFlight(order.Status) {
		return false
	}
	return order.ServerID > 0 || isGigahostReady(order.Status)
}

// gigahostOrderObservedAccount returns the provider account this order is known to
// belong to, or "" when the panel holds no such association.
//
// The ledger column is the primary record, written by the purchase that created the
// row. A second answer can also establish it, and only because it is an answer about
// this order: the panel server row registered from this order's own provider server
// id, whose account the registration recorded. The configured credential is
// deliberately not a source: an association borrowed from whichever key happens to be
// configured would let a key replacement mark another account's orders gone.
//
// A withdrawn statement closes that second path for the order it was withdrawn from.
// The administrator said the account they named was wrong, and the withdrawal clears the
// order's column; reading the owner back from the identity-linked server row would honor
// the correction where it is written and ignore it where the omission is actually decided,
// which is a second route to the same decision left open. The row still records the server
// and its account - identity and history are not the panel's to erase - it simply no
// longer attributes THIS order, until an affirmative answer about the order replaces the
// withdrawal.
//
// The address is NOT consulted here, and this is the difference between this function
// and gigahostServerRepresentsDeployment. A shared address is what the Servers page
// needs to show one deployment once, and it is ordinary provider behavior for an
// address to be reused by a later server; a presentation match is therefore not
// evidence that a row belongs to this order. Reading it as ownership attributed a
// legacy order to whichever account happened to reuse its address, and the omission
// that followed retired an order nobody had established the owner of. So an order with
// no recorded account and no provider server id it can match stays unknown here, which
// is the answer that keeps it live and unjudged.
func gigahostOrderObservedAccount(order *GigahostOrderRecord, panelServers []models.Server) string {
	if order == nil {
		return ""
	}
	if account := strings.TrimSpace(order.ProviderAccountID); account != "" {
		return account
	}
	if order.ProviderAccountWithdrawn() {
		return ""
	}
	// No provider server id means no identity to match a registered row against.
	// The address fallback belongs to presentation and cannot attribute an order.
	if order.ServerID <= 0 {
		return ""
	}
	for i := range panelServers {
		if !gigahostServerMatchesProviderID(panelServers[i], *order) {
			continue
		}
		if account := strings.TrimSpace(panelServers[i].ProviderAccountID); account != "" {
			return account
		}
	}
	return ""
}

// gigahostOrderAttributingAccount resolves the account an inventory answer was read
// from. An answer that cannot be attributed proves nothing about any order, so the
// caller records nothing.
func (h *Handlers) gigahostOrderAttributingAccount(ctx context.Context, client gigahost.Client) string {
	if client == nil {
		return ""
	}
	account, err := client.GetAccount(ctx)
	if err != nil {
		return ""
	}
	return gigahostAccountIdentity(account)
}

// gigahostReconcileOrderExistence records, on the ledger, whether a successful
// inventory answer still lists each order.
//
// observedAt is the instant the listing was requested, not the moment it was
// applied: the answer describes that instant, and stamping the observation later
// would claim more than the listing can.
//
// orders is modified in place for the rows whose record changed, so the response
// built from the same read presents the observation it just made rather than the
// state it loaded. panelServers is the whole server read: a deployment's account
// association can be recorded on the row it registered.
func (h *Handlers) gigahostReconcileOrderExistence(
	ctx context.Context, client gigahost.Client, orders []GigahostOrderRecord,
	panelServers []models.Server, inventory []gigahost.ServerInfo, inventoryKnown bool, observedAt time.Time,
) {
	if h == nil || h.db == nil || !inventoryKnown || len(orders) == 0 {
		return
	}
	// A listing with an entry that names no server is not evidence about the
	// account it claims to enumerate, so the whole answer is refused and every row
	// keeps the state it had.
	if _, err := gigahostIdentifiedServerIDs(inventory); err != nil {
		slog.Warn("Gigahost inventory could not identify every entry; order existence unchanged", "err", err)
		return
	}
	judged := gigahostOrderExistencePopulationJudged(orders)
	if !judged {
		return
	}
	accountID := h.gigahostOrderAttributingAccount(ctx, client)
	if accountID == "" {
		return
	}
	for i := range orders {
		h.gigahostReconcileOneOrder(ctx, &orders[i], panelServers, inventory, accountID, observedAt)
	}
}

// gigahostOrderExistencePopulationJudged reports whether this answer has any order to
// judge at all, which is what makes an empty or entirely in-flight ledger answer "nothing
// was concluded" instead of a pass that silently did nothing.
func gigahostOrderExistencePopulationJudged(orders []GigahostOrderRecord) bool {
	for i := range orders {
		if gigahostOrderNeedsExistenceCheck(&orders[i]) {
			return true
		}
	}
	return false
}

// gigahostReconcileOneOrder applies one attributed inventory answer to one order.
func (h *Handlers) gigahostReconcileOneOrder(
	ctx context.Context, order *GigahostOrderRecord, panelServers []models.Server,
	inventory []gigahost.ServerInfo, accountID string, observedAt time.Time,
) {
	if !gigahostOrderNeedsExistenceCheck(order) {
		return
	}
	if entry, listed := inventoryServerForOrder(inventory, order); listed {
		h.recordGigahostOrderPresence(ctx, order, entry, accountID, observedAt)
		return
	}
	// The listing omits the order. That is absence only for the account that owns it:
	// an order of another account, or one whose owner the panel does not know, is
	// simply outside what this answer can see.
	//
	// Omitting the order is NOT evidence of who owns it. The read says one thing - the
	// account that answered does not list this order - and that sentence is equally
	// true of an order another account bought, which is exactly what a credential
	// change produces. Deriving the ownership from the omission therefore retired a
	// live, still-billed server the moment the panel was pointed at a different
	// account, so it is not done: an unknown ownership stays unknown, the reservation
	// stands, and the order keeps being managed.
	account := gigahostOrderObservedAccount(order, panelServers)
	if account != accountID {
		if account == "" {
			slog.Info("Provider inventory omitted an order whose owning account the panel does not know; keeping it managed",
				"order_id", order.OrderID)
		}
		return
	}
	// No early return for a row that already records this same absence: the instant is
	// part of the record, and skipping the write would leave an older absence as the
	// newest thing the ledger knows - so a listing taken between the two reads would be
	// accepted as newer than this one. The store decides, against the row it holds, and it
	// re-checks the association this answer was attributed under in that same critical
	// section: the withdrawal or replacement can land while this read waits on the
	// provider, and the answer must not outlive it.
	if err := h.db.SetGigahostOrderAbsence(ctx, order.OrderID, observedAt, accountID, true); err != nil {
		if errors.Is(err, database.ErrGigahostAbsenceAuthorityChanged) {
			slog.Info("Provider inventory omitted an order whose recorded account no longer authorizes this answer; keeping it managed",
				"order_id", order.OrderID, "observed_account", accountID)
		} else {
			slog.Warn("Could not record provider absence for a Gigahost order", "order_id", order.OrderID, "err", err)
		}
		// The refusal is not a failure of this read: the ledger already holds a newer
		// answer, or an association that is no longer the one this answer was read under.
		// Reload it either way so the response presents the state that is durable rather
		// than the one this superseded read would have written.
		if stored, found, readErr := h.db.GetGigahostOrder(ctx, order.OrderID); readErr == nil && found {
			*order = *stored
		}
		return
	}
	order.ProviderAbsentAt = observedAt.UTC().Format(time.RFC3339)
	order.ProviderAbsentAccountID = accountID
	order.ProviderObservedAt = observedAt.UTC().Format(time.RFC3339Nano)
}

// recordGigahostOrderPresence records that the listing named this order, and the
// account it was named under.
//
// Presence is positive evidence and needs no account match to clear a mark. The
// association is written only from an answer that agrees with the account the read
// was attributed to: an entry claiming a different account than the one that
// answered is an inconsistent answer, and no association is recorded from it.
//
// The observation instant is recorded whether or not the ledger held an absence, because
// it is what orders this answer against every other one: a listing recorded here is the
// newest evidence the ledger holds, so an omission from an older read can be refused.
//
// The write does not branch on this row's absence state. Two refreshes overlap while
// their provider reads wait, so the row loaded here can be older than the row the
// store is about to write: a read that began earlier can have committed an absence in
// between, which this response - holding a newer, affirmative listing - must clear.
// Deciding that from the in-memory copy left the absence durable while this response
// said present, so the store decides it against the row it reads inside its own write.
func (h *Handlers) recordGigahostOrderPresence(
	ctx context.Context, order *GigahostOrderRecord, entry gigahost.ServerInfo, accountID string, observedAt time.Time,
) {
	err := h.db.SetGigahostOrderPresenceObservation(ctx, order.OrderID, observedAt)
	if err != nil {
		slog.Warn("Could not record provider presence for a Gigahost order", "order_id", order.OrderID, "err", err)
		// A newer observation already owns the row; present what is durable rather
		// than this superseded answer.
		if stored, found, readErr := h.db.GetGigahostOrder(ctx, order.OrderID); readErr == nil && found {
			*order = *stored
		}
		return
	}
	order.ProviderAbsentAt = ""
	order.ProviderAbsentAccountID = ""
	order.ProviderObservedAt = observedAt.UTC().Format(time.RFC3339Nano)
	association := strings.TrimSpace(entry.CustID.String())
	if association == "" {
		association = accountID
	} else if association != accountID {
		return
	}
	if strings.TrimSpace(order.ProviderAccountID) == association {
		return
	}
	if err := h.db.SetGigahostOrderProviderAccount(ctx, order.OrderID, association); err != nil {
		slog.Warn("Could not record the provider account of a Gigahost order", "order_id", order.OrderID, "err", err)
		return
	}
	order.ProviderAccountID = association
}
