package handlers

// The durable existence record, read back for the order list.
//
// The panel records the provider's own server inventory on the server row this order
// registered (servers.provider_absent_at), and that column is the one fact the
// inventory pass writes when it concludes a server is gone. The order list already
// says what the provider answered about each order, but it said nothing about the
// panel's own record, so the Recent Deployments view had to learn it from the
// per-order deploy read - a second request that can fail. A failing detail read then
// returned a deletion to the ordinary treatment: the row lost its DELETED stage,
// regained the contact actions that stage suppresses, and an older deleted row fell
// out of the list's five-row window because its stage no longer read as deleted.
//
// This file answers that question inside the list response instead, from exactly the
// column the reconciliation writes. It reads; it decides nothing about absence and
// performs no provider call.

import (
	"context"
	"strings"
)

// gigahostOrderAbsenceMarks reports, per order id, whether the panel's durable record
// marks this order gone.
//
// Two records can say it, and they are independent facts about the same order: the
// ledger's own order-level observation (written when a successful inventory read omitted
// the order) and the observation on the server row the order registered. Either is
// enough. Only orders a record marks appear in the result. A missing key and a false
// value are the same answer - the ordinary treatment - because absence is a positive
// observation: a failed read, an order that registered no panel server and a server
// nobody marked absent all mean "not absent", never a guess.
func (h *Handlers) gigahostOrderAbsenceMarks(ctx context.Context, orders []GigahostOrderRecord) map[string]bool {
	marks := make(map[string]bool, len(orders))
	// The ledger's own record needs no second read, so it is collected before the
	// server-side read and survives that read failing.
	for i := range orders {
		if orders[i].ProviderAbsent() {
			marks[orders[i].OrderID] = true
		}
	}
	absent, err := h.providerAbsentServerIDs(ctx)
	if err != nil {
		// An unanswered read is not an absence observation.
		return marks
	}
	for i := range orders {
		if h.gigahostOrderRegisteredAbsent(ctx, &orders[i], absent) {
			marks[orders[i].OrderID] = true
		}
	}
	return marks
}

// providerAbsentServerIDs reads the recorded existence marks as a set of panel server
// ids. A panel with no database answers with no marks, which is the same answer as a
// panel that has recorded none.
func (h *Handlers) providerAbsentServerIDs(ctx context.Context) (map[int64]struct{}, error) {
	if h == nil || h.db == nil {
		return nil, nil
	}
	ids, err := h.db.ListProviderAbsentServerIDs(ctx)
	if err != nil {
		return nil, err
	}
	absent := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		absent[id] = struct{}{}
	}
	return absent, nil
}

// gigahostOrderOwnershipMarks reports, per order id, whether the panel knows which
// provider account owns the order.
//
// An unknown owner is a state the operator has to be able to see, because it has a
// consequence: no inventory read may judge such an order, so a deployment the provider
// genuinely deleted stays listed as live until someone states the association through
// the one-time action. Reporting it is what keeps that limit visible instead of turning
// it into a silent difference between two orders that look identical on screen.
//
// Only orders whose owner is unknown appear in the result. A missing key means the owner
// is known, which is the ordinary case for every order this build bought.
func gigahostOrderOwnershipMarks(orders []GigahostOrderRecord) map[string]bool {
	unknown := make(map[string]bool, len(orders))
	for i := range orders {
		if strings.TrimSpace(orders[i].OrderID) == "" || orders[i].ProviderAccountKnown() {
			continue
		}
		unknown[orders[i].OrderID] = true
	}
	return unknown
}

// gigahostOrderRegisteredAbsent reports whether the server this order registered is in
// the recorded set. The registered server is resolved through the same helper the
// deploy read uses, so the list and the detail cannot disagree about which row an order
// registered. An order with no order id and no registered server answers "not absent".
func (h *Handlers) gigahostOrderRegisteredAbsent(
	ctx context.Context, order *GigahostOrderRecord, absent map[int64]struct{},
) bool {
	if order == nil || strings.TrimSpace(order.OrderID) == "" || len(absent) == 0 {
		return false
	}
	serverID := h.registeredServerIDForOrder(ctx, order.OrderID, order.NexusServerID)
	if serverID <= 0 {
		return false
	}
	_, gone := absent[serverID]
	return gone
}
