package handlers

// The durable pre-purchase intent: the row that makes "no unresolved prior order" visible
// to the next attempt, and that records what the provider did not return — the catalog
// price identity and the provider account the order was bought under.
//
// It lives beside the order handlers rather than inside gigahost.go because it is the
// purchase ledger's own writer, and because the account it stamps is the fact that decides
// whether any later inventory read may judge the order at all.

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
)

// persistOrderIntent writes the durable pre-purchase intent row.
//
// It reports ok=false only when the intent could not be written, in which case no
// purchase may be attempted. The intent is written before the provider call on
// purpose: the provider does not return the catalog price id on any later read, so
// an intent that lost the price identity could not be reconciled back to the
// catalog row that was ordered.
//
// purchaseAccount is the provider account the credential acts for, resolved by the
// admission gate that just ran. It is stamped here, with the row, so the order records
// which account bought it instead of inheriting whichever credential is configured at
// some later read. An empty value is recorded as unknown, never as the configured one.
func (h *Handlers) persistOrderIntent(
	ctx context.Context, req OrderServerPayload, catalogPlans []gigahost.HourlyPlan, purchaseAccount string,
) (*GigahostOrderRecord, bool) {
	now := time.Now().UTC()
	priceIdentity := resolveOrderPriceIdentity(catalogPlans, req)
	record := &GigahostOrderRecord{
		OrderID:        fmt.Sprintf("intent_%d", now.UnixNano()),
		Status:         "pending_order",
		PlanID:         req.PID,
		RegionID:       req.RegionID,
		HourlyPriceNOK: priceIdentity.hourlyNOK,
		PriceID:        priceIdentity.priceID,
		MonthlyCapNOK:  priceIdentity.monthlyCapNOK,
		Currency:       priceIdentity.currency,
		// This is the one writer that may claim the row as a panel purchase, because
		// it is the writer that commits before the provider is asked to sell
		// anything. Stamping it here and nowhere else is what lets the setup pipeline
		// tell a row this panel bought from one that appeared some other way,
		// whatever plan or credential that row happens to carry.
		PurchaseOrigin:     models.PurchaseOriginPanelPurchase,
		PurchaseRecordedAt: now,
		// The owning provider account, recorded at the one instant the panel knows it:
		// this request is about to buy from the credential that resolved it. It is
		// what later lets an inventory read decide whether it may judge this order at
		// all, and it is deliberately not re-derived from the configured key.
		ProviderAccountID: strings.TrimSpace(purchaseAccount),
		CreatedAt:         now,
		UpdatedAt:         now,
	}
	if record.ProviderAccountID == "" {
		slog.Warn("Provider account unknown at purchase; this order will not be judged by the provider inventory until an administrator associates it",
			"order_id", record.OrderID)
	}
	if err := h.saveGigahostOrder(ctx, record); err != nil {
		return nil, false
	}
	return record, true
}
