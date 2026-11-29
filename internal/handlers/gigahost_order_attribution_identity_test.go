package handlers

// Who is allowed to say an order is gone.
//
// The panel keeps two decisions that look alike and are not. The Servers page has to
// decide whether a deployment already has a card, and for a legacy row that never
// recorded a provider server id the only evidence it has is the address. Retirement asks
// a different question - whether this order belongs to the account whose listing omitted
// it - and an address is not an answer to that one: the provider reuses addresses, so a
// registered row for an unrelated deployment can carry an order's address while
// belonging to somebody else entirely.
//
// A shared address is therefore a presentation match only. These cases hold one order
// whose account the panel does not know, one registered row that reuses its address for a
// different deployment, and one complete attributed listing that omits the order, and
// assert what each decision does with it: the grid still recognises the deployment it is
// already showing, and retirement stays out of it.

import (
	"context"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
)

// legacyOrderWithoutAccount seeds the row a build that recorded no buying account left
// behind: a ready deployment with an address, no recorded provider account, and (unless
// the case supplies one) no provider server id.
func legacyOrderWithoutAccount(t *testing.T, h *Handlers, orderID, address string, providerServerID int64) {
	t.Helper()
	now := time.Date(2026, 11, 29, 8, 0, 0, 0, time.UTC)
	if err := h.saveGigahostOrder(context.Background(), &GigahostOrderRecord{
		OrderID:        orderID,
		Status:         gigahost.StatusReady,
		ServerID:       providerServerID,
		AssignedIP:     address,
		PurchaseOrigin: models.PurchaseOriginPanelPurchase,
		CreatedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("seed the legacy ledger row: %v", err)
	}
}

// TestAnAddressMatchDoesNotAttributeALegacyOrder is the retirement half.
//
// The listing is complete and attributed, and it omits the order - the strongest answer
// the provider can give. It still says nothing about who owns an order whose owner nobody
// recorded, and the registered row that shares its address belongs to a different
// deployment, so no ownership can be borrowed from it. The order must stay live, keep its
// card, and say that its ownership is unknown.
//
// The non-zero case is the control: the same address, the same registered row, and only
// the order's own provider server id added, so the only difference between the cases is
// whether the panel holds an identity it can match. It still retires.
func TestAnAddressMatchDoesNotAttributeALegacyOrder(t *testing.T) {
	const (
		orderID = "ord_attribution_legacy"
		address = "198.51.100.141"
	)
	const foreignProviderServerID int64 = 8801

	cases := []struct {
		name string
		// providerServerID is the order's recorded provider server id. Zero is the
		// legacy row this decision exists for; the non-zero case is the control, where
		// the panel does have an identity to match.
		providerServerID int64
		wantRetired      bool
	}{
		{name: "no recorded identity stays live", providerServerID: 0, wantRetired: false},
		{name: "recorded identity still retires", providerServerID: foreignProviderServerID, wantRetired: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _, _ := setupTestHandlers(t)
			legacyOrderWithoutAccount(t, h, orderID, address, tc.providerServerID)

			// A registered row for a different deployment, reusing this order's
			// address: the ordinary result of provider address reuse. Its own account
			// is recorded, which is what an IP-only match would have borrowed.
			registerPresentationRow(t, h, models.Server{
				Name:              "different-deployment",
				Host:              address,
				ProviderAccountID: existenceAccount,
				Protocols: map[string]any{
					"provider":           "gigahost",
					"provider_server_id": float64(foreignProviderServerID),
				},
			})

			// A successful, complete listing of the answering account omits the order.
			h.SetGigahostClient(existenceProvider(t, nil, nil, nil))
			read := gigahostOrderStatusRead(t, h, "")

			stored := storedOrder(t, h, orderID)
			if stored.ProviderAccountID != "" {
				t.Fatalf("the omission invented an ownership: %q", stored.ProviderAccountID)
			}
			if got := stored.ProviderAbsent(); got != tc.wantRetired {
				t.Fatalf("recorded absence = %v, want %v: %+v", got, tc.wantRetired, stored)
			}
			if got := stored.Retired(); got != tc.wantRetired {
				t.Fatalf("retired = %v, want %v: %+v", got, tc.wantRetired, stored)
			}
			if got := absenceMark(t, read.Orders, orderID); got != tc.wantRetired {
				t.Fatalf("the list response's absence mark = %v, want %v: %s", got, tc.wantRetired, read.Orders)
			}
			// An order no read may judge is stated as such rather than presented as a
			// confirmed live deployment. The control does not assert the mark: an
			// omission writes no account onto the ledger in either case, so that hint
			// says nothing about this decision - the recorded absence is the answer
			// that surface acts on.
			if !tc.wantRetired && !unknownOwnerMark(t, read.Orders, orderID) {
				t.Fatalf("the list response must say the ownership of an unjudged order is unknown: %s", read.Orders)
			}
		})
	}
}

// TestTheAddressMatchIsStillAPresentationMatch pins the other half of the split, so the
// fix cannot be read as "the grid stopped recognising this deployment".
//
// Both decisions are exercised on the same pair of rows: the two helpers must disagree,
// and each must disagree for its own reason. The registration identity is what retirement
// may use; the address is what the one-grid presentation needs to show a pending
// deployment once.
func TestTheAddressMatchIsStillAPresentationMatch(t *testing.T) {
	h, _, _ := setupTestHandlers(t)
	const (
		orderID = "ord_attribution_presentation"
		address = "198.51.100.142"
		otherID = 8802
	)
	legacyOrderWithoutAccount(t, h, orderID, address, 0)
	registerPresentationRow(t, h, models.Server{
		Name:              "different-deployment",
		Host:              address,
		ProviderAccountID: existenceAccount,
		Protocols: map[string]any{
			"provider":           "gigahost",
			"provider_server_id": float64(otherID),
		},
	})

	order := *storedOrder(t, h, orderID)
	servers, err := h.db.GetAllServers(context.Background())
	if err != nil {
		t.Fatalf("read the server rows: %v", err)
	}

	// Presentation: the deployment already has a card, so the grid does not list it
	// twice. That is what the address is for.
	if !gigahostDeploymentHasServer(order, servers) {
		t.Fatal("the grid must still recognise a deployment its registered row already shows")
	}
	// Retirement: the same rows establish no ownership at all.
	if got := gigahostOrderObservedAccount(&order, servers); got != "" {
		t.Fatalf("an address match attributed the order to %q", got)
	}

	// And the counterpart: a row whose provider server id does match attributes it,
	// which is the only registration identity retirement is allowed to use.
	identified := *storedOrder(t, h, orderID)
	identified.ServerID = otherID
	if got := gigahostOrderObservedAccount(&identified, servers); got != existenceAccount {
		t.Fatalf("the registered row for this order's provider server id attributed %q, want %q", got, existenceAccount)
	}
}

// registerPresentationRow creates one server row through the store the Servers page reads.
func registerPresentationRow(t *testing.T, h *Handlers, server models.Server) int64 {
	t.Helper()
	return createPresentationServer(t, h, server)
}
