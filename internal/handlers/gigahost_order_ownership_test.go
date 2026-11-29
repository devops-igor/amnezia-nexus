package handlers

// The account a purchase is bought under, and what a credential change may not decide.
//
// The panel holds one configured provider credential, and an operator replaces it. Every
// order bought under the previous account is then invisible to the new one: a listing of
// account B omits account A's servers exactly as it omits deleted ones. Treating that
// omission as evidence about ownership therefore retired live, still-billed servers the
// moment the key changed - the panel hid them, stopped managing them, and reported them as
// deletions the provider never performed.
//
// What the panel records instead is the account it bought from, written by the purchase
// itself. That fact is durable and specific to the order, so it survives the key change:
// B's listing judges only B's orders, and A's orders keep their reservation.
//
// These cases drive the real order handler (purchase), then the real list handler
// (inventory reconciliation) with a different account configured, and assert durable state
// through a fresh read of the ledger.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
)

const (
	// The two accounts this scenario switches between. They are documentation-range
	// identifiers: no production account is named anywhere in this file.
	ownershipAccountA = "4101"
	ownershipAccountB = "4202"
)

// ownershipProvider is the provider fixture for this scenario. Its account identity and
// its inventory are separate so a test can change one without pretending to change the
// other, which is exactly what a credential swap looks like to the panel.
type ownershipProvider struct {
	account string
	listed  []gigahost.ServerInfo
	// orderCalls counts purchase requests, so a test can show the order was really placed.
	orderCalls int32
	// inventoryReads counts listing reads.
	inventoryReads int32
}

func (p *ownershipProvider) client() *mockGigahostClient {
	return &mockGigahostClient{
		getAccountFn: func(context.Context) (*gigahost.AccountInfo, error) {
			return &gigahost.AccountInfo{CustID: p.account}, nil
		},
		getCatalogFn: fixtureCatalogFn,
		orderServerSafeFn: func(context.Context, gigahost.OrderRequest) (*gigahost.OrderResponse, error) {
			atomic.AddInt32(&p.orderCalls, 1)
			return &gigahost.OrderResponse{
				OrderID:  fmt.Sprintf("ord_ownership_%d", atomic.LoadInt32(&p.orderCalls)),
				Status:   gigahost.StatusPending,
				ServerID: 9001,
			}, nil
		},
		getServersFn: func(context.Context) ([]gigahost.ServerInfo, error) {
			atomic.AddInt32(&p.inventoryReads, 1)
			return p.listed, nil
		},
		getDeployStatusFn: func(_ context.Context, orderID string) (*gigahost.DeployStatusResponse, error) {
			// The provider still has the deployment and still says it is running. A read
			// that says "still live" is the only answer that could keep a wrongly
			// retired order from being noticed, so the fixture must give it: otherwise a
			// retirement assertion could pass for the wrong reason.
			return &gigahost.DeployStatusResponse{
				OrderID:  orderID,
				Status:   gigahost.StatusReady,
				ServerID: 9001,
			}, nil
		},
	}
}

// placeOwnershipOrder drives one real purchase through the order handler.
func placeOwnershipOrder(t *testing.T, h *Handlers, provider *ownershipProvider) *GigahostOrderRecord {
	t.Helper()
	h.SetGigahostClient(provider.client())
	body := `{"pid":101,"price_id":555,"region_id":1,"os_id":12}`
	req := httptest.NewRequest(http.MethodPost, "/api/admin/hosting/gigahost/order", strings.NewReader(body))
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
		UserID: "admin-1", Username: "admin", Role: models.RoleAdmin,
	}))
	rec := httptest.NewRecorder()
	h.GigahostOrderHandler(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("the purchase answered %d: %s", rec.Code, rec.Body.String())
	}
	orders, err := h.getGigahostOrders(context.Background())
	if err != nil {
		t.Fatalf("read the ledger after the purchase: %v", err)
	}
	if len(orders) != 1 {
		t.Fatalf("the fixture must produce exactly one ledger row, got %d", len(orders))
	}
	return &orders[0]
}

// TestPurchaseRecordsTheAccountItBoughtUnder proves the first half on its own: the row the
// purchase writes carries the provider account that answered, so ownership is recorded at
// the one instant the panel knows it rather than inherited from a later read.
func TestPurchaseRecordsTheAccountItBoughtUnder(t *testing.T) {
	h, _, _ := setupTestHandlers(t)
	provider := &ownershipProvider{account: ownershipAccountA}

	order := placeOwnershipOrder(t, h, provider)

	if atomic.LoadInt32(&provider.orderCalls) != 1 {
		t.Fatalf("the fixture placed %d orders, want 1", provider.orderCalls)
	}
	if order.ProviderAccountID != ownershipAccountA {
		t.Fatalf("the purchase recorded owner %q, want the account that sold it (%q)",
			order.ProviderAccountID, ownershipAccountA)
	}
	if order.PurchaseOrigin != models.PurchaseOriginPanelPurchase {
		t.Fatalf("the row lost its purchase provenance: %q", order.PurchaseOrigin)
	}

	// Durable, not merely in memory: a separate read of the store agrees.
	stored := storedOrder(t, h, order.OrderID)
	if stored.ProviderAccountID != ownershipAccountA {
		t.Fatalf("the stored owner is %q, want %q", stored.ProviderAccountID, ownershipAccountA)
	}
	if !stored.ProviderAccountKnown() {
		t.Fatal("an order bought under a named account reports its owner as unknown")
	}
}

// TestCredentialChangeDoesNotRetireThePreviousAccountsOrders is the regression the review
// asked for.
//
// Account A's orders are bought and recorded. The configured credential is then replaced by
// account B's, whose complete, successful, fully attributed listing does not contain them -
// the answer a key change produces for every order of the previous account. Nothing bought
// under A may be retired by it: no absence record, no status change, no deletion on the
// list response, and the row keeps being managed.
//
// The control in the same run is the case the retirement exists for: an order bought under
// B and omitted by B's listing IS retired, which is what makes the assertion above about
// ownership rather than about a reconciliation that stopped working.
func TestCredentialChangeDoesNotRetireThePreviousAccountsOrders(t *testing.T) {
	h, _, _ := setupTestHandlers(t)
	ctx := context.Background()

	// Two orders are bought under account A: one through the real purchase path, so its
	// owner is recorded, and one recorded before the panel stamped an owner at all. The
	// second is the population the defect was reported against: a purchase that exists,
	// is still billing, and whose owning account the ledger does not know.
	underA := &ownershipProvider{account: ownershipAccountA}
	first := placeOwnershipOrder(t, h, underA)

	now := time.Date(2026, 11, 29, 9, 0, 0, 0, time.UTC)
	const legacyA = "ord_ownership_a_legacy"
	if err := h.saveGigahostOrder(ctx, &GigahostOrderRecord{
		OrderID:        legacyA,
		Status:         gigahost.StatusReady,
		ServerID:       9601,
		AssignedIP:     "198.51.100.41",
		PurchaseOrigin: models.PurchaseOriginPanelPurchase,
		CreatedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("seed the legacy account-A order: %v", err)
	}

	// Account B is configured and answers completely: a successful listing that
	// enumerates B's own server and nothing of A's.
	underB := &ownershipProvider{account: ownershipAccountB, listed: []gigahost.ServerInfo{
		{ID: 9701, OrderID: "ord_ownership_b", Status: gigahost.StatusReady, CustID: identityOf(ownershipAccountB)},
	}}
	h.SetGigahostClient(underB.client())
	read := gigahostOrderStatusRead(t, h, "")

	if atomic.LoadInt32(&underB.inventoryReads) == 0 {
		t.Fatal("the fixture never read the inventory, so nothing was proven")
	}

	// Nothing bought under A is retired by B's answer.
	for _, orderID := range []string{first.OrderID, legacyA} {
		stored := storedOrder(t, h, orderID)
		if stored.ProviderAbsent() {
			t.Errorf("order %q of account %s was retired by account %s's listing: %+v",
				orderID, ownershipAccountA, ownershipAccountB, stored)
		}
		if stored.ProviderAbsentAccountID != "" {
			t.Errorf("order %q carries an absence observation from %q, but it belongs to %q",
				orderID, stored.ProviderAbsentAccountID, ownershipAccountA)
		}
		if stored.Retired() {
			t.Errorf("order %q reads as retired after a foreign account's listing: %+v", orderID, stored)
		}
		if absenceMark(t, read.Orders, orderID) {
			t.Errorf("the list response marked order %q absent after a foreign account's listing", orderID)
		}
	}
	// The purchase path recorded the owner it bought under, so that row is not merely
	// unjudged - it is attributable, and the reconciliation can judge it correctly the
	// moment its own account answers.
	if stored := storedOrder(t, h, first.OrderID); stored.ProviderAccountID != ownershipAccountA {
		t.Errorf("the purchased order's owner changed to %q, want %q", stored.ProviderAccountID, ownershipAccountA)
	}
	if unknownOwnerMark(t, read.Orders, first.OrderID) {
		t.Errorf("a purchased order reports an unknown owner: %s", read.Orders)
	}
	// The legacy row's owner genuinely IS unknown, and the panel says so instead of
	// inventing one from B's answer.
	if stored := storedOrder(t, h, legacyA); stored.ProviderAccountID != "" {
		t.Errorf("an omission invented an owner for the legacy order: %q", stored.ProviderAccountID)
	}
	if !unknownOwnerMark(t, read.Orders, legacyA) {
		t.Errorf("the legacy order's unknown ownership was not reported: %s", read.Orders)
	}

	// The control: the same account-B answer DOES retire a B order that is missing, so
	// the assertions above are about ownership and not about a disabled reconciliation.
	const goneUnderB = "ord_ownership_b_gone"
	if err := h.saveGigahostOrder(ctx, &GigahostOrderRecord{
		OrderID:           goneUnderB,
		Status:            gigahost.StatusReady,
		ServerID:          9702,
		AssignedIP:        "198.51.100.42",
		PurchaseOrigin:    models.PurchaseOriginPanelPurchase,
		ProviderAccountID: ownershipAccountB,
		CreatedAt:         now,
		UpdatedAt:         now,
	}); err != nil {
		t.Fatalf("seed the missing account-B order: %v", err)
	}
	control := gigahostOrderStatusRead(t, h, "")
	if stored := storedOrder(t, h, goneUnderB); !stored.ProviderAbsent() {
		t.Fatalf("account B's listing that omits its OWN order must still retire it: %+v", stored)
	}
	if !absenceMark(t, control.Orders, goneUnderB) {
		t.Fatalf("the control order's absence was not published: %s", control.Orders)
	}
}

// TestRetiringAnOrderStillAsksTheProviderWhenItsOwnerIsUnknown is the "keep managing"
// half of the same rule.
//
// An order whose owner nobody knows is not judged, so it is not retired - and because it is
// not retired it stays on the provider-refresh path. That is the direction the review asked
// for: the panel keeps managing a server it cannot attribute, rather than hiding it.
func TestRetiringAnOrderStillAsksTheProviderWhenItsOwnerIsUnknown(t *testing.T) {
	h, _, _ := setupTestHandlers(t)
	ctx := context.Background()
	const orderID = "ord_ownership_unknown_refreshed"
	now := time.Date(2026, 11, 29, 9, 30, 0, 0, time.UTC)
	if err := h.saveGigahostOrder(ctx, &GigahostOrderRecord{
		OrderID:        orderID,
		Status:         gigahost.StatusReady,
		ServerID:       9801,
		AssignedIP:     "198.51.100.51",
		PurchaseOrigin: models.PurchaseOriginPanelPurchase,
		CreatedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("seed the unattributed order: %v", err)
	}

	deployReads := 0
	provider := &mockGigahostClient{
		getAccountFn: func(context.Context) (*gigahost.AccountInfo, error) {
			return &gigahost.AccountInfo{CustID: ownershipAccountB}, nil
		},
		getServersFn: func(context.Context) ([]gigahost.ServerInfo, error) {
			return nil, nil
		},
		getDeployStatusFn: func(_ context.Context, id string) (*gigahost.DeployStatusResponse, error) {
			deployReads++
			return &gigahost.DeployStatusResponse{OrderID: id, Status: gigahost.StatusReady}, nil
		},
	}
	h.SetGigahostClient(provider)

	read := gigahostOrderStatusRead(t, h, "")

	if deployReads == 0 {
		t.Fatal("an order the panel cannot attribute was dropped from the provider refresh path")
	}
	stored := storedOrder(t, h, orderID)
	if stored.ProviderAbsent() {
		t.Fatalf("an unattributed order was retired by an answer that cannot speak about it: %+v", stored)
	}
	if !unknownOwnerMark(t, read.Orders, orderID) {
		t.Fatalf("the list must say the ownership is unknown: %s", read.Orders)
	}
	if absenceMark(t, read.Orders, orderID) {
		t.Fatalf("the list marked an unattributed order absent: %s", read.Orders)
	}
}

// identityOf builds a provider identity from a textual account id, which is the shape the
// provider's own per-server answer carries.
func identityOf(account string) gigahost.Identity {
	return gigahost.Identity(account)
}
