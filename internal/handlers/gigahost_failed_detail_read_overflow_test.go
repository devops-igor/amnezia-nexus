package handlers

// A failed per-order read must not turn a live backend into a deployment awaiting setup.
//
// The recovery exemption added for F1024-01 asks whether the Servers section still owns an order
// that the open page cannot show, and it may only answer that for an order the panel holds no
// server for. That answer is now stated by the handler (panel_server / setup_action) from the
// records that own it, not derived here: an earlier version inferred it from the per-order read,
// so a read that failed - or a successful read whose best-effort ledger mirror had failed - made
// an order that already carried traffic look like one awaiting setup. Following that action
// re-enters the deploy path on that live backend, which disables it before reinstalling.
//
// This is the paired regression: one list response, one served page, two registered orders and one
// genuinely unregistered order, with the two registered orders' per-order reads also failing. The
// registered orders keep their server cards and offer no setup action - the older one does not
// appear in the history at all, the newer one appears through the ordinary window with no controls
// - while the unregistered order keeps the recovery surface F1024-01 requires. The failing reads
// are kept as a negative control: they must change nothing, because neither decision reads them.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
)

const (
	// failedDetailInstalledOlderID is the reported case: a completed, registered deployment
	// older than the five newest orders. Nothing on the page may offer it setup.
	failedDetailInstalledOlderID = "ord_1024_installed_older"
	// failedDetailInstalledRecentID is the same state inside the default window. Its row is
	// rendered by the ordinary cutoff, and the assertion is that it offers nothing.
	failedDetailInstalledRecentID = "ord_1024_installed_recent"
	// failedDetailUnregisteredID is the F1024-01 control: a Retry brought it back to a live,
	// unregistered deployment, and it must keep its Setup surface.
	failedDetailUnregisteredID = "ord_1024_unregistered"
)

// TestGigahostFailedDetailReadWithholdsSetupFromARegisteredOrder is F1024-02.
func TestGigahostFailedDetailReadWithholdsSetupFromARegisteredOrder(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 11, 30, 0, 0, time.UTC)

	const (
		olderProviderServerID  = int64(6195)
		recentProviderServerID = int64(6196)
		olderIP                = "198.51.100.210"
		recentIP               = "198.51.100.211"
		unregisteredIP         = "198.51.100.212"
	)

	// The ledger reads by insert id, newest first, so the insert order below IS the row order:
	// with eight rows the oldest lands at index 7 and the newest at index 0. That is used
	// deliberately - the unregistered order is the tail (outside the default five, which is
	// where the recovery exemption is the only surface), the older completed deployment sits
	// just inside it, and the newer completed deployment lands at index 2 so the ordinary
	// window renders its row and the assertion that it offers nothing is about the action
	// rule rather than about the cutoff.
	insertServersPageOrder(t, db, models.GigahostOrder{ // index 7
		OrderID: failedDetailUnregisteredID, Status: DeployStatusDeploying, AssignedIP: unregisteredIP,
		PlanID: 1, RegionID: 1, CreatedAt: now, UpdatedAt: now,
	})
	// Seeded as the recorded failure it was before the Retry: the page under test is the one
	// served while it was hidden from the Servers section.
	if err := h.updateDeployOrderStatus(ctx, failedDetailUnregisteredID,
		DeployStatusFailed, DeployStatusDeploying, "SSH timeout to the provider address",
		0, 0, unregisteredIP); err != nil {
		t.Fatalf("write the recovered order's failed journal: %v", err)
	}

	// A completed deployment: a panel server, and an order whose journal records the
	// registration. That record is what the per-order read serves and the order list does not.
	seedCompletedDeployment := func(orderID string, providerID int64, address string) int64 {
		t.Helper()
		serverID := createPresentationServer(t, h, models.Server{
			Name: "Gigahost-" + orderID, Host: address,
			Protocols: map[string]any{"provider": "gigahost", "provider_server_id": providerID},
		})
		insertServersPageOrder(t, db, models.GigahostOrder{
			OrderID: orderID, Status: DeployStatusReady, AssignedIP: address, ServerID: providerID,
			PlanID: 1, RegionID: 1, CreatedAt: now, UpdatedAt: now,
		})
		if err := h.updateDeployOrderStatus(ctx, orderID, DeployStatusReady, DeployStatusReady,
			"", providerID, serverID, address); err != nil {
			t.Fatalf("write the completed onboarding journal for %s: %v", orderID, err)
		}
		return serverID
	}
	seedLater := func(index int) {
		t.Helper()
		insertServersPageOrder(t, db, models.GigahostOrder{
			OrderID: fmt.Sprintf("ord_1024_later_%d", index), Status: DeployStatusDeploying,
			AssignedIP: fmt.Sprintf("198.51.100.22%d", index), PlanID: 1, RegionID: 1,
			CreatedAt: now, UpdatedAt: now,
		})
	}

	olderServerID := seedCompletedDeployment(failedDetailInstalledOlderID, olderProviderServerID, olderIP)     // index 6
	seedLater(5)                                                                                               // index 5
	seedLater(4)                                                                                               // index 4
	seedLater(3)                                                                                               // index 3
	recentServerID := seedCompletedDeployment(failedDetailInstalledRecentID, recentProviderServerID, recentIP) // index 2
	seedLater(2)                                                                                               // index 1
	seedLater(1)                                                                                               // index 0

	// Every deployment this panel holds a server for is live at the provider. The recovered
	// order is still provisioning, and the flag flips to ready once its Retry has provisioned
	// it; the newer rows keep the state their ledgers name.
	recoveredReady := false
	h.SetGigahostClient(&mockGigahostClient{
		getAccountFn: func(context.Context) (*gigahost.AccountInfo, error) {
			return &gigahost.AccountInfo{CustID: existenceAccount}, nil
		},
		getServersFn: func(context.Context) ([]gigahost.ServerInfo, error) {
			recoveredStatus := gigahost.StatusDeploying
			if recoveredReady {
				recoveredStatus = gigahost.StatusReady
			}
			servers := []gigahost.ServerInfo{
				{ID: olderProviderServerID, OrderID: failedDetailInstalledOlderID, IPv4: olderIP, Status: gigahost.StatusReady},
				{ID: recentProviderServerID, OrderID: failedDetailInstalledRecentID, IPv4: recentIP, Status: gigahost.StatusReady},
				{ID: 9300, OrderID: failedDetailUnregisteredID, IPv4: unregisteredIP, Status: recoveredStatus},
			}
			for i := 1; i <= 5; i++ {
				servers = append(servers, gigahost.ServerInfo{
					ID: int64(9300 + i), OrderID: fmt.Sprintf("ord_1024_later_%d", i),
					IPv4: fmt.Sprintf("198.51.100.22%d", i), Status: gigahost.StatusDeploying,
				})
			}
			return servers, nil
		},
		getDeployStatusFn: func(_ context.Context, orderID string) (*gigahost.DeployStatusResponse, error) {
			switch orderID {
			case failedDetailInstalledOlderID:
				return &gigahost.DeployStatusResponse{OrderID: orderID, Status: gigahost.StatusReady, AssignedIP: olderIP}, nil
			case failedDetailInstalledRecentID:
				return &gigahost.DeployStatusResponse{OrderID: orderID, Status: gigahost.StatusReady, AssignedIP: recentIP}, nil
			case failedDetailUnregisteredID:
				if recoveredReady {
					return &gigahost.DeployStatusResponse{OrderID: orderID, Status: gigahost.StatusReady, AssignedIP: unregisteredIP}, nil
				}
				return &gigahost.DeployStatusResponse{OrderID: orderID, Status: gigahost.StatusDeploying}, nil
			}
			return &gigahost.DeployStatusResponse{OrderID: orderID, Status: gigahost.StatusDeploying}, nil
		},
	})

	labels := englishTranslations(t)
	setupLabel := labels["deploy_setup_btn"]
	approveLabel := labels["setup_intents_approve"]
	if setupLabel == "" || approveLabel == "" {
		t.Fatalf("the shipped labels this regression asserts are missing: setup=%q approve=%q", setupLabel, approveLabel)
	}

	// The page as served, while the recovered order was still a recorded failure.
	page := renderServersPage(t, h)
	for _, completed := range []struct {
		orderID  string
		serverID int64
	}{
		{failedDetailInstalledOlderID, olderServerID},
		{failedDetailInstalledRecentID, recentServerID},
	} {
		if !strings.Contains(page, serverCardID(completed.serverID)) {
			t.Fatalf("%s must keep its server card: a completed deployment is a server row", completed.orderID)
		}
		if strings.Contains(page, `id="deployment-`+completed.orderID+`"`) {
			t.Fatalf("%s already has a panel server and must not also be a deployment card", completed.orderID)
		}
	}
	if strings.Contains(page, `id="deployment-`+failedDetailUnregisteredID+`"`) {
		t.Fatalf("the recovered order was a recorded failure when this page was served, so it had no card")
	}

	// The operator's Retry on the order the section refuses: the handler records the deployment
	// it restarted and returns before SSH or registration, which is the state the reported case
	// leaves behind.
	code, body := postRecoveredDeploymentSetup(t, h, failedDetailUnregisteredID)
	if code != http.StatusOK {
		t.Fatalf("the Retry must be accepted, got %d: %s", code, body)
	}
	if got := deployStatusOf(t, body); got != DeployStatusDeploying {
		t.Fatalf("a provider still provisioning must answer %q, got %q: %s", DeployStatusDeploying, got, body)
	}
	if stored := storedOrder(t, h, failedDetailUnregisteredID); stored.Status != DeployStatusDeploying {
		t.Fatalf("the Retry must record the restarted deployment, got %q", stored.Status)
	}

	// The provider finishes provisioning, the list read records it, and nothing is registered.
	recoveredReady = true
	responses := readRecoveredDeploymentResponses(t, h)
	if stored := storedOrder(t, h, failedDetailUnregisteredID); stored.Status != DeployStatusReady {
		t.Fatalf("the recovered order's refresh must record the provider's ready answer, got %q", stored.Status)
	}
	if servers, err := h.db.GetAllServers(ctx); err != nil {
		t.Fatalf("read the panel's servers: %v", err)
	} else if len(servers) != 2 {
		t.Fatalf("only the two completed deployments may hold a server, got %d", len(servers))
	}

	// The premise of the whole finding: when the read DOES answer, it names the panel server
	// the order registered. That answer is what the view loses when the read fails.
	var installedDetail struct {
		Deploy struct {
			ServerID int64 `json:"server_id"`
		} `json:"deploy"`
	}
	if err := json.Unmarshal([]byte(readGigahostOrderStatusDetail(t, h, failedDetailInstalledOlderID)), &installedDetail); err != nil {
		t.Fatalf("the deploy read is not the documented shape: %v", err)
	}
	if installedDetail.Deploy.ServerID != olderServerID {
		t.Fatalf("the successful read must name the registered panel server %d, got %d",
			olderServerID, installedDetail.Deploy.ServerID)
	}

	// One list response, one page: only the two independent per-order reads fail.
	render := renderRecoveredDeploymentPage(t, page, responses,
		[]string{failedDetailInstalledOlderID, failedDetailInstalledRecentID})

	// 1. The older completed deployment is not a history row at all, so it cannot offer Setup
	// or Approve - the actions that would re-enter the deploy path on its live backend.
	if _, ok := render.rows[failedDetailInstalledOlderID]; ok {
		t.Fatalf("%s has a panel server and a failed detail read, so it must not become an overflow "+
			"row offering setup; rendered rows: %v", failedDetailInstalledOlderID, render.rowIDs)
	}
	if render.cards["deployment-"+failedDetailInstalledOlderID] {
		t.Fatalf("the refresh must not create a deployment card for a registered order")
	}
	if !render.cards[fmt.Sprintf("server-%d", olderServerID)] {
		t.Fatalf("%s must keep its server card on the page", failedDetailInstalledOlderID)
	}

	// 2. The same state inside the window: the ordinary cutoff renders the row, and it offers
	// nothing, because the failed read established nothing about registration.
	recentRow, ok := render.rows[failedDetailInstalledRecentID]
	if !ok {
		t.Fatalf("%s is inside the default five and must be rendered; rendered rows: %v",
			failedDetailInstalledRecentID, render.rowIDs)
	}
	if len(recentRow.actions) != 0 {
		t.Fatalf("a registered order whose detail read failed must offer no action, got %v", recentRow.actions)
	}
	for _, forbidden := range []string{setupLabel, approveLabel} {
		if slicesContains(recentRow.actions, forbidden) {
			t.Fatalf("a registered order must never be offered %q, got %v", forbidden, recentRow.actions)
		}
	}

	// 3. The paired unregistered order, on the same inputs, keeps the recovery surface.
	recoveredRow, ok := render.rows[failedDetailUnregisteredID]
	if !ok {
		t.Fatalf("%s is a live, unregistered deployment and must keep its Setup surface; rendered rows: %v",
			failedDetailUnregisteredID, render.rowIDs)
	}
	if !slicesContains(recoveredRow.actions, setupLabel) {
		t.Fatalf("%s must keep the Setup control that onboards it, got %v", failedDetailUnregisteredID, recoveredRow.actions)
	}

	// 4. The ordinary cutoff is unchanged: the five newest render in order, and the sixth - a
	// live deployment whose card is on the page - is not pulled in beside them.
	want := []string{
		"ord_1024_later_1", "ord_1024_later_2", failedDetailInstalledRecentID,
		"ord_1024_later_3", "ord_1024_later_4", failedDetailUnregisteredID,
	}
	if strings.Join(render.rowIDs, ",") != strings.Join(want, ",") {
		t.Fatalf("the default five plus the recovery row must render in order, got %v want %v", render.rowIDs, want)
	}
	if _, ok := render.rows["ord_1024_later_5"]; ok {
		t.Fatalf("an older live deployment whose card is on the page must stay outside the window")
	}

	// 5. The control that the failed read is what matters, not the registration: with every
	// read answering, both completed orders are still withheld for the reason the rule names.
	render = renderRecoveredDeploymentPage(t, page, responses, nil)
	if _, ok := render.rows[failedDetailInstalledOlderID]; ok {
		t.Fatalf("%s must stay out of the history with a successful read too", failedDetailInstalledOlderID)
	}
	if row, ok := render.rows[failedDetailInstalledRecentID]; ok && len(row.actions) != 0 {
		t.Fatalf("a completed install must offer nothing with a successful read either, got %v", row.actions)
	}
	if row, ok := render.rows[failedDetailUnregisteredID]; !ok || !slicesContains(row.actions, setupLabel) {
		t.Fatalf("the unregistered order must keep its Setup surface when every read answers, got %+v", render.rows)
	}
}
