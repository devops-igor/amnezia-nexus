package handlers

// F1024-03: a saved setup that durably admitted its backend, and whose best-effort order-ledger
// mirror then failed, is registered - and the page must not offer to set it up again.
//
// The saved path admits the backend and journals `ready` with the panel server it registered on
// the setup intent before it mirrors that state onto the order row, and that mirror is allowed to
// fail: the intent is the authority and the ledger row is a progress view. A failed mirror
// therefore leaves a live, serving backend whose order row carries no panel server id. The
// per-order deploy read resolves the saved id only to ask about provider absence, so it reports
// no registration either.
//
// That is why registration is decided on the server now: it is read from the records that own it
// (the servers table, the onboarding journal's ledger mirror and the saved approval's journal),
// stated in the orders response, and acted on by the page. This regression drives the whole path:
// the real saved-setup install, the failed mirror, the real orders response, and the shipped
// scripts rendering the page that was served.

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
	// admittedSavedOrderID is the order that finished through saved setup whose ledger mirror
	// failed.
	admittedSavedOrderID = "ord_1024_admitted_saved"
	// admittedSavedControlID is the paired control: a genuinely unregistered deployment that a
	// retry returned to a live state, which must keep its recovery surface.
	admittedSavedControlID = "ord_1024_admitted_control"
)

// TestGigahostAdmittedSavedSetupSurvivesAFailedLedgerMirror is the F1024-03 regression.
func TestGigahostAdmittedSavedSetupSurvivesAFailedLedgerMirror(t *testing.T) {
	env := newInstallEnv(t, models.ProtocolAWG)
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 14, 0, 0, 0, time.UTC)

	const (
		providerServerID = int64(6197)
		address          = "198.51.100.213"
		controlAddress   = "198.51.100.214"
	)

	// The real saved-setup path: approval, tracker pass, registration, install, enablement,
	// admission, and the intent journalled ready with the panel server it registered.
	env.seedOrder(admittedSavedOrderID, providerServerID, address)
	env.seedManagedCredential(admittedSavedOrderID)
	env.providerServes(admittedSavedOrderID, providerServerID, address)
	env.approve(admittedSavedOrderID, models.ProtocolAWG, "51820", installFixtureFingerprint)
	env.trackerAndInstall()

	intent := env.requireState(admittedSavedOrderID, models.SetupStateReady)
	if intent.NexusServerID <= 0 {
		t.Fatalf("the fixture must journal the registered panel server on the intent, got %d", intent.NexusServerID)
	}
	server := env.registeredServer(providerServerID)
	if server == nil || server.ID != intent.NexusServerID {
		t.Fatalf("the fixture must register the panel server %d, got %+v", intent.NexusServerID, server)
	}

	// The mirror is the last, best-effort write of a completed install. Clearing exactly what it
	// would have recorded leaves the durable intent and the registered server as the only records
	// of this registration - the state a failed mirror leaves behind.
	if _, err := env.db.ExecContext(ctx,
		`UPDATE gigahost_orders SET nexus_server_id = 0, step = '', status = ? WHERE order_id = ?`,
		gigahost.StatusDeploying, admittedSavedOrderID); err != nil {
		t.Fatalf("clear the ledger mirror: %v", err)
	}
	if stored := storedOrder(t, env.h, admittedSavedOrderID); stored.NexusServerID != 0 || strings.TrimSpace(stored.Step) != "" {
		t.Fatalf("fixture premise: the ledger mirror must be absent, got server id %d step %q",
			stored.NexusServerID, stored.Step)
	}

	// The paired control: a live deployment the panel holds no server for, hidden from the page
	// when it was served because it was then a recorded failure.
	insertServersPageOrder(t, env.db, models.GigahostOrder{
		OrderID: admittedSavedControlID, Status: DeployStatusDeploying, AssignedIP: controlAddress,
		PlanID: 1, RegionID: 1, CreatedAt: now, UpdatedAt: now,
	})
	if err := env.h.updateDeployOrderStatus(ctx, admittedSavedControlID,
		DeployStatusFailed, DeployStatusDeploying, "SSH timeout to the provider address",
		0, 0, controlAddress); err != nil {
		t.Fatalf("write the control order's failed journal: %v", err)
	}

	// Five newer deployments hold the ordinary window, so both subjects sit beyond it.
	later := make([]string, 0, 5)
	for i := 1; i <= 5; i++ {
		orderID := fmt.Sprintf("ord_1024_admitted_later_%d", i)
		later = append(later, orderID)
		insertServersPageOrder(t, env.db, models.GigahostOrder{
			OrderID: orderID, Status: DeployStatusDeploying,
			AssignedIP: fmt.Sprintf("198.51.100.22%d", i), PlanID: 1, RegionID: 1,
			CreatedAt: now, UpdatedAt: now,
		})
	}

	// The provider answers for the whole ledger and every read succeeds. The admitted order's
	// answer carries no panel server id, because the ledger has none to resolve - the detail read
	// cannot report this registration, which is the whole point.
	// The control order's Retry is answered with a VPS that is still provisioning; the rest of the
	// ledger is answered as the rows record it.
	controlReady := false
	env.provider.getDeployStatusFn = func(_ context.Context, orderID string) (*gigahost.DeployStatusResponse, error) {
		switch orderID {
		case admittedSavedOrderID:
			return &gigahost.DeployStatusResponse{OrderID: orderID, Status: gigahost.StatusReady, AssignedIP: address}, nil
		case admittedSavedControlID:
			if controlReady {
				return &gigahost.DeployStatusResponse{OrderID: orderID, Status: gigahost.StatusReady, AssignedIP: controlAddress}, nil
			}
			return &gigahost.DeployStatusResponse{OrderID: orderID, Status: gigahost.StatusDeploying}, nil
		}
		return &gigahost.DeployStatusResponse{OrderID: orderID, Status: gigahost.StatusDeploying}, nil
	}
	env.provider.getServersFn = func(context.Context) ([]gigahost.ServerInfo, error) {
		controlStatus := gigahost.StatusDeploying
		if controlReady {
			controlStatus = gigahost.StatusReady
		}
		servers := []gigahost.ServerInfo{
			{ID: providerServerID, OrderID: admittedSavedOrderID, IPv4: address, Status: gigahost.StatusReady},
			{ID: 9400, OrderID: admittedSavedControlID, IPv4: controlAddress, Status: controlStatus},
		}
		for i := 1; i <= 5; i++ {
			servers = append(servers, gigahost.ServerInfo{
				ID: int64(9400 + i), OrderID: fmt.Sprintf("ord_1024_admitted_later_%d", i),
				IPv4: fmt.Sprintf("198.51.100.22%d", i), Status: gigahost.StatusDeploying,
			})
		}
		return servers, nil
	}

	setupLabel := englishTranslations(t)["deploy_setup_btn"]
	if setupLabel == "" {
		t.Fatalf("the shipped setup label this regression asserts is missing")
	}

	// The page as served, while the control order was still a recorded failure.
	page := renderServersPage(t, env.h)
	if !strings.Contains(page, serverCardID(server.ID)) {
		t.Fatalf("the admitted order must keep its server card: it is a registered server")
	}
	if strings.Contains(page, `id="deployment-`+admittedSavedOrderID+`"`) {
		t.Fatalf("the admitted order already has a panel server and must not be a deployment card")
	}
	if strings.Contains(page, `id="deployment-`+admittedSavedControlID+`"`) {
		t.Fatalf("the control order was a recorded failure when this page was served, so it had no card")
	}

	// The operator's Retry on the control order, through the real handler: the deployment is
	// restarted and the ledger records it, with nothing registered. This is the row F1024-01 keeps.
	code, body := postRecoveredDeploymentSetup(t, env.h, admittedSavedControlID)
	if code != http.StatusOK {
		t.Fatalf("the control order's Retry must be accepted, got %d: %s", code, body)
	}
	if got := deployStatusOf(t, body); got != DeployStatusDeploying {
		t.Fatalf("a provider still provisioning must answer %q, got %q: %s", DeployStatusDeploying, got, body)
	}

	// The provider finishes provisioning; the list read records it, and nothing is registered.
	controlReady = true
	responses := readRecoveredDeploymentResponses(t, env.h)

	// The server states registration explicitly, from the records that own it. The admitted order
	// has no ledger mirror and no detail answer, and is still reported as registered; the control
	// has no server anywhere and is reported as none.
	states := panelServerStatesOf(t, responses.Orders)
	if got := states[admittedSavedOrderID].PanelServer; got != gigahostPanelServerRegistered {
		t.Fatalf("an admitted saved setup must be reported as registered, got %q from %s", got, responses.Orders)
	}
	if got := states[admittedSavedControlID].PanelServer; got != gigahostPanelServerNone {
		t.Fatalf("a deployment with no server anywhere must be reported as none, got %q", got)
	}
	// And the setup action is withheld for the admitted order, from the completion the intent
	// journals, while the unregistered control keeps it.
	if got := states[admittedSavedOrderID].SetupAction; got != gigahostSetupActionWithheld {
		t.Fatalf("an admitted backend must not be offered setup, got %q from %s", got, responses.Orders)
	}
	if got := states[admittedSavedControlID].SetupAction; got != gigahostSetupActionOffered {
		t.Fatalf("an unregistered deployment must keep the setup action, got %q", got)
	}
	if stored := storedOrder(t, env.h, admittedSavedOrderID); stored.NexusServerID != 0 {
		t.Fatalf("the ledger mirror must still be absent, or this proves the old mirror path again: %d",
			stored.NexusServerID)
	}

	// The page the administrator is looking at, refreshed by the shipped scripts over the real
	// responses: the admitted order is not a history row, keeps its server card, and offers
	// nothing; the control order is the recovery row F1024-01 requires.
	render := renderRecoveredDeploymentPage(t, page, responses, nil)
	if _, ok := render.rows[admittedSavedOrderID]; ok {
		t.Fatalf("an order that already has a panel server must not become a history row offering setup; "+
			"rendered rows: %v", render.rowIDs)
	}
	if render.cards["deployment-"+admittedSavedOrderID] {
		t.Fatalf("the refresh must not create a deployment card for a registered order")
	}
	if !render.cards[fmt.Sprintf("server-%d", server.ID)] {
		t.Fatalf("the registered server card must stay on the page")
	}
	controlRow, ok := render.rows[admittedSavedControlID]
	if !ok {
		t.Fatalf("the unregistered control order must keep its recovery surface; rendered rows: %v", render.rowIDs)
	}
	if !slicesContains(controlRow.actions, setupLabel) {
		t.Fatalf("the unregistered control order must keep Setup, got %v", controlRow.actions)
	}
	if len(render.rowIDs) != 6 {
		t.Fatalf("the default five plus the recovery row must render, got %v", render.rowIDs)
	}
	for _, orderID := range later {
		if _, ok := render.rows[orderID]; !ok {
			t.Fatalf("the default recent list lost %s, so the cutoff moved", orderID)
		}
	}
	if render.rowIDs[len(render.rowIDs)-1] != admittedSavedControlID {
		t.Fatalf("the recovery row must be the older order beyond the default five: %v", render.rowIDs)
	}
}

// TestGigahostOrderPanelServerStateDecidesFromTheOwningRecords pins the decision itself, including
// which record wins when they disagree.
func TestGigahostOrderPanelServerStateDecidesFromTheOwningRecords(t *testing.T) {
	registeredServer := models.Server{
		ID: 77, Host: "198.51.100.77",
		Protocols: map[string]any{"provider": "gigahost", "provider_server_id": int64(6007)},
	}
	otherServer := models.Server{ID: 88, Host: "198.51.100.88"}
	servers := []models.Server{registeredServer, otherServer}

	cases := []struct {
		name         string
		order        GigahostOrderRecord
		servers      []models.Server
		intent       *models.GigahostSetupIntent
		serversKnown bool
		intentsKnown bool
		want         string
		wantSetup    string
	}{
		{
			name:    "a server row matching the provider id decides registration",
			order:   GigahostOrderRecord{OrderID: "o1", ServerID: 6007, AssignedIP: "198.51.100.1"},
			servers: servers, serversKnown: true, intentsKnown: true,
			want: gigahostPanelServerRegistered, wantSetup: gigahostSetupActionOffered,
		},
		{
			name:    "the address is the fallback when the ledger recorded no provider id",
			order:   GigahostOrderRecord{OrderID: "o2", AssignedIP: "198.51.100.88"},
			servers: servers, serversKnown: true, intentsKnown: true,
			want: gigahostPanelServerRegistered, wantSetup: gigahostSetupActionOffered,
		},
		{
			name:    "the ledger mirror naming a live server is registration even without linkage",
			order:   GigahostOrderRecord{OrderID: "o3", ServerID: 6007, NexusServerID: 88},
			servers: servers, serversKnown: true, intentsKnown: true,
			want: gigahostPanelServerRegistered, wantSetup: gigahostSetupActionOffered,
		},
		{
			name:    "the saved approval's journal is registration when the mirror is absent",
			order:   GigahostOrderRecord{OrderID: "o4", AssignedIP: "198.51.100.4"},
			servers: servers, intent: &models.GigahostSetupIntent{OrderID: "o4", NexusServerID: 77},
			serversKnown: true, intentsKnown: true,
			want: gigahostPanelServerRegistered, wantSetup: gigahostSetupActionOffered,
		},
		{
			name:    "an id naming a server that no longer exists is not registration",
			order:   GigahostOrderRecord{OrderID: "o5", AssignedIP: "198.51.100.5", NexusServerID: 999},
			servers: servers, intent: &models.GigahostSetupIntent{OrderID: "o5", NexusServerID: 998},
			serversKnown: true, intentsKnown: true,
			want: gigahostPanelServerNone, wantSetup: gigahostSetupActionOffered,
		},
		{
			name:    "no evidence at all is none, not unknown",
			order:   GigahostOrderRecord{OrderID: "o6", AssignedIP: "198.51.100.6"},
			servers: servers, serversKnown: true, intentsKnown: true,
			want: gigahostPanelServerNone, wantSetup: gigahostSetupActionOffered,
		},
		{
			name:         "an unread servers table with a journal is still registration",
			order:        GigahostOrderRecord{OrderID: "o7", NexusServerID: 77},
			serversKnown: false, intentsKnown: true,
			want: gigahostPanelServerRegistered, wantSetup: gigahostSetupActionOffered,
		},
		{
			name:         "an unread servers table with no journal is unknown",
			order:        GigahostOrderRecord{OrderID: "o8", AssignedIP: "198.51.100.8"},
			serversKnown: false, intentsKnown: true,
			want: gigahostPanelServerUnknown, wantSetup: gigahostSetupActionOffered,
		},
		{
			name:    "an unread approval list with no journal is unknown",
			order:   GigahostOrderRecord{OrderID: "o9", AssignedIP: "198.51.100.9"},
			servers: servers, serversKnown: true, intentsKnown: false,
			want: gigahostPanelServerUnknown, wantSetup: gigahostSetupActionUnknown,
		},
		{
			name:    "an unread approval list does not undo a ledger mirror that names a live server",
			order:   GigahostOrderRecord{OrderID: "o10", NexusServerID: 88},
			servers: servers, serversKnown: true, intentsKnown: false,
			want: gigahostPanelServerRegistered, wantSetup: gigahostSetupActionUnknown,
		},
		{
			name:    "a completed immediate install withholds the setup action",
			order:   GigahostOrderRecord{OrderID: "o11", Step: DeployStatusReady, NexusServerID: 77},
			servers: servers, serversKnown: true, intentsKnown: true,
			want: gigahostPanelServerRegistered, wantSetup: gigahostSetupActionWithheld,
		},
		{
			name:    "a saved job that reached ready withholds the setup action",
			order:   GigahostOrderRecord{OrderID: "o12", NexusServerID: 77},
			servers: servers, intent: &models.GigahostSetupIntent{OrderID: "o12", NexusServerID: 77, State: models.SetupStateReady},
			serversKnown: true, intentsKnown: true,
			want: gigahostPanelServerRegistered, wantSetup: gigahostSetupActionWithheld,
		},
		{
			name:    "a saved job whose admission journal says enabled withholds it too",
			order:   GigahostOrderRecord{OrderID: "o13", NexusServerID: 77},
			servers: servers, intent: &models.GigahostSetupIntent{OrderID: "o13", NexusServerID: 77,
				State: models.SetupStateInstallPaused, InstallPhaseDone: models.SetupPhaseEnabled},
			serversKnown: true, intentsKnown: true,
			want: gigahostPanelServerRegistered, wantSetup: gigahostSetupActionWithheld,
		},
		{
			name:    "a registered install that never finished keeps the setup action",
			order:   GigahostOrderRecord{OrderID: "o14"},
			servers: servers, intent: &models.GigahostSetupIntent{OrderID: "o14", NexusServerID: 77,
				State: models.SetupStateInstallPaused, InstallPhaseDone: models.SetupPhaseInstalled},
			serversKnown: true, intentsKnown: true,
			want: gigahostPanelServerRegistered, wantSetup: gigahostSetupActionOffered,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := gigahostOrderPanelServerState(tc.order, tc.servers, tc.intent, tc.serversKnown, tc.intentsKnown)
			if got != tc.want {
				t.Fatalf("panel server state = %q, want %q", got, tc.want)
			}
			gotSetup := gigahostOrderSetupAction(tc.order, tc.intent, tc.intentsKnown)
			if gotSetup != tc.wantSetup {
				t.Fatalf("setup action = %q, want %q", gotSetup, tc.wantSetup)
			}
		})
	}
}

// orderAnswers are the two facts the orders response states per order.
type orderAnswers struct {
	PanelServer string
	SetupAction string
}

// panelServerStatesOf reads the per-order answers out of one orders response.
func panelServerStatesOf(t *testing.T, body string) map[string]orderAnswers {
	t.Helper()
	var parsed struct {
		Orders []struct {
			OrderID     string `json:"order_id"`
			PanelServer string `json:"panel_server"`
			SetupAction string `json:"setup_action"`
		} `json:"orders"`
	}
	if err := json.Unmarshal([]byte(body), &parsed); err != nil {
		t.Fatalf("the orders response is not JSON: %v", err)
	}
	states := make(map[string]orderAnswers, len(parsed.Orders))
	for _, order := range parsed.Orders {
		if order.PanelServer == "" || order.SetupAction == "" {
			t.Fatalf("the orders response must state both answers for %s: %s", order.OrderID, body)
		}
		states[order.OrderID] = orderAnswers{PanelServer: order.PanelServer, SetupAction: order.SetupAction}
	}
	return states
}
