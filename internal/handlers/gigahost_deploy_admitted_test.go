package handlers

// The immediate setup endpoint refuses an order whose onboarding already completed.
//
// This is the mutation boundary of the same guarantee the page reads. A control rendered while
// saved setup was still running stays on screen until the next refresh, and the installer can
// finish in between: the intent and the ledger durably say ready and the backend is enabled and
// serving. Submitting that stale control used to walk the immediate path into disabling the backend
// before reinstalling it.
//
// The regression drives the real saved setup to completion, then submits the payload a rendered page
// sends - to both routes that reach the handler - and proves the refusal is inert: the backend is
// still enabled, the journal did not move, and the install/enable/SSH work never started. The
// positive control submits the same payload for an order that never completed onboarding, and that
// deployment succeeds.

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
	"github.com/go-chi/chi/v5"
)

const (
	// admittedPostOrderID is the order whose saved setup completed before the stale POST arrives.
	admittedPostOrderID = "ord_1024_admitted_post"
	// unfinishedPostOrderID is the positive control: it never completed onboarding.
	unfinishedPostOrderID = "ord_1024_unfinished_post"
)

// immediateAttemptCounts is what an immediate attempt would do if it were permitted to run.
type immediateAttemptCounts struct {
	installs int
	enables  int
	dials    int
}

func immediateCountsOf(c *installCounters) immediateAttemptCounts {
	c.mu.Lock()
	defer c.mu.Unlock()
	total := 0
	for _, n := range c.installs {
		total += n
	}
	return immediateAttemptCounts{installs: total, enables: c.enables, dials: c.sshDials}
}

// TestGigahostImmediateSetupRefusesAnOrderWhoseOnboardingCompleted is the F1024-05 mutation-boundary
// regression.
func TestGigahostImmediateSetupRefusesAnOrderWhoseOnboardingCompleted(t *testing.T) {
	env := newInstallEnv(t, models.ProtocolAWG)
	ctx := context.Background()

	const (
		providerServerID  = int64(6210)
		address           = "198.51.100.221"
		controlProviderID = int64(6211)
		controlAddress    = "198.51.100.222"
	)

	// The real saved setup runs to completion, with a successful ledger mirror: intent ready, order
	// ready, backend enabled and active. This is the live backend the stale POST must not withdraw.
	env.seedOrder(admittedPostOrderID, providerServerID, address)
	env.seedManagedCredential(admittedPostOrderID)
	env.providerServes(admittedPostOrderID, providerServerID, address)
	env.approve(admittedPostOrderID, models.ProtocolAWG, "51820", installFixtureFingerprint)
	env.trackerAndInstall()

	intent := env.requireState(admittedPostOrderID, models.SetupStateReady)
	server := env.registeredServer(providerServerID)
	if server == nil || server.ID != intent.NexusServerID {
		t.Fatalf("the fixture must register the panel server %d, got %+v", intent.NexusServerID, server)
	}
	tunnel, err := env.h.vpnSvc.GetTunnel(server.ID)
	if err != nil || tunnel == nil || !tunnel.Enabled || tunnel.Status != models.TunnelStatusActive {
		t.Fatalf("fixture premise: the admitted backend must be enabled and active, got %+v (err %v)", tunnel, err)
	}

	beforeCounts := immediateCountsOf(env.counters)
	beforeRow := storedOrder(t, env.h, admittedPostOrderID)
	if beforeRow.Status != DeployStatusReady || beforeRow.Step != DeployStatusReady || beforeRow.NexusServerID != server.ID {
		t.Fatalf("fixture premise: the completed journal must be the rows under test, got status=%q step=%q server=%d",
			beforeRow.Status, beforeRow.Step, beforeRow.NexusServerID)
	}

	// A page that rendered its offer before the installer finished submits it now, to both routes
	// that reach the handler. The payload is the one the shipped setup script sends.
	attempts := []struct {
		name string
		path string
		body map[string]any
	}{
		{
			name: "current route",
			path: "/orders/" + admittedPostOrderID + "/setup",
			body: map[string]any{"use_order_credential": true, "protocol": "awg", "tls_domain": ""},
		},
		{
			name: "legacy route",
			path: "/deploy",
			body: map[string]any{"order_id": admittedPostOrderID, "use_order_credential": true,
				"protocol": "awg", "tls_domain": ""},
		},
	}
	for _, attempt := range attempts {
		code, body := postGigahostDeploy(t, env.h, attempt.path, attempt.body)
		if code != http.StatusConflict {
			t.Fatalf("%s: an order whose onboarding completed must be refused with 409, got %d: %s",
				attempt.name, code, body)
		}
		var answer struct {
			Status string `json:"status"`
			Code   string `json:"code"`
			Error  string `json:"error"`
		}
		if err := json.Unmarshal([]byte(body), &answer); err != nil {
			t.Fatalf("%s: the refusal is not the documented shape: %v (%s)", attempt.name, err, body)
		}
		if answer.Code != orderAlreadySetUpCode {
			t.Fatalf("%s: refusal code = %q, want %q (%s)", attempt.name, answer.Code, orderAlreadySetUpCode, body)
		}
		// The operator has to be told what happened and what to do about it.
		lower := strings.ToLower(answer.Error)
		if !strings.Contains(lower, "already set up") || !strings.Contains(lower, "refresh") {
			t.Fatalf("%s: the refusal must say the order is already set up and that a refresh shows it, got %q",
				attempt.name, answer.Error)
		}
	}

	// Inert: no disable, no journal advance, no partial deploy state, and the install path never ran.
	afterTunnel, err := env.h.vpnSvc.GetTunnel(server.ID)
	if err != nil || afterTunnel == nil || !afterTunnel.Enabled || afterTunnel.Status != models.TunnelStatusActive {
		t.Fatalf("the refusal must leave the live backend enabled and active, got %+v (err %v)", afterTunnel, err)
	}
	if got := immediateCountsOf(env.counters); got != beforeCounts {
		t.Fatalf("the refusal must not run the attempt: counts %+v -> %+v", beforeCounts, got)
	}
	afterRow := storedOrder(t, env.h, admittedPostOrderID)
	if afterRow.Status != beforeRow.Status || afterRow.Step != beforeRow.Step ||
		afterRow.NexusServerID != beforeRow.NexusServerID || afterRow.AssignedIP != beforeRow.AssignedIP {
		t.Fatalf("the refusal must not advance the journal: %+v -> %+v", beforeRow, afterRow)
	}
	if state := env.requireState(admittedPostOrderID, models.SetupStateReady); state.NexusServerID != server.ID {
		t.Fatalf("the saved approval must be untouched by the refusal, got %+v", state)
	}

	// The positive control: the same payload for an order that never completed onboarding deploys.
	env.seedOrder(unfinishedPostOrderID, controlProviderID, controlAddress)
	env.seedManagedCredential(unfinishedPostOrderID)
	env.provider.getDeployStatusFn = func(_ context.Context, orderID string) (*gigahost.DeployStatusResponse, error) {
		switch orderID {
		case admittedPostOrderID:
			return &gigahost.DeployStatusResponse{OrderID: orderID, Status: gigahost.StatusReady, AssignedIP: address}, nil
		case unfinishedPostOrderID:
			return &gigahost.DeployStatusResponse{OrderID: orderID, Status: gigahost.StatusReady,
				AssignedIP: controlAddress, ServerID: controlProviderID}, nil
		}
		return nil, nil
	}
	env.provider.getServersFn = func(context.Context) ([]gigahost.ServerInfo, error) {
		return []gigahost.ServerInfo{
			{ID: providerServerID, OrderID: admittedPostOrderID, IPv4: address, Status: gigahost.StatusReady},
			{ID: controlProviderID, OrderID: unfinishedPostOrderID, IPv4: controlAddress, Status: gigahost.StatusReady},
		}, nil
	}

	// The control order's answer is not withheld: no completed journal and no completed approval.
	if blocked := env.h.refuseAdmittedOnboarding(ctx, unfinishedPostOrderID); blocked != nil {
		t.Fatalf("an order that never completed onboarding must not be refused, got %v", blocked)
	}
	code, body := postGigahostDeploy(t, env.h, "/orders/"+unfinishedPostOrderID+"/setup",
		map[string]any{"use_order_credential": true, "protocol": "awg", "tls_domain": ""})
	if code != http.StatusOK {
		t.Fatalf("the same endpoint must still deploy an unfinished order, got %d: %s", code, body)
	}
	if got := deployStatusOf(t, body); got != DeployStatusReady {
		t.Fatalf("the control deployment must finish, got status %q: %s", got, body)
	}
	controlServer := env.registeredServer(controlProviderID)
	if controlServer == nil {
		t.Fatalf("the control deployment must register its own server")
	}
	controlTunnel, err := env.h.vpnSvc.GetTunnel(controlServer.ID)
	if err != nil || controlTunnel == nil || !controlTunnel.Enabled {
		t.Fatalf("the control deployment must leave an enabled backend, got %+v (err %v)", controlTunnel, err)
	}
	// And the admitted order is still serving: the permitted deployment touched only its own server.
	stillServing, err := env.h.vpnSvc.GetTunnel(server.ID)
	if err != nil || stillServing == nil || !stillServing.Enabled {
		t.Fatalf("the admitted backend must still be enabled after the control deployment, got %+v", stillServing)
	}
}

// postGigahostDeploy posts the immediate setup body to one of the two routes that reach
// GigahostDeployHandler, with an administrator session.
func postGigahostDeploy(t *testing.T, h *Handlers, path string, body map[string]any) (int, string) {
	t.Helper()
	router := chi.NewRouter()
	router.Post("/deploy", h.GigahostDeployHandler)
	router.Post("/orders/{order_id}/setup", h.GigahostDeployHandler)
	payload, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("encode the setup payload: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(payload))
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
		UserID: "admin-1024", Username: "admin", Role: models.RoleAdmin,
	}))
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w.Code, w.Body.String()
}
