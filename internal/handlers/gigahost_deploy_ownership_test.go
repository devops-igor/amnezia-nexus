package handlers

// The immediate attempt stops when another attempt completes the order while it works.
//
// Two rounds closed this with a check placed before a destructive step, and each check was a
// snapshot: the attempt's own long work - protocol installation over SSH - happens after it, and a
// saved installer can finish during that work. The older attempt then re-enrolled the backend the
// saved attempt had just admitted and, on its own qualification failure, disabled it.
//
// This round makes every effect conditional on the attempt still owning the order's setup: the
// owning-attempt identity is the setup job's install generation (which a saved claim advances), and
// the outcome that transfers the backend is a completed onboarding. Both are read at the effect.
//
// The regression drives the exact interleaving through the real handler: the immediate attempt is
// paused inside its protocol installation by the fixture's install hook, the real saved installer
// runs to completion there, and the attempt is then released. It must refuse - no re-enrolment, no
// withdrawal, no failure journal - while the backend the saved attempt admitted stays enabled.
// The control runs the same attempt with nothing concurrent and a qualification timeout, and the
// ordinary withdrawal must still happen.

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const (
	// overlapOrderID is the order the immediate attempt is started for while a saved job is due.
	overlapOrderID = "ord_1024_overlap"
	// controlOrderID is the same attempt with nothing concurrent.
	controlOrderID = "ord_1024_overlap_control"

	overlapProviderServerID = int64(6212)
	overlapAddress          = "198.51.100.223"
	controlProviderServerID = int64(6213)
	controlAddress          = "198.51.100.224"
)

// seedOverlappedOrder records a legitimately unfinished order: a journal-backed failure and an
// approved saved setup that is due, which is exactly the state the page offers Setup/Retry from.
func seedOverlappedOrder(t *testing.T, env *installEnv, orderID string, providerServerID int64, address string) {
	t.Helper()
	env.seedOrder(orderID, providerServerID, address)
	env.seedManagedCredential(orderID)
	env.providerServes(orderID, providerServerID, address)
	env.approve(orderID, models.ProtocolAWG, "51820", installFixtureFingerprint)
	if err := env.h.updateDeployOrderStatus(context.Background(), orderID,
		DeployStatusFailed, DeployStatusSSHVerifying, "SSH timeout to the provider address",
		providerServerID, 0, address); err != nil {
		t.Fatalf("record the earlier failed attempt: %v", err)
	}
}

// setDuringInstall replaces the fixture's in-install hook.
func setDuringInstall(env *installEnv, hook func()) {
	env.counters.mu.Lock()
	defer env.counters.mu.Unlock()
	env.counters.duringInstall = hook
}

// TestGigahostImmediateSetupStopsWhenAnotherAttemptCompletesMidFlight is the F1024-05 lifecycle
// regression.
func TestGigahostImmediateSetupStopsWhenAnotherAttemptCompletesMidFlight(t *testing.T) {
	env := newInstallEnv(t, models.ProtocolAWG)
	ctx := context.Background()
	seedOverlappedOrder(t, env, overlapOrderID, overlapProviderServerID, overlapAddress)

	// The immediate attempt is paused inside its protocol installation - the attempt's longest work
	// - and the saved installer finishes the order there. When the call returns, the older attempt
	// no longer owns anything, and its own qualification is armed to time out: on the pre-round-7
	// code that timeout is what withdrew the backend the saved attempt had just admitted.
	saved := false
	setDuringInstall(env, func() {
		if saved {
			return
		}
		saved = true
		env.trackerAndInstall()
		env.failNextEnablement()
	})

	code, body := postGigahostDeploy(t, env.h, "/orders/"+overlapOrderID+"/setup",
		map[string]any{"use_order_credential": true, "protocol": "awg", "tls_domain": ""})

	if !saved {
		t.Fatalf("fixture premise: the saved installer never ran inside the immediate attempt")
	}
	if code != http.StatusConflict {
		t.Fatalf("the superseded attempt must be refused with 409, got %d: %s", code, body)
	}
	var answer struct {
		Code  string `json:"code"`
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		t.Fatalf("the refusal is not the documented shape: %v (%s)", err, body)
	}
	if answer.Code != orderAlreadySetUpCode && answer.Code != setupSupersededCode {
		t.Fatalf("refusal code = %q, want %q or %q (%s)", answer.Code,
			orderAlreadySetUpCode, setupSupersededCode, body)
	}

	// The saved attempt's outcome stands: the backend it admitted is enabled and active, durably.
	intent := env.requireState(overlapOrderID, models.SetupStateReady)
	server := env.registeredServer(overlapProviderServerID)
	if server == nil || server.ID != intent.NexusServerID {
		t.Fatalf("the saved attempt must hold the registered server %d, got %+v", intent.NexusServerID, server)
	}
	tunnel, err := env.h.vpnSvc.GetTunnel(server.ID)
	if err != nil || tunnel == nil || !tunnel.Enabled || tunnel.Status != models.TunnelStatusActive {
		t.Fatalf("the admitted backend must stay enabled and active, got %+v (err %v)", tunnel, err)
	}
	durable, err := env.db.GetBackendTunnel(ctx, tunnel.ID)
	if err != nil || durable == nil || !durable.Enabled {
		t.Fatalf("the backend must still be enabled in the store, got %+v (err %v)", durable, err)
	}

	// The journal was not overwritten by the older attempt: no failure status, no enabling step.
	stored := storedOrder(t, env.h, overlapOrderID)
	if stored.Status != DeployStatusReady || stored.Step != DeployStatusReady {
		t.Fatalf("the completed journal must stand, got status=%q step=%q (error %q)",
			stored.Status, stored.Step, "")
	}
	// The older attempt never enabled a backend: exactly the one the saved attempt performed.
	env.counters.mu.Lock()
	enables := env.counters.enables
	env.counters.mu.Unlock()
	if enables != 1 {
		t.Fatalf("only the saved attempt may enable the backend, got %d enablements", enables)
	}
}

// TestGigahostImmediateSetupWithdrawsItsOwnFailedAttemptWhenNothingElseRuns is the control: the
// same attempt with no concurrent completion still fails and still withdraws its own backend.
func TestGigahostImmediateSetupWithdrawsItsOwnFailedAttemptWhenNothingElseRuns(t *testing.T) {
	env := newInstallEnv(t, models.ProtocolAWG)
	seedOverlappedOrder(t, env, controlOrderID, controlProviderServerID, controlAddress)

	// The attempt's own qualification fails: the outer handshake probe times out inside enablement,
	// which is the fixture's real failure path for that phase.
	env.failNextEnablement()

	code, body := postGigahostDeploy(t, env.h, "/orders/"+controlOrderID+"/setup",
		map[string]any{"use_order_credential": true, "protocol": "awg", "tls_domain": ""})

	if code != http.StatusBadGateway {
		t.Fatalf("a failed qualification must answer 502, got %d: %s", code, body)
	}
	server := env.registeredServer(controlProviderServerID)
	if server == nil {
		t.Fatalf("the attempt must have registered its server before failing")
	}
	tunnel, err := env.h.vpnSvc.GetTunnel(server.ID)
	if err != nil || tunnel == nil || tunnel.Enabled {
		t.Fatalf("the attempt's own failed backend must be withdrawn, got %+v (err %v)", tunnel, err)
	}
	stored := storedOrder(t, env.h, controlOrderID)
	if stored.Status != DeployStatusFailed || stored.Step != DeployStatusEnablingBackend {
		t.Fatalf("the attempt's own failure must be journalled, got status=%q step=%q",
			stored.Status, stored.Step)
	}
}
