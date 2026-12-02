package handlers

// The immediate attempt stops when the saved installer admits the order inside proxy
// provisioning.
//
// The completion that ends an immediate attempt's entitlement is not a journal write
// taken between two of its steps: for a VLESS backend it lands inside the enablement
// itself. Provisioning a fresh client takes an SSH pool checkout before the manager's
// config lock, so the saved installer can claim, enroll and admit the backend during that
// wait, and the returning foreground would otherwise re-enroll the row it just found live
// and withdraw its own generation when its qualification fails.
//
// The regression drives that exact schedule through the real handler: the immediate
// attempt is paused inside the protocol manager's client provisioning, the real saved
// installer runs to completion there, and the attempt is released. It must be refused by
// the backend write - no second enrollment, no promotion, no withdrawal - while the
// backend the saved attempt admitted stays enabled, active and at its own generation.
//
// The paired control runs the same attempt with nothing concurrent and a controlled
// qualification timeout: an attempt that still owns its order must still withdraw its own
// failed enrollment and record the failure.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// proxyOverlapOrderID and proxyControlOrderID name the two orders these cases drive.
const (
	proxyOverlapOrderID = "ord_1024_proxy_overlap"
	proxyControlOrderID = "ord_1024_proxy_control"

	proxyOverlapProviderServerID = int64(6221)
	proxyControlProviderServerID = int64(6222)

	proxyOverlapAddress = "198.51.100.225"
	proxyControlAddress = "198.51.100.226"
)

// seedProxyOverlapOrder records a legitimately unfinished order with an approved,
// due saved setup: the state the history offers Setup/Retry from.
func seedProxyOverlapOrder(t *testing.T, env *installEnv, orderID string, providerServerID int64, address string) {
	t.Helper()
	env.seedOrder(orderID, providerServerID, address)
	env.seedManagedCredential(orderID)
	env.providerServes(orderID, providerServerID, address)
	env.approve(orderID, models.ProtocolVLESS, "443", installFixtureFingerprint)
	if err := env.h.updateDeployOrderStatus(context.Background(), orderID,
		DeployStatusFailed, DeployStatusSSHVerifying, "earlier SSH failure",
		providerServerID, 0, address); err != nil {
		t.Fatalf("record the earlier failed attempt: %v", err)
	}
}

// TestGigahostImmediateSetupStopsWhenTheSavedAttemptAdmitsInsideProxyProvisioning drives
// the proxy schedule the AWG regression cannot reach.
func TestGigahostImmediateSetupStopsWhenTheSavedAttemptAdmitsInsideProxyProvisioning(t *testing.T) {
	env := newInstallEnv(t, models.ProtocolVLESS)
	ctx := context.Background()
	seedProxyOverlapOrder(t, env, proxyOverlapOrderID, proxyOverlapProviderServerID, proxyOverlapAddress)

	var firstProvision, savedQualified, immediateQualified bool
	var winnerTunnelID, winnerVersion int64
	// The qualification seam answers for the saved attempt's client and fails the resumed
	// attempt's, which is the ordinary application failure that triggers withdrawal.
	env.h.vpnSvc.SetProxyTrafficProbeFuncForTest(func(_ context.Context, tun *models.BackendTunnel) (int64, error) {
		if strings.Contains(string(tun.ProtocolParams), "000000000002") {
			savedQualified = true
			return 10, nil
		}
		immediateQualified = true
		return 0, errors.New("controlled qualification timeout after provisioning")
	})
	mgr, ok := env.h.registry.Get(models.ProtocolVLESS)
	if !ok {
		t.Fatal("no VLESS fixture manager")
	}
	fixture := mgr.(*mockProtocolManager)
	fixture.addClientFn = func(callCtx context.Context, server *models.Server, _ map[string]any) (map[string]any, error) {
		n := 2
		if !firstProvision {
			firstProvision, n = true, 1
			// The immediate attempt has passed its last checked boundary and is inside the
			// manager's client provisioning. The saved installer may run here: it owns its
			// own claim, and nothing serializes the two lifecycles.
			own, captured := deployOwnershipFrom(callCtx)
			if !captured || own.orderID != proxyOverlapOrderID || !own.hasJob {
				t.Fatalf("fixture premise: the immediate attempt carries no order identity: %+v", own)
			}
			env.trackerAndInstall()
			intent := env.requireState(proxyOverlapOrderID, models.SetupStateReady)
			if !savedQualified || intent.InstallPhaseDone != models.SetupPhaseEnabled || intent.InstallGeneration <= own.generation {
				t.Fatalf("fixture premise: the saved attempt did not claim and qualify: state=%s phase=%s generation=%d own=%d",
					intent.State, intent.InstallPhaseDone, intent.InstallGeneration, own.generation)
			}
			tun, err := env.h.vpnSvc.GetTunnel(server.ID)
			if err != nil || tun == nil || !tun.Enabled || tun.Status != models.TunnelStatusActive {
				t.Fatalf("fixture premise: the saved enrollment is not active: %+v (err %v)", tun, err)
			}
			durable, err := env.db.GetBackendTunnel(ctx, tun.ID)
			if err != nil || durable == nil || !durable.Enabled {
				t.Fatalf("fixture premise: the saved enrollment is not durable: %v", err)
			}
			winnerTunnelID, winnerVersion = tun.ID, tun.StateVersion
			ledger := storedOrder(t, env.h, proxyOverlapOrderID)
			if ledger.Status != DeployStatusReady || ledger.Step != DeployStatusReady {
				t.Fatalf("fixture premise: the saved ready state is not mirrored: %s/%s", ledger.Status, ledger.Step)
			}
		}
		return map[string]any{
			"client_id":  fmt.Sprintf("fixture-client-%d", n),
			"uuid":       fmt.Sprintf("a1b2c3d4-e5f6-4a7b-8c9d-%012d", n),
			"port":       443,
			"public_key": "x9aBVLESS1234567890abcdef1234567890abcdef12=",
		}, nil
	}

	code, body := postGigahostDeploy(t, env.h, "/orders/"+proxyOverlapOrderID+"/setup",
		map[string]any{"use_order_credential": true, "protocol": "vless", "tls_domain": "example.com"})

	if !firstProvision {
		t.Fatalf("fixture premise: the immediate attempt never reached proxy provisioning: HTTP=%d %s", code, body)
	}
	if code != http.StatusConflict {
		t.Fatalf("the superseded attempt must be refused with 409, got %d: %s", code, body)
	}
	if answer := refusalAnswer(t, body); answer.Code != orderAlreadySetUpCode && answer.Code != setupSupersededCode {
		t.Fatalf("refusal code = %q, want %q or %q (%s)", answer.Code,
			orderAlreadySetUpCode, setupSupersededCode, body)
	}

	// The winner's backend is untouched: same generation, enabled and active, durably.
	server := env.registeredServer(proxyOverlapProviderServerID)
	if server == nil {
		t.Fatal("the deployment registered no server")
	}
	tun, err := env.h.vpnSvc.GetTunnel(server.ID)
	if err != nil || tun == nil {
		t.Fatalf("the winner's tunnel must still exist: %v", err)
	}
	durable, err := env.db.GetBackendTunnel(ctx, tun.ID)
	if err != nil || durable == nil {
		t.Fatalf("reload the winner's tunnel: %v", err)
	}
	if !durable.Enabled || !tun.Enabled || tun.Status != models.TunnelStatusActive ||
		tun.ID != winnerTunnelID || tun.StateVersion != winnerVersion {
		t.Fatalf("the superseded attempt changed the winner's generation: runtime=%+v durable_enabled=%t",
			tun, durable.Enabled)
	}
	if durableQuarantine(t, env, server.ID) {
		t.Fatal("the winner's backend must not be left quarantined by a superseded attempt")
	}
	env.counters.mu.Lock()
	enables := env.counters.enables
	env.counters.mu.Unlock()
	if enables != 1 || immediateQualified {
		t.Fatalf("only the saved attempt may enable and qualify the backend: enables=%d immediate_qualified=%t",
			enables, immediateQualified)
	}
	// The winner's journal stands: the loser wrote no step of its own.
	if ledger := storedOrder(t, env.h, proxyOverlapOrderID); ledger.Status != DeployStatusReady || ledger.Step != DeployStatusReady {
		t.Fatalf("the completed journal must stand, got %s/%s", ledger.Status, ledger.Step)
	}
	if intent := env.intent(proxyOverlapOrderID); intent.State != models.SetupStateReady {
		t.Fatalf("the saved approval must stay admitted, got %q", intent.State)
	}
}

// TestGigahostImmediateSetupWithdrawsItsOwnFailedProxyAttemptWhenNothingElseRuns is the
// paired control: the same provisioning schedule with no concurrent attempt.
func TestGigahostImmediateSetupWithdrawsItsOwnFailedProxyAttemptWhenNothingElseRuns(t *testing.T) {
	env := newInstallEnv(t, models.ProtocolVLESS)
	ctx := context.Background()
	seedProxyOverlapOrder(t, env, proxyControlOrderID, proxyControlProviderServerID, proxyControlAddress)

	var immediateQualified bool
	env.h.vpnSvc.SetProxyTrafficProbeFuncForTest(func(context.Context, *models.BackendTunnel) (int64, error) {
		immediateQualified = true
		return 0, errors.New("controlled qualification timeout after provisioning")
	})
	mgr, ok := env.h.registry.Get(models.ProtocolVLESS)
	if !ok {
		t.Fatal("no VLESS fixture manager")
	}
	fixture := mgr.(*mockProtocolManager)
	fixture.addClientFn = func(_ context.Context, _ *models.Server, _ map[string]any) (map[string]any, error) {
		return map[string]any{
			"client_id":  "fixture-client-control",
			"uuid":       "a1b2c3d4-e5f6-4a7b-8c9d-000000000001",
			"port":       443,
			"public_key": "x9aBVLESS1234567890abcdef1234567890abcdef12=",
		}, nil
	}

	code, body := postGigahostDeploy(t, env.h, "/orders/"+proxyControlOrderID+"/setup",
		map[string]any{"use_order_credential": true, "protocol": "vless", "tls_domain": "example.com"})
	if code != http.StatusBadGateway {
		t.Fatalf("a failed qualification must answer 502, got %d: %s", code, body)
	}
	if !immediateQualified {
		t.Fatal("the attempt's own qualification never ran")
	}
	server := env.registeredServer(proxyControlProviderServerID)
	if server == nil {
		t.Fatal("the attempt must have registered its server before failing")
	}
	tun, err := env.h.vpnSvc.GetTunnel(server.ID)
	if err != nil || tun == nil || tun.Enabled {
		t.Fatalf("the attempt's own failed backend must be withdrawn, got %+v (err %v)", tun, err)
	}
	durable, err := env.db.GetBackendTunnel(ctx, tun.ID)
	if err != nil || durable == nil || durable.Enabled {
		t.Fatalf("the withdrawal must be durable, got %+v (err %v)", durable, err)
	}
	if stored := storedOrder(t, env.h, proxyControlOrderID); stored.Status != DeployStatusFailed || stored.Step != DeployStatusEnablingBackend {
		t.Fatalf("the attempt's own failure must be journalled, got %s/%s", stored.Status, stored.Step)
	}
}

// proxyRefusalAnswer is the documented refusal shape the deploy route answers with.
type proxyRefusalAnswer struct {
	Code  string `json:"code"`
	Error string `json:"error"`
}

// refusalAnswer decodes the route's refusal body.
func refusalAnswer(t *testing.T, body string) proxyRefusalAnswer {
	t.Helper()
	var answer proxyRefusalAnswer
	if err := json.Unmarshal([]byte(body), &answer); err != nil {
		t.Fatalf("the refusal is not the documented shape: %v (%s)", err, body)
	}
	return answer
}
