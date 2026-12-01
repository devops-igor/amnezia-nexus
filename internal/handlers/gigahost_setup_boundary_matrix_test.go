package handlers

// Every order-scoped backend effect, crossed with the two outcomes a setup attempt can
// reach.
//
// The ownership decision is not taken by the callers: it is taken by the store write that
// commits each effect, under the same mutex and inside the same transaction, because each
// of these effects either follows or spans network work that another attempt can use to
// take the order. This table drives every one of those writes through its real entry point
// twice - once with an attempt that still owns its order, once with an attempt the order
// was taken from - and asserts the durable outcome of each cell.
//
// "Still owns" is the legitimate case and must complete: an attempt whose order still
// admits its effects must enable, admit, withdraw its own failure and rewrite its own
// installed metadata. "Taken" is an attempt whose approved saved setup was claimed after it
// took the order; every one of its writes must be refused and must leave the durable
// backend exactly as it was.

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/tunnel"
)

// boundaryOutcomes are the two states the ownership decision distinguishes.
const (
	boundaryOwns = "owns"
	boundaryTook = "another_attempt_took_it"
)

// boundaryFixture is one order with an approved saved setup and a registered panel server.
type boundaryFixture struct {
	env              *installEnv
	orderID          string
	generation       int64
	serverID         int64
	providerServerID int64
	address          string
	// baseline is the durable backend the fixture prepared, before the effect runs. A
	// refused attempt must leave exactly this.
	baseline *models.BackendTunnel
}

// newBoundaryFixture seeds the order exactly as the page offers Setup/Retry from: a
// journal-backed failure, an approved saved setup, and the panel server the earlier attempt
// registered.
func newBoundaryFixture(t *testing.T, effect string, ordinal int) *boundaryFixture {
	t.Helper()
	env := newInstallEnv(t, models.ProtocolAWG)
	ctx := context.Background()
	orderID := fmt.Sprintf("ord_1024_boundary_%s", effect)
	providerServerID := int64(6300 + ordinal)
	address := fmt.Sprintf("198.51.100.%d", 20+ordinal)

	env.seedOrder(orderID, providerServerID, address)
	env.seedManagedCredential(orderID)
	env.providerServes(orderID, providerServerID, address)
	env.approve(orderID, models.ProtocolAWG, "51820", installFixtureFingerprint)
	if err := env.h.updateDeployOrderStatus(ctx, orderID, DeployStatusFailed, DeployStatusSSHVerifying,
		"earlier SSH failure", providerServerID, 0, address); err != nil {
		t.Fatalf("record the earlier failed attempt: %v", err)
	}
	// The tracker's own pass settles the approval at the install handoff point, which is
	// the state the page offers Setup/Retry from and the state another attempt claims.
	if err := env.tracker(nil).RunOnce(ctx); err != nil {
		t.Fatalf("settle the approval: %v", err)
	}
	intent := env.requireState(orderID, models.SetupStateReadyForSetup)

	server := &models.Server{
		Name:    "boundary-" + orderID,
		Host:    address,
		SSHPort: 22,
		SSHUser: "root",
		Protocols: map[string]any{
			"provider":           "gigahost",
			"provider_server_id": providerServerID,
			models.ProtocolAWG: map[string]any{
				"installed":  true,
				"port":       "51820",
				"public_key": "x9aB1234567890abcdef1234567890abcdef1234567=",
			},
		},
		CreatedAt: time.Now().UTC(),
	}
	serverID, err := env.db.CreateDeployedServer(ctx, server, installFixtureFingerprint, orderID)
	if err != nil {
		t.Fatalf("register the panel server: %v", err)
	}
	return &boundaryFixture{
		env: env, orderID: orderID, generation: intent.InstallGeneration,
		serverID: serverID, providerServerID: providerServerID, address: address,
	}
}

// scopeContext is the identity the attempt presents, in the form the store reads.
func (fx *boundaryFixture) scopeContext() context.Context {
	return models.WithSetupAttemptScope(context.Background(), models.SetupAttemptScope{
		OrderID:    fx.orderID,
		Generation: fx.generation,
		HasJob:     true,
	})
}

// deployContext marks the enable as a deployment enrollment, which is what routes it
// through the quarantine-carrying enrollment writes.
func (fx *boundaryFixture) deployContext() context.Context {
	return context.WithValue(fx.scopeContext(), tunnel.DeployEnrollmentKey, true)
}

// admit enables and promotes the backend without any attempt identity, which is the state
// the effects below start from.
func (fx *boundaryFixture) admit(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	if err := fx.env.h.vpnSvc.EnableBackendWithConfig(ctx, fx.serverID); err != nil {
		t.Fatalf("admit fixture backend: %v", err)
	}
	observed, err := fx.env.h.vpnSvc.GetTunnel(fx.serverID)
	if err != nil || observed == nil {
		t.Fatalf("read the admitted backend: %v", err)
	}
	if err := fx.env.h.vpnSvc.PromoteQualifiedTunnel(ctx, observed, 5); err != nil {
		t.Fatalf("promote fixture backend: %v", err)
	}
}

// enrollQuarantined leaves the backend enrolled but not admitted, which is the state a
// promotion starts from.
func (fx *boundaryFixture) enrollQuarantined(t *testing.T) {
	t.Helper()
	if err := fx.env.h.vpnSvc.EnableBackendWithConfig(fx.deployContext(), fx.serverID); err != nil {
		t.Fatalf("enrol fixture backend: %v", err)
	}
}

// runtimeTunnel is the backend the pool holds for the fixture server, or nil when the
// effect left none - which is a legitimate outcome for a refused enrollment.
func (fx *boundaryFixture) runtimeTunnel(t *testing.T) *models.BackendTunnel {
	t.Helper()
	tun, err := fx.env.h.vpnSvc.GetTunnel(fx.serverID)
	if err != nil || tun == nil {
		return nil
	}
	return tun
}

func (fx *boundaryFixture) durableTunnel(t *testing.T) *models.BackendTunnel {
	t.Helper()
	tun := fx.runtimeTunnel(t)
	if tun == nil {
		return nil
	}
	durable, err := fx.env.db.GetBackendTunnel(context.Background(), tun.ID)
	if err != nil {
		t.Fatalf("read durable tunnel: %v", err)
	}
	return durable
}

// boundaryEffect is one effect and the invariant each outcome requires.
type boundaryEffect struct {
	name     string
	prepared func(t *testing.T, fx *boundaryFixture)
	act      func(t *testing.T, fx *boundaryFixture, ctx context.Context) error
	// owns asserts what the effect must complete for an attempt that still owns its order.
	owns func(t *testing.T, fx *boundaryFixture)
	// took asserts that nothing changed for the attempt the order was taken from.
	took func(t *testing.T, fx *boundaryFixture)
}

func boundaryEffects() []boundaryEffect {
	return []boundaryEffect{
		{
			name:     "administrative_disable",
			prepared: func(t *testing.T, fx *boundaryFixture) { fx.admit(t) },
			act: func(_ *testing.T, fx *boundaryFixture, ctx context.Context) error {
				return fx.env.h.vpnSvc.DisableBackend(ctx, fx.serverID)
			},
			owns: func(t *testing.T, fx *boundaryFixture) {
				if tun := fx.runtimeTunnel(t); tun.Enabled {
					t.Fatalf("the owner's disable must apply, got %+v", tun)
				}
				if durable := fx.durableTunnel(t); durable != nil && durable.Enabled {
					t.Fatal("the owner's disable must be durable")
				}
			},
			took: func(t *testing.T, fx *boundaryFixture) {
				if tun := fx.runtimeTunnel(t); tun == nil || !tun.Enabled || tun.Status != models.TunnelStatusActive {
					t.Fatalf("a superseded disable must leave the backend serving, got %+v", tun)
				}
				if durable := fx.durableTunnel(t); durable == nil || !durable.Enabled {
					t.Fatal("a superseded disable must not be durable")
				}
			},
		},
		{
			name: "administrative_enable",
			prepared: func(t *testing.T, fx *boundaryFixture) {
				fx.admit(t)
				if err := fx.env.h.vpnSvc.DisableBackend(context.Background(), fx.serverID); err != nil {
					t.Fatalf("disable before the enable case: %v", err)
				}
			},
			act: func(_ *testing.T, fx *boundaryFixture, ctx context.Context) error {
				return fx.env.h.vpnSvc.EnableBackendWithConfig(ctx, fx.serverID)
			},
			owns: func(t *testing.T, fx *boundaryFixture) {
				if tun := fx.runtimeTunnel(t); !tun.Enabled {
					t.Fatalf("the owner's enable must apply, got %+v", tun)
				}
				if durable := fx.durableTunnel(t); durable == nil || !durable.Enabled {
					t.Fatal("the owner's enable must be durable")
				}
			},
			took: func(t *testing.T, fx *boundaryFixture) {
				if tun := fx.runtimeTunnel(t); tun.Enabled {
					t.Fatalf("a superseded enable must not re-enable the backend, got %+v", tun)
				}
			},
		},
		{
			name: "enrollment_create",
			act: func(_ *testing.T, fx *boundaryFixture, _ context.Context) error {
				return fx.env.h.vpnSvc.EnableBackendWithConfig(fx.deployContext(), fx.serverID)
			},
			owns: func(t *testing.T, fx *boundaryFixture) {
				if durable := fx.durableTunnel(t); durable == nil {
					t.Fatal("the owner's enrolment must create the backend row")
				}
			},
			took: func(t *testing.T, fx *boundaryFixture) {
				if durable := fx.durableTunnel(t); durable != nil {
					t.Fatalf("a superseded attempt must not enroll a backend, got %+v", durable)
				}
			},
		},
		{
			name:     "enrollment_reset",
			prepared: func(t *testing.T, fx *boundaryFixture) { fx.admit(t) },
			act: func(_ *testing.T, fx *boundaryFixture, _ context.Context) error {
				return fx.env.h.vpnSvc.EnableBackendWithConfig(fx.deployContext(), fx.serverID)
			},
			owns: func(t *testing.T, fx *boundaryFixture) {
				if durable := fx.durableTunnel(t); durable == nil || durable.StateVersion < 2 {
					t.Fatalf("the owner's re-enrolment must replace the generation, got %+v", durable)
				}
			},
			took: func(t *testing.T, fx *boundaryFixture) {
				after := fx.durableTunnel(t)
				if fx.baseline == nil || after == nil || after.StateVersion != fx.baseline.StateVersion || !after.Enabled {
					t.Fatalf("a superseded re-enrolment must leave the admitted generation intact: before=%+v after=%+v",
						fx.baseline, after)
				}
			},
		},
		{
			name:     "admission_promotion",
			prepared: func(t *testing.T, fx *boundaryFixture) { fx.enrollQuarantined(t) },
			act: func(t *testing.T, fx *boundaryFixture, ctx context.Context) error {
				return fx.env.h.vpnSvc.PromoteQualifiedTunnel(ctx, fx.runtimeTunnel(t), 5)
			},
			owns: func(t *testing.T, fx *boundaryFixture) {
				if tun := fx.runtimeTunnel(t); tun.Status != models.TunnelStatusActive {
					t.Fatalf("the owner's qualification must admit the backend, got %+v", tun)
				}
			},
			took: func(t *testing.T, fx *boundaryFixture) {
				if tun := fx.runtimeTunnel(t); tun.Status != models.TunnelStatusConnecting {
					t.Fatalf("a superseded admission must leave the backend unadmitted, got %+v", tun)
				}
			},
		},
		{
			name:     "qualification_failure_withdrawal",
			prepared: func(t *testing.T, fx *boundaryFixture) { fx.admit(t) },
			act: func(t *testing.T, fx *boundaryFixture, ctx context.Context) error {
				return fx.env.h.vpnSvc.WithdrawObservedEnrollment(ctx, fx.runtimeTunnel(t))
			},
			owns: func(t *testing.T, fx *boundaryFixture) {
				if tun := fx.runtimeTunnel(t); tun.Enabled {
					t.Fatalf("the owner's withdrawal must disable its own generation, got %+v", tun)
				}
				if durable := fx.durableTunnel(t); durable == nil || durable.Enabled {
					t.Fatalf("the owner's withdrawal must be durable, got %+v", durable)
				}
			},
			took: func(t *testing.T, fx *boundaryFixture) {
				if tun := fx.runtimeTunnel(t); tun == nil || !tun.Enabled || tun.Status != models.TunnelStatusActive {
					t.Fatalf("a superseded withdrawal must leave the admitted backend serving, got %+v", tun)
				}
				if durable := fx.durableTunnel(t); durable == nil || !durable.Enabled {
					t.Fatal("a superseded withdrawal must not be durable")
				}
			},
		},
		{
			name: "installed_protocol_metadata",
			act: func(t *testing.T, fx *boundaryFixture, ctx context.Context) error {
				server, err := fx.env.db.GetServerByID(ctx, fx.serverID)
				if err != nil || server == nil {
					t.Fatalf("load the registered server: %v", err)
				}
				_, err = fx.env.h.persistInstalledProtocol(ctx, fx.serverID, server, models.ProtocolVLESS, "443", fx.orderID)
				return err
			},
			owns: func(t *testing.T, fx *boundaryFixture) {
				if !installedProtocol(t, fx, models.ProtocolVLESS) {
					t.Fatal("the owner's installed metadata must be written")
				}
			},
			took: func(t *testing.T, fx *boundaryFixture) {
				if installedProtocol(t, fx, models.ProtocolVLESS) {
					t.Fatal("a superseded attempt must not write installed metadata")
				}
			},
		},
		{
			name: "enable_path_through_the_handler",
			act: func(t *testing.T, fx *boundaryFixture, ctx context.Context) error {
				server, err := fx.env.db.GetServerByID(ctx, fx.serverID)
				if err != nil || server == nil {
					t.Fatalf("load the registered server: %v", err)
				}
				return fx.env.h.enableDeployBackend(ctx, server, models.ProtocolAWG)
			},
			owns: func(t *testing.T, fx *boundaryFixture) {
				tun := fx.runtimeTunnel(t)
				if tun == nil || !tun.Enabled || tun.Status != models.TunnelStatusActive {
					t.Fatalf("the owner's enablement must be admitted, got %+v", tun)
				}
				if durable := fx.durableTunnel(t); durable == nil || !durable.Enabled {
					t.Fatal("the owner's enablement must be durable")
				}
			},
			took: func(t *testing.T, fx *boundaryFixture) {
				if durable := fx.durableTunnel(t); durable != nil {
					t.Fatalf("a superseded enablement must leave no backend behind, got %+v", durable)
				}
			},
		},
	}
}

// installedProtocol reports whether the server row records the protocol as installed.
func installedProtocol(t *testing.T, fx *boundaryFixture, protocol string) bool {
	t.Helper()
	server, err := fx.env.db.GetServerByID(context.Background(), fx.serverID)
	if err != nil || server == nil {
		t.Fatalf("reload the server row: %v", err)
	}
	meta, _ := server.Protocols[protocol].(map[string]any)
	installed, _ := meta["installed"].(bool)
	return installed
}

// TestGigahostSetupBoundaryRefusesEverySupersededBackendEffect is the effect x outcome
// oracle.
func TestGigahostSetupBoundaryRefusesEverySupersededBackendEffect(t *testing.T) {
	for i, effect := range boundaryEffects() {
		effect := effect
		for _, outcome := range []string{boundaryOwns, boundaryTook} {
			ordinal := i*2 + map[string]int{boundaryOwns: 0, boundaryTook: 1}[outcome]
			t.Run(effect.name+"/"+outcome, func(t *testing.T) {
				fx := newBoundaryFixture(t, effect.name, ordinal)
				if effect.prepared != nil {
					effect.prepared(t, fx)
				}
				fx.baseline = fx.durableTunnel(t)
				ctx := fx.scopeContext()
				if outcome == boundaryTook {
					if _, claimed, err := fx.env.db.ClaimGigahostSetupInstall(context.Background(), fx.orderID); err != nil || !claimed {
						t.Fatalf("claim the order for another attempt: claimed=%v err=%v", claimed, err)
					}
				}
				err := effect.act(t, fx, ctx)

				if outcome == boundaryOwns {
					if err != nil {
						t.Fatalf("an attempt that still owns its order must complete the effect: %v", err)
					}
					effect.owns(t, fx)
					return
				}
				if err == nil {
					t.Fatal("a superseded attempt must be refused by the mutation itself")
				}
				if !errors.Is(err, database.ErrSetupAttemptSuperseded) && !errors.Is(err, database.ErrSetupAlreadyAdmitted) {
					t.Fatalf("refusal is not the ownership decision: %v", err)
				}
				effect.took(t, fx)
				// No attempt writes the panel's record of the order's completion.
				if stored := storedOrder(t, fx.env.h, fx.orderID); stored.Step == DeployStatusReady {
					t.Fatal("a superseded attempt must not journal completion")
				}
			})
		}
	}
}
