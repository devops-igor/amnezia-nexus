package database

// The store-level half of the backend ownership decision.
//
// The decision is asked by the write, so its own unit is the store: these cases drive the
// predicate directly over every state the two attempt kinds can meet, and then drive each
// of the five writers with a superseded attempt to prove the refusal happens before the
// statement and leaves the row exactly as it was.
//
// Coverage note: the handlers package exercises this predicate through the deployment
// lifecycle, but Go's coverage is per package, so those runs report nothing for a symbol
// in this one. These cases exist so the decision is measured where it lives.

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// seedOwnershipOrder records one order ledger row, and optionally a setup job for it.
func seedOwnershipOrder(t *testing.T, db *DB, orderID, status, step, intentState, phaseDone string, generation int64) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	if err := db.InsertGigahostOrder(ctx, &models.GigahostOrder{
		OrderID: orderID, Status: status, Step: step, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("seed order %s: %v", orderID, err)
	}
	// The insert carries the order's identity, not its onboarding step; the journey that
	// writes `step` is the progress journal, so the column is set directly here.
	if _, err := db.SQLDB().ExecContext(ctx,
		`UPDATE gigahost_orders SET step = ? WHERE order_id = ?`, step, orderID); err != nil {
		t.Fatalf("seed order step %s: %v", orderID, err)
	}
	if intentState == "" {
		return
	}
	if err := db.CreateGigahostSetupIntent(ctx, &models.GigahostSetupIntent{
		OrderID: orderID, State: intentState, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("seed intent %s: %v", orderID, err)
	}
	// The columns a claim writes are set directly: the lifecycle that produces them is
	// driven in the handlers package, and this case is about the decision on the row.
	if _, err := db.SQLDB().ExecContext(ctx,
		`UPDATE gigahost_setup_intents SET install_phase_done = ?, install_generation = ? WHERE order_id = ?`,
		phaseDone, generation, orderID); err != nil {
		t.Fatalf("seed intent ownership columns %s: %v", orderID, err)
	}
}

// immediateScope is the identity an administrator's request takes.
func immediateScope(orderID string, generation int64, hasJob bool) models.SetupAttemptScope {
	return models.SetupAttemptScope{OrderID: orderID, Generation: generation, HasJob: hasJob}
}

// savedScope is the identity the supervised installer's claim presents.
func savedScope(orderID string, generation int64) models.SetupAttemptScope {
	return models.SetupAttemptScope{OrderID: orderID, Generation: generation, HasJob: true, Saved: true}
}

func scopeContext(scope models.SetupAttemptScope) context.Context {
	return models.WithSetupAttemptScope(context.Background(), scope)
}

// TestSetupAttemptAdmitsBackendMutation is the decision table: every durable state the two
// attempt kinds can meet, and the answer each one requires.
func TestSetupAttemptAdmitsBackendMutation(t *testing.T) {
	for _, tc := range []struct {
		name          string
		status, step  string
		intentState   string
		phaseDone     string
		generation    int64
		scope         func(orderID string) models.SetupAttemptScope
		want          error
		wantNoContext bool
	}{
		{
			name: "a context without an attempt identity is admitted",
			scope: func(orderID string) models.SetupAttemptScope {
				return models.SetupAttemptScope{}
			},
			wantNoContext: true,
		},
		{
			name:   "a first-time immediate deployment with no job is admitted",
			status: "deploying", scope: func(id string) models.SetupAttemptScope { return immediateScope(id, 0, false) },
		},
		{
			name:   "an immediate attempt at the generation it observed is admitted",
			status: "deploying", intentState: models.SetupStateReadyForSetup, generation: 2,
			scope: func(id string) models.SetupAttemptScope { return immediateScope(id, 2, true) },
		},
		{
			name:   "an immediate attempt whose generation moved is superseded",
			status: "deploying", intentState: models.SetupStateReadyForSetup, generation: 3,
			scope: func(id string) models.SetupAttemptScope { return immediateScope(id, 2, true) },
			want:  ErrSetupAttemptSuperseded,
		},
		{
			name:   "an immediate attempt while a claim is live never owned the work",
			status: "deploying", intentState: models.SetupStateInstalling, generation: 3,
			scope: func(id string) models.SetupAttemptScope { return immediateScope(id, 3, true) },
			want:  ErrSetupAttemptSuperseded,
		},
		{
			name:   "an immediate attempt that saw no job but a job appeared is superseded",
			status: "deploying", intentState: models.SetupStateReadyForSetup, generation: 1,
			scope: func(id string) models.SetupAttemptScope { return immediateScope(id, 0, false) },
			want:  ErrSetupAttemptSuperseded,
		},
		{
			name:   "an immediate attempt that saw a job whose row is gone is superseded",
			status: "deploying",
			scope:  func(id string) models.SetupAttemptScope { return immediateScope(id, 4, true) },
			want:   ErrSetupAttemptSuperseded,
		},
		{
			name:   "a completed saved admission refuses a later attempt",
			status: "deploying", intentState: models.SetupStateReady, phaseDone: models.SetupPhaseEnabled, generation: 2,
			scope: func(id string) models.SetupAttemptScope { return immediateScope(id, 2, true) },
			want:  ErrSetupAlreadyAdmitted,
		},
		{
			name:   "an enabled admission phase alone refuses a later attempt",
			status: "deploying", intentState: models.SetupStateInstalling, phaseDone: models.SetupPhaseEnabled, generation: 2,
			scope: func(id string) models.SetupAttemptScope { return immediateScope(id, 2, true) },
			want:  ErrSetupAlreadyAdmitted,
		},
		{
			name:   "the ledger's ready step alone refuses a later attempt",
			status: "ready", step: models.GigahostDeployStepReady,
			scope: func(id string) models.SetupAttemptScope { return immediateScope(id, 0, false) },
			want:  ErrSetupAlreadyAdmitted,
		},
		{
			name:   "an ended order refuses every attempt",
			status: "cancelled",
			scope:  func(id string) models.SetupAttemptScope { return immediateScope(id, 1, false) },
			want:   ErrOrderEnded,
		},
		{
			name:   "the installer at its claimed generation is admitted",
			status: "deploying", intentState: models.SetupStateInstalling, generation: 5,
			scope: func(id string) models.SetupAttemptScope { return savedScope(id, 5) },
		},
		{
			name:   "the installer whose claim was taken over is superseded",
			status: "deploying", intentState: models.SetupStateInstalling, generation: 6,
			scope: func(id string) models.SetupAttemptScope { return savedScope(id, 5) },
			want:  ErrSetupAttemptSuperseded,
		},
		{
			name:   "the installer whose claim paused is superseded",
			status: "deploying", intentState: models.SetupStateInstallPaused, generation: 5,
			scope: func(id string) models.SetupAttemptScope { return savedScope(id, 5) },
			want:  ErrSetupAttemptSuperseded,
		},
		{
			name:   "the installer with no job row is superseded",
			status: "deploying",
			scope:  func(id string) models.SetupAttemptScope { return savedScope(id, 5) },
			want:   ErrSetupAttemptSuperseded,
		},
		{
			name:   "the installer after its own admission is refused",
			status: "deploying", intentState: models.SetupStateReady, phaseDone: models.SetupPhaseEnabled, generation: 5,
			scope: func(id string) models.SetupAttemptScope { return savedScope(id, 5) },
			want:  ErrSetupAlreadyAdmitted,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			db, _ := setupTestDB(t)
			const orderID = "ord_ownership_case"
			seedOwnershipOrder(t, db, orderID, tc.status, tc.step, tc.intentState, tc.phaseDone, tc.generation)

			var ctx context.Context
			if tc.wantNoContext {
				ctx = context.Background()
			} else {
				ctx = scopeContext(tc.scope(orderID))
			}
			err := db.SetupAttemptAdmitsBackendMutation(ctx)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("the attempt owns the order and must be admitted: %v", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("refusal = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestSupersededAttemptCannotWriteAnyBackendRow drives each writer that commits an
// order-scoped backend mutation with an attempt whose order another attempt finished.
func TestSupersededAttemptCannotWriteAnyBackendRow(t *testing.T) {
	ctx := context.Background()
	db, _ := setupTestDB(t)
	const orderID = "ord_ownership_writers"
	seedOwnershipOrder(t, db, orderID, "deploying", models.GigahostDeployStepReady, "", "", 0)
	scopeCtx := scopeContext(immediateScope(orderID, 0, false))

	serverID, err := db.CreateServer(ctx, &models.Server{
		Name: "ownership-writer", Host: "198.51.100.90", SSHPort: 22, SSHUser: "root",
		Protocols: map[string]any{models.ProtocolAWG: map[string]any{"installed": true, "port": "51820"}},
		CreatedAt: time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("create server: %v", err)
	}
	tunnelID, err := db.CreateBackendTunnel(ctx, &models.BackendTunnel{
		ServerID: serverID, InterfaceName: "awg-owner", Endpoint: "198.51.100.90:51820",
		Enabled: true, Status: models.TunnelStatusConnecting, StateVersion: 1,
	})
	if err != nil {
		t.Fatalf("create tunnel: %v", err)
	}

	t.Run("enrollment create", func(t *testing.T) {
		const otherServer = int64(4242)
		_, err := db.CreateBackendTunnelWithEnrollment(scopeCtx, &models.BackendTunnel{
			ServerID: otherServer, InterfaceName: "awg-refused", Endpoint: "198.51.100.91:51820",
			Enabled: true, Status: models.TunnelStatusConnecting, StateVersion: 1,
		})
		if !errors.Is(err, ErrSetupAlreadyAdmitted) {
			t.Fatalf("refusal = %v, want %v", err, ErrSetupAlreadyAdmitted)
		}
		row, lookupErr := db.GetBackendTunnelByServerID(ctx, otherServer)
		if lookupErr != nil || row != nil {
			t.Fatalf("a refused enrollment must create no row, got %+v (err %v)", row, lookupErr)
		}
	})

	t.Run("enrollment reset", func(t *testing.T) {
		swapped, err := db.ResetBackendTunnelForEnrollment(scopeCtx, tunnelID, 1, map[string]any{"endpoint": "198.51.100.92:51820"})
		if !errors.Is(err, ErrSetupAlreadyAdmitted) || swapped {
			t.Fatalf("refusal = %v swapped=%v, want %v", err, swapped, ErrSetupAlreadyAdmitted)
		}
		row, loadErr := db.GetBackendTunnel(ctx, tunnelID)
		if loadErr != nil || row == nil || row.StateVersion != 1 || row.Endpoint != "198.51.100.90:51820" {
			t.Fatalf("a refused reset must leave the row unchanged, got %+v (err %v)", row, loadErr)
		}
	})

	t.Run("administrative state", func(t *testing.T) {
		err := db.UpdateBackendTunnelEnabled(scopeCtx, tunnelID, false, models.DisableReasonAdmin)
		if !errors.Is(err, ErrSetupAlreadyAdmitted) {
			t.Fatalf("refusal = %v, want %v", err, ErrSetupAlreadyAdmitted)
		}
		row, loadErr := db.GetBackendTunnel(ctx, tunnelID)
		if loadErr != nil || row == nil || !row.Enabled || row.StateVersion != 1 {
			t.Fatalf("a refused disable must leave the row enabled, got %+v (err %v)", row, loadErr)
		}
	})

	t.Run("admission promotion", func(t *testing.T) {
		swapped, err := db.PromoteTunnelAndClearEnrollment(scopeCtx, tunnelID,
			models.TunnelStatusConnecting, "", 1, models.TunnelStatusActive, models.DisableReasonNone, 5, serverID)
		if !errors.Is(err, ErrSetupAlreadyAdmitted) || swapped {
			t.Fatalf("refusal = %v swapped=%v, want %v", err, swapped, ErrSetupAlreadyAdmitted)
		}
		row, loadErr := db.GetBackendTunnel(ctx, tunnelID)
		if loadErr != nil || row == nil || row.Status != models.TunnelStatusConnecting {
			t.Fatalf("a refused promotion must leave the status unadmitted, got %+v (err %v)", row, loadErr)
		}
	})

	t.Run("installed protocol metadata", func(t *testing.T) {
		err := db.UpdateServerProtocolsForOrder(scopeCtx, serverID,
			map[string]any{models.ProtocolVLESS: map[string]any{"installed": true, "port": "443"}}, orderID)
		if !errors.Is(err, ErrSetupAlreadyAdmitted) {
			t.Fatalf("refusal = %v, want %v", err, ErrSetupAlreadyAdmitted)
		}
		server, loadErr := db.GetServerByID(ctx, serverID)
		if loadErr != nil || server == nil {
			t.Fatalf("reload server: %v", loadErr)
		}
		if _, written := server.Protocols[models.ProtocolVLESS]; written {
			t.Fatalf("a refused metadata write must leave the protocols unchanged, got %+v", server.Protocols)
		}
	})
}
