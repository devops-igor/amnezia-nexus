package handlers

// The journal's ownership refusal must end the request it refused.
//
// The progress writer refuses a report from an attempt that no longer owns the order's setup,
// and it answers with that refusal in the error half of its result: the status half is only
// the payload a recorded ending carries. A caller that stopped on a non-nil status alone
// therefore discarded exactly the refusal that matters. The pending provider branch has no
// later ownership check - it answers the deploying status - so the request replied HTTP 200
// deploying/deploying for a report the store had just refused and committed nothing.
//
// These regressions drive the real handler through that pending provider answer and change the
// ownership inside the provider read itself, which is the deterministic form of "the worker
// claimed, or finished, while this request waited on the provider". A refused attempt must
// answer its closed-set 409, leave the durable journal exactly as the winner recorded it, and
// carry no success payload. The control is the same request with nothing concurrent: it must
// still answer 200 with the progress it committed.

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
)

func TestGigahostImmediateSetupAnswersJournalRefusalDuringProviderWait(t *testing.T) {
	for _, tc := range []struct {
		name       string
		wantHTTP   int
		wantCode   string
		wantStatus string
		wantStep   string
	}{
		{"entitled", http.StatusOK, "", DeployStatusDeploying, DeployStatusDeploying},
		{"superseded_during_provider_wait", http.StatusConflict, setupSupersededCode, DeployStatusFailed, DeployStatusSSHVerifying},
		{"completed_during_provider_wait", http.StatusConflict, orderAlreadySetUpCode, DeployStatusReady, DeployStatusReady},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newInstallEnv(t, models.ProtocolAWG)
			ctx := context.Background()
			seedOverlappedOrder(t, env, overlapOrderID, overlapProviderServerID, overlapAddress)
			if err := env.tracker(nil).RunOnce(ctx); err != nil {
				t.Fatalf("prepare the due approval: %v", err)
			}
			before := env.requireState(overlapOrderID, models.SetupStateReadyForSetup)

			// Every case gets the same provider answer: still deploying, no address yet. That is
			// the branch with no later ownership check, so whatever the store decides about the
			// request's own progress report is the whole decision the caller has to honour.
			serving := env.provider.getDeployStatusFn
			foregroundReads := 0
			mutated := false
			env.provider.getDeployStatusFn = func(readCtx context.Context, orderID string) (*gigahost.DeployStatusResponse, error) {
				scope, scoped := models.SetupAttemptScopeFrom(readCtx)
				if !scoped || scope.Saved {
					// The saved installer's own reads - it runs inside this hook in the completed
					// case - and any unscoped read keep the provider answer the fixture set up.
					return serving(readCtx, orderID)
				}
				foregroundReads++
				if mutated {
					t.Fatalf("the request read the provider %d times; this fixture changes ownership once", foregroundReads)
				}
				if scope.OrderID != overlapOrderID || scope.Generation != before.InstallGeneration {
					t.Fatalf("the request captured the wrong attempt: %+v", scope)
				}
				mutated = true
				switch tc.wantCode {
				case setupSupersededCode:
					claim, ok, err := env.db.ClaimGigahostSetupInstall(ctx, orderID)
					if err != nil || !ok || claim == nil || claim.InstallGeneration <= before.InstallGeneration {
						t.Fatalf("commit the competing claim: ok=%v err=%v", ok, err)
					}
				case orderAlreadySetUpCode:
					if err := env.installer().RunOnce(ctx); err != nil {
						t.Fatalf("run the saved installer to completion: %v", err)
					}
					env.requireState(orderID, models.SetupStateReady)
				}
				return &gigahost.DeployStatusResponse{OrderID: orderID, Status: gigahost.StatusPending}, nil
			}

			code, body := postGigahostDeploy(t, env.h, "/orders/"+overlapOrderID+"/setup", map[string]any{
				"use_order_credential": true, "protocol": "awg", "wait_ready": false,
			})
			if foregroundReads != 1 {
				t.Fatalf("the fixture premise failed: %d foreground provider reads, want 1", foregroundReads)
			}

			// The durable journal is the winner's, in every case: a refused report wrote nothing.
			stored := storedOrder(t, env.h, overlapOrderID)
			if stored.Status != tc.wantStatus || stored.Step != tc.wantStep {
				t.Fatalf("journal = %q/%q, want %q/%q (HTTP %d: %s)",
					stored.Status, stored.Step, tc.wantStatus, tc.wantStep, code, body)
			}

			var answer struct {
				Status string                `json:"status"`
				Code   string                `json:"code"`
				Deploy *GigahostDeployStatus `json:"deploy"`
			}
			if err := json.Unmarshal([]byte(body), &answer); err != nil {
				t.Fatalf("the setup response is not the documented shape: %v (%s)", err, body)
			}
			if code != tc.wantHTTP || answer.Code != tc.wantCode {
				t.Fatalf("HTTP=%d code=%q, want %d/%q; body=%s", code, answer.Code, tc.wantHTTP, tc.wantCode, body)
			}
			if tc.wantHTTP == http.StatusOK {
				if answer.Status != "ok" || answer.Deploy == nil ||
					answer.Deploy.Status != tc.wantStatus || answer.Deploy.Step != tc.wantStep {
					t.Fatalf("the owning request must answer the progress it committed, got %s", body)
				}
				return
			}
			// A refused report must not be answered as the pending progress it would have been.
			if answer.Status == "ok" || answer.Deploy != nil {
				t.Fatalf("a refused report must answer its refusal, not success, got %s", body)
			}
		})
	}
}
