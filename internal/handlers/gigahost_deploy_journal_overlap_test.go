package handlers

// The deployment journal's commit asks who owns the order.
//
// The immediate attempt's entry checks are snapshots: the attempt then waits on SSH, on the
// provider's account read and on a protocol installation, and the supervised installer is
// not serialized with any of it. A saved attempt can therefore claim this order, install the
// protocol and admit the backend while the foreground is still verifying the host. The
// foreground's next progress report used to be written anyway - the journal protected a
// recorded ending, and `ready` is not an ending - so the winner's completed record was
// replaced by the step the losing attempt had reached, and only the LATER ownership refusal
// answered 409 over that already-corrupted row.
//
// The regression drives exactly that overlap through the real handler and both real
// writers: the immediate attempt is paused inside its SSH verification (the fixture's dial
// seam), the real saved installer claims and finishes the order there, and the foreground
// then continues into its next progress report. The report must be refused by its own
// commit: the ledger and the status endpoint must still read ready/ready, the saved intent
// must still be ready, and the backend the saved attempt admitted must still be serving.
// The control runs the same request with nothing concurrent, so the same report is still
// written and the deployment still reaches ready - what the refusal proves is about losing
// the order, not about progress reporting existing.

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// TestGigahostForegroundReportCannotOverwriteTheCompletedDeployJournal is the F1024-06
// regression and its entitled control.
func TestGigahostForegroundReportCannotOverwriteTheCompletedDeployJournal(t *testing.T) {
	for _, overlap := range []bool{false, true} {
		name := "the_attempt_that_owns_the_order_still_writes"
		if overlap {
			name = "saved_installer_finishes_inside_the_foreground_ssh_wait"
		}
		t.Run(name, func(t *testing.T) {
			env := newInstallEnv(t, models.ProtocolAWG)
			ctx := context.Background()
			seedOverlappedOrder(t, env, overlapOrderID, overlapProviderServerID, overlapAddress)

			// The only injected ordering is the foreground's existing SSH dial seam: the
			// saved installer runs there, after the entry checks and before the report that
			// follows verification.
			finished := false
			env.h.SetSSHDialerForTest(func(dialCtx context.Context, _ ssh.Config) (ssh.SSHClient, error) {
				scope, scoped := models.SetupAttemptScopeFrom(dialCtx)
				if overlap && !finished && scoped && !scope.Saved {
					finished = true
					before := storedOrder(t, env.h, overlapOrderID)
					if before.Step != DeployStatusSSHVerifying {
						t.Fatalf("fixture did not enter the foreground SSH step: %q", before.Step)
					}
					env.trackerAndInstall()
					env.requireState(overlapOrderID, models.SetupStateReady)
					winner := storedOrder(t, env.h, overlapOrderID)
					if winner.Status != DeployStatusReady || winner.Step != DeployStatusReady {
						t.Fatalf("saved install did not commit its ready mirror: %q/%q",
							winner.Status, winner.Step)
					}
				}
				return &mockDeploySSHClient{fingerprint: installFixtureFingerprint}, nil
			})

			code, body := postGigahostDeploy(t, env.h, "/orders/"+overlapOrderID+"/setup",
				map[string]any{"use_order_credential": true, "protocol": "awg", "tls_domain": ""})

			if finished != overlap {
				t.Fatalf("fixture premise: saved installer ran=%v, want %v (HTTP %d: %s)",
					finished, overlap, code, body)
			}
			want := http.StatusOK
			if overlap {
				want = http.StatusConflict
			}
			if code != want {
				t.Fatalf("HTTP %d want %d: %s", code, want, body)
			}
			if overlap {
				var answer struct {
					Code string `json:"code"`
				}
				if err := json.Unmarshal([]byte(body), &answer); err != nil {
					t.Fatalf("the refusal is not the documented shape: %v (%s)", err, body)
				}
				if answer.Code != orderAlreadySetUpCode && answer.Code != setupSupersededCode {
					t.Fatalf("refusal code = %q, want %q or %q (%s)", answer.Code,
						orderAlreadySetUpCode, setupSupersededCode, body)
				}
			}

			// Every record the winner wrote stands.
			server := env.registeredServer(overlapProviderServerID)
			if server == nil {
				t.Fatal("no registered server after setup")
			}
			tunnel, err := env.h.vpnSvc.GetTunnel(server.ID)
			if err != nil || tunnel == nil || !tunnel.Enabled || tunnel.Status != models.TunnelStatusActive {
				t.Fatalf("the winner's backend must stay enabled and active: %+v (err %v)", tunnel, err)
			}
			if overlap {
				env.requireState(overlapOrderID, models.SetupStateReady)
			}
			row := storedOrder(t, env.h, overlapOrderID)
			detail, err := env.h.GetGigahostDeployStatus(ctx, overlapOrderID)
			if err != nil || detail == nil {
				t.Fatalf("read deployment status: detail=%+v err=%v", detail, err)
			}
			if row.Status != DeployStatusReady || row.Step != DeployStatusReady ||
				detail.Status != DeployStatusReady || detail.Step != DeployStatusReady {
				t.Fatalf("the foreground report clobbered the completed journal: HTTP %d, ledger=%q/%q, detail=%q/%q; want ready/ready",
					code, row.Status, row.Step, detail.Status, detail.Step)
			}
		})
	}
}
