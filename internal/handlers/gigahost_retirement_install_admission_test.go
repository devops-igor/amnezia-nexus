package handlers

// The two fences round four was asked for, at the boundaries they were named at.
//
// F1007-03: an authorization taken before a network wait does not speak for the command
// issued after it. Both callers answer the order question before entering the shared install
// function, and that function then runs the Docker prerequisite over SSH - which is a normal
// minute-long wait in a containerized setup - before dispatching the protocol installation.
// The retirement below is committed DURING that wait, through the real inventory read the
// panel performs, and the assertion is that the install is never dispatched and its metadata
// never persisted.
//
// F1007-04: progress reporting shares the ledger's status column with the reconciliation that
// records an order's ending. The cancellation below is committed by a concurrent ORDINARY
// orders read (the real list handler, its real provider answer) while SSH verification is in
// flight, and the deployment's own next progress report must not be able to replace it. The
// assertion is that the ending survives in durable state and that the request answers the
// refusal instead of success.
//
// Both cases carry the identical interleaving against a live order. That control is what
// makes each assertion about the order's life rather than about a fence existing: with the
// order live, the same seam performs every effect.

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/provider/gigahost"
)

// dockerInstallEnv prepares a VLESS deployment, which is the containerized protocol that
// makes the shared install function run its Docker prerequisite.
func dockerInstallEnv(t *testing.T, orderID string, providerServerID int64, ip string) *installEnv {
	t.Helper()
	env := newInstallEnv(t, models.ProtocolVLESS)
	ctx := context.Background()
	env.seedOrder(orderID, providerServerID, ip)
	env.seedManagedCredential(orderID)
	if err := env.h.updateDeployOrderStatus(ctx, orderID, gigahost.StatusReady, "", "", providerServerID, 0, ip); err != nil {
		t.Fatalf("record the ready ledger row: %v", err)
	}
	if err := env.db.SetGigahostOrderProviderAccount(ctx, orderID, existenceAccount); err != nil {
		t.Fatalf("record the order's account: %v", err)
	}
	env.provider.getAccountFn = func(context.Context) (*gigahost.AccountInfo, error) {
		return &gigahost.AccountInfo{CustID: existenceAccount}, nil
	}
	env.provider.getServersFn = func(context.Context) ([]gigahost.ServerInfo, error) {
		return []gigahost.ServerInfo{{ID: providerServerID, OrderID: orderID, IPv4: ip, Status: gigahost.StatusReady}}, nil
	}
	env.provider.getDeployStatusFn = func(context.Context, string) (*gigahost.DeployStatusResponse, error) {
		return &gigahost.DeployStatusResponse{
			OrderID: orderID, ServerID: providerServerID, AssignedIP: ip, Status: gigahost.StatusReady,
		}, nil
	}
	env.provider.getServerFn = func(context.Context, int64) (*gigahost.ServerInfo, error) {
		return &gigahost.ServerInfo{
			ID: providerServerID, OrderID: orderID, IPv4: ip,
			Status: gigahost.StatusReady, CustID: existenceAccount,
		}, nil
	}
	return env
}

// duringDockerPrerequisite installs a hook that runs at the prerequisite's own command, which
// is the last network work before the protocol install is dispatched.
//
// The hook replaces the SSH client rather than the install seam, because the prerequisite is
// what the finding names: the fenced journal phase and the pre-install re-read both complete
// before it begins, so this is exactly the window neither of them can speak for.
func duringDockerPrerequisite(t *testing.T, env *installEnv, hook func()) {
	t.Helper()
	reached := false
	env.h.SetSSHDialerForTest(func(context.Context, ssh.Config) (ssh.SSHClient, error) {
		return &mockDeploySSHClient{
			fingerprint: installFixtureFingerprint,
			testMockSSHClient: testMockSSHClient{
				cmdFunc: func(_ context.Context, cmd string) (string, string, int, error) {
					if cmd == "docker --version" && !reached {
						reached = true
						hook()
					}
					return "Docker version fixture", "", 0, nil
				},
			},
		}, nil
	})
	env.t.Cleanup(func() {
		if !reached {
			// A fixture that never reached its seam proves nothing, and the assertion that
			// would have failed is about effects that were never possible.
			env.t.Errorf("the fixture never reached the Docker prerequisite, so this case proves nothing")
		}
	})
}

// deployImmediateVLESS runs the real HTTP handler for one immediate-setup submission of the
// containerized protocol.
func deployImmediateVLESS(t *testing.T, env *installEnv, orderID string) (code int, body string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/admin/hosting/gigahost/deploy",
		strings.NewReader(fmt.Sprintf(`{"order_id":%q,"protocol":"vless","port":"443","use_order_credential":true,"expected_fingerprint":%q}`,
			orderID, installFixtureFingerprint)))
	req = req.WithContext(middleware.WithSession(req.Context(),
		&models.SessionData{UserID: "fixture-admin", Role: models.RoleAdmin}))
	rec := httptest.NewRecorder()
	env.h.GigahostDeployHandler(rec, req)
	return rec.Code, rec.Body.String()
}

// TestInstallIsNotDispatchedAfterARetirementCommitsDuringThePrerequisite is the F1007-03
// regression for both callers.
//
// The saved attempt has claimed the row and journalled the install phase; the immediate
// request has passed its pre-install re-read. Either way the order's inventory answer then
// records a complete own-account omission while the Docker prerequisite is running, and the
// protocol install that follows must not be dispatched.
func TestInstallIsNotDispatchedAfterARetirementCommitsDuringThePrerequisite(t *testing.T) {
	for _, saved := range []bool{false, true} {
		for _, retire := range []bool{false, true} {
			name := fmt.Sprintf("saved=%t/live-control", saved)
			if retire {
				name = fmt.Sprintf("saved=%t/retired", saved)
			}
			t.Run(name, func(t *testing.T) {
				const orderID = "ord_docker_prerequisite"
				const providerServerID = int64(7601)
				const ip = "198.51.100.80"

				env := dockerInstallEnv(t, orderID, providerServerID, ip)
				ctx := context.Background()
				if saved {
					env.approve(orderID, models.ProtocolVLESS, "443", installFixtureFingerprint)
					if err := env.tracker(nil).RunOnce(ctx); err != nil {
						t.Fatalf("tracker pass: %v", err)
					}
					env.requireState(orderID, models.SetupStateReadyForSetup)
				}
				// Backend admission is outside this counterexample: the oracle is the
				// dispatch and durable metadata of the protocol installation itself.
				env.h.vpnSvc = nil

				duringDockerPrerequisite(t, env, func() {
					if got := env.counters.totalInstalls(); got != 0 {
						t.Fatalf("the protocol was already installed before the retirement: %d", got)
					}
					if retire {
						retireOrderNow(t, env, orderID, providerServerID, ip)
					}
					if got := storedOrder(t, env.h, orderID).Retired(); got != retire {
						t.Fatalf("fixture retirement = %v, want %v", got, retire)
					}
				})

				code := http.StatusOK
				body := ""
				if saved {
					if err := env.installer().RunOnce(ctx); err != nil {
						t.Fatalf("install pass: %v", err)
					}
				} else {
					code, body = deployImmediateVLESS(t, env, orderID)
					t.Logf("HTTP=%d body=%s", code, body)
				}

				row := storedOrder(t, env.h, orderID)
				installs := env.counters.totalInstalls()
				server := env.registeredServer(providerServerID)
				installed := false
				if server != nil {
					if meta, ok := server.Protocols[models.ProtocolVLESS].(map[string]any); ok {
						installed, _ = meta["installed"].(bool)
					}
				}

				if !retire {
					// The control: with the order live, the same seam lets the install
					// through and its metadata is persisted.
					if installs != 1 || !installed {
						t.Fatalf("live control: installs=%d durableInstalled=%v, want one proven installation", installs, installed)
					}
					if saved {
						env.requireState(orderID, models.SetupStateReady)
					} else if code != http.StatusOK {
						t.Fatalf("live control answered %d, want 200", code)
					}
					return
				}

				if !row.Retired() {
					t.Fatal("the fixture lost the recorded ending")
				}
				if installs != 0 {
					t.Errorf("a protocol installation was dispatched after the retirement committed during the prerequisite wait: installs=%d", installs)
				}
				if installed {
					t.Error("the installation metadata was persisted for an order the panel records as ended")
				}
				if saved {
					// The runner stops where the refusal happened, and the row says why.
					job := env.intent(orderID)
					if job.State != models.SetupStateCanceled {
						t.Errorf("state = %q, want %q (step %q, last error %q)",
							job.State, models.SetupStateCanceled, job.Step, job.LastError)
					}
					if job.Step != "order_ended" {
						t.Errorf("step = %q, want the recorded ending rather than a host diagnosis", job.Step)
					}
				} else if code != http.StatusConflict || !bodyHasCode(body, orderEndedCode) {
					t.Errorf("the refusal answered %d without code %q", code, orderEndedCode)
				}
			})
		}
	}
}

// TestInstalledMetadataIsNotPersistedForAnOrderThatEndsDuringTheInstall is the regression for
// the other half of F1007-03: the durable commit that follows the install, not the dispatch.
//
// The retirement is committed inside the protocol manager's own Install call, which is the only
// position from which the two fences can be separated. The dispatch admission has already
// passed at that point - and it must have, because the install runs - so the metadata write is
// the last boundary still able to refuse, and it must ask. Without this case, deleting the
// order-aware write and falling back to the order-free one leaves every other oracle green: the
// store test proves the writer refuses WHEN ASKED, and nothing proved the deployment asked.
func TestInstalledMetadataIsNotPersistedForAnOrderThatEndsDuringTheInstall(t *testing.T) {
	for _, saved := range []bool{false, true} {
		for _, retire := range []bool{false, true} {
			name := fmt.Sprintf("saved=%t/live-control", saved)
			if retire {
				name = fmt.Sprintf("saved=%t/retired-during-install", saved)
			}
			t.Run(name, func(t *testing.T) {
				const orderID = "ord_install_metadata_ended"
				const providerServerID = int64(7602)
				const ip = "198.51.100.82"

				env := dockerInstallEnv(t, orderID, providerServerID, ip)
				ctx := context.Background()
				if saved {
					env.approve(orderID, models.ProtocolVLESS, "443", installFixtureFingerprint)
					if err := env.tracker(nil).RunOnce(ctx); err != nil {
						t.Fatalf("tracker pass: %v", err)
					}
					env.requireState(orderID, models.SetupStateReadyForSetup)
				}
				env.h.vpnSvc = nil

				env.counters.mu.Lock()
				env.counters.duringInstall = func() {
					if retire {
						retireOrderNow(t, env, orderID, providerServerID, ip)
					}
					if got := storedOrder(t, env.h, orderID).Retired(); got != retire {
						t.Fatalf("fixture retirement = %v, want %v", got, retire)
					}
				}
				env.counters.mu.Unlock()

				code := http.StatusOK
				body := ""
				if saved {
					if err := env.installer().RunOnce(ctx); err != nil {
						t.Fatalf("install pass: %v", err)
					}
				} else {
					code, body = deployImmediateVLESS(t, env, orderID)
					t.Logf("HTTP=%d body=%s", code, body)
				}

				installs := env.counters.totalInstalls()
				if installs != 1 {
					t.Fatalf("precondition: the install itself must have run, installs=%d", installs)
				}
				server := env.registeredServer(providerServerID)
				if server == nil {
					t.Fatal("precondition: registration did not complete")
				}
				installed := false
				if meta, ok := server.Protocols[models.ProtocolVLESS].(map[string]any); ok {
					installed, _ = meta["installed"].(bool)
				}

				if !retire {
					// The control: the identical interleaving with a live order keeps the
					// record, so the refusal below is about the order's life.
					if !installed {
						t.Fatal("live control: the installation metadata was not persisted")
					}
					return
				}
				if installed {
					t.Error("the installation metadata was persisted after the order ended during the install")
				}
				// The deployment stops at that boundary rather than claiming success.
				ledger := storedOrder(t, env.h, orderID)
				if !ledger.Retired() {
					t.Error("the recorded ending did not survive the attempt")
				}
				if ledger.Step == DeployStatusReady {
					t.Error("the ledger recorded a ready step for an order that ended during its install")
				}
				if saved {
					job := env.intent(orderID)
					if job.State != models.SetupStateCanceled {
						t.Errorf("state = %q, want %q (step %q, last error %q)",
							job.State, models.SetupStateCanceled, job.Step, job.LastError)
					}
				} else if code != http.StatusConflict {
					t.Errorf("the refusal answered %d, want 409", code)
				}
			})
		}
	}
}

// TestProgressReportCannotEraseACancellationCommittedDuringSSH is the F1007-04 regression.
//
// The cancellation arrives through the ordinary orders read: the real list handler, the real
// provider refresh, the real ledger write. It commits while SSH verification is in flight -
// no absence stamp, no fabricated SQL, no administrative revocation of the approval - and the
// deployment then reports the step it reached. That report must not replace the ending, and
// the request must refuse rather than register, install, enable and answer success.
func TestProgressReportCannotEraseACancellationCommittedDuringSSH(t *testing.T) {
	for _, cancelOrder := range []bool{false, true} {
		name := "live-control"
		if cancelOrder {
			name = "provider-cancelled-during-ssh"
		}
		t.Run(name, func(t *testing.T) {
			const orderID = "ord_cancel_during_ssh"
			const providerServerID = int64(7602)
			const ip = "198.51.100.81"

			env := immediateDeployEnv(t, orderID, providerServerID, ip)
			previous := env.h.sshDialerHook
			if previous == nil {
				t.Fatal("the install fixture must wire an SSH dialer")
			}
			reached := false
			env.h.SetSSHDialerForTest(func(callCtx context.Context, cfg ssh.Config) (ssh.SSHClient, error) {
				if !reached {
					reached = true
					if cancelOrder {
						// The provider's own answer for this order becomes a cancellation,
						// and the ordinary orders read records it while this request waits.
						env.provider.getDeployStatusFn = func(context.Context, string) (*gigahost.DeployStatusResponse, error) {
							return &gigahost.DeployStatusResponse{
								OrderID: orderID, ServerID: providerServerID, AssignedIP: ip, Status: statusCancelled,
							}, nil
						}
					}
					_ = gigahostOrderStatusRead(t, env.h, "")
					row := storedOrder(t, env.h, orderID)
					t.Logf("during SSH: status=%q retired=%v absence=%v registered=%v",
						row.Status, row.Retired(), row.ProviderAbsent(), env.registeredServer(providerServerID) != nil)
					if row.Retired() != cancelOrder {
						t.Fatalf("fixture retirement = %v, want %v (status %q)", row.Retired(), cancelOrder, row.Status)
					}
					if row.ProviderAbsent() {
						t.Fatal("this case must exercise a status-only ending, not an existence observation")
					}
				}
				return previous(callCtx, cfg)
			})

			code, body := deployImmediate(t, env, orderID)
			t.Logf("HTTP=%d body=%s", code, body)
			if !reached {
				t.Fatal("the fixture never reached SSH verification, so this case proves nothing")
			}
			row := storedOrder(t, env.h, orderID)
			installs := env.counters.totalInstalls()
			env.counters.mu.Lock()
			enables := env.counters.enables
			env.counters.mu.Unlock()
			registered := env.registeredServer(providerServerID) != nil

			if !cancelOrder {
				if code != http.StatusOK || installs != 1 || !registered {
					t.Fatalf("live control: HTTP=%d installs=%d registered=%v, want 200/1/true", code, installs, registered)
				}
				return
			}

			if !row.Retired() {
				t.Error("the deployment's own progress report replaced the provider's recorded cancellation")
			}
			if row.Status == DeployStatusReady {
				t.Errorf("the ledger reports %q for a cancelled order", row.Status)
			}
			if code != http.StatusConflict || !bodyHasCode(body, orderEndedCode) {
				t.Errorf("the cancelled order answered %d without code %q: %s", code, orderEndedCode, body)
			}
			if registered || installs != 0 || enables != 0 {
				t.Errorf("new onboarding effects ran after the recorded cancellation: registered=%v installs=%d enables=%d",
					registered, installs, enables)
			}
		})
	}
}
