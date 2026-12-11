package xray

// The manager retains a container observation for its cache TTL. A start, stop
// or restart changes exactly the fact that observation records, so the mutation
// path must be able to release it: otherwise the read that follows an
// acknowledged action answers from before the action and the server page keeps
// offering the control the operator just applied.

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// stoppedThenRunningFixture answers the running-list probe from a value the test
// can change between reads, so the test can tell a fresh probe from a replay of
// the retained observation.
func stoppedThenRunningFixture() (*XrayManager, *statusProbeFaultSSH) {
	mgr, fixture := newStatusProbeManager(statusProbeAnswer{out: "", code: 0})
	fixture.serveInven = true
	fixture.inventory = statusProbeAnswer{out: XrayContainerName + "\n", code: 0}
	return mgr, fixture
}

// TestXrayInvalidateServerStatusReleasesTheRetainedObservation is the manager
// half of the F1045-S2-02R regression.
//
// It first proves the premise - a retained stopped observation is served
// without probing the host - and then proves that invalidating that observation
// makes the next read measure the host again and report the container as
// running. A manager that keeps the pre-action observation reports the stopped
// state for the whole TTL and the page keeps offering Start.
func TestXrayInvalidateServerStatusReleasesTheRetainedObservation(t *testing.T) {
	server := &models.Server{ID: 7, Host: "192.0.2.7", SSHPort: 22}
	mgr, fixture := stoppedThenRunningFixture()
	ctx := context.Background()

	stopped, err := mgr.GetServerStatus(ctx, server)
	if err != nil {
		t.Fatalf("the first status read failed: %v", err)
	}
	if state, _ := stopped["container_state"].(string); state != models.ContainerStateStopped {
		t.Fatalf("the first status read reported %v, want the stopped observation", stopped)
	}
	probesAfterStop := fixture.probes

	// The operator starts the container. The host now answers "running", but the
	// retained observation is still the stopped one the panel took before.
	fixture.setAnswer(statusProbeAnswer{out: XrayContainerName + "\n", code: 0})
	retained, err := mgr.GetServerStatus(ctx, server)
	if err != nil {
		t.Fatalf("the status read before invalidation failed: %v", err)
	}
	if state, _ := retained["container_state"].(string); state != models.ContainerStateStopped {
		t.Fatalf("the retained observation was not served before invalidation: %v", retained)
	}
	if fixture.probes != probesAfterStop {
		t.Fatalf("the retained observation did not suppress the host probe: probes %d -> %d", probesAfterStop, fixture.probes)
	}

	mgr.InvalidateServerStatus(server)

	recovered, err := mgr.GetServerStatus(ctx, server)
	if err != nil {
		t.Fatalf("the status read after invalidation failed: %v", err)
	}
	if running, _ := recovered["container_running"].(bool); !running {
		t.Fatalf("the read after invalidation reported %v, want the running container", recovered)
	}
	if state, _ := recovered["container_state"].(string); state != models.ContainerStateRunning {
		t.Errorf("the read after invalidation reported container_state %q, want running", state)
	}
	if fixture.probes != probesAfterStop+1 {
		t.Errorf("the read after invalidation did not probe the host: probes %d, want %d", fixture.probes, probesAfterStop+1)
	}
}

// TestXrayInvalidateServerStatusIsScopedToItsServer proves the invalidation
// releases only the named server's observation: an unrelated server's retained
// state keeps answering without a probe, so a busy host is not re-probed for
// every toggle elsewhere.
func TestXrayInvalidateServerStatusIsScopedToItsServer(t *testing.T) {
	mgr, fixture := stoppedThenRunningFixture()
	ctx := context.Background()
	other := &models.Server{ID: 8, Host: "192.0.2.8", SSHPort: 22}

	if _, err := mgr.GetServerStatus(ctx, other); err != nil {
		t.Fatalf("the first status read failed: %v", err)
	}
	probesAfterFirst := fixture.probes

	mgr.InvalidateServerStatus(&models.Server{ID: 7, Host: "192.0.2.7", SSHPort: 22})

	if _, err := mgr.GetServerStatus(ctx, other); err != nil {
		t.Fatalf("the second status read failed: %v", err)
	}
	if fixture.probes != probesAfterFirst {
		t.Errorf("invalidating one server forced a probe of another: probes %d -> %d", probesAfterFirst, fixture.probes)
	}
}

func TestXrayStatusRemainsUnknownUntilBothMutationScopesClose(t *testing.T) {
	mgr, host := stoppedThenRunningFixture()
	server := &models.Server{ID: 7}
	other := &models.Server{ID: 8}
	finishFirst := mgr.BeginServerStatusMutation(server)
	finishSecond := mgr.BeginServerStatusMutation(server)
	finishFirst()
	for _, read := range []func(context.Context, *models.Server) (map[string]any, error){mgr.GetFreshServerStatus, mgr.GetServerStatus} {
		status, err := read(t.Context(), server)
		if !errors.Is(err, errObservationSuperseded) || status != nil || host.probes != 0 {
			t.Errorf("while a mutation remains open: status=%v err=%v probes=%d, want unknown with no probe", status, err, host.probes)
		}
	}
	if status, err := mgr.GetFreshServerStatus(t.Context(), other); err != nil || status["container_state"] != "stopped" {
		t.Errorf("the unrelated server could not be measured: status=%v err=%v", status, err)
	}
	finishSecond()
	if status, err := mgr.GetFreshServerStatus(t.Context(), server); err != nil || status["container_state"] != "stopped" || host.probes != 2 {
		t.Errorf("after release: status=%v err=%v probes=%d, want one fresh probe for each server", status, err, host.probes)
	}
}

// The production Uninstall path has its own mutator, separate from the HTTP
// toggle and Clear. Lose the reply after removal, not before the effect.
type lostUninstallReplySSH struct {
	*statusProbeFaultSSH
	replyErr error
}

func (s *lostUninstallReplySSH) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	if strings.HasPrefix(cmd, "docker stop ") && strings.Contains(cmd, "&& docker rm ") {
		s.inventory.out = ""
		return "", "", -1, s.replyErr
	}
	return s.statusProbeFaultSSH.RunSudoCommand(ctx, cmd)
}

func TestXrayUninstallLostReplyRetiresStatusWithoutRemovingMetadata(t *testing.T) {
	_, host := stoppedThenRunningFixture()
	transport := &lostUninstallReplySSH{statusProbeFaultSSH: host, replyErr: errors.New("ssh: missing command exit status")}
	mgr := NewXrayManagerWithServerLocks(&mockXrayPool{client: transport}, awg.NewServerLockRegistry())
	server := &models.Server{ID: 9, Protocols: map[string]any{models.ProtocolVLESS: map[string]any{"installed": true}}}
	if status, err := mgr.GetServerStatus(t.Context(), server); err != nil || status["container_state"] != "stopped" {
		t.Fatalf("warmup must report stopped: status=%v err=%v", status, err)
	}
	if err := mgr.Uninstall(t.Context(), server); !errors.Is(err, transport.replyErr) || host.inventory.out != "" {
		t.Fatalf("uninstall did not apply removal with a lost reply: %v", err)
	}
	if _, installed := server.Protocols[models.ProtocolVLESS]; !installed {
		t.Error("unacknowledged uninstall removed protocol metadata")
	}
	status, err := mgr.GetServerStatus(t.Context(), server)
	if err != nil || status["container_state"] != "absent" || host.probes != 2 || host.invProbes != 2 {
		t.Errorf("post-Uninstall measurement = %v, err=%v, probes=%d/%d, want freshly measured absent", status, err, host.probes, host.invProbes)
	}
}
