package xray

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// statusProbeAnswer is the reply a fixture gives one container-state query:
// either the running-list probe GetServerStatus uses to decide whether the xray
// container is up, or the all-container inventory probe it uses to tell a
// stopped container from a removed one.
type statusProbeAnswer struct {
	out    string
	errOut string
	code   int
	err    error
}

// statusProbeFaultSSH answers the container-state probes with fixed results so a
// test can fail exactly one of them, and delegates every other command to the
// package's lifecycle mock.
type statusProbeFaultSSH struct {
	*mockXraySSHClient
	answer     statusProbeAnswer
	inventory  statusProbeAnswer
	probes     int
	invProbes  int
	serveInven bool
}

func (s *statusProbeFaultSSH) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	if isContainerInventoryProbe(cmd) && s.serveInven {
		s.invProbes++
		return s.inventory.out, s.inventory.errOut, s.inventory.code, s.inventory.err
	}
	if isContainerStateProbe(cmd) {
		s.probes++
		return s.answer.out, s.answer.errOut, s.answer.code, s.answer.err
	}
	return s.mockXraySSHClient.RunSudoCommand(ctx, cmd)
}

func (s *statusProbeFaultSSH) setAnswer(answer statusProbeAnswer) {
	s.answer = answer
}

// isContainerStateProbe reports whether cmd is the running-list query
// GetServerStatus makes, rather than the all-container inventory query.
func isContainerStateProbe(cmd string) bool {
	return strings.Contains(cmd, "docker ps --filter name=") && !strings.Contains(cmd, "docker ps -a")
}

// isContainerInventoryProbe reports whether cmd is the all-container inventory
// query that distinguishes a stopped container from a removed one.
func isContainerInventoryProbe(cmd string) bool {
	return strings.Contains(cmd, "docker ps -a --filter name=")
}

func newStatusProbeManager(answer statusProbeAnswer) (*XrayManager, *statusProbeFaultSSH) {
	fixture := &statusProbeFaultSSH{mockXraySSHClient: newMockXraySSHClient(), answer: answer}
	mgr := NewXrayManagerWithServerLocks(&mockXrayPool{client: fixture}, awg.NewServerLockRegistry())
	return mgr, fixture
}

// TestXrayGetServerStatusDoesNotInventAbsence proves the manager distinguishes
// three facts: the container is running, the container exists but is stopped,
// and the probe could not answer at all.
//
// `container_running: false` is an assertion about the remote host: the server
// check shows it to the operator and reconciliation treats a protocol it
// believes absent as deletable. A failed probe knows neither, so it must be
// reported as an error and must not be cached as an absence. A running-list
// miss alone only proves "not running", so the all-container inventory decides
// stopped versus absent - an empty running list cannot.
func TestXrayGetServerStatusDoesNotInventAbsence(t *testing.T) {
	server := &models.Server{ID: 42, Host: "192.0.2.1", SSHPort: 22}

	cases := []struct {
		name         string
		answer       statusProbeAnswer
		inventory    statusProbeAnswer
		wantErr      bool
		wantRunning  bool
		wantState    string
		wantInvProbe int
	}{
		{
			name:    "TransportErrorIsUnknownNotAbsence",
			answer:  statusProbeAnswer{code: -1, err: errors.New("ssh: connection reset by peer")},
			wantErr: true,
		},
		{
			name:    "NonzeroExitIsUnknownNotAbsence",
			answer:  statusProbeAnswer{code: 1, errOut: "Cannot connect to the Docker daemon at unix:///var/run/docker.sock"},
			wantErr: true,
		},
		{
			name:        "RunningReportsTheRealState",
			answer:      statusProbeAnswer{out: XrayContainerName + "\n", code: 0},
			wantRunning: true,
			wantState:   "running",
		},
		{
			name:         "StoppedContainerIsPresentNotAbsent",
			answer:       statusProbeAnswer{out: "", code: 0},
			inventory:    statusProbeAnswer{out: XrayContainerName + "\n", code: 0},
			wantState:    "stopped",
			wantInvProbe: 1,
		},
		{
			// The empty running list is also what a removed container looks like,
			// so absence is only reportable when the inventory agrees.
			name:         "GenuineAbsenceStaysAbsent",
			answer:       statusProbeAnswer{out: "", code: 0},
			inventory:    statusProbeAnswer{out: "", code: 0},
			wantState:    "absent",
			wantInvProbe: 1,
		},
		{
			name:         "ExistenceReadFailureIsUnknownNotAbsence",
			answer:       statusProbeAnswer{out: "", code: 0},
			inventory:    statusProbeAnswer{code: -1, err: errors.New("ssh: i/o timeout")},
			wantErr:      true,
			wantInvProbe: 1,
		},
		{
			name:         "ExistenceNonzeroExitIsUnknownNotAbsence",
			answer:       statusProbeAnswer{out: "", code: 0},
			inventory:    statusProbeAnswer{code: 1, errOut: "permission denied"},
			wantErr:      true,
			wantInvProbe: 1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr, fixture := newStatusProbeManager(tc.answer)
			fixture.inventory = tc.inventory
			fixture.serveInven = tc.wantInvProbe > 0
			status, err := mgr.GetServerStatus(context.Background(), server)

			if fixture.probes != 1 {
				t.Fatalf("expected exactly one running-list probe, got %d", fixture.probes)
			}
			if fixture.invProbes != tc.wantInvProbe {
				t.Errorf("all-container inventory probes = %d, want %d", fixture.invProbes, tc.wantInvProbe)
			}

			if tc.wantErr {
				if err == nil {
					t.Fatalf("a failed probe must be reported as an error, got status %v", status)
				}
				if status != nil {
					t.Fatalf("a failed probe must not carry a status, got %v", status)
				}
				// Whether the failure was cached is observable, not internal: the
				// retry test below asks the host again and reads the real state.
				return
			}

			if err != nil {
				t.Fatalf("GetServerStatus returned an unexpected error: %v", err)
			}
			running, ok := status["container_running"].(bool)
			if !ok {
				t.Fatalf("status has no container_running bool: %v", status)
			}
			if running != tc.wantRunning {
				t.Errorf("container_running = %v, want %v", running, tc.wantRunning)
			}
			if state, _ := status["container_state"].(string); state != tc.wantState {
				t.Errorf("container_state = %q, want %q (status %v)", state, tc.wantState, status)
			}
			// The presentation status must not arm phase-2 deletion: reconciliation
			// removes a protocol on an explicit container_exists=false, and this
			// slice is not authorised to start deleting stopped or absent records.
			if _, present := status["container_exists"]; present {
				t.Errorf("the status must not carry container_exists: reconciliation would act on it (%v)", status)
			}
		})
	}
}

// TestXrayGetServerStatusRetriesAfterFailedProbe proves a failed probe leaves no
// negative cache entry behind: while an answer is cached the manager returns it
// without asking the host, so a guessed `false` would keep the panel reporting a
// state it never observed for the whole cache TTL.
func TestXrayGetServerStatusRetriesAfterFailedProbe(t *testing.T) {
	server := &models.Server{ID: 42, Host: "192.0.2.1", SSHPort: 22}
	mgr, fixture := newStatusProbeManager(statusProbeAnswer{code: -1, err: errors.New("ssh: i/o timeout")})

	if _, err := mgr.GetServerStatus(context.Background(), server); err == nil {
		t.Fatalf("first probe failed at the transport and must return an error")
	}

	fixture.setAnswer(statusProbeAnswer{out: XrayContainerName + "\n", code: 0})
	status, err := mgr.GetServerStatus(context.Background(), server)
	if err != nil {
		t.Fatalf("second probe succeeded and must not return an error: %v", err)
	}
	if running, _ := status["container_running"].(bool); !running {
		t.Fatalf("a failed probe was cached as absence: the next successful probe reported container_running=%v", status["container_running"])
	}
	if fixture.probes != 2 {
		t.Errorf("expected the host to be asked twice, got %d probes", fixture.probes)
	}
}

// TestXrayGetServerStatusCachePreservesStoppedExistence proves the retained
// observation carries the existence fact, not only the running bit: a cached
// stopped container must not be served back as absent, because the page would
// then offer Install for an installation that only needs Start.
func TestXrayGetServerStatusCachePreservesStoppedExistence(t *testing.T) {
	server := &models.Server{ID: 43, Host: "192.0.2.2", SSHPort: 22}
	mgr, fixture := newStatusProbeManager(statusProbeAnswer{out: "", code: 0})
	fixture.inventory = statusProbeAnswer{out: XrayContainerName + "\n", code: 0}
	fixture.serveInven = true

	if _, err := mgr.GetServerStatus(context.Background(), server); err != nil {
		t.Fatalf("stopped observation failed: %v", err)
	}

	// The second read is served from the cache: the host must not be asked again,
	// and the retained answer must still say the container exists.
	status, err := mgr.GetServerStatus(context.Background(), server)
	if err != nil {
		t.Fatalf("cached observation failed: %v", err)
	}
	if fixture.probes != 1 {
		t.Errorf("the cached observation asked the host %d times, want 1", fixture.probes)
	}
	if state, _ := status["container_state"].(string); state != "stopped" {
		t.Errorf("cached container_state = %q, want %q", state, "stopped")
	}
}
