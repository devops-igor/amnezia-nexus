package naive

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/awg"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// statusProbeAnswer is the reply the faulting fixture gives the container-state
// probe: the `docker ps` command GetServerStatus uses to decide whether the
// caddy container is up.
type statusProbeAnswer struct {
	out    string
	errOut string
	code   int
	err    error
}

// statusProbeFaultSSH answers the container-state probe with a fixed result so a
// test can fail exactly that probe, and delegates every other command to the
// package's lifecycle mock.
type statusProbeFaultSSH struct {
	*mockNaiveSSHClient
	answer statusProbeAnswer
	probes int
}

func (s *statusProbeFaultSSH) RunSudoCommand(ctx context.Context, cmd string) (string, string, int, error) {
	if isContainerStateProbe(cmd) {
		s.probes++
		return s.answer.out, s.answer.errOut, s.answer.code, s.answer.err
	}
	return s.mockNaiveSSHClient.RunSudoCommand(ctx, cmd)
}

// isContainerStateProbe reports whether cmd is the `docker ps` container-state
// probe rather than the `docker ps -a` inventory other paths use.
func isContainerStateProbe(cmd string) bool {
	return strings.Contains(cmd, "docker ps --filter name=") && !strings.Contains(cmd, "docker ps -a")
}

func newStatusProbeManager(answer statusProbeAnswer) (*NaiveManager, *statusProbeFaultSSH) {
	fixture := &statusProbeFaultSSH{mockNaiveSSHClient: newMockNaiveSSHClient(), answer: answer}
	mgr := NewNaiveManagerWithServerLocks(&mockNaivePool{client: fixture}, awg.NewServerLockRegistry())
	return mgr, fixture
}

// TestNaiveGetServerStatusDoesNotInventAbsence proves the manager distinguishes
// "the container is not running" from "the probe could not answer".
//
// `container_running: false` is an assertion about the remote host: the server
// check shows it to the operator and reconciliation treats a protocol it
// believes absent as deletable. A failed probe knows neither, so it must be
// reported as an error.
func TestNaiveGetServerStatusDoesNotInventAbsence(t *testing.T) {
	server := &models.Server{ID: 7, Host: "192.0.2.7", SSHPort: 22}

	cases := []struct {
		name        string
		answer      statusProbeAnswer
		wantErr     bool
		wantRunning bool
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
			name:   "GenuineAbsenceStaysFalse",
			answer: statusProbeAnswer{out: "", code: 0},
		},
		{
			name:        "RunningReportsTheRealState",
			answer:      statusProbeAnswer{out: NaiveContainerName + "\n", code: 0},
			wantRunning: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr, fixture := newStatusProbeManager(tc.answer)
			status, err := mgr.GetServerStatus(context.Background(), server)

			if fixture.probes != 1 {
				t.Fatalf("expected exactly one container-state probe, got %d", fixture.probes)
			}

			if tc.wantErr {
				if err == nil {
					t.Fatalf("a failed probe must be reported as an error, got status %v", status)
				}
				if status != nil {
					t.Fatalf("a failed probe must not carry a status, got %v", status)
				}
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
		})
	}
}
