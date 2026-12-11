package handlers

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/naive"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
)

// containerStateProbe reports whether cmd is a privileged container-state probe
// (the `docker ps` query a protocol manager uses to decide whether its container
// is up) rather than the `docker ps -a` inventory other paths use.
func containerStateProbe(cmd string) bool {
	return strings.Contains(cmd, "docker ps --filter name=") && !strings.Contains(cmd, "docker ps -a")
}

// serverCheckWithProtocolManagers wires the real Xray and Naive managers into the
// handler fixture so a server check exercises the production status path instead
// of a mock status.
func serverCheckWithProtocolManagers(t *testing.T, cmdFunc func(ctx context.Context, cmd string) (string, string, int, error)) (*Handlers, int64) {
	t.Helper()
	h, serverID := newDockerProbeServer(t, cmdFunc)
	h.xrayMgr = xray.NewXrayManager(h.sshPool)
	h.naiveMgr = naive.NewNaiveManager(h.sshPool)
	return h, serverID
}

// TestServerCheckHandler_FailedStatusProbeIsNotReportedAsAbsent proves the value
// the UI receives when the privileged status probe cannot answer.
//
// The server check is where the operator reads a protocol's container state, so
// an unanswerable probe must not arrive as `container_running: false`: the panel
// would show a stopped container that nobody observed. Today the handler omits a
// protocol whose status read failed, and the same wiring with answering probes
// must still report the live state, so the omission is caused by the failed probe
// and not by the managers being unreachable.
func TestServerCheckHandler_FailedStatusProbeIsNotReportedAsAbsent(t *testing.T) {
	t.Run("FailedProbeCarriesNoAbsenceClaim", func(t *testing.T) {
		var statusProbes int
		h, serverID := serverCheckWithProtocolManagers(t, func(_ context.Context, cmd string) (string, string, int, error) {
			if strings.Contains(cmd, "docker --version") {
				return "Docker version 25.0.3", "", 0, nil
			}
			if containerStateProbe(cmd) {
				statusProbes++
				// The classic lost-session shape: the privileged command never
				// produced a verdict about the container.
				return "", "", -1, errors.New("ssh: connection reset by peer")
			}
			return "", "", 0, nil
		})

		body := postServerCheck(t, h, serverID)
		if statusProbes == 0 {
			t.Fatalf("the status probe never ran: the assertion below would be vacuous")
		}

		protocols, _ := body["protocols"].(map[string]any)
		for _, proto := range []string{"vless", "naive"} {
			status, present := protocols[proto]
			if !present {
				continue
			}
			t.Errorf("a failed status probe was reported to the UI as %s=%v, want no entry for an unknown state", proto, status)
		}
	})

	t.Run("AnsweringProbeStillReportsTheRealState", func(t *testing.T) {
		h, serverID := serverCheckWithProtocolManagers(t, func(_ context.Context, cmd string) (string, string, int, error) {
			if strings.Contains(cmd, "docker --version") {
				return "Docker version 25.0.3", "", 0, nil
			}
			if containerStateProbe(cmd) {
				switch {
				case strings.Contains(cmd, "amnezia-xray"):
					return xray.XrayContainerName + "\n", "", 0, nil
				case strings.Contains(cmd, "amnezia-caddy"):
					return naive.NaiveContainerName + "\n", "", 0, nil
				}
			}
			return "", "", 0, nil
		})

		body := postServerCheck(t, h, serverID)
		protocols, _ := body["protocols"].(map[string]any)

		for proto, wantContainer := range map[string]string{"vless": xray.XrayContainerName, "naive": naive.NaiveContainerName} {
			status, ok := protocols[proto].(map[string]any)
			if !ok {
				t.Fatalf("%s status missing from the check payload: %v", proto, protocols)
			}
			if running, _ := status["container_running"].(bool); !running {
				t.Errorf("%s container_running = %v, want true for a container %s the probe found running", proto, status["container_running"], wantContainer)
			}
		}
	})
}
