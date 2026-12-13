package handlers

import (
	"context"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// TestTeardownServerContainersCoversTheSurvivingProtocols pins the host wipe
// against the protocols this build manages, in both directions:
//
//   - every container a managed protocol maps to is stopped and removed, derived
//     from `models.ContainerNameForProtocol` rather than restated here, so a
//     protocol cannot be added without the wipe covering its container;
//   - no issued command addresses a container network. `docker network rm` fails
//     while a container is still attached, so the network command the wipe used to
//     run for the retired DNS bridge could fail the whole wipe on a host whose DNS
//     container this build no longer stops.
func TestTeardownServerContainersCoversTheSurvivingProtocols(t *testing.T) {
	h, _, _ := setupTestHandlers(t)

	var issued []string
	client := &testMockSSHClient{
		cmdFunc: func(_ context.Context, cmd string) (string, string, int, error) {
			issued = append(issued, cmd)
			// A present container: the shared fixture substitutes "no such
			// container" only when an inspect returns no output, so this answers
			// the way Docker answers for a container that exists.
			if strings.HasPrefix(cmd, "docker inspect ") {
				return "true false 123\n", "", 0, nil
			}
			return "", "", 0, nil
		},
	}

	if err := h.teardownServerContainers(context.Background(), client); err != nil {
		t.Fatalf("teardownServerContainers: %v", err)
	}
	joined := strings.Join(issued, "\n")

	for _, proto := range []string{models.ProtocolAWG, "telemt", models.ProtocolVLESS, models.ProtocolNaive} {
		container, ok := models.ContainerNameForProtocol(proto)
		if !ok {
			t.Fatalf("no container name for managed protocol %q", proto)
		}
		if !wipeCovers(container) {
			t.Errorf("host wipe does not cover %q's container %q", proto, container)
		}
	}

	// The two AWG container names an older install can still carry are teardown
	// artifacts with no protocol mapping, so they are named explicitly.
	for _, name := range []string{
		"amnezia-awg", "amnezia-awg2", "amnezia-awg-legacy",
		"telemt", "amnezia-xray", "amnezia-caddy",
	} {
		for _, verb := range []string{"docker inspect ", "docker stop ", "docker rm -f "} {
			if want := verb + "'" + name + "'"; !strings.Contains(joined, want) {
				t.Errorf("host wipe did not issue %q; issued:\n%s", want, joined)
			}
		}
	}

	for _, cmd := range issued {
		if strings.Contains(cmd, "docker network") {
			t.Errorf("host wipe issued a container-network command: %s", cmd)
		}
	}
}

// wipeCovers reports whether the host wipe's list names the container.
func wipeCovers(container string) bool {
	for _, c := range clearServerContainers {
		if c == container {
			return true
		}
	}
	return false
}
