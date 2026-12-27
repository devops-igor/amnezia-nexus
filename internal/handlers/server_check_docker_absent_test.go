package handlers

// The server check on a host without a Docker CLI, and its paired controls.
//
// A host whose unprivileged `docker --version` probe reports the CLI absent
// cannot hold any managed container, so the check answers that observed
// absence: not installed, with the Install action still offered, instead of
// the unreadable-probe marker that rendered every card Unknown and withdrew
// Install from a server the operator was about to provision. A failed container
// probe while Docker IS present stays that unknown outcome, and a container a
// privileged probe did observe is never reported as absent.

import (
	"context"
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/mtproxyl"
	"github.com/devops-igor/amnezia-nexus/internal/manager/naive"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
)

// allProtocolManagers wires every protocol manager the check reports on: the
// fixture's AWG and telemt managers plus the real Xray and Naive managers, so
// the response names awg, telemt, vless and naive.
func allProtocolManagers(t *testing.T, cmdFunc func(ctx context.Context, cmd string) (string, string, int, error)) (*Handlers, int64) {
	t.Helper()
	h, serverID := newDockerProbeServer(t, cmdFunc)
	h.xrayMgr = xray.NewXrayManager(h.sshPool)
	h.naiveMgr = naive.NewNaiveManager(h.sshPool)
	return h, serverID
}

// dockerAbsentHost models a host reachable over SSH with no Docker CLI: the
// probe and every container query fail the way a missing command does. The
// telemt host CLI is present and its own status query fails for the same
// reason, which is the shape the issue reported for all four protocols.
func dockerAbsentHost(_ context.Context, cmd string) (string, string, int, error) {
	switch {
	case strings.Contains(cmd, "docker --version"):
		return "", "bash: docker: command not found", 127, nil
	case strings.Contains(cmd, mtproxyl.DefaultCLIPath):
		if strings.Contains(cmd, "test -f") {
			return "found\n", "", 0, nil
		}
		return "", "docker: command not found", 127, nil
	case strings.Contains(cmd, "docker "):
		return "", "docker: command not found", 127, nil
	default:
		return "", "", 0, nil
	}
}

// dockerPresentFailingProbeHost models a Docker-equipped host whose container
// probes cannot answer: the CLI probe succeeds while every per-protocol query
// loses its connection.
func dockerPresentFailingProbeHost(_ context.Context, cmd string) (string, string, int, error) {
	switch {
	case strings.Contains(cmd, "docker --version"):
		return "Docker version 25.0.3, build 1\n", "", 0, nil
	case strings.Contains(cmd, mtproxyl.DefaultCLIPath):
		if strings.Contains(cmd, "test -f") {
			return "found\n", "", 0, nil
		}
		return "", "ssh: connection reset by peer", -1, errors.New("ssh: connection reset by peer")
	case strings.Contains(cmd, "docker "):
		return "", "ssh: connection reset by peer", -1, errors.New("ssh: connection reset by peer")
	default:
		return "", "", 0, nil
	}
}

// checkProtocolNames returns the protocol entries of a check response in
// sorted order, so a missing or extra protocol is reported by name.
func checkProtocolNames(t *testing.T, body map[string]any) []string {
	t.Helper()
	protocols, ok := body["protocols"].(map[string]any)
	if !ok {
		t.Fatalf("check response has no protocols map: %v", body)
	}
	names := make([]string, 0, len(protocols))
	for proto := range protocols {
		names = append(names, proto)
	}
	sort.Strings(names)
	return names
}

func assertDockerAbsentProtocolStatus(t *testing.T, body map[string]any) {
	t.Helper()
	for _, proto := range []string{"awg", "telemt", "vless", "naive"} {
		status := protocolStatus(t, body, proto)
		if _, unknown := status["status_unknown"]; unknown {
			t.Errorf("%s on a host without Docker = %v, want the observed absence, not status_unknown", proto, status)
		}
		if running, ok := status["container_running"].(bool); !ok || running {
			t.Errorf("%s on a host without Docker: container_running = %v, want false", proto, status["container_running"])
		}
		if state, _ := status["container_state"].(string); state != "absent" {
			t.Errorf("%s on a host without Docker: container_state = %v, want absent", proto, status["container_state"])
		}
		if len(status) != 2 {
			t.Errorf("%s on a host without Docker carries extra fields: %v", proto, status)
		}
	}
}

func assertDockerPresentUnknownProtocolStatus(t *testing.T, body map[string]any) {
	t.Helper()
	for _, proto := range []string{"awg", "telemt", "vless", "naive"} {
		status := protocolStatus(t, body, proto)
		if len(status) != 1 || status["status_unknown"] != true {
			t.Errorf("%s on a failed probe with Docker present = %v, want only the unknown marker", proto, status)
		}
	}
}

// TestServerCheckHandler_DockerAbsentHostReportsProtocolsNotInstalled proves the
// required outcome for a host whose unprivileged Docker CLI probe reports the
// CLI absent: connection ok, docker_installed false, and every protocol
// reported not installed with no status_unknown anywhere in the response.
func TestServerCheckHandler_DockerAbsentHostReportsProtocolsNotInstalled(t *testing.T) {
	h, serverID := allProtocolManagers(t, dockerAbsentHost)

	body := postServerCheck(t, h, serverID)

	if got := body["connection"]; got != "ok" {
		t.Fatalf("connection = %v, want ok: SSH itself answered on this host", got)
	}
	if got := body["docker_installed"]; got != false {
		t.Fatalf("docker_installed = %v, want false", got)
	}
	if _, refused := body["not_measured"]; refused {
		t.Fatalf("a listed host was refused as not measured: %v", body)
	}
	names := checkProtocolNames(t, body)
	if strings.Join(names, ",") != "awg,naive,telemt,vless" {
		t.Fatalf("protocol entries = %v, want one entry each for awg, telemt, vless and naive", names)
	}
	assertDockerAbsentProtocolStatus(t, body)

	// The operator-visible outcome: the shipped page module rendered from this
	// very response shows Not installed, keeps Install, and finishes as a
	// success instead of the partial-unknown error toast.
	dict := englishTranslations(t)
	page := renderPageAndActOnContainerControl(t, body, "vless", false)
	card := page.View.card("vless")
	if card.Title != dict["not_installed"] || card.Healthy || card.Start || card.Stop || card.Uninstall || !card.Install || card.InstallLabel != dict["install"] {
		t.Errorf("vless card rendered from the Docker-absent response = %+v, want Not installed with Install only", card)
	}
	if len(page.View.Toasts) != 1 || page.View.Toasts[0][0] != dict["check_done"] || page.View.Toasts[0][1] != "success" {
		t.Errorf("toasts for the Docker-absent response = %v, want the completion toast %q as a success (no partial-unknown error)", page.View.Toasts, dict["check_done"])
	}
}

// TestServerCheckHandler_DockerPresentFailedProbeStaysUnknown is the paired
// negative control: the same failed container probes on a host where the
// Docker CLI IS present must still report status_unknown for each protocol.
func TestServerCheckHandler_DockerPresentFailedProbeStaysUnknown(t *testing.T) {
	h, serverID := allProtocolManagers(t, dockerPresentFailingProbeHost)

	body := postServerCheck(t, h, serverID)

	if got := body["docker_installed"]; got != true {
		t.Fatalf("docker_installed = %v, want true", got)
	}
	names := checkProtocolNames(t, body)
	if strings.Join(names, ",") != "awg,naive,telemt,vless" {
		t.Fatalf("protocol entries = %v, want one entry each for awg, telemt, vless and naive", names)
	}
	assertDockerPresentUnknownProtocolStatus(t, body)
}

// TestServerCheckHandler_DockerAbsentHostKeepsAnObservedContainer is the
// positive control for the absence rule: the privileged path can reach a
// Docker the unprivileged CLI probe cannot, and a container it did observe is
// reported as observed rather than as the absence the probe implied. A live
// protocol must never be presented as an absent installation.
func TestServerCheckHandler_DockerAbsentHostKeepsAnObservedContainer(t *testing.T) {
	h, serverID := allProtocolManagers(t, issue724VersionFailProtocolOK())

	body := postServerCheck(t, h, serverID)

	awg := protocolStatus(t, body, "awg")
	if running, _ := awg["container_running"].(bool); !running {
		t.Errorf("awg observed running through the privileged path = %v, want container_running true", awg)
	}
}

// TestServerCheckHandler_InstalledHostSSHSessionLossStaysUnknown is the paired
// negative for a failed Docker probe: the same installed host answers healthy
// before and after, but the SSH connection refuses command sessions during the
// check. A probe that could not run is not absence, so every protocol must stay
// unknown and the page must withhold Install and claim only a partial check.
func TestServerCheckHandler_InstalledHostSSHSessionLossStaysUnknown(t *testing.T) {
	lost := false
	var failedCommands []string
	h, serverID := allProtocolManagers(t, func(_ context.Context, cmd string) (string, string, int, error) {
		if lost {
			failedCommands = append(failedCommands, cmd)
			return "", "", -1, ssh.ErrSessionUnavailable
		}
		switch {
		case cmd == "docker --version":
			return "Docker version 25.0.3, build 1", "", 0, nil
		case strings.Contains(cmd, "docker ps") && strings.Contains(cmd, "amnezia-xray"):
			return "amnezia-xray", "", 0, nil
		case strings.Contains(cmd, "test -f") && strings.Contains(cmd, mtproxyl.DefaultCLIPath):
			return "not_found", "", 0, nil
		default:
			return "", "", 0, nil
		}
	})

	before := postServerCheck(t, h, serverID)
	lost = true
	during := postServerCheck(t, h, serverID)
	lost = false
	after := postServerCheck(t, h, serverID)

	if len(failedCommands) < 5 || failedCommands[0] != "docker --version" {
		t.Fatalf("did not force the version operation and all four manager failures: %v", failedCommands)
	}
	for _, body := range []map[string]any{before, after} {
		if body["docker_installed"] != true {
			t.Fatalf("healthy same-host probe docker_installed = %v, want true", body["docker_installed"])
		}
		if running, _ := protocolStatus(t, body, "vless")["container_running"].(bool); !running {
			t.Fatalf("healthy same-host vless status = %v, want container_running true", protocolStatus(t, body, "vless"))
		}
	}
	for _, proto := range []string{"awg", "telemt", "vless", "naive"} {
		if got := protocolStatus(t, during, proto); len(got) != 1 || got["status_unknown"] != true {
			t.Errorf("%s during SSH session refusal = %v, want only the unknown marker, not observed absence", proto, got)
		}
	}

	views := renderServerCheckSequence(t, []pageCheckState{
		{State: "healthy", Body: before},
		{State: "session_loss", Body: during},
		{State: "recovered", Body: after},
	})
	dict := englishTranslations(t)
	for _, state := range []string{"healthy", "recovered"} {
		if !views[state].card("vless").Healthy {
			t.Fatalf("shipped page did not render the healthy vless card for %q: %+v", state, views[state])
		}
	}
	failed := views["session_loss"]
	card := failed.card("vless")
	if card.Title != dict["container_status_unknown"] || card.Install || card.Start || card.Stop || card.Uninstall {
		t.Errorf("unreadable existing VLESS installation rendered %+v, want Unknown with no action", card)
	}
	if len(failed.Toasts) != 1 || len(failed.Toasts[0]) != 2 ||
		failed.Toasts[0][0] != dict["check_partial_unknown"] || failed.Toasts[0][1] != "error" {
		t.Errorf("session refusal toasts = %v, want one partial-check error", failed.Toasts)
	}
}

// TestServerCheckHandler_PrivilegedAWGExistenceThenFailedStateStaysUnknown
// covers the sudo-only CLI case: the unprivileged probe reports the CLI absent
// (exit 127), the privileged AWG inventory then finds the container, and the
// follow-up running-state read fails. An existence already observed must not
// become an absent installation merely because its state could not be read.
func TestServerCheckHandler_PrivilegedAWGExistenceThenFailedStateStaysUnknown(t *testing.T) {
	failState := false
	h, serverID := allProtocolManagers(t, func(_ context.Context, cmd string) (string, string, int, error) {
		switch {
		case cmd == "docker --version":
			return "", "sh: docker: not found", 127, nil
		case strings.Contains(cmd, "docker ps -a") && strings.Contains(cmd, "amnezia-awg2"):
			return "amnezia-awg2", "", 0, nil
		case strings.Contains(cmd, "docker ps") && strings.Contains(cmd, "amnezia-awg2"):
			if failState {
				return "", "", -1, errors.New("synthetic state-query SSH failure")
			}
			return "", "", 0, nil
		default:
			return "", "", 0, nil
		}
	})

	before := postServerCheck(t, h, serverID)
	if before["docker_installed"] != false {
		t.Fatalf("unprivileged probe docker_installed = %v, want false", before["docker_installed"])
	}
	if exists, _ := protocolStatus(t, before, "awg")["container_exists"].(bool); !exists {
		t.Fatalf("sudo-only stopped-container control = %v, want container_exists true", protocolStatus(t, before, "awg"))
	}

	failState = true
	status := protocolStatus(t, postServerCheck(t, h, serverID), "awg")
	if len(status) != 1 || status["status_unknown"] != true {
		t.Errorf("sudo Docker inventory confirmed AWG exists but running query failed: got %v, want unknown, not absence", status)
	}
}
