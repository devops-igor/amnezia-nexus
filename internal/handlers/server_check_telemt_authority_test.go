package handlers

import (
	"context"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/mtproxyl"
)

// TestServerCheckHandler_RuntimeMissingKeepsTelemtOwnRunningAnswer is the
// positive inverse for Telemt's independent authority: the privileged Docker
// witness makes the three Docker managers absent without running their
// inventory, while Telemt's located CLI answers running and keeps its normal
// page controls. Docker absence never suppresses the Telemt manager's answer.
func TestServerCheckHandler_RuntimeMissingKeepsTelemtOwnRunningAnswer(t *testing.T) {
	mock := &testMockSSHClient{}
	mock.cmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
		switch {
		case isVersionProbe(cmd):
			return "", "sh: docker: not found", 127, nil
		case isTelemtLookup(cmd):
			return "found", "", 0, nil
		case isTelemtStatus(cmd):
			return `{"status":"running","port":443,"domain":"example.invalid"}`, "", 0, nil
		case strings.Contains(cmd, mtproxyl.DefaultSecretsPath):
			return "", "", 0, nil
		default:
			return unexpectedLaneCommand("login")(nil, cmd)
		}
	}
	mock.sudoCmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
		if isRuntimeProof(cmd) {
			return dockerRuntimeProofMarker + "\n", "", 0, nil
		}
		return unexpectedLaneCommand("privileged")(nil, cmd)
	}

	h, serverID := allProtocolManagers(t, mock)
	body := postServerCheck(t, h, serverID)

	if body["connection"] != "ok" || body["docker_installed"] != false {
		t.Fatalf("check answer = %v, want reachable host with legacy docker_installed false", body)
	}
	requireProtocolNames(t, body)
	for _, proto := range []string{"awg", "vless", "naive"} {
		assertRuntimeMissingStatus(t, body, proto)
	}
	telemt := protocolStatus(t, body, "telemt")
	if telemt["protocol"] != "telemt" || telemt["container_exists"] != true || telemt["container_running"] != true {
		t.Fatalf("telemt running answer = %v, want its own settled running payload preserved", telemt)
	}
	if _, unknown := telemt["status_unknown"]; unknown {
		t.Fatalf("telemt answer was replaced by unknown: %v", telemt)
	}

	run, sudo := mock.recordedCommands()
	requireLaneMatches(t, run, "login", "the telemt lookup", isTelemtLookup, 1)
	requireLaneMatches(t, run, "login", "the telemt status call", isTelemtStatus, 1)
	requireNoDockerInventory(t, run, "login")
	if len(sudo) != 1 || !isRuntimeProof(sudo[0]) {
		t.Errorf("privileged lane commands = %q, want only the fixed runtime witness", sudo)
	}
	requireProofOnPrivilegedLaneOnly(t, run, sudo)

	views := renderServerCheckSequence(t, []pageCheckState{{State: "telemt_running", Body: body}})
	dict := englishTranslations(t)
	view := views["telemt_running"]
	for _, proto := range []string{"awg", "vless", "naive"} {
		assertNotInstalledCard(t, view, proto, dict)
	}
	assertRunningCard(t, view, "telemt", dict)
	if card := view.card("telemt"); card.Install {
		t.Errorf("running telemt card must not offer Install: %+v", card)
	}
	assertCompleteToast(t, view, dict)
}
