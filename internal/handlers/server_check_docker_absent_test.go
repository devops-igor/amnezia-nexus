package handlers

// Server check protocol-state classification at the real handler and the
// shipped page.
//
// The check accepts exactly two producers of absence: a settled privileged
// fresh-host missing-runtime witness for the three Docker managers, or each
// protocol manager's own explicit error-free answer. Telemt always answers from
// its managed CLI lookup. Everything else is the protocol-scoped unknown marker
// that withholds actions and the completion toast.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/manager/mtproxyl"
	"github.com/devops-igor/amnezia-nexus/internal/manager/naive"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
	"github.com/devops-igor/amnezia-nexus/web"
)

// allProtocolManagers wires every protocol manager the check reports on: the
// fixture's AWG and telemt managers plus the real Xray and Naive managers, so
// the response names awg, telemt, vless and naive.
func allProtocolManagers(t *testing.T, mock *testMockSSHClient) (*Handlers, int64) {
	t.Helper()
	h, serverID := newDockerProbeServerWithMock(t, mock)
	h.xrayMgr = xray.NewXrayManager(h.sshPool)
	h.naiveMgr = naive.NewNaiveManager(h.sshPool)
	return h, serverID
}

func isTelemtLookup(cmd string) bool {
	return strings.Contains(cmd, "test -f") && strings.Contains(cmd, mtproxyl.DefaultCLIPath)
}

func isTelemtStatus(cmd string) bool {
	return strings.Contains(cmd, mtproxyl.DefaultCLIPath) && strings.Contains(cmd, "status --json")
}

func isVersionProbe(cmd string) bool {
	return cmd == dockerProbeCmd
}

func isRuntimeProof(cmd string) bool {
	return cmd == dockerRuntimeProofCmd
}

func requireLaneMatches(t *testing.T, lane []string, laneName, what string, match func(string) bool, want int) {
	t.Helper()
	got := 0
	for _, cmd := range lane {
		if match(cmd) {
			got++
		}
	}
	if got != want {
		t.Errorf("%s lane matched %s %d times, want %d; commands=%q", laneName, what, got, want, lane)
	}
}

func requireProofOnPrivilegedLaneOnly(t *testing.T, run, sudo []string) {
	t.Helper()
	requireLaneMatches(t, sudo, "privileged", "the runtime witness command", isRuntimeProof, 1)
	requireLaneMatches(t, run, "login", "the runtime witness command", isRuntimeProof, 0)
}

func requireNoDockerInventory(t *testing.T, lane []string, laneName string) {
	t.Helper()
	requireLaneMatches(t, lane, laneName, "a docker inventory query", func(cmd string) bool {
		return strings.Contains(cmd, "docker ps")
	}, 0)
}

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

func requireProtocolNames(t *testing.T, body map[string]any) {
	t.Helper()
	names := checkProtocolNames(t, body)
	if strings.Join(names, ",") != "awg,naive,telemt,vless" {
		t.Fatalf("protocol entries = %v, want one entry each for awg, naive, telemt and vless", names)
	}
}

func assertRuntimeMissingStatus(t *testing.T, body map[string]any, proto string) {
	t.Helper()
	status := protocolStatus(t, body, proto)
	if len(status) != 2 || status["container_running"] != false || status["container_state"] != "absent" {
		t.Errorf("%s on the runtime-missing route = %v, want exactly container_running=false and container_state=absent", proto, status)
	}
	for _, forbidden := range []string{"status_unknown", "container_exists"} {
		if _, present := status[forbidden]; present {
			t.Errorf("%s on the runtime-missing route carries %q: %v", proto, forbidden, status)
		}
	}
}

func assertUnknownOnly(t *testing.T, body map[string]any, proto string) {
	t.Helper()
	status := protocolStatus(t, body, proto)
	if len(status) != 1 || status["status_unknown"] != true {
		t.Errorf("%s = %v, want only the status_unknown marker", proto, status)
	}
	for _, forbidden := range []string{"container_running", "container_state", "container_exists", "error"} {
		if _, present := status[forbidden]; present {
			t.Errorf("%s Unknown carries %q: %v", proto, forbidden, status)
		}
	}
}

func assertTelemtNotFoundStatus(t *testing.T, body map[string]any) {
	t.Helper()
	status := protocolStatus(t, body, "telemt")
	want := map[string]any{
		"protocol":          "telemt",
		"container_exists":  false,
		"container_running": false,
	}
	if len(status) != len(want) {
		t.Errorf("telemt own not_found answer = %v, want exactly %v", status, want)
		return
	}
	for key, value := range want {
		if status[key] != value {
			t.Errorf("telemt own answer %s = %v, want %v; status=%v", key, status[key], value, status)
		}
	}
}

func assertStoppedStatus(t *testing.T, body map[string]any, proto string) {
	t.Helper()
	status := protocolStatus(t, body, proto)
	if status["container_running"] != false {
		t.Errorf("%s stopped status = %v, want container_running=false", proto, status)
	}
	if proto == "awg" {
		if exists, ok := status["container_exists"].(bool); !ok || !exists {
			t.Errorf("awg stopped status = %v, want explicit container_exists=true", status)
		}
		return
	}
	if state, _ := status["container_state"].(string); state != "stopped" {
		t.Errorf("%s stopped status = %v, want container_state=stopped", proto, status)
	}
}

func assertRunningStatus(t *testing.T, body map[string]any, proto string) {
	t.Helper()
	status := protocolStatus(t, body, proto)
	if status["container_running"] != true {
		t.Errorf("%s running status = %v, want container_running=true", proto, status)
	}
	switch proto {
	case "awg":
		if exists, ok := status["container_exists"].(bool); !ok || !exists {
			t.Errorf("awg running status = %v, want explicit container_exists=true", status)
		}
	case "vless", "naive":
		if state, _ := status["container_state"].(string); state != "running" {
			t.Errorf("%s running status = %v, want container_state=running", proto, status)
		}
	}
}

func assertNotInstalledCard(t *testing.T, view serverCheckView, proto string, dict map[string]string) {
	t.Helper()
	card := view.card(proto)
	if card.Title != dict["not_installed"] || !card.Install || card.InstallLabel != dict["install"] ||
		card.Start || card.Stop || card.Healthy || card.Uninstall {
		t.Errorf("%s absent card = %+v, want Not installed with Install only", proto, card)
	}
}

func assertUnknownCard(t *testing.T, view serverCheckView, proto string, dict map[string]string) {
	t.Helper()
	card := view.card(proto)
	if card.Title != dict["container_status_unknown"] || card.Install || card.Start || card.Stop ||
		card.Healthy || card.Uninstall || card.Connections {
		t.Errorf("%s unknown card = %+v, want Unknown with no actions", proto, card)
	}
}

func assertRunningCard(t *testing.T, view serverCheckView, proto string, dict map[string]string) {
	t.Helper()
	card := view.card(proto)
	if !card.Healthy || !card.Stop || !card.Connections || card.Start || card.Install ||
		card.Title != dict["run"] {
		t.Errorf("%s running card = %+v, want Running with its controls", proto, card)
	}
}

func assertStoppedStartCard(t *testing.T, view serverCheckView, proto string, dict map[string]string) {
	t.Helper()
	card := view.card(proto)
	if !card.Start || !card.Install || card.InstallLabel != dict["reinstall"] ||
		card.InstallLabel == dict["install"] || card.Stop || card.Healthy {
		t.Errorf("%s stopped card = %+v, want Start and Reinstall, never a fresh Install", proto, card)
	}
}

func assertCompleteToast(t *testing.T, view serverCheckView, dict map[string]string) {
	t.Helper()
	if len(view.Toasts) != 1 || len(view.Toasts[0]) != 2 ||
		view.Toasts[0][0] != dict["check_done"] || view.Toasts[0][1] != "success" {
		t.Errorf("toasts = %v, want exactly one completion success toast", view.Toasts)
	}
}

func assertPartialToast(t *testing.T, view serverCheckView, dict map[string]string) {
	t.Helper()
	if len(view.Toasts) != 1 || len(view.Toasts[0]) != 2 ||
		view.Toasts[0][0] != dict["check_partial_unknown"] || view.Toasts[0][1] != "error" {
		t.Errorf("toasts = %v, want exactly one partial-check error toast", view.Toasts)
	}
	for _, toast := range view.Toasts {
		if len(toast) > 0 && toast[0] == dict["check_done"] {
			t.Errorf("partial check must not claim completion: %v", view.Toasts)
		}
	}
}

// assertCheckPageTemplateAndCatalog ties the offline DOM harness to the
// shipped server page and English catalog: the card containers the harness
// mounts may not drift from the real template ids, and the labels it asserts
// exist in the shipped dictionary.
func assertCheckPageTemplateAndCatalog(t *testing.T) {
	t.Helper()
	templates, err := web.GetTemplatesSubFS()
	if err != nil {
		t.Fatalf("read templates: %v", err)
	}
	raw, err := fs.ReadFile(templates, "server.html")
	if err != nil {
		t.Fatalf("read server.html: %v", err)
	}
	page := string(raw)
	for _, proto := range presentationProtocols {
		for _, suffix := range []string{"-status", "-info", "-info-grid", "-actions", "-ctrl"} {
			want := fmt.Sprintf(`id="%s%s"`, proto, suffix)
			if !strings.Contains(page, want) {
				t.Errorf("server.html lacks %s required by the rendered check fixture", want)
			}
		}
	}
	for _, want := range []string{`id="serverStatus"`, `id="statusBadges"`, `id="checkBtn"`, `onclick="checkServer()"`} {
		if !strings.Contains(page, want) {
			t.Errorf("server.html lacks %s", want)
		}
	}
	dict := englishTranslations(t)
	for _, key := range []string{
		"not_installed", "install", "reinstall", "stop", "start_btn", "run",
		"container_status_unknown", "check_done", "check_partial_unknown",
		"ssh_ok", "docker_not_installed",
	} {
		if strings.TrimSpace(dict[key]) == "" {
			t.Errorf("English catalog lacks %q needed by the rendered check fixture", key)
		}
	}
}

func unexpectedLaneCommand(lane string) func(context.Context, string) (string, string, int, error) {
	return func(_ context.Context, cmd string) (string, string, int, error) {
		return "", "", -1, fmt.Errorf("unexpected %s-lane command", lane)
	}
}

// TestServerCheckHandler_DockerAbsentHostReportsProtocolsNotInstalled is the
// fresh provisioning target: the login-shell version probe misses Docker, the
// privileged proof settles the fixed missing-runtime marker, and Telemt's own
// managed-CLI lookup settles not_found. The three Docker inventories are not
// run; the page shows all four cards Not installed with Install and completes.
func TestServerCheckHandler_DockerAbsentHostReportsProtocolsNotInstalled(t *testing.T) {
	assertCheckPageTemplateAndCatalog(t)

	t.Run("fresh_host_all_answers_settle", func(t *testing.T) {
		mock := &testMockSSHClient{}
		mock.cmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
			switch {
			case isVersionProbe(cmd):
				return "", "sh: docker: not found", 127, nil
			case isTelemtLookup(cmd):
				return "not_found", "", 0, nil
			default:
				return unexpectedLaneCommand("login")(nil, cmd)
			}
		}
		mock.sudoCmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
			if isRuntimeProof(cmd) {
				return dockerRuntimeProofMarker + "\n", " \t\n", 0, nil
			}
			return unexpectedLaneCommand("privileged")(nil, cmd)
		}

		h, serverID := allProtocolManagers(t, mock)
		body := postServerCheck(t, h, serverID)

		if body["connection"] != "ok" || body["docker_installed"] != false {
			t.Fatalf("check answer = %v, want reachable host with legacy docker_installed false", body)
		}
		if _, refused := body["not_measured"]; refused {
			t.Fatalf("listed host was refused as not measured: %v", body)
		}
		requireProtocolNames(t, body)
		for _, proto := range []string{"awg", "vless", "naive"} {
			assertRuntimeMissingStatus(t, body, proto)
		}
		assertTelemtNotFoundStatus(t, body)

		run, sudo := mock.recordedCommands()
		requireLaneMatches(t, run, "login", "the version probe", isVersionProbe, 1)
		requireLaneMatches(t, run, "login", "the telemt managed-CLI lookup", isTelemtLookup, 1)
		requireNoDockerInventory(t, run, "login")
		if len(sudo) != 1 || !isRuntimeProof(sudo[0]) {
			t.Errorf("privileged lane commands = %q, want only the fixed runtime witness", sudo)
		}
		requireProofOnPrivilegedLaneOnly(t, run, sudo)

		views := renderServerCheckSequence(t, []pageCheckState{{State: "fresh", Body: body}})
		dict := englishTranslations(t)
		view := views["fresh"]
		for _, proto := range []string{"awg", "telemt", "vless", "naive"} {
			assertNotInstalledCard(t, view, proto, dict)
		}
		assertCompleteToast(t, view, dict)
	})

	// A present Telemt CLI whose own status call fails is an independent
	// native Read error: it stays Unknown even while the privileged Docker
	// witness makes the three Docker cards absent. It is never absorbed into
	// the Docker verdict.
	t.Run("present_telemt_cli_failed_status_stays_unknown", func(t *testing.T) {
		mock := &testMockSSHClient{}
		mock.cmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
			switch {
			case isVersionProbe(cmd):
				return "", "sh: docker: not found", 127, nil
			case isTelemtLookup(cmd):
				return "found", "", 0, nil
			case isTelemtStatus(cmd):
				return "", "mtproxyl status failed", 1, nil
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

		requireProtocolNames(t, body)
		for _, proto := range []string{"awg", "vless", "naive"} {
			assertRuntimeMissingStatus(t, body, proto)
		}
		assertUnknownOnly(t, body, "telemt")

		run, sudo := mock.recordedCommands()
		requireLaneMatches(t, run, "login", "the telemt status call", isTelemtStatus, 1)
		requireProofOnPrivilegedLaneOnly(t, run, sudo)

		views := renderServerCheckSequence(t, []pageCheckState{{State: "telemt_error", Body: body}})
		dict := englishTranslations(t)
		view := views["telemt_error"]
		for _, proto := range []string{"awg", "vless", "naive"} {
			assertNotInstalledCard(t, view, proto, dict)
		}
		assertUnknownCard(t, view, "telemt", dict)
		assertPartialToast(t, view, dict)
	})
}

// TestServerCheckHandler_DockerPresentFailedProbeStaysUnknown is the ordinary
// positive-login control: the version probe shows Docker and every manager
// inventory fails, so no protocol may be reported absent.
func TestServerCheckHandler_DockerPresentFailedProbeStaysUnknown(t *testing.T) {
	mock := &testMockSSHClient{}
	mock.cmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
		switch {
		case isVersionProbe(cmd):
			return "Docker version 25.0.3, build 1\n", "", 0, nil
		case isTelemtLookup(cmd):
			return "found", "", 0, nil
		case isTelemtStatus(cmd):
			return "", "ssh: connection reset by peer", -1, errors.New("ssh: connection reset by peer")
		default:
			return "", "", 0, nil
		}
	}
	mock.sudoCmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
		if strings.HasPrefix(cmd, "docker ps") {
			return "", "", -1, errors.New("ssh: connection reset by peer")
		}
		return "", "", 0, nil
	}

	h, serverID := allProtocolManagers(t, mock)
	body := postServerCheck(t, h, serverID)

	if body["docker_installed"] != true {
		t.Fatalf("docker_installed = %v, want true", body["docker_installed"])
	}
	requireProtocolNames(t, body)
	for _, proto := range []string{"awg", "telemt", "vless", "naive"} {
		assertUnknownOnly(t, body, proto)
	}
	run, sudo := mock.recordedCommands()
	requireLaneMatches(t, run, "login", "the runtime witness command", isRuntimeProof, 0)
	requireLaneMatches(t, sudo, "privileged", "the runtime witness command", isRuntimeProof, 0)
	requireLaneMatches(t, run, "login", "the version probe", isVersionProbe, 1)
}

// TestServerCheckHandler_DockerAbsentHostKeepsAnObservedContainer proves the
// manager answer still wins on a host where the log in-shell probe reports no
// Docker: a container the privileged inventory actually observes is reported
// in its measured state, never replaced by an inferred absence.
func TestServerCheckHandler_DockerAbsentHostKeepsAnObservedContainer(t *testing.T) {
	h, serverID := allProtocolManagers(t, &testMockSSHClient{cmdFunc: issue724VersionFailProtocolOK()})

	body := postServerCheck(t, h, serverID)

	if body["docker_installed"] != false {
		t.Fatalf("legacy version probe docker_installed = %v, want false", body["docker_installed"])
	}
	assertRunningStatus(t, body, "awg")
}

// TestServerCheckHandler_InstalledHostSSHSessionLossStaysUnknown is the
// session-refusal control: the SSH pool acquisition still succeeds, but every
// command session is refused, including the privileged witness if attempted.
// All four cards must stay Unknown with no action and a partial toast; the
// healthy state and its controls return before and after.
func TestServerCheckHandler_InstalledHostSSHSessionLossStaysUnknown(t *testing.T) {
	lost := false
	mock := &testMockSSHClient{}
	mock.cmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
		if lost {
			return "", "", -1, ssh.ErrSessionUnavailable
		}
		switch {
		case isVersionProbe(cmd):
			return "Docker version 25.0.3, build 1", "", 0, nil
		case isTelemtLookup(cmd):
			return "not_found", "", 0, nil
		default:
			return unexpectedLaneCommand("login")(nil, cmd)
		}
	}
	mock.sudoCmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
		if lost {
			return "", "", -1, ssh.ErrSessionUnavailable
		}
		if isRuntimeProof(cmd) {
			return "", "", 0, nil
		}
		if strings.Contains(cmd, xray.XrayContainerName) && containerStateProbe(cmd) {
			return xray.XrayContainerName, "", 0, nil
		}
		return "", "", 0, nil
	}

	h, serverID := allProtocolManagers(t, mock)
	assertHealthy := func(name string, body map[string]any) {
		t.Helper()
		if body["connection"] != "ok" || body["docker_installed"] != true {
			t.Fatalf("%s check = %v, want reachable host with Docker observed", name, body)
		}
		requireProtocolNames(t, body)
		assertRunningStatus(t, body, "vless")
		assertTelemtNotFoundStatus(t, body)
		awg := protocolStatus(t, body, "awg")
		if awg["container_exists"] != false || awg["container_running"] != false {
			t.Fatalf("%s awg status = %v, want explicit existence=false", name, awg)
		}
		assertUnknownOnlyNotPresent(t, awg, "awg")
		naive := protocolStatus(t, body, "naive")
		if naive["container_state"] != "absent" || naive["container_running"] != false {
			t.Fatalf("%s naive status = %v, want absent", name, naive)
		}
		assertUnknownOnlyNotPresent(t, naive, "naive")
	}
	before := postServerCheck(t, h, serverID)
	assertHealthy("healthy", before)

	mock.clearRecordedCommands()
	lost = true
	during := postServerCheck(t, h, serverID)
	lost = false
	run, sudo := mock.recordedCommands()
	requireProofOnPrivilegedLaneOnly(t, run, sudo)
	requireLaneMatches(t, run, "login", "the version probe", isVersionProbe, 1)
	requireLaneMatches(t, run, "login", "the telemt lookup", isTelemtLookup, 1)
	requireNoDockerInventory(t, run, "login")

	if during["connection"] != "ok" || during["docker_installed"] != false {
		t.Errorf("during refusal check = %v, want reachable host with legacy docker_installed false", during)
	}
	requireProtocolNames(t, during)
	for _, proto := range []string{"awg", "telemt", "vless", "naive"} {
		assertUnknownOnly(t, during, proto)
	}

	mock.clearRecordedCommands()
	after := postServerCheck(t, h, serverID)
	assertHealthy("recovery", after)

	views := renderServerCheckSequence(t, []pageCheckState{
		{State: "healthy", Body: before},
		{State: "session_loss", Body: during},
		{State: "recovered", Body: after},
	})
	dict := englishTranslations(t)
	for _, state := range []string{"healthy", "recovered"} {
		assertRunningCard(t, views[state], "vless", dict)
		for _, proto := range []string{"awg", "telemt", "naive"} {
			assertNotInstalledCard(t, views[state], proto, dict)
		}
		assertCompleteToast(t, views[state], dict)
	}
	failed := views["session_loss"]
	for _, proto := range []string{"awg", "telemt", "vless", "naive"} {
		assertUnknownCard(t, failed, proto, dict)
	}
	assertPartialToast(t, failed, dict)
}

// assertUnknownOnlyNotPresent records that a settled manager answer is not the
// unknown marker, without requiring the unknown shape itself.
func assertUnknownOnlyNotPresent(t *testing.T, status map[string]any, proto string) {
	t.Helper()
	if _, present := status["status_unknown"]; present {
		t.Errorf("%s settled answer carries status_unknown: %v", proto, status)
	}
}

// TestServerCheckHandler_SudoOnlyAWGExistenceThenFailedStateStaysUnknown
// covers the sudo-only CLI case where the privileged all-container inventory
// finds the AWG container and only the follow-up state read fails. The manager
// returns no status beside the error, so AWG is Unknown and offers no Install;
// a settled stopped read still offers Start/Reinstall, not a fresh Install.
func TestServerCheckHandler_SudoOnlyAWGExistenceThenFailedStateStaysUnknown(t *testing.T) {
	failState := false
	inventoryFound := 0
	stateFailed := 0
	mock := &testMockSSHClient{}
	mock.cmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
		switch {
		case isVersionProbe(cmd):
			return "", "sh: docker: not found", 127, nil
		case isTelemtLookup(cmd):
			return "not_found", "", 0, nil
		default:
			return unexpectedLaneCommand("login")(nil, cmd)
		}
	}
	mock.sudoCmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
		if isRuntimeProof(cmd) {
			return "", "", 0, nil
		}
		if containerInventoryProbe(cmd) && strings.Contains(cmd, "amnezia-awg2") {
			inventoryFound++
			return "amnezia-awg2\n", "", 0, nil
		}
		if containerStateProbe(cmd) && strings.Contains(cmd, "amnezia-awg2") {
			if failState {
				stateFailed++
				return "", "", -1, errors.New("synthetic state-query failure")
			}
			return "", "", 0, nil
		}
		return "", "", 0, nil
	}

	h, serverID := allProtocolManagers(t, mock)
	stoppedBody := postServerCheck(t, h, serverID)

	status := protocolStatus(t, stoppedBody, "awg")
	if status["container_exists"] != true || status["container_running"] != false {
		t.Fatalf("settled stopped awg status = %v, want container_exists=true and container_running=false", status)
	}
	assertTelemtNotFoundStatus(t, stoppedBody)
	stoppedRun, stoppedSudo := mock.recordedCommands()
	requireProofOnPrivilegedLaneOnly(t, stoppedRun, stoppedSudo)

	mock.clearRecordedCommands()
	failState = true
	during := postServerCheck(t, h, serverID)

	if inventoryFound < 2 || stateFailed != 1 {
		t.Fatalf("fixture did not observe existence then fail the state read: inventory=%d stateFailed=%d", inventoryFound, stateFailed)
	}
	assertUnknownOnly(t, during, "awg")
	assertTelemtNotFoundStatus(t, during)
	run, sudo := mock.recordedCommands()
	requireProofOnPrivilegedLaneOnly(t, run, sudo)
	requireLaneMatches(t, sudo, "privileged", "the failing state read", func(cmd string) bool {
		return containerStateProbe(cmd) && strings.Contains(cmd, "amnezia-awg2")
	}, 1)
	requireLaneMatches(t, sudo, "privileged", "the awg inventory", func(cmd string) bool {
		return containerInventoryProbe(cmd) && strings.Contains(cmd, "amnezia-awg2")
	}, 1)

	views := renderServerCheckSequence(t, []pageCheckState{
		{State: "stopped", Body: stoppedBody},
		{State: "state_failed", Body: during},
	})
	dict := englishTranslations(t)
	assertStoppedStartCard(t, views["stopped"], "awg", dict)
	assertUnknownCard(t, views["state_failed"], "awg", dict)
	for _, proto := range []string{"telemt", "vless", "naive"} {
		assertNotInstalledCard(t, views["state_failed"], proto, dict)
	}
	assertPartialToast(t, views["state_failed"], dict)
}

// TestServerCheckHandler_SudoOnlyDockerOutageStaysUnknown holds the login
// version probe at exit 127 across healthy, outage and recovery on the same
// sudo-only node. The privileged witness never reports missing; during the
// outage the first actual Docker inventory of each manager fails with a
// settled daemon or permission exit before any existence answer. The three
// Docker managers stay Unknown, Telemt answers its own not_found, the partial
// toast fires alone, and a stored protocol sentinel survives unchanged.
func TestServerCheckHandler_SudoOnlyDockerOutageStaysUnknown(t *testing.T) {
	for _, tc := range []struct {
		name       string
		permission bool
	}{
		{name: "daemon_exit_1"},
		{name: "permission_denied", permission: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outage := false
			proofCalls := 0
			proofRefused := false
			outageFailures := 0

			mock := &testMockSSHClient{}
			mock.cmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
				switch {
				case isVersionProbe(cmd):
					return "", "sh: docker: not found", 127, nil
				case isTelemtLookup(cmd):
					return "not_found", "", 0, nil
				default:
					return unexpectedLaneCommand("login")(nil, cmd)
				}
			}
			mock.sudoCmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
				if isRuntimeProof(cmd) {
					proofCalls++
					if outage && tc.permission {
						proofRefused = true
						return "", "sudo: a password is required", 1, nil
					}
					return "", "", 0, nil
				}
				if strings.HasPrefix(cmd, "docker ps") {
					if outage {
						outageFailures++
						if tc.permission {
							return "", "permission denied while trying to connect to the Docker daemon socket", 1, nil
						}
						return "", "Cannot connect to the Docker daemon at unix:///var/run/docker.sock", 1, nil
					}
					switch {
					case containerInventoryProbe(cmd) && strings.Contains(cmd, "amnezia-awg2"):
						return "amnezia-awg2\n", "", 0, nil
					case containerInventoryProbe(cmd):
						return "", "", 0, nil
					case containerStateProbe(cmd) && strings.Contains(cmd, "amnezia-awg2"):
						return "Up 5 minutes", "", 0, nil
					case containerStateProbe(cmd) && strings.Contains(cmd, xray.XrayContainerName):
						return xray.XrayContainerName, "", 0, nil
					case containerStateProbe(cmd) && strings.Contains(cmd, naive.NaiveContainerName):
						return naive.NaiveContainerName, "", 0, nil
					}
				}
				return "", "", 0, nil
			}

			h, serverID := allProtocolManagers(t, mock)
			ctx := context.Background()
			seeded := map[string]any{
				"vless": map[string]any{"installed": true, "sentinel": "keep-me-unchanged"},
			}
			if err := h.db.UpdateServerProtocols(ctx, serverID, seeded); err != nil {
				t.Fatalf("seed stored protocol: %v", err)
			}

			assertAllRunning := func(name string, body map[string]any) {
				t.Helper()
				if body["connection"] != "ok" || body["docker_installed"] != false {
					t.Fatalf("%s check = %v, want reachable host with legacy docker_installed false", name, body)
				}
				requireProtocolNames(t, body)
				for _, proto := range []string{"awg", "vless", "naive"} {
					assertRunningStatus(t, body, proto)
					if _, unknown := protocolStatus(t, body, proto)["status_unknown"]; unknown {
						t.Errorf("%s %s during %s was reported unknown: %v", proto, name, name, protocolStatus(t, body, proto))
					}
				}
				assertTelemtNotFoundStatus(t, body)
			}

			mock.clearRecordedCommands()
			healthy := postServerCheck(t, h, serverID)
			assertAllRunning("healthy", healthy)
			run, sudo := mock.recordedCommands()
			requireProofOnPrivilegedLaneOnly(t, run, sudo)
			requireLaneMatches(t, run, "login", "the version probe", isVersionProbe, 1)
			requireLaneMatches(t, run, "login", "the telemt lookup", isTelemtLookup, 1)
			requireNoDockerInventory(t, run, "login")

			storedBefore, err := h.db.GetServer(ctx, serverID)
			if err != nil || storedBefore == nil {
				t.Fatalf("read stored server before outage: %v", err)
			}
			snapshot, err := json.Marshal(storedBefore.Protocols)
			if err != nil {
				t.Fatalf("snapshot stored protocols: %v", err)
			}

			outage = true
			proofCalls = 0
			mock.clearRecordedCommands()
			during := postServerCheck(t, h, serverID)

			requireProtocolNames(t, during)
			for _, proto := range []string{"awg", "vless", "naive"} {
				assertUnknownOnly(t, during, proto)
			}
			assertTelemtNotFoundStatus(t, during)
			if proofCalls != 1 || !proofRefusedWhenRequired(tc.permission, proofRefused, proofCalls) {
				t.Errorf("privileged witness during outage: calls=%d refused=%v, want one unproven attempt", proofCalls, proofRefused)
			}
			if outageFailures != 3 {
				t.Errorf("first Docker inventories failing during outage = %d, want 3 (one per Docker manager)", outageFailures)
			}
			run, sudo = mock.recordedCommands()
			requireProofOnPrivilegedLaneOnly(t, run, sudo)
			requireLaneMatches(t, run, "login", "the version probe", isVersionProbe, 1)
			requireLaneMatches(t, run, "login", "the telemt lookup", isTelemtLookup, 1)
			requireNoDockerInventory(t, run, "login")
			if len(sudo) != 4 || !isRuntimeProof(sudo[0]) {
				t.Fatalf("outage privileged lane = %q, want the witness then exactly the three first inventories", sudo)
			}
			for _, cmd := range sudo[1:] {
				if !strings.HasPrefix(cmd, "docker ps") {
					t.Errorf("unexpected privileged command during outage: %q", cmd)
				}
			}
			if countMatching(sudo, func(cmd string) bool {
				return containerInventoryProbe(cmd) && (strings.Contains(cmd, xray.XrayContainerName) || strings.Contains(cmd, naive.NaiveContainerName))
			}) != 0 {
				t.Errorf("outage ran an all-container inventory after the first failure: %q", sudo)
			}

			storedAfter, err := h.db.GetServer(ctx, serverID)
			if err != nil || storedAfter == nil {
				t.Fatalf("read stored server after outage: %v", err)
			}
			afterSnapshot, err := json.Marshal(storedAfter.Protocols)
			if err != nil {
				t.Fatalf("snapshot stored protocols after outage: %v", err)
			}
			if string(afterSnapshot) != string(snapshot) {
				t.Errorf("stored protocols changed during outage:\nbefore=%s\nafter=%s", snapshot, afterSnapshot)
			}
			if sentinel := storedProtocolSentinel(storedAfter.Protocols, "vless"); sentinel != "keep-me-unchanged" {
				t.Errorf("stored vless sentinel = %q, want unchanged", sentinel)
			}

			outage = false
			mock.clearRecordedCommands()
			recovered := postServerCheck(t, h, serverID)
			assertAllRunning("recovery", recovered)

			views := renderServerCheckSequence(t, []pageCheckState{
				{State: "healthy", Body: healthy},
				{State: "outage", Body: during},
				{State: "recovery", Body: recovered},
			})
			dict := englishTranslations(t)
			for _, state := range []string{"healthy", "recovery"} {
				for _, proto := range []string{"awg", "vless", "naive"} {
					assertRunningCard(t, views[state], proto, dict)
				}
				assertNotInstalledCard(t, views[state], "telemt", dict)
				assertCompleteToast(t, views[state], dict)
			}
			outageView := views["outage"]
			for _, proto := range []string{"awg", "vless", "naive"} {
				assertUnknownCard(t, outageView, proto, dict)
			}
			assertNotInstalledCard(t, outageView, "telemt", dict)
			assertPartialToast(t, outageView, dict)
		})
	}
}

func proofRefusedWhenRequired(required, refused bool, calls int) bool {
	if !required {
		return calls == 1
	}
	return refused
}

func countMatching(commands []string, match func(string) bool) int {
	count := 0
	for _, cmd := range commands {
		if match(cmd) {
			count++
		}
	}
	return count
}

func storedProtocolSentinel(protocols map[string]any, proto string) string {
	entry, _ := protocols[proto].(map[string]any)
	sentinel, _ := entry["sentinel"].(string)
	return sentinel
}

// TestServerCheckHandler_PrivilegedDockerPreservesMeasuredAnswers is the
// complement of the outage control: with the same login exit 127 and a working
// privileged Docker context, one real answered running protocol, one stopped
// and one genuinely absent protocol keep their answers. Only the genuinely
// absent Docker manager and Telemt's own settled not_found offer Install; the
// check completes with exactly one success toast. It also proves that a raw
// privileged 127/empty stdout or a marker on a failed command is not a witness.
func TestServerCheckHandler_PrivilegedDockerPreservesMeasuredAnswers(t *testing.T) {
	t.Run("running_stopped_absent_answers_preserved", func(t *testing.T) {
		mock := &testMockSSHClient{}
		mock.cmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
			switch {
			case isVersionProbe(cmd):
				return "", "sh: docker: not found", 127, nil
			case isTelemtLookup(cmd):
				return "not_found", "", 0, nil
			default:
				return unexpectedLaneCommand("login")(nil, cmd)
			}
		}
		mock.sudoCmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
			if isRuntimeProof(cmd) {
				// Docker is present in the privileged context: the shell vetoes
				// the missing-runtime branch and prints no marker.
				return "", "", 0, nil
			}
			switch {
			case containerInventoryProbe(cmd) && strings.Contains(cmd, "amnezia-awg2"):
				return "amnezia-awg2\n", "", 0, nil
			case containerInventoryProbe(cmd):
				if strings.Contains(cmd, xray.XrayContainerName) {
					return xray.XrayContainerName + "\n", "", 0, nil
				}
				return "", "", 0, nil
			case containerStateProbe(cmd) && strings.Contains(cmd, "amnezia-awg2"):
				return "Up 2 hours", "", 0, nil
			case containerStateProbe(cmd) && strings.Contains(cmd, xray.XrayContainerName):
				return "", "", 0, nil
			case containerStateProbe(cmd) && strings.Contains(cmd, naive.NaiveContainerName):
				return "", "", 0, nil
			}
			return "", "", 0, nil
		}

		h, serverID := allProtocolManagers(t, mock)
		body := postServerCheck(t, h, serverID)

		if body["connection"] != "ok" || body["docker_installed"] != false {
			t.Fatalf("check answer = %v, want reachable host with legacy docker_installed false", body)
		}
		requireProtocolNames(t, body)
		assertRunningStatus(t, body, "awg")
		assertStoppedStatus(t, body, "vless")
		naive := protocolStatus(t, body, "naive")
		if naive["container_state"] != "absent" || naive["container_running"] != false {
			t.Errorf("naive measured absence = %v, want container_state=absent and container_running=false", naive)
		}
		assertTelemtNotFoundStatus(t, body)
		for _, proto := range []string{"awg", "vless", "naive", "telemt"} {
			if _, unknown := protocolStatus(t, body, proto)["status_unknown"]; unknown {
				t.Errorf("%s was reported unknown despite an explicit answer: %v", proto, protocolStatus(t, body, proto))
			}
		}
		run, sudo := mock.recordedCommands()
		requireProofOnPrivilegedLaneOnly(t, run, sudo)
		requireNoDockerInventory(t, run, "login")

		views := renderServerCheckSequence(t, []pageCheckState{{State: "mixed", Body: body}})
		dict := englishTranslations(t)
		view := views["mixed"]
		assertRunningCard(t, view, "awg", dict)
		assertStoppedStartCard(t, view, "vless", dict)
		assertNotInstalledCard(t, view, "naive", dict)
		assertNotInstalledCard(t, view, "telemt", dict)
		assertCompleteToast(t, view, dict)
	})

	for _, tc := range []struct {
		name    string
		stdout  string
		stderr  string
		code    int
		err     error
		wantErr bool
	}{
		{name: "raw_privileged_127", stdout: "", code: 127},
		{name: "raw_privileged_empty_stdout", stdout: "", code: 0},
		{name: "marker_on_failed_command", stdout: dockerRuntimeProofMarker + "\n", code: 1},
		{name: "marker_with_transport_error", stdout: dockerRuntimeProofMarker + "\n", code: 0, err: errors.New("ssh: timeout")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := &testMockSSHClient{}
			mock.cmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
				switch {
				case isVersionProbe(cmd):
					return "", "sh: docker: not found", 127, nil
				case isTelemtLookup(cmd):
					return "not_found", "", 0, nil
				default:
					return unexpectedLaneCommand("login")(nil, cmd)
				}
			}
			mock.sudoCmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
				if isRuntimeProof(cmd) {
					return tc.stdout, tc.stderr, tc.code, tc.err
				}
				if strings.HasPrefix(cmd, "docker ps") {
					return "", "Cannot connect to the Docker daemon", 1, nil
				}
				return "", "", 0, nil
			}

			h, serverID := allProtocolManagers(t, mock)
			body := postServerCheck(t, h, serverID)

			requireProtocolNames(t, body)
			for _, proto := range []string{"awg", "vless", "naive"} {
				assertUnknownOnly(t, body, proto)
			}
			assertTelemtNotFoundStatus(t, body)
			run, sudo := mock.recordedCommands()
			requireProofOnPrivilegedLaneOnly(t, run, sudo)

			views := renderServerCheckSequence(t, []pageCheckState{{State: "unproven", Body: body}})
			dict := englishTranslations(t)
			view := views["unproven"]
			for _, proto := range []string{"awg", "vless", "naive"} {
				assertUnknownCard(t, view, proto, dict)
			}
			assertNotInstalledCard(t, view, "telemt", dict)
			assertPartialToast(t, view, dict)
		})
	}
}
