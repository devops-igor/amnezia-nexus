package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

type telemtVerifyResponses struct {
	status     string
	statusCode int
	statusErr  error
	web        string
	webCode    int
	webErr     error
	ss         string
	ssCode     int
	ssErr      error
	cgroups    map[int]string
}

func telemtVerifyMock(responses telemtVerifyResponses) *testMockSSHClient {
	return &testMockSSHClient{
		cmdFunc: func(_ context.Context, cmd string) (string, string, int, error) {
			switch {
			case strings.Contains(cmd, "status --json"):
				return responses.status, "", responses.statusCode, responses.statusErr
			case strings.Contains(cmd, "web json"):
				return responses.web, "", responses.webCode, responses.webErr
			case strings.Contains(cmd, "ss -ltnp"):
				return responses.ss, "", responses.ssCode, responses.ssErr
			case strings.HasPrefix(cmd, "cat /proc/") && strings.HasSuffix(cmd, "/cgroup"):
				var pid int
				if _, err := fmt.Sscanf(cmd, "cat /proc/%d/cgroup", &pid); err == nil {
					if output, ok := responses.cgroups[pid]; ok {
						return output, "", 0, nil
					}
				}
				return "", "", 1, nil
			default:
				return "", "", 0, nil
			}
		},
	}
}

const (
	managedNginxCgroup = "0::/system.slice/mtproxyl-pq-nginx.service\n"
	distroNginxCgroup  = "0::/system.slice/nginx.service\n"
)

const telemtSSHeader = "State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\n"

func setupTelemtAppliedHandlerTest(t *testing.T, client *testMockSSHClient) (http.Handler, *database.DB, int64) {
	t.Helper()
	h, db, _ := setupTestHandlersWithMockSSH(t, client)
	serverID, err := db.CreateServer(context.Background(), &models.Server{
		Name:      "telemt-applied",
		Host:      "192.0.2.70",
		SSHUser:   "root",
		Protocols: map[string]any{"telemt": map[string]any{"installed": true}},
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	return setupFullServerRouter(h), db, serverID
}

type telemtSaveAnswer struct {
	Status    string `json:"status"`
	Outcome   string `json:"outcome"`
	Reason    string `json:"reason"`
	CheckedAt string `json:"checked_at"`
}

func performTelemtSave(t *testing.T, router http.Handler, serverID int64, config string) (telemtSaveAnswer, []byte) {
	t.Helper()
	w := performServerConfigSave(t, router, serverID, "telemt", config)
	if w.Code != http.StatusOK {
		t.Fatalf("telemt save = %d %s, want 200", w.Code, w.Body.String())
	}
	var answer telemtSaveAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &answer); err != nil {
		t.Fatalf("decode save answer %q: %v", w.Body.String(), err)
	}
	return answer, w.Body.Bytes()
}

func persistedTelemtSave(t *testing.T, db *database.DB, serverID int64) map[string]any {
	t.Helper()
	server, err := db.GetServer(context.Background(), serverID)
	if err != nil || server == nil {
		t.Fatalf("load server %d: %v", serverID, err)
	}
	protoMeta, _ := server.Protocols["telemt"].(map[string]any)
	saved, _ := protoMeta[telemtLastSaveKey].(map[string]any)
	if saved == nil {
		t.Fatalf("server %d holds no persisted telemt save outcome: %+v", serverID, server.Protocols)
	}
	return saved
}

func assertTelemtSavedOutcome(t *testing.T, answer telemtSaveAnswer, saved map[string]any, wantOutcome, reasonPart string) {
	t.Helper()
	if answer.Status != "ok" {
		t.Fatalf("answer status = %q, want ok", answer.Status)
	}
	if answer.Outcome != wantOutcome {
		t.Fatalf("answer outcome = %q, want %q (reason: %s)", answer.Outcome, wantOutcome, answer.Reason)
	}
	if reasonPart != "" && !strings.Contains(answer.Reason, reasonPart) {
		t.Fatalf("answer reason = %q, want it to contain %q", answer.Reason, reasonPart)
	}
	if saved["outcome"] != wantOutcome {
		t.Fatalf("persisted outcome = %v, want %q", saved["outcome"], wantOutcome)
	}
	if saved["reason"] != answer.Reason {
		t.Fatalf("persisted reason = %v, want the answered reason %q", saved["reason"], answer.Reason)
	}
	if saved["checked_at"] != answer.CheckedAt || answer.CheckedAt == "" {
		t.Fatalf("persisted checked_at = %v, answered %q; want the same non-empty timestamp", saved["checked_at"], answer.CheckedAt)
	}
}

func TestTelemtSaveReportsAppliedFromListeningSocket(t *testing.T) {
	config := "PROXY_PORT='8443'\n"
	client := telemtVerifyMock(telemtVerifyResponses{
		status: `{"status":"running","port":8443}`,
		web:    `{"enabled":false,"proxy_mode":"mtproto","mtproto_enabled":true,"frontend":"nginx","layout":"shared","public_port":8443,"proxy_port":8443,"listen_port":15080,"mtproxy_port":15443}`,
		ss:     telemtSSHeader + `LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=6))` + "\n",
	})
	router, db, serverID := setupTelemtAppliedHandlerTest(t, client)

	answer, body := performTelemtSave(t, router, serverID, config)
	saved := persistedTelemtSave(t, db, serverID)
	assertTelemtSavedOutcome(t, answer, saved, "applied", "MTProto listener on *:8443 with process mtproxyl-telemt")

	if got := string(client.uploadedFiles[telemtSettingsPath]); got != config {
		t.Fatalf("stored bytes = %q, want the submitted settings %q", got, config)
	}
	if len(body) == 0 || !bytes.Contains(body, []byte(`"outcome":"applied"`)) {
		t.Fatalf("save response does not carry the applied outcome: %s", body)
	}
}

func TestTelemtSaveReportsAppliedForWebTransport(t *testing.T) {
	config := "PROXY_MODE='web'\nWEB_PUBLIC_PORT='8443'\nWEB_LISTEN_PORT='15081'\n"
	client := telemtVerifyMock(telemtVerifyResponses{
		status: `{"status":"running","port":443}`,
		web:    `{"enabled":true,"proxy_mode":"web","mtproto_enabled":false,"frontend":"nginx","layout":"web","public_port":8443,"proxy_port":443,"listen_port":15081,"mtproxy_port":15443}`,
		ss: telemtSSHeader +
			`LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("nginx",pid=9,fd=4))` + "\n" +
			`LISTEN 0 4096 127.0.0.1:15081 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=7))` + "\n",
		cgroups: map[int]string{9: managedNginxCgroup},
	})
	router, db, serverID := setupTelemtAppliedHandlerTest(t, client)

	answer, _ := performTelemtSave(t, router, serverID, config)
	saved := persistedTelemtSave(t, db, serverID)
	assertTelemtSavedOutcome(t, answer, saved, "applied", "WEB public listener on *:8443 with process nginx")
	if !strings.Contains(answer.Reason, "WEB engine listener on 127.0.0.1:15081 with process mtproxyl-telemt") {
		t.Fatalf("applied reason omits the WEB engine listener: %s", answer.Reason)
	}
	if !strings.Contains(answer.Reason, "in unit "+managedFrontendUnitForTests) {
		t.Fatalf("applied reason omits the managed frontend attribution: %s", answer.Reason)
	}
}

// managedFrontendUnitForTests mirrors the verifier's unit identity so the
// handler oracle asserts the attribution bound into the operator reason.
const managedFrontendUnitForTests = "mtproxyl-pq-nginx.service"

func TestTelemtSaveStaleListenerIsNotApplied(t *testing.T) {
	config := "PROXY_PORT='8443'\n"
	// status/web json echo the newly saved settings, but the host still listens
	// on the old port: the socket truth is what must reject "applied".
	client := telemtVerifyMock(telemtVerifyResponses{
		status: `{"status":"running","port":8443}`,
		web:    `{"enabled":false,"proxy_mode":"mtproto","mtproto_enabled":true,"frontend":"nginx","layout":"shared","public_port":8443,"proxy_port":8443,"listen_port":15080,"mtproxy_port":15443}`,
		ss:     telemtSSHeader + `LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=6))` + "\n",
	})
	router, db, serverID := setupTelemtAppliedHandlerTest(t, client)

	answer, _ := performTelemtSave(t, router, serverID, config)
	saved := persistedTelemtSave(t, db, serverID)
	assertTelemtSavedOutcome(t, answer, saved, "not_applied", "no listener on intended MTProto listener *:8443")

	// The save's file-writing semantics are unchanged: the submitted bytes were
	// written even though the running service was not shown to use them.
	if got := string(client.uploadedFiles[telemtSettingsPath]); got != config {
		t.Fatalf("stored bytes = %q, want the submitted settings %q", got, config)
	}
}

func TestTelemtSaveWrongProcessIsNotApplied(t *testing.T) {
	client := telemtVerifyMock(telemtVerifyResponses{
		status: `{"status":"running","port":443}`,
		web:    `{"enabled":false,"proxy_mode":"mtproto","mtproto_enabled":true,"frontend":"nginx","layout":"shared","public_port":443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`,
		ss:     telemtSSHeader + `LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("nginx",pid=9,fd=4))` + "\n",
	})
	router, db, serverID := setupTelemtAppliedHandlerTest(t, client)

	answer, _ := performTelemtSave(t, router, serverID, "PROXY_PORT='443'\n")
	saved := persistedTelemtSave(t, db, serverID)
	assertTelemtSavedOutcome(t, answer, saved, "not_applied", `held by nginx, not the intended process "mtproxyl-telemt"`)
}

func TestTelemtSaveStoppedServiceIsNotApplied(t *testing.T) {
	client := telemtVerifyMock(telemtVerifyResponses{
		status: `{"status":"stopped","port":443}`,
	})
	router, db, serverID := setupTelemtAppliedHandlerTest(t, client)

	answer, _ := performTelemtSave(t, router, serverID, "PROXY_PORT='443'\n")
	saved := persistedTelemtSave(t, db, serverID)
	assertTelemtSavedOutcome(t, answer, saved, "not_applied", "not running")
}

func TestTelemtSaveUnreadableVerificationIsUnknown(t *testing.T) {
	client := telemtVerifyMock(telemtVerifyResponses{
		status:    "",
		statusErr: errors.New("connection reset"),
	})
	router, db, serverID := setupTelemtAppliedHandlerTest(t, client)

	answer, _ := performTelemtSave(t, router, serverID, "PROXY_PORT='443'\n")
	saved := persistedTelemtSave(t, db, serverID)
	assertTelemtSavedOutcome(t, answer, saved, "unknown", "could not read mtproxyl status --json")

	// The submitted bytes were still written; the outcome records only what the
	// panel could establish about the serving process.
	if got := string(client.uploadedFiles[telemtSettingsPath]); got != "PROXY_PORT='443'\n" {
		t.Fatalf("stored bytes = %q, want the submitted settings", got)
	}
}

func TestTelemtSaveUnsupportedVerificationShapeIsUnknown(t *testing.T) {
	client := telemtVerifyMock(telemtVerifyResponses{
		status: `{"status":"running","port":443}`,
	})
	router, db, serverID := setupTelemtAppliedHandlerTest(t, client)

	answer, _ := performTelemtSave(t, router, serverID, "MTPROXYL_MODE='reanimator'\n")
	saved := persistedTelemtSave(t, db, serverID)
	assertTelemtSavedOutcome(t, answer, saved, "unknown", "MTPROXYL_MODE is reanimator")
}

func TestTelemtSaveVerificationIsTimeBounded(t *testing.T) {
	previous := telemtSaveVerificationTimeout
	telemtSaveVerificationTimeout = 40 * time.Millisecond
	t.Cleanup(func() { telemtSaveVerificationTimeout = previous })

	mock := &testMockSSHClient{
		cmdFunc: func(ctx context.Context, cmd string) (string, string, int, error) {
			if strings.Contains(cmd, "status --json") {
				<-ctx.Done()
				return "", "", -1, ctx.Err()
			}
			return "", "", 0, nil
		},
	}
	router, db, serverID := setupTelemtAppliedHandlerTest(t, mock)

	started := time.Now()
	answer, _ := performTelemtSave(t, router, serverID, "PROXY_PORT='443'\n")
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("save waited %s on a 40ms verification bound", elapsed)
	}
	saved := persistedTelemtSave(t, db, serverID)
	assertTelemtSavedOutcome(t, answer, saved, "unknown", "timed out")
}

func TestTelemtSavePersistsTheLatestOutcome(t *testing.T) {
	client := telemtVerifyMock(telemtVerifyResponses{
		status: `{"status":"running","port":443}`,
		web:    `{"enabled":false,"proxy_mode":"mtproto","mtproto_enabled":true,"frontend":"nginx","layout":"shared","public_port":443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`,
		ss:     telemtSSHeader + `LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=6))` + "\n",
	})
	router, db, serverID := setupTelemtAppliedHandlerTest(t, client)

	first, _ := performTelemtSave(t, router, serverID, "PROXY_PORT='443'\n")
	firstSaved := persistedTelemtSave(t, db, serverID)
	assertTelemtSavedOutcome(t, first, firstSaved, "applied", "")

	client.cmdFunc = func(_ context.Context, cmd string) (string, string, int, error) {
		if strings.Contains(cmd, "status --json") {
			return "not json", "", 0, nil
		}
		return "", "", 0, nil
	}
	second, _ := performTelemtSave(t, router, serverID, "PROXY_PORT='8443'\n")
	secondSaved := persistedTelemtSave(t, db, serverID)
	assertTelemtSavedOutcome(t, second, secondSaved, "unknown", "readable service view")
}

func TestTelemtSaveStaleBindContradictionIsNotApplied(t *testing.T) {
	config := "PROXY_PORT='443'\nPROXY_BIND_IP='192.0.2.18'\n"
	client := telemtVerifyMock(telemtVerifyResponses{
		status: `{"status":"running","port":443}`,
		web:    `{"enabled":false,"proxy_mode":"mtproto","mtproto_enabled":true,"frontend":"nginx","layout":"shared","public_port":443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`,
		ss:     telemtSSHeader + `LISTEN 0 4096 192.0.2.17:443 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=6))` + "\n",
	})
	router, db, serverID := setupTelemtAppliedHandlerTest(t, client)

	answer, _ := performTelemtSave(t, router, serverID, config)
	saved := persistedTelemtSave(t, db, serverID)
	assertTelemtSavedOutcome(t, answer, saved, "not_applied", "intended MTProto listener 192.0.2.18:443 is bound at 192.0.2.17:443")
	if !strings.Contains(answer.Reason, "settings file was written") {
		t.Fatalf("not-applied detail does not state the next step: %s", answer.Reason)
	}
	if got := string(client.uploadedFiles[telemtSettingsPath]); got != config {
		t.Fatalf("stored bytes = %q, want the submitted settings %q", got, config)
	}
}

func TestTelemtSaveSamePortRuntimeSettingIsUnknown(t *testing.T) {
	config := "PROXY_PORT='443'\nPROXY_DOMAIN='new.example.test'\n"
	client := telemtVerifyMock(telemtVerifyResponses{
		status: `{"status":"running","port":443,"domain":"new.example.test"}`,
		web:    `{"enabled":false,"proxy_mode":"mtproto","mtproto_enabled":true,"frontend":"nginx","layout":"shared","public_port":443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`,
		ss:     telemtSSHeader + `LISTEN 0 4096 0.0.0.0:443 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=6))` + "\n",
	})
	router, db, serverID := setupTelemtAppliedHandlerTest(t, client)

	answer, _ := performTelemtSave(t, router, serverID, config)
	saved := persistedTelemtSave(t, db, serverID)
	assertTelemtSavedOutcome(t, answer, saved, "unknown", "PROXY_DOMAIN")
	if !strings.Contains(answer.Reason, "which the listening sockets cannot certify") {
		t.Fatalf("unknown detail does not say what could not be verified: %s", answer.Reason)
	}
	if !strings.Contains(answer.Reason, "restart MTProxyL") {
		t.Fatalf("unknown detail does not state the next step: %s", answer.Reason)
	}
}

func TestTelemtSaveUnrelatedWebOwnerIsNotApplied(t *testing.T) {
	config := "PROXY_MODE='web'\nWEB_DOMAIN='web.example.test'\nWEB_PUBLIC_PORT='8443'\n"
	client := telemtVerifyMock(telemtVerifyResponses{
		status: `{"status":"running","port":443}`,
		web:    `{"enabled":true,"proxy_mode":"web","mtproto_enabled":false,"frontend":"nginx","layout":"web","public_port":8443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`,
		ss: telemtSSHeader +
			`LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("caddy",pid=23,fd=8))` + "\n" +
			`LISTEN 0 4096 0.0.0.0:9443 0.0.0.0:* users:(("nginx",pid=9,fd=4))` + "\n" +
			`LISTEN 0 4096 127.0.0.1:15080 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=7))` + "\n",
	})
	router, db, serverID := setupTelemtAppliedHandlerTest(t, client)

	answer, _ := performTelemtSave(t, router, serverID, config)
	saved := persistedTelemtSave(t, db, serverID)
	assertTelemtSavedOutcome(t, answer, saved, "not_applied", `intended WEB public listener *:8443 is held by caddy, not the intended process "nginx"`)
}

func TestTelemtSaveWebPathChangeOnUnchangedSocketsIsUnknown(t *testing.T) {
	// Editing a valid WEB_BASE_PATH moves no socket, so the raw save must not
	// answer applied while the engine may still serve the old vhost. The
	// transport-only control is applied; adding the unverified WEB value turns
	// the outcome unknown and names the verified listeners.
	webView := `{"enabled":true,"proxy_mode":"web","mtproto_enabled":false,"frontend":"nginx","layout":"web","public_port":8443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443,"base_path":"newpath","base_path_saved":"newpath","path_supported":true}`
	sockets := telemtSSHeader +
		`LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("nginx",pid=9,fd=4))` + "\n" +
		`LISTEN 0 4096 127.0.0.1:15080 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=7))` + "\n"
	newClient := func() *testMockSSHClient {
		return telemtVerifyMock(telemtVerifyResponses{
			status:  `{"status":"running","port":443}`,
			web:     webView,
			ss:      sockets,
			cgroups: map[int]string{9: managedNginxCgroup},
		})
	}

	t.Run("transport-only settings stay applied", func(t *testing.T) {
		router, db, serverID := setupTelemtAppliedHandlerTest(t, newClient())
		answer, _ := performTelemtSave(t, router, serverID, "PROXY_MODE='web'\nWEB_PUBLIC_PORT='8443'\n")
		saved := persistedTelemtSave(t, db, serverID)
		assertTelemtSavedOutcome(t, answer, saved, "applied", "WEB public listener on *:8443 with process nginx in unit "+managedFrontendUnitForTests)
	})
	t.Run("changed base path with unchanged sockets is unknown", func(t *testing.T) {
		config := "PROXY_MODE='web'\nWEB_PUBLIC_PORT='8443'\nWEB_BASE_PATH='newpath'\n"
		client := newClient()
		router, db, serverID := setupTelemtAppliedHandlerTest(t, client)
		answer, _ := performTelemtSave(t, router, serverID, config)
		saved := persistedTelemtSave(t, db, serverID)
		assertTelemtSavedOutcome(t, answer, saved, "unknown", "WEB_BASE_PATH")
		if !strings.Contains(answer.Reason, "confirmed WEB public listener") {
			t.Fatalf("unknown reason does not state the verified listener part: %s", answer.Reason)
		}
		if !strings.Contains(answer.Reason, "which the listening sockets cannot certify") {
			t.Fatalf("unknown reason does not say what remains unverified: %s", answer.Reason)
		}
		if got := string(client.uploadedFiles[telemtSettingsPath]); got != config {
			t.Fatalf("stored bytes = %q, want the submitted settings %q", got, config)
		}
	})
}

func TestTelemtSaveUnrelatedSameNameNginxIsUnknown(t *testing.T) {
	// An unrelated distro nginx holds the proposed port while the managed
	// unit's nginx is still on its old port. The process name matches, so
	// attribution must fail closed to unknown.
	config := "PROXY_MODE='web'\nWEB_PUBLIC_PORT='8443'\n"
	client := telemtVerifyMock(telemtVerifyResponses{
		status: `{"status":"running","port":443}`,
		web:    `{"enabled":true,"proxy_mode":"web","mtproto_enabled":false,"frontend":"nginx","layout":"web","public_port":8443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`,
		ss: telemtSSHeader +
			`LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("nginx",pid=23,fd=8))` + "\n" +
			`LISTEN 0 4096 0.0.0.0:9443 0.0.0.0:* users:(("nginx",pid=9,fd=4))` + "\n" +
			`LISTEN 0 4096 127.0.0.1:15080 0.0.0.0:* users:(("mtproxyl-telemt",pid=41,fd=7))` + "\n",
		cgroups: map[int]string{23: distroNginxCgroup, 9: managedNginxCgroup},
	})
	router, db, serverID := setupTelemtAppliedHandlerTest(t, client)

	answer, _ := performTelemtSave(t, router, serverID, config)
	saved := persistedTelemtSave(t, db, serverID)
	assertTelemtSavedOutcome(t, answer, saved, "unknown", "could not be attributed to the managed frontend unit "+managedFrontendUnitForTests)
	if !strings.Contains(answer.Reason, "pid 23") {
		t.Fatalf("unknown reason does not name the unattributed process: %s", answer.Reason)
	}
}

func TestTelemtSaveConfiguredCaddyFrontendIsUnknown(t *testing.T) {
	// A valid Caddy selection is a topology this verifier does not cover, so
	// it is unknown rather than a definite not_applied.
	config := "PROXY_MODE='web'\nWEB_PUBLIC_PORT='8443'\nFRONT_SERVER='caddy'\n"
	client := telemtVerifyMock(telemtVerifyResponses{
		status: `{"status":"running","port":443}`,
		web:    `{"enabled":true,"proxy_mode":"web","mtproto_enabled":false,"frontend":"nginx","front":"caddy","layout":"web","public_port":8443,"proxy_port":443,"listen_port":15080,"mtproxy_port":15443}`,
		ss: telemtSSHeader +
			`LISTEN 0 4096 0.0.0.0:8443 0.0.0.0:* users:(("caddy",pid=24,fd=9))` + "\n",
	})
	router, db, serverID := setupTelemtAppliedHandlerTest(t, client)

	answer, _ := performTelemtSave(t, router, serverID, config)
	saved := persistedTelemtSave(t, db, serverID)
	assertTelemtSavedOutcome(t, answer, saved, "unknown", "does not cover the caddy WEB frontend")
	if answer.Outcome == "not_applied" {
		t.Fatalf("configured caddy was reported not_applied: %s", answer.Reason)
	}
}

func TestTelemtSaveOutcomePersistenceFailureIsVisible(t *testing.T) {
	config := "PROXY_PORT='443'\n"
	client := telemtVerifyMock(telemtVerifyResponses{
		status: `{"status":"stopped","port":443}`,
	})
	h, db, _ := setupTestHandlersWithMockSSH(t, client)
	serverID, err := db.CreateServer(context.Background(), &models.Server{
		Name:    "telemt-write-failure",
		Host:    "192.0.2.70",
		SSHUser: "root",
		Protocols: map[string]any{"telemt": map[string]any{
			"installed": true,
			"last_config_save": map[string]any{
				"outcome":    "applied",
				"reason":     "previous recorded outcome",
				"checked_at": "2026-12-13T00:00:00Z",
			},
		}},
	})
	if err != nil {
		t.Fatalf("CreateServer: %v", err)
	}
	h.updateServerProtocolsHook = func(_ context.Context, _ int64, _ map[string]any) error {
		return errors.New("fixture refused outcome write")
	}

	w := performServerConfigSave(t, setupFullServerRouter(h), serverID, "telemt", config)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("save with an unrecorded outcome = %d %s, want 500", w.Code, w.Body.String())
	}
	var body struct {
		Status    string `json:"status"`
		Error     string `json:"error"`
		Detail    string `json:"detail"`
		Outcome   string `json:"outcome"`
		Reason    string `json:"reason"`
		Persisted *bool  `json:"persisted"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode response %q: %v", w.Body.String(), err)
	}
	if body.Status != "error" || body.Error != "config_save_outcome_not_recorded" {
		t.Fatalf("response does not name the recording failure: %s", w.Body.String())
	}
	if body.Outcome != "not_applied" || !strings.Contains(body.Reason, "not running") {
		t.Fatalf("response lost the measured runtime outcome: %s", w.Body.String())
	}
	if body.Persisted == nil || *body.Persisted {
		t.Fatalf("response does not report persisted=false: %s", w.Body.String())
	}
	if !strings.Contains(body.Detail, "could not record") || !strings.Contains(body.Detail, "not_applied") {
		t.Fatalf("detail does not report both the failure and the runtime outcome: %q", body.Detail)
	}

	saved := persistedTelemtSave(t, db, serverID)
	if saved["outcome"] != "applied" || saved["reason"] != "previous recorded outcome" {
		t.Fatalf("stored outcome changed despite the refused write: %v", saved)
	}
	if got := string(client.uploadedFiles[telemtSettingsPath]); got != config {
		t.Fatalf("stored bytes = %q, want the submitted settings %q", got, config)
	}
}

func TestRawSaveForOtherProtocolsKeepsTheUnchangedAnswer(t *testing.T) {
	client := &testMockSSHClient{}
	router, _, serverID := setupTelemtAppliedHandlerTest(t, client)

	w := performServerConfigSave(t, router, serverID, models.ProtocolVLESS, testXrayConfig)
	if w.Code != http.StatusOK {
		t.Fatalf("vless save = %d %s, want 200", w.Code, w.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode vless answer: %v", err)
	}
	if _, present := body["outcome"]; present {
		t.Fatalf("non-telemt raw save gained an applied-state outcome: %s", w.Body.String())
	}
	if body["status"] != "ok" {
		t.Fatalf("vless save status = %v, want ok", body["status"])
	}
}
