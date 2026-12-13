package router

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/handlers"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func createPilotActors(t *testing.T, db *database.DB) {
	t.Helper()
	for _, role := range []models.UserRole{models.RoleAdmin, models.RoleSupport, models.RoleUser} {
		actor := "pilot-" + string(role)
		if _, err := db.CreateUser(t.Context(), &models.User{ID: actor, Username: actor, Role: role, Enabled: true}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDNSPilotRawConfigIngressRefusals(t *testing.T) {
	f := newPilotFixture(t, false)
	intent := defaultPilotIntent()
	body := intent.body(t, "submit", '2')
	for _, tc := range []struct {
		name string
		path string
		body string
		code string
	}{
		{"null tag", pilotSave, `{"protocol":"dns","dns":null,"config":"legacy"}`, "dns_invalid"},
		{"folded tag", pilotSave, strings.Replace(body, `"dns":`, `"dnſ":`, 1), "dns_invalid"},
		{"ambiguous tag", pilotSave, `{"DNS":null,` + body[1:], "dns_invalid"},
		{"duplicate protocol", pilotSave, `{"protocol":"awg",` + body[1:], "dns_invalid"},
		{"legacy alias collision", pilotSave, `{"protocol":"dns","Protocol":"awg","config":"legacy"}`, "dns_invalid"},
		{"wrong version", pilotSave, strings.Replace(body, `"version":1`, `"version":2`, 1), "dns_invalid"},
		{"fraction version", pilotSave, strings.Replace(body, `"version":1`, `"version":1.0`, 1), "dns_invalid"},
		{"null field", pilotSave, strings.Replace(body, `"expected_ipv4":"192.0.2.6"`, `"expected_ipv4":null`, 1), "dns_invalid"},
		{"client candidate", pilotSave, strings.Replace(body, `"expected_ipv4"`, `"candidate":"zone","expected_ipv4"`, 1), "dns_invalid"},
		{"client digest", pilotSave, strings.Replace(body, `"expected_ipv4"`, `"candidate_sha256":"`+strings.Repeat("a", 64)+`","expected_ipv4"`, 1), "dns_invalid"},
		{"wrong route", pilotRead, body, "dns_invalid"},
		{"snapshot cut", pilotRead, `{"protocol":"dns","dns":{"version":1,"kind":"snapshot","request_id":"` + strings.Repeat("1", 32) + `"}}`, "dns_invalid"},
		{"top-level config", pilotSave, `{"config":"legacy",` + body[1:], "dns_invalid"},
		{"duplicate nested field", pilotSave, strings.Replace(body, `"version":1`, `"version":1,"version":1`, 1), "dns_invalid"},
		{"case nested field", pilotSave, strings.Replace(body, `"kind"`, `"Kind"`, 1), "dns_invalid"},
		{"request ID reused as operation ID", pilotSave, strings.Replace(body, strings.Repeat("2", 32), pilotOperation, 1), "dns_invalid"},
		{"invalid apex address", pilotSave, strings.Replace(body, `"expected_ipv4":"192.0.2.6"`, `"expected_ipv4":"203.0.113.999"`, 1), "dns_invalid"},
		{"trailing object", pilotSave, body + `{}`, "validation_failed"},
		{"invalid UTF-8", pilotSave, body + "\xff", "validation_failed"},
		{"body over limit", pilotSave, body + strings.Repeat(" ", 1<<20), "validation_failed"},
		{"not an object", pilotRead, `null`, "validation_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pilotResponse(t, f.call(t, tc.path, tc.body), 400, tc.code)
		})
	}
	for _, path := range []string{pilotSave, pilotRead} {
		w := f.call(t, path, `{"Protocol":"dns","config":"legacy"}`)
		pilotResponse(t, w, 409, "dns_editor_refresh_required")
	}
	w := pilotCall(t, f.r, f.row.ID+1, pilotSave, body, models.RoleAdmin, true)
	checkPilotReply(t, w, 503, "dns_not_submitted", f.row.ID+1, intent, '2', "error")
	wrongIncarnation := intent
	wrongIncarnation.incarnation = strings.Repeat("3", 32)
	w = f.call(t, pilotRead, wrongIncarnation.body(t, "receipt", '2'))
	checkPilotReply(t, w, 503, "dns_status_unavailable", f.row.ID, wrongIncarnation, '2', "error")
	if f.peer.connections.Load() != 0 {
		t.Fatal("a refused request reached the SSH peer")
	}
}

func TestDNSPilotAuthAndLegacySibling(t *testing.T) {
	f := newPilotFixture(t, false)
	intent := defaultPilotIntent()
	for _, tc := range []struct {
		role   models.UserRole
		csrf   bool
		status int
	}{{"", true, 401}, {models.RoleUser, true, 403}, {models.RoleSupport, true, 403}, {models.RoleAdmin, false, 403}} {
		for _, kind := range []string{"receipt", "submit"} {
			path := pilotRead
			if kind == "submit" {
				path = pilotSave
			}
			w := pilotCall(t, f.r, f.row.ID, path, intent.body(t, kind, '2'), tc.role, tc.csrf)
			pilotResponse(t, w, tc.status, "")
		}
	}
	if f.peer.connections.Load() != 0 {
		t.Fatal("a refused actor reached the SSH peer")
	}
	sibling := createPilotRow(t, f.db, &models.Server{Name: "legacy", Host: "192.0.2.30", SSHPort: 22, SSHUser: "root"})
	remote := &rbacMockSSH{files: make(map[string][]byte)}
	r := NewRouterWithDeps(handlers.Dependencies{Config: f.cfg, DB: f.db, SSHPool: &rbacMockSSHPool{client: remote}})
	w := pilotCall(t, r, sibling, pilotRead, `{"Protocol":"dns","unrelated":true}`, models.RoleSupport, true)
	if got := pilotResponse(t, w, 200, "")["config"]; got != "sample config content" {
		t.Fatalf("legacy read changed: %v", got)
	}
	w = pilotCall(t, r, sibling, pilotSave, `{"protocol":"dns","config":"legacy content"}`, models.RoleSupport, true)
	pilotResponse(t, w, 200, "")
	path, _ := models.ConfigPathForProtocol("dns")
	if got := string(remote.files[path]); got != "legacy content" || len(remote.files) != 1 {
		t.Fatalf("legacy save did not perform the same write: %q", got)
	}
	w = pilotCall(t, r, f.row.ID, pilotRead, `{"protocol":"telemt"}`, models.RoleSupport, true)
	pilotResponse(t, w, 200, "")
	var old models.ServerConfigSaveRequest
	if err := json.Unmarshal([]byte(intent.body(t, "submit", '2')), &old); err != nil || old.Validate() == nil {
		t.Fatal("old DTO would not independently reject managed submit")
	}
}

func TestDNSPilotBlocksLegacyLifecycleAndIdentity(t *testing.T) {
	f := newPilotFixture(t, false)
	for _, tc := range []struct{ path, body string }{
		{"install", `{"protocol":"dns","port":"53"}`}, {"uninstall", `{"protocol":"dns"}`}, {"container/toggle", `{"protocol":"dns"}`},
		{"container/toggle", `{"protocol":"dns","action":"stop"}`}, {"container/toggle", `{"protocol":"dns","action":"start"}`},
		{"clear", `{}`}, {"host", `{"host":"192.0.2.31"}`}, {"PATCH host", `{"host":"192.0.2.31"}`}, {"delete?force=true", `{}`},
	} {
		pilotResponse(t, f.call(t, tc.path, tc.body), 409, "dns_legacy_action_disabled")
	}
	w := f.call(t, "check", `{}`)
	check := pilotResponse(t, w, 200, "")
	if len(check) != 2 || check["reason"] != "dns_pilot_container_check_disabled" || check["not_measured"] != true {
		t.Fatalf("check did not report unmeasured: %v", check)
	}
	row, err := f.db.GetServer(t.Context(), f.row.ID)
	if err != nil || row == nil || row.Host != f.row.Host || f.peer.connections.Load() != 0 {
		t.Fatal("legacy action changed the row or reached SSH")
	}
}

func TestDNSPilotAuditUsesSafeClassifications(t *testing.T) {
	f := newPilotFixture(t, false)
	file, err := os.Create(filepath.Join(t.TempDir(), "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = file.Close() })
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(file, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	intent := defaultPilotIntent()
	pilotResponse(t, f.call(t, pilotSave, intent.body(t, "submit", '2')), 202, "")
	f.peer.configure(func(p *dnsDockerPeer) { p.dropped = 1 })
	unknown := pilotIntent{operation: strings.Repeat("d", 32), base: fmt.Sprintf("%032x", f.operation(t, intent.operation).Serial), incarnation: pilotIncarnation, ipv4: "198.51.100.5"}
	pilotResponse(t, f.call(t, pilotSave, unknown.body(t, "submit", '3')), 503, "dns_outcome_unknown")
	changed := intent
	changed.ipv4 = "198.51.100.6"
	pilotResponse(t, f.call(t, pilotSave, changed.body(t, "submit", '4')), 409, "dns_id_conflict")
	pilotResponse(t, f.call(t, pilotRead, intent.body(t, "receipt", '5')), 200, "")

	log, err := os.ReadFile(file.Name())
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{intent.operation: true, unknown.operation: true}
	var results []string
	for _, entry := range bytes.Split(bytes.TrimSpace(log), []byte("\n")) {
		var fields map[string]any
		if err := json.Unmarshal(entry, &fields); err != nil {
			t.Fatal(err)
		}
		if fields["event"] != "server.dns_config_submit" {
			continue
		}
		operation, _ := fields["operation_id"].(string)
		if fields["actor"] != "pilot-admin" || !known[operation] || fields["server_id"] != float64(f.row.ID) {
			t.Fatalf("audit lost attribution: %s", entry)
		}
		for _, forbidden := range []string{"candidate", "expected_ipv4", "198.51.100", "192.0.2.6"} {
			if bytes.Contains(entry, []byte(forbidden)) {
				t.Fatalf("audit included configuration data: %s", entry)
			}
		}
		result, _ := fields["result"].(string)
		reason, _ := fields["reason"].(string)
		results = append(results, result+":"+reason)
	}
	if got := strings.Join(results, ","); got != "accepted:new,unknown:dns_outcome_unknown,refused:id_conflict" {
		t.Fatalf("wrong audit sequence: %s", got)
	}
}
