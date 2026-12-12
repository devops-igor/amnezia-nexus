package router

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/config"
	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/handlers"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	gossh "golang.org/x/crypto/ssh"
)

const (
	pilotIncarnation = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	pilotOperation   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	pilotBase        = "cccccccccccccccccccccccccccccccc"
	pilotCandidate   = "  # café\r\nlocal-data: \"fixture.test. A 192.0.2.6\""
	pilotRead        = "server_config"
	pilotSave        = "server_config/save"
)

func pilotBody(t *testing.T, kind string, request byte, candidate string) string {
	t.Helper()
	fields := map[string]any{
		"version": 1, "kind": kind, "request_id": strings.Repeat(string(request), 32), "incarnation": pilotIncarnation,
		"operation_id": pilotOperation, "base_token": pilotBase, "candidate_sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(candidate))),
		"expected_ipv4": "192.0.2.6",
	}
	if kind == "submit" {
		fields["candidate"] = candidate
	}
	body, err := json.Marshal(map[string]any{"protocol": "dns", "dns": fields})
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func pilotCall(t *testing.T, r http.Handler, id int64, path, body string, role models.UserRole, csrf bool) *httptest.ResponseRecorder {
	t.Helper()
	const token = "fixture-csrf"
	method, path, _ := strings.Cut(path, " ")
	if path == "" {
		method, path = http.MethodPost, method
	}
	req := httptest.NewRequest(method, fmt.Sprintf("/api/servers/%d/%s", id, path), strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: middleware.CSRFCookieName, Value: token})
	if csrf {
		req.Header.Set(middleware.CSRFHeaderName, token)
	}
	ctx := middleware.WithCSRFToken(t.Context(), token)
	if role != "" {
		actor := "pilot-" + string(role)
		ctx = middleware.WithSession(ctx, &models.SessionData{Role: role, UserID: actor, Username: actor})
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req.WithContext(ctx))
	return w
}

func pilotResponse(t *testing.T, w *httptest.ResponseRecorder, status int, code string) map[string]any {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status = %d want %d: %s", w.Code, status, w.Body.String())
	}
	var response map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if code != "" && response["error"] != code {
		t.Errorf("error = %v want %s", response["error"], code)
	}
	return response
}

func checkPilotReply(t *testing.T, w *httptest.ResponseRecorder, status int, code string, id int64, request byte, result string) map[string]any {
	t.Helper()
	response := pilotResponse(t, w, status, code)
	dns, ok := response["dns"].(map[string]any)
	if !ok || response["server_id"] != strconv.FormatInt(id, 10) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("managed envelope missing or incorrect: %v", response)
	}
	want := map[string]any{"version": float64(1), "result": result, "request_id": strings.Repeat(string(request), 32),
		"operation_id": pilotOperation, "base_token": pilotBase, "incarnation": pilotIncarnation, "expected_ipv4": "192.0.2.6"}
	for key, value := range want {
		if dns[key] != value {
			t.Errorf("dns.%s = %v, want %v", key, dns[key], value)
		}
	}
	return dns
}

func createPilotRow(t *testing.T, db *database.DB, row *models.Server) int64 {
	t.Helper()
	id, err := db.CreateServer(t.Context(), row)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func pilotPutPin(t *testing.T, db *database.DB, id int64, pin string) {
	t.Helper()
	if err := db.SaveKnownHostFingerprint(t.Context(), id, pin); err != nil {
		t.Fatal(err)
	}
}

type pilotFixture struct {
	peer *dnsWirePeer
	db   *database.DB
	r    http.Handler
	pool *ssh.SSHClientPool
	cfg  *config.Config
	row  *models.Server
}

func newPilotFixture(t *testing.T, allowNone bool) pilotFixture {
	t.Helper()
	db, cfg := setupTestRouterDB(t)
	createPilotActors(t, db)
	signer, private := newDNSFixtureKey(t)
	peer := startDNSWirePeer(t, signer.PublicKey(), allowNone)
	row := &models.Server{Name: "pilot", Host: "127.0.0.1", SSHPort: peer.port, SSHUser: "dns-fixture", SSHKey: private}
	row.ID = createPilotRow(t, db, row)
	cfg.DNSPilot = config.DNSPilotEnrollment{ServerID: row.ID, Host: row.Host, Port: row.SSHPort, User: row.SSHUser,
		ClientKeyFingerprint: gossh.FingerprintSHA256(signer.PublicKey()), HostKeyPin: peer.pin, Incarnation: pilotIncarnation}
	pilotPutPin(t, db, row.ID, peer.pin)
	pool := ssh.NewSSHClientPool(ssh.PoolConfig{}, db)
	t.Cleanup(func() { _ = pool.Close() })
	r := NewRouterWithDeps(handlers.Dependencies{Config: cfg, DB: db, SSHPool: pool})
	return pilotFixture{peer: peer, db: db, r: r, pool: pool, cfg: cfg, row: row}
}

func (f pilotFixture) call(t *testing.T, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	return pilotCall(t, f.r, f.row.ID, path, body, models.RoleAdmin, true)
}

func TestDNSPilotRealRoutesAndFrames(t *testing.T) {
	f := newPilotFixture(t, false)
	legacy, err := f.pool.Get(t.Context(), f.row)
	if err != nil {
		t.Fatal(err)
	}
	receipt := pilotBody(t, "receipt", '1', pilotCandidate)
	w := f.call(t, pilotRead, receipt)
	checkPilotReply(t, w, 200, "", f.row.ID, '1', "receipt_not_observed")
	if f.peer.connections.Load() != 2 || f.pool.Len() != 2 {
		t.Fatal("receipt did not use a separate strict transport beside the warm legacy entry")
	}
	if again, err := f.pool.Get(t.Context(), f.row); err != nil || again != legacy {
		t.Fatal("strict checkout replaced or promoted the legacy entry")
	}

	for _, step := range []struct {
		request   byte
		admission string
	}{{'2', "new"}, {'3', "replay"}} {
		w := f.call(t, pilotSave, pilotBody(t, "submit", step.request, pilotCandidate))
		dns := checkPilotReply(t, w, 202, "", f.row.ID, step.request, "accepted")
		if dns["admission"] != step.admission || len(dns) != 10 {
			t.Fatalf("submit leaked a state or misclassified admission: %v", dns)
		}
		frame, count := f.peer.observation()
		want := fmt.Sprintf("NEXUS-DNS/1 submit %s %s %s %s %x 192.0.2.6 %d\n%s", strings.Repeat(string(step.request), 32),
			pilotIncarnation, pilotOperation, pilotBase, sha256.Sum256([]byte(pilotCandidate)), len(pilotCandidate), pilotCandidate)
		if frame != want || count != 1 {
			t.Fatalf("peer observed frame %q and %d admissions", frame, count)
		}
	}
	w = f.call(t, pilotRead, pilotBody(t, "receipt", '4', pilotCandidate))
	dns := checkPilotReply(t, w, 200, "", f.row.ID, '4', "operation")
	if dns["state"] != "verified" || dns["verified_revision"] != "fixture-v1" || dns["admission"] != nil {
		t.Fatalf("by-ID disposition malformed: %v", dns)
	}
	frame, count := f.peer.observation()
	want := fmt.Sprintf("NEXUS-DNS/1 receipt %s %s %s %s %x 192.0.2.6\n", strings.Repeat("4", 32),
		pilotIncarnation, pilotOperation, pilotBase, sha256.Sum256([]byte(pilotCandidate)))
	if frame != want || count != 1 || f.peer.connections.Load() != 2 || f.peer.execs.Load() != 4 {
		t.Fatalf("receipt was not a single no-payload lookup over the warm strict connection: %q", frame)
	}
	w = f.call(t, pilotSave, pilotBody(t, "submit", '5', pilotCandidate+"\n"))
	checkPilotReply(t, w, 409, "dns_id_conflict", f.row.ID, '5', "refused")
}

func TestDNSPilotDoesNotInferAdmissionFromSSH(t *testing.T) {
	for _, tc := range []struct {
		name string
		id   byte
	}{
		{"unread exit", 'd'}, {"wrong correlation", 'e'}, {"nonzero observed exit", 'f'}, {"submit state", '9'}, {"oversized raw output", '8'},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPilotFixture(t, false)
			w := f.call(t, pilotSave, pilotBody(t, "submit", tc.id, pilotCandidate))
			checkPilotReply(t, w, 503, "dns_outcome_unknown", f.row.ID, tc.id, "error")
			if _, count := f.peer.observation(); count != 1 || f.peer.execs.Load() != 1 {
				t.Fatalf("unknown outcome did not correspond to exactly one modeled admission: %d", count)
			}
			w = f.call(t, pilotRead, pilotBody(t, "receipt", '7', pilotCandidate))
			checkPilotReply(t, w, 200, "", f.row.ID, '7', "operation")
		})
	}
}

func TestDNSPilotExplicitExecRefusalIsNotUnknown(t *testing.T) {
	f := newPilotFixture(t, false)
	f.peer.rejectExec.Store(true)
	w := f.call(t, pilotSave, pilotBody(t, "submit", '2', pilotCandidate))
	checkPilotReply(t, w, 503, "dns_not_submitted", f.row.ID, '2', "error")
	if frame, admissions := f.peer.observation(); frame != "" || admissions != 0 || f.peer.execs.Load() != 1 {
		t.Fatal("expected one explicit refusal and zero framed submissions")
	}
}

func TestDNSPilotStrictCheckoutRefusals(t *testing.T) {
	for _, tc := range []struct {
		name      string
		mutate    func(*models.Server)
		absent    bool
		noAuth    bool
		changePin string
	}{
		{name: "password even alongside key", mutate: func(row *models.Server) { row.SSHPass = "fixture-only" }},
		{name: "missing key", mutate: func(row *models.Server) { row.SSHKey = "" }},
		{name: "root", mutate: func(row *models.Server) { row.SSHUser = "root" }},
		{name: "different account", mutate: func(row *models.Server) { row.SSHUser = "other" }},
		{name: "different port", mutate: func(row *models.Server) { row.SSHPort++ }},
		{name: "provider absent", absent: true},
		{name: "none authentication", noAuth: true},
		{name: "missing database pin", changePin: "missing"},
		{name: "wrong database pin", changePin: "database"},
		{name: "peer key mismatch despite matching database", changePin: "both"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPilotFixture(t, tc.noAuth)
			if tc.absent {
				f.row.ProviderAbsentAt = "2026-01-02T03:04:05Z"
			}
			if tc.mutate != nil {
				tc.mutate(f.row)
			}
			if tc.changePin == "missing" {
				if _, err := f.db.DeleteKnownHost(t.Context(), f.row.ID); err != nil {
					t.Fatal(err)
				}
			} else if tc.changePin != "" {
				other, _ := newDNSFixtureKey(t)
				pin := gossh.FingerprintSHA256(other.PublicKey())
				pilotPutPin(t, f.db, f.row.ID, pin)
				if tc.changePin == "both" {
					f.cfg.DNSPilot.HostKeyPin = pin
				}
			}
			client, err := f.pool.GetDNSPilot(t.Context(), f.row, ssh.DNSPilotBinding(f.cfg.DNSPilot))
			if err == nil || client != nil || f.pool.Len() != 0 || f.peer.auth.Load() != 0 {
				t.Fatalf("unexpected authentication or publication: err=%v pool=%d auth=%d", err, f.pool.Len(), f.peer.auth.Load())
			}
			var wantConnections int32
			if tc.noAuth || tc.changePin == "both" {
				wantConnections = 1
			}
			if got := f.peer.connections.Load(); got != wantConnections {
				t.Errorf("connections=%d want %d", got, wantConnections)
			}
		})
	}
	t.Run("alternate key", func(t *testing.T) {
		f := newPilotFixture(t, false)
		_, f.row.SSHKey = newDNSFixtureKey(t)
		if client, err := f.pool.GetDNSPilot(t.Context(), f.row, ssh.DNSPilotBinding(f.cfg.DNSPilot)); err == nil || client != nil || f.peer.connections.Load() != 0 {
			t.Fatalf("alternate key was not refused before dialing: %v", err)
		}
	})
}

func TestDNSPilotPinChangeDuringHandshakeAndBeforeExec(t *testing.T) {
	for _, before := range []string{"publish", "exec"} {
		t.Run(before, func(t *testing.T) {
			f := newPilotFixture(t, false)
			changes := make(chan error, 4)
			removePin := func() {
				_, err := f.db.DeleteKnownHost(context.Background(), f.row.ID)
				changes <- err
			}
			if before == "publish" {
				f.peer.authHook.Store(&removePin)
			} else {
				if _, err := f.pool.GetDNSPilot(t.Context(), f.row, ssh.DNSPilotBinding(f.cfg.DNSPilot)); err != nil {
					t.Fatal(err)
				}
				f.peer.openHook.Store(&removePin)
			}
			w := f.call(t, pilotSave, pilotBody(t, "submit", '2', pilotCandidate))
			checkPilotReply(t, w, 503, "dns_not_submitted", f.row.ID, '2', "error")
			select {
			case err := <-changes:
				if err != nil {
					t.Fatal(err)
				}
			default:
				t.Fatal("did not exercise pin removal")
			}
			stored, err := f.db.GetKnownHostFingerprint(t.Context(), f.row.ID)
			if err != nil || stored != "" || f.peer.execs.Load() != 0 || (before == "publish" && f.pool.Len() != 0) {
				t.Fatalf("pin revocation was not preserved or zero exec not enforced: err=%v execs=%d pool=%d", err, f.peer.execs.Load(), f.pool.Len())
			}
		})
	}
}
