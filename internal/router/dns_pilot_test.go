package router

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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
	pilotBase        = "00000000000000000000000000000001"
	pilotApex        = "192.0.2.6"
	pilotRead        = "server_config"
	pilotSave        = "server_config/save"
)

type pilotIntent struct {
	operation   string
	base        string
	incarnation string
	ipv4        string
}

func defaultPilotIntent() pilotIntent {
	return pilotIntent{operation: pilotOperation, base: pilotBase, incarnation: pilotIncarnation, ipv4: pilotApex}
}

func (i pilotIntent) body(t *testing.T, kind string, request byte) string {
	t.Helper()
	fields := map[string]any{
		"version": 1, "kind": kind, "request_id": strings.Repeat(string(request), 32),
		"incarnation": i.incarnation, "operation_id": i.operation, "base_token": i.base, "expected_ipv4": i.ipv4,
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

func checkPilotReply(t *testing.T, w *httptest.ResponseRecorder, status int, code string, id int64, intent pilotIntent, request byte, result string) map[string]any {
	t.Helper()
	response := pilotResponse(t, w, status, code)
	dns, ok := response["dns"].(map[string]any)
	if !ok || response["server_id"] != fmt.Sprint(id) || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("managed envelope missing or incorrect: %v", response)
	}
	want := map[string]any{"version": float64(1), "result": result, "request_id": strings.Repeat(string(request), 32),
		"operation_id": intent.operation, "base_token": intent.base, "incarnation": intent.incarnation, "expected_ipv4": intent.ipv4}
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
	peer *dnsDockerPeer
	db   *database.DB
	r    http.Handler
	pool *ssh.SSHClientPool
	cfg  *config.Config
	row  *models.Server
}

func newPilotFixture(t *testing.T, allowNone bool) pilotFixture {
	t.Helper()
	return newPilotFixtureUser(t, allowNone, "dns-fixture")
}

// newPilotFixtureUser builds the same fixture for a named enrolled account.
func newPilotFixtureUser(t *testing.T, allowNone bool, user string) pilotFixture {
	t.Helper()
	db, cfg := setupTestRouterDB(t)
	createPilotActors(t, db)
	signer, private := newDNSFixtureKey(t)
	peer := newDNSDockerPeerUser(t, signer.PublicKey(), allowNone, user)
	row := &models.Server{Name: "pilot", Host: "127.0.0.1", SSHPort: peer.port, SSHUser: user, SSHKey: private}
	row.ID = createPilotRow(t, db, row)
	fixture := pilotFixture{peer: peer, db: db, pool: ssh.NewSSHClientPool(ssh.PoolConfig{}, db), cfg: cfg, row: row}
	fixture.enroll(t, signer.PublicKey())
	t.Cleanup(func() { _ = fixture.pool.Close() })
	fixture.r = NewRouterWithDeps(handlers.Dependencies{Config: cfg, DB: db, SSHPool: fixture.pool})
	return fixture
}

// enroll binds the fixture row to the strict pilot enrollment. A fixture that
// never calls it keeps the pilot's default-off posture.
func (f pilotFixture) enroll(t *testing.T, key gossh.PublicKey) {
	t.Helper()
	f.cfg.DNSPilot = config.DNSPilotEnrollment{ServerID: f.row.ID, Host: f.row.Host, Port: f.row.SSHPort, User: f.row.SSHUser,
		ClientKeyFingerprint: gossh.FingerprintSHA256(key), HostKeyPin: f.peer.pin, Incarnation: pilotIncarnation}
	pilotPutPin(t, f.db, f.row.ID, f.peer.pin)
}

func (f pilotFixture) call(t *testing.T, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	return pilotCall(t, f.r, f.row.ID, path, body, models.RoleAdmin, true)
}

func (f pilotFixture) submit(t *testing.T, intent pilotIntent, request byte) *httptest.ResponseRecorder {
	t.Helper()
	return f.call(t, pilotSave, intent.body(t, "submit", request))
}

func (f pilotFixture) receipt(t *testing.T, intent pilotIntent, request byte) *httptest.ResponseRecorder {
	t.Helper()
	return f.call(t, pilotRead, intent.body(t, "receipt", request))
}

func (f pilotFixture) receiptState(t *testing.T, intent pilotIntent, request byte) map[string]any {
	t.Helper()
	return checkPilotReply(t, f.receipt(t, intent, request), 200, "", f.row.ID, intent, request, "operation")
}

func (f pilotFixture) operation(t *testing.T, operationID string) *database.DNSOperation {
	t.Helper()
	op, err := f.db.GetDNSOperation(t.Context(), f.row.ID, operationID)
	if err != nil {
		t.Fatal(err)
	}
	if op == nil {
		t.Fatalf("operation %s is not recorded", operationID)
	}
	return op
}

func dnsFixtureDigest(zone []byte) string {
	sum := sha256.Sum256(zone)
	return hex.EncodeToString(sum[:])
}

func dnsApplyCommandFixture() []string {
	return []string{dnsReadSerial, dnsInstallCandidate, dnsCheckCandidate, dnsInstallConfig, dnsReadSerial, dnsPublish, dnsRecreate}
}

func dnsReadCommandFixture() []string {
	return []string{dnsReadDigest, dnsReadContainer, dnsReadApex, dnsReadSerial}
}

func requirePilotCommands(t *testing.T, got, want []string) {
	t.Helper()
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("commands =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestDNSPilotFreshLedgerUsesServedSerial(t *testing.T) {
	f := newPilotFixture(t, false)
	f.peer.configure(func(p *dnsDockerPeer) {
		p.served = fixtureZone(3, "203.0.113.10")
		// The installed file is not necessarily the zone BIND has loaded.
		p.published = fixtureZone(2, "203.0.113.10")
	})
	intent := defaultPilotIntent()
	checkPilotReply(t, f.submit(t, intent, '2'), 202, "", f.row.ID, intent, '2', "accepted")
	_, published := f.peer.observed()
	if serial, apex, ok := fixtureRecords(published); !ok || serial != 4 || apex != intent.ipv4 {
		t.Fatalf("published serial %d and apex %q; want serial 4 and apex %q", serial, apex, intent.ipv4)
	}
	if receipt := f.receiptState(t, intent, '3'); receipt["state"] != "verified" || receipt["serial"] != float64(4) {
		t.Fatalf("verified receipt at serial 4 not found: %v", receipt)
	}
}

func TestDNSPilotRefusesNonIncreasingSerialAtPublish(t *testing.T) {
	for _, tc := range []struct {
		name   string
		served int64
	}{
		{"equal", 2},
		{"lower", 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPilotFixture(t, false)
			before := f.peer.publishedZone()
			hook := func(command string) {
				if command == dnsInstallConfig {
					f.peer.configure(func(p *dnsDockerPeer) { p.served = fixtureZone(tc.served, "203.0.113.10") })
				}
			}
			f.peer.replyHook.Store(&hook)
			intent := defaultPilotIntent()
			checkPilotReply(t, f.submit(t, intent, '2'), 409, "dns_serial_not_increasing", f.row.ID, intent, '2', "refused")
			if receipt := f.receiptState(t, intent, '3'); receipt["state"] != "refused_serial" ||
				receipt["reason"] != "serial_not_increasing" || receipt["serial"] != float64(2) {
				t.Fatalf("candidate 2 was not retained as a serial refusal: %v", receipt)
			}
			checkPilotReply(t, f.submit(t, intent, '4'), 409, "dns_serial_not_increasing", f.row.ID, intent, '4', "refused")
			commands, published := f.peer.observed()
			requirePilotCommands(t, commands, []string{dnsReadSerial, dnsInstallCandidate, dnsCheckCandidate, dnsInstallConfig, dnsReadSerial})
			if !bytes.Equal(published, before) || f.peer.connections.Load() != 1 {
				t.Fatal("serial refusal modified the published zone or used a different SSH connection")
			}
		})
	}
}

func TestDNSPilotRefusesUnavailableServedSerial(t *testing.T) {
	for _, tc := range []struct {
		name string
		late bool
		tune func(*dnsDockerPeer)
	}{
		{"lost reply", false, func(p *dnsDockerPeer) { p.loseRead = dnsReadSerial }},
		{"nonzero exit with SOA", false, func(p *dnsDockerPeer) { p.failSOARead = true }},
		{"malformed SOA", false, func(p *dnsDockerPeer) { p.serial = "not-a-serial" }},
		{"out of range", false, func(p *dnsDockerPeer) { p.serial = "4294967296" }},
		{"lost before publish", true, func(p *dnsDockerPeer) { p.loseRead = dnsReadSerial }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPilotFixture(t, false)
			before := f.peer.publishedZone()
			wantCommands, wantSerial := []string{dnsReadSerial}, float64(0)
			if tc.late {
				hook := func(command string) {
					if command == dnsInstallConfig {
						f.peer.configure(tc.tune)
					}
				}
				f.peer.replyHook.Store(&hook)
				wantCommands = append(wantCommands, dnsInstallCandidate, dnsCheckCandidate, dnsInstallConfig, dnsReadSerial)
				wantSerial = 2
			} else {
				f.peer.configure(tc.tune)
			}
			intent := defaultPilotIntent()
			checkPilotReply(t, f.submit(t, intent, '2'), 503, "dns_serial_unavailable", f.row.ID, intent, '2', "refused")
			if receipt := f.receiptState(t, intent, '3'); receipt["state"] != "refused_serial" ||
				receipt["reason"] != "serial_unavailable" || receipt["serial"] != wantSerial {
				t.Fatalf("unavailable serial refusal not retained: %v", receipt)
			}
			commands, published := f.peer.observed()
			requirePilotCommands(t, commands, wantCommands)
			if !bytes.Equal(published, before) {
				t.Fatal("unavailable serial changed the published zone")
			}
		})
	}
}

func TestDNSPilotSerialReadCannotReuseSlotAfterCompetingPublication(t *testing.T) {
	f := newPilotFixture(t, false)
	other := ssh.NewSSHClientPool(ssh.PoolConfig{}, f.db)
	t.Cleanup(func() { _ = other.Close() })
	r := NewRouterWithDeps(handlers.Dependencies{Config: f.cfg, DB: f.db, SSHPool: other})
	first, second := defaultPilotIntent(), defaultPilotIntent()
	second.operation = strings.Repeat("d", 32)
	body := second.body(t, "submit", '3')
	var raced atomic.Bool
	competing := make(chan *httptest.ResponseRecorder, 1)
	hook := func(command string) {
		if command != dnsReadSerial || raced.Swap(true) {
			return
		}
		// The first read has captured serial 1 but has not returned it yet.
		// The other submission publishes 2, then fails to verify health.
		f.peer.configure(func(p *dnsDockerPeer) { p.unhealthy = true })
		competing <- pilotCall(t, r, f.row.ID, pilotSave, body, models.RoleAdmin, true)
		f.peer.configure(func(p *dnsDockerPeer) { p.healthy, p.unhealthy = true, false })
	}
	f.peer.replyHook.Store(&hook)
	w := f.submit(t, first, '2')
	select {
	case reply := <-competing:
		checkPilotReply(t, reply, 502, "dns_unresolved", f.row.ID, second, '3', "refused")
	default:
		t.Fatal("competing submit did not complete during the first serial read")
	}
	checkPilotReply(t, w, 409, "dns_busy", f.row.ID, first, '2', "refused")
	if op, err := f.db.GetDNSOperation(t.Context(), f.row.ID, first.operation); err != nil || op != nil {
		t.Fatalf("draft using an outdated read retained the publication slot: %v %v", op, err)
	}
	commands, published := f.peer.observed()
	want := append([]string{dnsReadSerial}, dnsApplyCommandFixture()...)
	requirePilotCommands(t, commands, append(want, dnsReadCommandFixture()...))
	if !bytes.Equal(published, f.operation(t, second.operation).Candidate) {
		t.Fatal("the competing operation did not publish its reserved candidate")
	}
}

func TestDNSPilotRefusesUnusableSerialSuccessor(t *testing.T) {
	t.Run("uint32 limit has no greater serial", func(t *testing.T) {
		f := newPilotFixture(t, false)
		f.peer.configure(func(p *dnsDockerPeer) { p.serial = "4294967295" })
		intent := defaultPilotIntent()
		checkPilotReply(t, f.submit(t, intent, '2'), 409, "dns_serial_not_increasing", f.row.ID, intent, '2', "refused")
		if op := f.operation(t, intent.operation); op.Serial != 0 || len(op.Candidate) != 0 {
			t.Fatalf("serial exhaustion manufactured a candidate: %+v", op)
		}
		commands, _ := f.peer.observed()
		requirePilotCommands(t, commands, []string{dnsReadSerial})
	})
	t.Run("verified revision cannot be reissued after host restore", func(t *testing.T) {
		f := newPilotFixture(t, false)
		first := defaultPilotIntent()
		checkPilotReply(t, f.submit(t, first, '2'), 202, "", f.row.ID, first, '2', "accepted")
		prior := f.operation(t, first.operation)
		f.peer.configure(func(p *dnsDockerPeer) { p.served = fixtureZone(1, "203.0.113.10") })
		f.peer.reset()
		next := first
		next.operation, next.base = strings.Repeat("d", 32), fmt.Sprintf("%032x", prior.Serial)
		checkPilotReply(t, f.submit(t, next, '3'), 409, "dns_serial_not_increasing", f.row.ID, next, '3', "refused")
		commands, published := f.peer.observed()
		requirePilotCommands(t, commands, []string{dnsReadSerial})
		if !bytes.Equal(published, prior.Candidate) || !reflect.DeepEqual(prior, f.operation(t, first.operation)) {
			t.Fatal("refused serial changed the verified receipt or published bytes")
		}
	})
}

// D1: the operation is committed before the first write, the exact contract
// commands and bytes are the ones dispatched, and verification is parsed.
func TestDNSPilotD1CommitsBeforeDispatchAndVerifies(t *testing.T) {
	f := newPilotFixture(t, false)
	legacy, err := f.pool.Get(t.Context(), f.row)
	if err != nil {
		t.Fatal(err)
	}
	intent := defaultPilotIntent()
	committed := make(chan *database.DNSOperation, 1)
	hook := func() {
		op, err := f.db.GetDNSOperation(context.Background(), f.row.ID, intent.operation)
		if err != nil {
			op = nil
		}
		committed <- op
	}
	f.peer.beforeInstall.Store(&hook)

	dns := checkPilotReply(t, f.submit(t, intent, '2'), 202, "", f.row.ID, intent, '2', "accepted")
	if dns["admission"] != "new" || dns["state"] != nil || dns["serial"] != nil || dns["observed_at"] != nil {
		t.Fatalf("submit leaked state or misclassified admission: %v", dns)
	}
	var op *database.DNSOperation
	select {
	case op = <-committed:
	default:
		t.Fatal("a command was sent before the operation was committed")
	}
	if op == nil {
		t.Fatal("the operation was not readable before dispatch")
	}
	if op.State != database.DNSStatePending || op.Serial != 2 || op.ExpectedIPv4 != intent.ipv4 {
		t.Fatalf("committed operation = %+v", op)
	}
	if op.CandidateSHA256 != dnsFixtureDigest(op.Candidate) {
		t.Fatal("recorded digest does not describe the recorded bytes")
	}
	serial, apex, ok := fixtureRecords(op.Candidate)
	if !ok || serial != 2 || apex != intent.ipv4 {
		t.Fatalf("candidate zone = %q", op.Candidate)
	}
	commands, published := f.peer.observed()
	requirePilotCommands(t, commands, append(dnsApplyCommandFixture(), dnsReadCommandFixture()...))
	if !bytes.Equal(published, op.Candidate) {
		t.Fatal("published bytes are not the recorded candidate")
	}
	if f.pool.Len() != 2 {
		t.Fatalf("strict checkout did not stay beside the warm legacy entry: %d", f.pool.Len())
	}
	if again, err := f.pool.Get(t.Context(), f.row); err != nil || again != legacy {
		t.Fatal("strict checkout replaced or promoted the legacy entry")
	}

	receipt := f.receiptState(t, intent, '3')
	if receipt["state"] != database.DNSStateVerified || receipt["serial"] != float64(2) {
		t.Fatalf("receipt = %v", receipt)
	}
	observed, _ := receipt["observed_at"].(string)
	if _, err := time.Parse(time.RFC3339, observed); err != nil || !strings.HasSuffix(observed, "Z") {
		t.Fatalf("observed_at = %q", observed)
	}
	if receipt["candidate_sha256"] != op.CandidateSHA256 {
		t.Fatalf("receipt digest = %v", receipt["candidate_sha256"])
	}
	stored := f.operation(t, intent.operation)
	if stored.State != database.DNSStateVerified || stored.ObservedAt.IsZero() {
		t.Fatalf("stored operation = %+v", stored)
	}
}

// D1/D2: a reachable, healthy-looking result that does not carry the recorded
// digest, apex address or serial — or a nonzero apply — is never success.
func TestDNSPilotD1ObservationMustMatch(t *testing.T) {
	for _, tc := range []struct {
		name       string
		afterApply bool
		tune       func(*dnsDockerPeer)
	}{
		{"stale digest", false, func(p *dnsDockerPeer) { p.stale = true }},
		{"wrong apex", false, func(p *dnsDockerPeer) { p.apex = "198.51.100.7" }},
		{"wrong serial", true, func(p *dnsDockerPeer) { p.serial = "9" }},
		{"apply exit 1", false, func(p *dnsDockerPeer) { p.failed = 5 }},
		{"matching A with exit 1", false, func(p *dnsDockerPeer) { p.failARead = true }},
		{"unhealthy after apply", false, func(p *dnsDockerPeer) { p.unhealthy = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newPilotFixture(t, false)
			if tc.afterApply {
				hook := func(command string) {
					if command == dnsRecreate {
						f.peer.configure(tc.tune)
					}
				}
				f.peer.replyHook.Store(&hook)
			} else {
				f.peer.configure(tc.tune)
			}
			intent := defaultPilotIntent()
			checkPilotReply(t, f.submit(t, intent, '2'), 502, "dns_unresolved", f.row.ID, intent, '2', "refused")
			if op := f.operation(t, intent.operation); op.State != database.DNSStateUnresolved {
				t.Fatalf("stored state = %s", op.State)
			}
			if receipt := f.receiptState(t, intent, '3'); receipt["state"] == database.DNSStateVerified {
				t.Fatalf("an unmatched observation became verified: %v", receipt)
			}
		})
	}
}

// D2: the checker's refusal stops before publication, leaves the serving bytes
// and the prior verified operation alone, and is recorded as a validation
// refusal — not as a failed or unknown operation.
func TestDNSPilotD2CheckerRefusalKeepsPublishedState(t *testing.T) {
	f := newPilotFixture(t, false)
	first := defaultPilotIntent()
	checkPilotReply(t, f.submit(t, first, '2'), 202, "", f.row.ID, first, '2', "accepted")
	serving := f.peer.publishedZone()

	f.peer.configure(func(p *dnsDockerPeer) { p.failed = 2 })
	f.peer.reset()
	second := pilotIntent{operation: strings.Repeat("d", 32), base: fmt.Sprintf("%032x", f.operation(t, first.operation).Serial), incarnation: pilotIncarnation, ipv4: "198.51.100.9"}
	checkPilotReply(t, f.submit(t, second, '3'), 409, "dns_validation", f.row.ID, second, '3', "refused")

	commands, published := f.peer.observed()
	requirePilotCommands(t, commands, dnsApplyCommandFixture()[:3])
	if !bytes.Equal(published, serving) {
		t.Fatal("a refused candidate changed the published bytes")
	}
	refused := f.operation(t, second.operation)
	if refused.State != database.DNSStateRefusedValidation || refused.CandidateSHA256 != dnsFixtureDigest(refused.Candidate) {
		t.Fatalf("refused operation = %+v", refused)
	}
	prior := f.operation(t, first.operation)
	if prior.State != database.DNSStateVerified {
		t.Fatalf("prior operation changed: %+v", prior)
	}
	if receipt := f.receiptState(t, first, '4'); receipt["state"] != database.DNSStateVerified {
		t.Fatalf("prior receipt changed: %v", receipt)
	}
	// A replay reports the retained refusal rather than a fresh admission.
	checkPilotReply(t, f.submit(t, second, '5'), 409, "dns_validation", f.row.ID, second, '5', "refused")

	// A refused reservation advances neither the served serial nor the base.
	f.peer.configure(func(p *dnsDockerPeer) { p.failed = 0 })
	f.peer.reset()
	corrected := second
	corrected.operation = strings.Repeat("e", 32)
	checkPilotReply(t, f.submit(t, corrected, '6'), 202, "", f.row.ID, corrected, '6', "accepted")
	if op := f.operation(t, corrected.operation); op.State != database.DNSStateVerified || op.Serial != prior.Serial+1 || op.Serial != refused.Serial {
		t.Fatalf("corrected draft did not advance from the still-served serial: %+v", op)
	}
}

// D3: a reply lost before publication stays unknown, blocks the next change,
// is never resent, and a by-ID read that cannot match leaves it unknown.
func TestDNSPilotD3LostReplyBeforePublication(t *testing.T) {
	f := newPilotFixture(t, false)
	serving := f.peer.publishedZone()
	f.peer.configure(func(p *dnsDockerPeer) { p.dropped = 2 })

	intent := defaultPilotIntent()
	checkPilotReply(t, f.submit(t, intent, '2'), 503, "dns_outcome_unknown", f.row.ID, intent, '2', "error")
	if op := f.operation(t, intent.operation); op.State != database.DNSStateUnknown {
		t.Fatalf("stored state = %s", op.State)
	}
	commands, published := f.peer.observed()
	requirePilotCommands(t, commands, dnsApplyCommandFixture()[:3])
	if !bytes.Equal(published, serving) {
		t.Fatal("a lost reply published bytes")
	}

	blocked := pilotIntent{operation: strings.Repeat("7", 32), base: strings.Repeat("6", 32), incarnation: pilotIncarnation, ipv4: "198.51.100.4"}
	checkPilotReply(t, f.submit(t, blocked, '3'), 409, "dns_busy", f.row.ID, blocked, '3', "refused")

	f.peer.configure(func(p *dnsDockerPeer) { p.dropped = 0 })
	f.peer.reset()
	if receipt := f.receiptState(t, intent, '4'); receipt["state"] != database.DNSStateUnknown {
		t.Fatalf("unmatched read settled the operation: %v", receipt)
	}
	commands, _ = f.peer.observed()
	requirePilotCommands(t, commands, dnsReadCommandFixture())
	if op := f.operation(t, intent.operation); op.State != database.DNSStateUnknown {
		t.Fatalf("a read changed durable state to %s", op.State)
	}
}

// D3: a reply lost after the apply is unknown, never resent or recreated, and a
// later matching by-ID read settles that ID with the observation time.
func TestDNSPilotD3LostApplyReplySettlesOnRead(t *testing.T) {
	f := newPilotFixture(t, false)
	f.peer.configure(func(p *dnsDockerPeer) { p.dropped = 5 })
	intent := defaultPilotIntent()
	checkPilotReply(t, f.submit(t, intent, '2'), 503, "dns_outcome_unknown", f.row.ID, intent, '2', "error")
	op := f.operation(t, intent.operation)
	if op.State != database.DNSStateUnknown {
		t.Fatalf("stored state = %s", op.State)
	}
	commands, published := f.peer.observed()
	requirePilotCommands(t, commands, dnsApplyCommandFixture())
	if !bytes.Equal(published, op.Candidate) {
		t.Fatal("the modelled apply did not publish the candidate")
	}

	f.peer.configure(func(p *dnsDockerPeer) { p.dropped = 0 })
	f.peer.reset()
	receipt := f.receiptState(t, intent, '3')
	if receipt["state"] != database.DNSStateVerified || receipt["serial"] != float64(op.Serial) {
		t.Fatalf("receipt = %v", receipt)
	}
	if receipt["observed_at"] == nil {
		t.Fatal("settlement did not record an observation time")
	}
	commands, _ = f.peer.observed()
	requirePilotCommands(t, commands, dnsReadCommandFixture())
	if stored := f.operation(t, intent.operation); stored.State != database.DNSStateVerified || stored.ObservedAt.IsZero() {
		t.Fatalf("stored operation = %+v", stored)
	}
}

// A replay returns the retained operation without dispatching; changed intent
// under the same ID conflicts; a new operation after a settled one is accepted
// with the next reserved serial.
func TestDNSPilotReplayAndIntentConflict(t *testing.T) {
	f := newPilotFixture(t, false)
	intent := defaultPilotIntent()
	checkPilotReply(t, f.submit(t, intent, '2'), 202, "", f.row.ID, intent, '2', "accepted")
	f.peer.reset()

	if dns := checkPilotReply(t, f.submit(t, intent, '3'), 202, "", f.row.ID, intent, '3', "accepted"); dns["admission"] != "replay" {
		t.Fatalf("replay admission = %v", dns["admission"])
	}
	changed := intent
	changed.ipv4 = "198.51.100.7"
	checkPilotReply(t, f.submit(t, changed, '4'), 409, "dns_id_conflict", f.row.ID, changed, '4', "refused")
	commands, _ := f.peer.observed()
	if len(commands) != 0 {
		t.Fatalf("a replay or conflict dispatched %v", commands)
	}

	next := pilotIntent{operation: strings.Repeat("9", 32), base: fmt.Sprintf("%032x", f.operation(t, intent.operation).Serial), incarnation: pilotIncarnation, ipv4: "198.51.100.8"}
	checkPilotReply(t, f.submit(t, next, '5'), 202, "", f.row.ID, next, '5', "accepted")
	if op := f.operation(t, next.operation); op.Serial != 3 || op.ExpectedIPv4 != next.ipv4 {
		t.Fatalf("second operation = %+v", op)
	}
}

func TestDNSPilotRejectsStaleBase(t *testing.T) {
	f := newPilotFixture(t, false)
	first := defaultPilotIntent()
	checkPilotReply(t, f.submit(t, first, '2'), 202, "", f.row.ID, first, '2', "accepted")
	prior := f.operation(t, first.operation)
	if prior.State != database.DNSStateVerified || prior.Serial != 2 {
		t.Fatalf("expected verified revision 2, got %+v", prior)
	}
	serving := f.peer.publishedZone()
	f.peer.reset()
	draft := first
	draft.operation, draft.ipv4 = strings.Repeat("d", 32), "198.51.100.9"
	dns := checkPilotReply(t, f.submit(t, draft, '3'), 409, "dns_stale", f.row.ID, draft, '3', "refused")
	if dns["reason"] != "stale" {
		t.Fatalf("stale refusal = %v", dns)
	}
	commands, published := f.peer.observed()
	requirePilotCommands(t, commands, nil)
	if !bytes.Equal(published, serving) || !reflect.DeepEqual(prior, f.operation(t, first.operation)) {
		t.Fatal("stale draft changed the serving zone or verified receipt")
	}
	if op, err := f.db.GetDNSOperation(t.Context(), f.row.ID, draft.operation); err != nil || op != nil {
		t.Fatalf("stale draft reserved an operation: %v, %v", op, err)
	}
	draft.base = fmt.Sprintf("%032x", prior.Serial)
	checkPilotReply(t, f.submit(t, draft, '4'), 202, "", f.row.ID, draft, '4', "accepted")
	if op := f.operation(t, draft.operation); op.State != database.DNSStateVerified || op.Serial != 3 {
		t.Fatalf("rebased draft did not verify as revision 3: %+v", op)
	}
}

type deadlinePilotPool struct {
	*ssh.SSHClientPool
	deadline time.Time
}

func (p *deadlinePilotPool) GetDNSPilot(ctx context.Context, row *models.Server, binding ssh.DNSPilotBinding) (*ssh.Client, error) {
	p.deadline, _ = ctx.Deadline()
	return p.SSHClientPool.GetDNSPilot(ctx, row, binding)
}

func TestDNSPilotSubmitBudgetThroughRouter(t *testing.T) {
	f := newPilotFixture(t, false)
	pool := &deadlinePilotPool{SSHClientPool: f.pool}
	f.r = NewRouterWithDeps(handlers.Dependencies{Config: f.cfg, DB: f.db, SSHPool: pool})
	intent := defaultPilotIntent()
	start := time.Now()
	checkPilotReply(t, f.submit(t, intent, '2'), 202, "", f.row.ID, intent, '2', "accepted")
	const want = 180 * time.Second
	if pool.deadline.Before(start.Add(want)) || pool.deadline.After(time.Now().Add(want)) {
		t.Fatalf("deadline at DNS checkout was set %v after request start; want %v", pool.deadline.Sub(start), want)
	}
}

// D4: an unenrolled panel refuses before any connection is opened.
func TestDNSPilotD4DefaultOff(t *testing.T) {
	db, cfg := setupTestRouterDB(t)
	createPilotActors(t, db)
	signer, private := newDNSFixtureKey(t)
	peer := newDNSDockerPeer(t, signer.PublicKey(), false)
	row := &models.Server{Name: "pilot", Host: "127.0.0.1", SSHPort: peer.port, SSHUser: "dns-fixture", SSHKey: private}
	row.ID = createPilotRow(t, db, row)
	pool := ssh.NewSSHClientPool(ssh.PoolConfig{}, db)
	t.Cleanup(func() { _ = pool.Close() })
	r := NewRouterWithDeps(handlers.Dependencies{Config: cfg, DB: db, SSHPool: pool})

	intent := defaultPilotIntent()
	checkPilotReply(t, pilotCall(t, r, row.ID, pilotSave, intent.body(t, "submit", '2'), models.RoleAdmin, true),
		503, "dns_not_submitted", row.ID, intent, '2', "error")
	if peer.connections.Load() != 0 {
		t.Fatal("an unenrolled panel reached the SSH boundary")
	}
	if op, err := db.GetDNSOperation(t.Context(), row.ID, intent.operation); err != nil || op != nil {
		t.Fatalf("an unenrolled panel recorded an operation: %v %v", op, err)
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

func TestDNSPilotEnrollsRoot(t *testing.T) {
	f := newPilotFixtureUser(t, false, "root")
	intent := defaultPilotIntent()
	checkPilotReply(t, f.submit(t, intent, '2'), 202, "", f.row.ID, intent, '2', "accepted")
	if f.peer.auth.Load() == 0 {
		t.Fatal("root enrollment did not authenticate with the approved signer")
	}
	commands, published := f.peer.observed()
	requirePilotCommands(t, commands, append(dnsApplyCommandFixture(), dnsReadCommandFixture()...))
	for _, command := range commands {
		if strings.Contains(command, "sudo") {
			t.Fatalf("a root command still carries a sudo wrapper: %q", command)
		}
	}
	if op := f.operation(t, intent.operation); op.State != database.DNSStateVerified || !bytes.Equal(published, op.Candidate) {
		t.Fatalf("root-driven operation = %+v", op)
	}
	if receipt := f.receiptState(t, intent, '3'); receipt["state"] != database.DNSStateVerified {
		t.Fatalf("root receipt = %v", receipt)
	}

	t.Run("without the pin", func(t *testing.T) {
		g := newPilotFixtureUser(t, false, "root")
		if _, err := g.db.DeleteKnownHost(t.Context(), g.row.ID); err != nil {
			t.Fatal(err)
		}
		client, err := g.pool.GetDNSPilot(t.Context(), g.row, ssh.DNSPilotBinding(g.cfg.DNSPilot))
		if err == nil || client != nil || g.pool.Len() != 0 || g.peer.connections.Load() != 0 {
			t.Fatalf("root without a pin was not refused before dialing: err=%v client=%v pool=%d connections=%d",
				err, client != nil, g.pool.Len(), g.peer.connections.Load())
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
				hook := func(command string) {
					if command == dnsReadSerial {
						f.peer.openHook.Store(&removePin)
					}
				}
				f.peer.replyHook.Store(&hook)
			}
			intent := defaultPilotIntent()
			checkPilotReply(t, f.submit(t, intent, '2'), 503, "dns_not_submitted", f.row.ID, intent, '2', "error")
			select {
			case err := <-changes:
				if err != nil {
					t.Fatal(err)
				}
			default:
				t.Fatal("did not exercise pin removal")
			}
			stored, err := f.db.GetKnownHostFingerprint(t.Context(), f.row.ID)
			if err != nil || stored != "" || (before == "publish" && f.pool.Len() != 0) {
				t.Fatalf("pin revocation was not preserved: err=%v pool=%d", err, f.pool.Len())
			}
			var wantCommands []string
			if before == "exec" {
				wantCommands = []string{dnsReadSerial}
			}
			commands, _ := f.peer.observed()
			requirePilotCommands(t, commands, wantCommands)
			if f.peer.execs.Load() != int32(len(wantCommands)) {
				t.Fatalf("an unexpected command reached exec after revocation: %d", f.peer.execs.Load())
			}
			if op, err := f.db.GetDNSOperation(t.Context(), f.row.ID, intent.operation); err != nil {
				t.Fatal(err)
			} else if before == "publish" && op != nil {
				t.Fatal("a refused handshake recorded an operation")
			} else if before == "exec" && (op == nil || op.State != database.DNSStateRefusedValidation) {
				t.Fatalf("a pre-dispatch authority refusal was recorded as %v", op)
			}
		})
	}
}
