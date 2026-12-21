package handlers

// Host-binding regressions: a scan may exercise a local grant only on the
// verified SSH host identity the grant was bound to, including after a
// replacement generation. Independently configured global targets remain.

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"testing"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	gossh "golang.org/x/crypto/ssh"
)

func createUnboundScanSSHServer(t *testing.T, db *database.DB, addr netip.AddrPort) *models.Server {
	t.Helper()
	server := &models.Server{
		Name: "scan-unbound-fixture", Host: addr.Addr().String(), SSHPort: int(addr.Port()),
		SSHUser: "fixture", SSHPass: "fixture-credential",
	}
	id, err := db.CreateServer(t.Context(), server)
	if err != nil {
		t.Fatalf("create unbound scan server: %v", err)
	}
	server.ID = id
	return server
}

func scanTestFingerprint(fill byte) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = fill
	}
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(raw)
}

func decodeScanReportBody(t *testing.T, body []byte, code int) scanner.ScanReport {
	t.Helper()
	if code != http.StatusOK {
		t.Fatalf("scan status = %d body=%s", code, body)
	}
	var report scanner.ScanReport
	if err := json.Unmarshal(body, &report); err != nil {
		t.Fatalf("decode scan report %q: %v", body, err)
	}
	return report
}

// A local-only grant recorded without any known_hosts row is unknown local
// scope. The one-shot SSH path accepts and stores its first-seen key, which
// makes the grant stale; the scan must not measure the target from that
// newly-seen identity.
func TestScanRealitySNILocalGrantNotAdmittedForFirstSeenHostIdentity(t *testing.T) {
	h, db, cfg := setupTestHandlers(t)
	cfg.RealityScanDomains = ""
	fixture, addr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		t.Errorf("ineligible local grant reached target work: %q", command)
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	server := createUnboundScanSSHServer(t, db, addr)
	grantSNIWorkflowFixtureDomain(t, db, server, "mail.ru")
	if grants, _, err := db.SNIServerAuthorizations(t.Context(), server.ID); err != nil || len(grants) != 1 || grants[0].HostFingerprint != "" {
		t.Fatalf("precondition active grant = %+v err=%v", grants, err)
	}

	w := realityScanRequest(t, h, fmt.Sprint(server.ID), `{}`, false)
	report := decodeScanReportBody(t, w.Body.Bytes(), w.Code)
	if report.Outcome != scanner.OutcomeUnavailable || report.Reason != "no_authorized_targets" || len(report.Results) != 0 {
		t.Fatalf("report = %+v, want unavailable no_authorized_targets with no results", report)
	}
	if fixture.countMode("resolve") != 0 || fixture.countMode("measure") != 0 || len(fixture.commandsSnapshot()) != 0 {
		t.Fatalf("candidate/target work ran for an ineligible local grant: %v", fixture.commandsSnapshot())
	}
	if fixture.otherChannels.Load() != 0 {
		t.Fatalf("other channels = %d, want 0", fixture.otherChannels.Load())
	}
	fingerprint, err := db.GetKnownHostFingerprint(t.Context(), server.ID)
	if err != nil || fingerprint != gossh.FingerprintSHA256(signer.PublicKey()) {
		t.Fatalf("stored first-seen fingerprint = %q err=%v, want observed key", fingerprint, err)
	}
	if grants, generation, err := db.SNIServerAuthorizations(t.Context(), server.ID); err != nil || len(grants) != 0 || generation != 1 {
		t.Fatalf("active grants after first-seen identity = %+v generation %d err=%v, want none/1", grants, generation, err)
	}
}

// The same-identity control: a grant bound to the verified fingerprint the
// authenticated host presents stays eligible and is measured.
func TestScanRealitySNILocalGrantMeasuresForVerifiedSameHostIdentity(t *testing.T) {
	h, db, cfg := setupTestHandlers(t)
	cfg.RealityScanDomains = ""
	fixture, addr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			if scanExecArg(command, 3) != "mail.ru" {
				t.Errorf("resolve domain = %q, want mail.ru", scanExecArg(command, 3))
			}
			return scanExecReply{stdout: scanResolveJSON(t, "2600::9")}
		case "measure":
			if scanExecArg(command, 3) != "mail.ru" {
				t.Errorf("measure domain = %q, want mail.ru", scanExecArg(command, 3))
			}
			return scanExecReply{stdout: scanMeasureJSON(t, "2600::9", scanOKFields(5, 7, 1))}
		default:
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		}
	})
	server := registerScanSSHServer(t, db, addr, signer)
	grantSNIWorkflowFixtureDomain(t, db, server, "mail.ru")

	w := realityScanRequest(t, h, fmt.Sprint(server.ID), `{}`, false)
	report := decodeScanReportBody(t, w.Body.Bytes(), w.Code)
	if report.Outcome != scanner.OutcomeMeasured || len(report.Results) != 1 {
		t.Fatalf("report = %+v, want one measured same-identity local target", report)
	}
	row := scanResultForDomain(t, &report, "mail.ru")
	if row.Status != "ok" || row.Compatibility != scanner.CompatibilityCompatible {
		t.Fatalf("row = %+v, want compatible measurement", row)
	}
	if fixture.countMode("resolve") != 1 || fixture.countMode("measure") < 1 {
		t.Fatalf("commands = %v, want one resolve and at least one measure for mail.ru", fixture.commandsSnapshot())
	}
}

// An independently configured global target stays authorized when a local
// grant on the same server has unknown host scope.
func TestScanRealitySNIGlobalTargetStaysAuthorizedWithIneligibleLocalGrant(t *testing.T) {
	h, db, cfg := setupTestHandlers(t)
	cfg.RealityScanDomains = "example.com"
	fixture, addr, _ := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			if scanExecArg(command, 3) != "example.com" {
				t.Errorf("resolve domain = %q, want only the global target", scanExecArg(command, 3))
			}
			return scanExecReply{stdout: scanResolveJSON(t, "2600::9")}
		case "measure":
			if scanExecArg(command, 3) != "example.com" {
				t.Errorf("measure domain = %q, want only the global target", scanExecArg(command, 3))
			}
			return scanExecReply{stdout: scanMeasureJSON(t, "2600::9", scanOKFields(5, 7, 1))}
		default:
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		}
	})
	server := createUnboundScanSSHServer(t, db, addr)
	grantSNIWorkflowFixtureDomain(t, db, server, "mail.ru")

	w := realityScanRequest(t, h, fmt.Sprint(server.ID), `{}`, false)
	report := decodeScanReportBody(t, w.Body.Bytes(), w.Code)
	if report.Outcome != scanner.OutcomeMeasured || len(report.Results) != 1 {
		t.Fatalf("report = %+v, want only the global target measured", report)
	}
	row := scanResultForDomain(t, &report, "example.com")
	if row.Status != "ok" {
		t.Fatalf("global row = %+v, want ok", row)
	}
	for _, result := range report.Results {
		if result.Domain == "mail.ru" {
			t.Fatalf("ineligible local target was measured: %+v", result)
		}
	}
	for _, command := range fixture.commandsSnapshot() {
		if scanExecArg(command, 3) != "example.com" {
			t.Fatalf("command %q was issued for a targets other than the global domain", command)
		}
	}
	if grants, _, err := db.SNIServerAuthorizations(t.Context(), server.ID); err != nil || len(grants) != 0 {
		t.Fatalf("local grant active after first-seen identity: %+v err=%v", grants, err)
	}
}

// A replacement SSH generation that presents another identity cannot exercise
// a local grant the scan admitted, and candidate admission refuses explicitly.
func TestScanGenerationAuthorizationFailsClosedForReplacementHostIdentity(t *testing.T) {
	host := "10.0.0.10"
	first, replacement := scanTestFingerprint(1), scanTestFingerprint(2)
	authorization := scanAuthorizationSet{
		local: []models.SNIServerAuthorization{{
			ServerID: 1, Domain: "mail.ru", Country: "ru", Snapshot: "202611",
			ServerHost: host, HostFingerprint: first, PermissionConfirmed: true,
		}},
	}
	bound := authorization.bindToAuthenticatedHost(host, first)
	if len(bound.localAdmitted) != 1 || !bound.admitsLocalGrantsForHost(host, first) {
		t.Fatalf("same-identity binding = %+v, want admitted local grant", bound)
	}
	if bound.admitsLocalGrantsForHost(host, replacement) {
		t.Fatal("replacement host identity was admitted for the bound local grant")
	}
	if bound.admitsLocalGrantsForHost(host, "") {
		t.Fatal("unknown host fingerprint was admitted for the bound local grant")
	}
	lane := &scanSSHLane{
		server:        &models.Server{ID: 1, Host: host},
		authorization: bound,
		current:       &scanSSHGeneration{id: 2, fingerprint: replacement},
	}
	if _, err := lane.admitCandidate(t.Context()); !errors.Is(err, scanner.ErrDeploymentProbeUnavailable) {
		t.Fatalf("candidate admission on replacement identity = %v, want unavailable refusal", err)
	}

	// Unknown stored scope never becomes eligible, and global-only scans stay
	// independent of the local host binding.
	unknown := scanAuthorizationSet{
		local: []models.SNIServerAuthorization{{
			ServerID: 1, Domain: "mail.ru", ServerHost: host, PermissionConfirmed: true,
		}},
	}.bindToAuthenticatedHost(host, first)
	if len(unknown.localAdmitted) != 0 || len(unknown.effectiveDomainsForHost(host, first)) != 0 {
		t.Fatalf("empty-fingerprint local grant was admitted: %+v", unknown)
	}
	globalOnly := scanAuthorizationSet{
		domains: []string{"example.com"}, global: []string{"example.com"},
	}.bindToAuthenticatedHost(host, first)
	if !globalOnly.admitsLocalGrantsForHost(host, replacement) {
		t.Fatal("global-only authorization depended on the local host identity")
	}
}
