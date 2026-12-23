package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/snicatalog"
	"github.com/go-chi/chi/v5"
)

// sniAutoTestGeoDB maps the loopback deployment fixture to RU so the automatic
// finder resolves a known country without touching the embedded table.
func sniAutoTestGeoDB() *geodb.GeoDB {
	return geodb.NewGeoDBFromRanges([]geodb.IPRange{
		{StartIP: 0x7F000000, EndIP: 0x7F0000FF, ASN: 100, Country: [2]byte{'R', 'U'}},
	})
}

const sniAutoNewRunBody = `{"new_run":true}`

// sniAutoContinueBody builds the continuation request naming one server-issued
// run. Continuations never send attempted history; the server owns it.
func sniAutoContinueBody(t *testing.T, runID string) string {
	t.Helper()
	encoded, err := json.Marshal(map[string]any{"run_id": runID})
	if err != nil {
		t.Fatal(err)
	}
	return string(encoded)
}

func callSNIAutoScan(t *testing.T, h *Handlers, serverID int64, body string, role models.UserRole) *httptest.ResponseRecorder {
	t.Helper()
	var reader *strings.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	var req *http.Request
	if reader != nil {
		req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/reality/auto-scan", serverID), reader)
		req.Header.Set("Content-Type", "application/json")
	} else {
		req = httptest.NewRequest(http.MethodPost, fmt.Sprintf("/api/servers/%d/reality/auto-scan", serverID), nil)
	}
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("server_id", strconv.FormatInt(serverID, 10))
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	if role != "" {
		req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
			UserID:   string(role) + "-id",
			Username: string(role) + "-user",
			Role:     role,
		}))
	}
	w := httptest.NewRecorder()
	h.AutoScanRealitySNIBatchHandler(w, req)
	return w
}

func decodeSNIAutoResponse(t *testing.T, w *httptest.ResponseRecorder) sniAutoScanResponse {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("auto-scan status = %d body = %s", w.Code, w.Body.String())
	}
	var resp sniAutoScanResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode auto-scan response %q: %v", w.Body.String(), err)
	}
	return resp
}

// seedSNIAutoCatalog stores one retained RU snapshot with the named hostnames.
func seedSNIAutoCatalog(t *testing.T, db *database.DB, hosts ...string) {
	t.Helper()
	entries := make([]models.SNICatalogEntry, 0, len(hosts))
	for _, host := range hosts {
		entries = append(entries, models.SNICatalogEntry{
			Country: "ru", Origin: models.SNICatalogOriginForHostname(host), Hostname: host, PopularityBucket: 1000,
		})
	}
	snapshot := models.SNICatalogSnapshot{
		Country: "ru", Snapshot: "202611", ImportedAt: sniCatalogHandlerNow,
		SourceURL: "https://example.invalid/data/country/ru/202611.csv.gz", EntryCount: len(entries),
	}
	if err := db.ReplaceSNICatalogSnapshot(t.Context(), snapshot, entries); err != nil {
		t.Fatalf("seed retained catalog: %v", err)
	}
}

func TestSNIAutoResultReasonVocabulary(t *testing.T) {
	suitable := scanner.ScanResult{
		Domain: "ok.example", Status: "ok", Compatibility: scanner.CompatibilityCompatible,
		NegotiationMeasured: true, TLS13: true, X25519: true, ALPN: "h2", ALPNH2: true,
		ObservationCount: 3, SuccessCount: 3, ASN: 64512,
	}
	cdn := suitable
	cdn.Domain, cdn.ASN = "cdn.example", 13335
	mixedCDN := suitable
	mixedCDN.Domain, mixedCDN.ASN, mixedCDN.ResolvedIPs = "mixed.example", 749, []string{"11.0.0.1", "1.1.1.1"}
	directOnly := suitable
	directOnly.Domain, directOnly.ASN, directOnly.ResolvedIPs = "direct.example", 749, []string{"11.0.0.1"}
	partial := suitable
	partial.Domain, partial.Partial = "partial.example", true
	ineligible := suitable
	ineligible.Domain, ineligible.ObservationCount, ineligible.SuccessCount = "unsampled.example", 0, 0
	stale := suitable
	stale.Domain, stale.Stale = "stale.example", true
	canceled := suitable
	canceled.Domain, canceled.Status, canceled.Compatibility = "canceled.example", "canceled", ""

	for _, tc := range []struct {
		name   string
		result scanner.ScanResult
		want   string
	}{
		{"suitable", suitable, ""},
		{"direct-only resolved set", directOnly, ""},
		{"cdn", cdn, sniAutoFailureCDN},
		{"mixed resolved set with known cdn address", mixedCDN, sniAutoFailureCDN},
		{"partial flag", partial, sniAutoFailurePartial},
		{"partial status", scanner.ScanResult{Domain: "p.example", Status: "partial_evidence"}, sniAutoFailurePartial},
		{"unsampled compatible", ineligible, sniAutoFailureUnknown},
		{"stale", stale, sniAutoFailureUnknown},
		{"canceled", canceled, sniAutoFailureCanceled},
		{"plain dns", scanner.ScanResult{Domain: "d.example", Status: "dns_failed", Reason: "DNS resolution failed"}, sniAutoFailureDNS},
		{"too many addresses", scanner.ScanResult{Domain: "m.example", Status: "dns_failed", Reason: scanner.CandidateTooManyAddressesReason}, sniAutoFailureTooManyAddresses},
		{"rejected destination", scanner.ScanResult{Domain: "r.example", Status: "rejected_destination"}, sniAutoFailureDisallowed},
		{"family unsupported", scanner.ScanResult{Domain: "f.example", Status: "family_unsupported"}, sniAutoFailureUnknown},
		{"measurement unavailable", scanner.ScanResult{Domain: "u.example", Status: "measurement_unavailable"}, sniAutoFailureUnknown},
		{"protocol incompatible", scanner.ScanResult{Domain: "i.example", Status: "tls_failed", Compatibility: scanner.CompatibilityProtocolIncompatible}, sniAutoFailureIncompatible},
		{"certificate failure", scanner.ScanResult{Domain: "c.example", Status: "tls_failed", Compatibility: scanner.CompatibilityCertificateFailure}, sniAutoFailureIncompatible},
		{"transport failure", scanner.ScanResult{Domain: "t.example", Status: "tls_failed", Compatibility: scanner.CompatibilityTransportFailure}, sniAutoFailureUnreachable},
		{"unknown capability", scanner.ScanResult{Domain: "k.example", Status: "tls_failed", Compatibility: scanner.CompatibilityUnknownCapability}, sniAutoFailureUnknown},
		{"ok without compatibility", scanner.ScanResult{Domain: "n.example", Status: "ok"}, sniAutoFailureUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := sniAutoResultReason(tc.result); got != tc.want {
				t.Fatalf("reason = %q, want %q for %+v", got, tc.want, tc.result)
			}
		})
	}
}

func TestSNIAutoHelperDecisions(t *testing.T) {
	t.Run("scan blocked reason vocabulary", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
			want string
		}{
			{"usable report", nil, ""},
			{"provider absent", ssh.ErrProviderAbsent, sniAutoBlockedProviderAbsent},
			{"measurement unavailable", scanner.ErrDeploymentProbeUnavailable, sniAutoBlockedMeasurementUnavail},
			{"other failure", errors.New("scan failed"), sniAutoBlockedScanFailed},
		} {
			if got := sniAutoScanBlockedReason(tc.err); got != tc.want {
				t.Errorf("%s: reason = %q, want %q", tc.name, got, tc.want)
			}
		}
	})
	t.Run("pre-candidate report outcomes", func(t *testing.T) {
		cases := []struct {
			name   string
			report *scanner.ScanReport
			want   string
		}{
			{"ssh unavailable", scanReport(scanner.OutcomeUnavailable, "ssh_unavailable"), sniAutoBlockedSSHUnavailable},
			{"managed inventory unavailable", scanReport(scanner.OutcomeFailed, "managed_inventory_unavailable"), sniAutoBlockedManagedInventory},
			{"unavailable without reason", scanReport(scanner.OutcomeUnavailable, ""), sniAutoBlockedMeasurementUnavail},
			{"failed without reason", scanReport(scanner.OutcomeFailed, ""), sniAutoBlockedScanFailed},
			{"nil report", nil, sniAutoBlockedScanFailed},
			{"report with candidate rows", &scanner.ScanReport{Outcome: scanner.OutcomeMeasured, Results: []scanner.ScanResult{{Domain: "x.example"}}}, ""},
		}
		for _, tc := range cases {
			if got := sniAutoPreCandidateReportReason(tc.report); got != tc.want {
				t.Errorf("%s: reason = %q, want %q", tc.name, got, tc.want)
			}
		}
	})
}

func TestSNIAutoScanClassifiesFailureReasonsAndSkipsCDN(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	h.sniGeoDB = sniAutoTestGeoDB()
	seedSNIAutoCatalog(t, db,
		"ok.example", "ok2.example", "cdn.example", "dns.example", "many.example",
		"unreach.example", "incompat.example", "disallow.example", "unknown.example",
	)
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			switch scanExecArg(command, 3) {
			case "ok.example":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.1")}
			case "ok2.example":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.2")}
			case "cdn.example":
				return scanExecReply{stdout: scanResolveJSON(t, "1.1.1.1")}
			case "dns.example":
				return scanExecReply{stdout: `{"status":"dns_failed"}`}
			case "many.example":
				return scanExecReply{stdout: `{"status":"dns_failed","reason":"too_many_addresses"}`}
			case "unreach.example":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.3")}
			case "incompat.example":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.4")}
			case "disallow.example":
				return scanExecReply{stdout: scanResolveJSON(t, "127.0.0.1")}
			case "unknown.example":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.5")}
			}
		case "measure":
			switch scanAddressFromMeasureCommand(command) {
			case "11.0.0.1":
				return scanExecReply{stdout: scanMeasureJSON(t, "11.0.0.1", scanOKFields(2, 3, 1))}
			case "11.0.0.2":
				return scanExecReply{stdout: scanMeasureJSON(t, "11.0.0.2", scanOKFields(10, 10, 1))}
			case "1.1.1.1":
				return scanExecReply{stdout: scanMeasureJSON(t, "1.1.1.1", scanOKFields(2, 3, 1))}
			case "11.0.0.3":
				return scanExecReply{stdout: scanMeasureJSON(t, "11.0.0.3", map[string]any{
					"status": "connect_failed", "attempts": 1, "failure": "connect_failed",
				})}
			case "11.0.0.4":
				return scanExecReply{stdout: scanMeasureJSON(t, "11.0.0.4", map[string]any{
					"status": "tls_failed", "attempts": 1, "connect_ms": 3, "tls_ms": 2, "failure": "tls_version",
					"negotiation_measured": true, "tls13": false, "alpn": "h2", "alpn_h2": true,
					"x25519": true, "curve": "X25519", "cert_valid": true,
				})}
			case "11.0.0.5":
				return scanExecReply{stdout: scanMeasureJSON(t, "11.0.0.5", map[string]any{
					"status": "unavailable", "attempts": 1,
				})}
			}
		}
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)
	capture := captureAudit(t)

	resp := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
	if resp.RunID == "" {
		t.Fatal("first automatic batch did not issue a run_id")
	}
	if resp.Blocked || resp.Country != "ru" {
		t.Fatalf("first batch = %+v", resp)
	}
	if len(resp.Batch) != 9 || len(resp.Attempted) != 9 || resp.Remaining != 0 || !resp.Exhausted {
		t.Fatalf("batch/attempted/remaining/exhausted = %d/%d/%d/%v, want 9/9/0/true", len(resp.Batch), len(resp.Attempted), resp.Remaining, resp.Exhausted)
	}
	wantRecommended := []string{"ok.example", "ok2.example"}
	if len(resp.Recommended) != len(wantRecommended) || resp.Recommended[0] != wantRecommended[0] || resp.Recommended[1] != wantRecommended[1] {
		t.Fatalf("recommended = %v, want %v", resp.Recommended, wantRecommended)
	}
	reasons := map[string]string{}
	for _, failure := range resp.Failures {
		reasons[failure.Hostname] = failure.Reason
	}
	wantReasons := map[string]string{
		"cdn.example":      sniAutoFailureCDN,
		"dns.example":      sniAutoFailureDNS,
		"many.example":     sniAutoFailureTooManyAddresses,
		"unreach.example":  sniAutoFailureUnreachable,
		"incompat.example": sniAutoFailureIncompatible,
		"disallow.example": sniAutoFailureDisallowed,
		"unknown.example":  sniAutoFailureUnknown,
	}
	if len(reasons) != len(wantReasons) {
		t.Fatalf("failures = %+v, want %d entries %v", resp.Failures, len(wantReasons), wantReasons)
	}
	for host, want := range wantReasons {
		if reasons[host] != want {
			t.Errorf("failure reason for %s = %q, want %q", host, reasons[host], want)
		}
	}
	if resp.Report == nil || len(resp.Report.Results) != 9 {
		t.Fatalf("report = %+v, want 9 results", resp.Report)
	}
	for _, result := range resp.Report.Results {
		recommended := result.Domain == "ok.example" || result.Domain == "ok2.example"
		if result.Recommended != recommended {
			t.Errorf("result %s recommended = %v, want %v", result.Domain, result.Recommended, recommended)
		}
		if result.Domain == "cdn.example" {
			if result.Compatibility != scanner.CompatibilityCompatible {
				t.Errorf("cdn row compatibility = %q, want compatible measurement", result.Compatibility)
			}
			if result.ASN != 13335 {
				t.Errorf("cdn row asn = %d, want 13335", result.ASN)
			}
		}
	}
	if resp.Snapshot == nil || resp.Snapshot.Month != "202611" || resp.Snapshot.Attribution != snicatalog.Attribution {
		t.Fatalf("snapshot provenance = %+v", resp.Snapshot)
	}

	var autoEvents []map[string]any
	for _, rec := range capture.all() {
		if event, _ := rec["event"].(string); event == "server.reality_sni_auto_scan" {
			autoEvents = append(autoEvents, rec)
		}
	}
	if len(autoEvents) != 1 {
		t.Fatalf("auto-scan audit events = %d, want 1", len(autoEvents))
	}
	event := autoEvents[0]
	if event["server_id"] != server.ID || event["country"] != "ru" || event["batch"] != int64(9) ||
		event["recommended"] != int64(2) || event["failures"] != int64(7) || event["checked"] != int64(9) ||
		event["exhausted"] != true || event["blocked"] != false {
		t.Fatalf("auto-scan audit record = %+v", event)
	}
	if fixture.countMode("measure") == 0 || fixture.countMode("resolve") == 0 {
		t.Fatalf("scan helper was not exercised: %v", fixture.commandsSnapshot())
	}
}

func TestSNIAutoScanRandomTenWithoutRepeatsUntilExhaustion(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	h.sniGeoDB = sniAutoTestGeoDB()
	hosts := make([]string, 0, 23)
	for i := 0; i < 23; i++ {
		hosts = append(hosts, fmt.Sprintf("site%02d.example", i))
	}
	seedSNIAutoCatalog(t, db, hosts...)
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			name := scanExecArg(command, 3)
			index := 0
			if _, err := fmt.Sscanf(name, "site%02d.example", &index); err != nil {
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			}
			return scanExecReply{stdout: scanResolveJSON(t, fmt.Sprintf("11.0.%d.%d", index/200+1, index%200+1))}
		case "measure":
			return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), map[string]any{
				"status": "connect_failed", "attempts": 1, "failure": "connect_failed",
			})}
		}
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)

	checked := []string{}
	batches := 0
	runID := ""
	var resp sniAutoScanResponse
	for {
		body := sniAutoNewRunBody
		if runID != "" {
			body = sniAutoContinueBody(t, runID)
		}
		resp = decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, body, models.RoleAdmin))
		if runID == "" {
			runID = resp.RunID
			if runID == "" {
				t.Fatal("automatic run did not issue a run_id")
			}
		}
		if resp.RunID != runID {
			t.Fatalf("continuation run_id = %q, want %q", resp.RunID, runID)
		}
		if resp.Blocked {
			t.Fatalf("batch %d blocked: %s", batches+1, resp.BlockedReason)
		}
		batches++
		if batches > sniAutoMaxBatches {
			t.Fatalf("automatic run exceeded %d batches", sniAutoMaxBatches)
		}
		if len(resp.Recommended) != 0 {
			t.Fatalf("a batch of unreachable candidates recommended %v", resp.Recommended)
		}
		if len(resp.Batch) > sniAutoBatchSize {
			t.Fatalf("batch %d size = %d, want <= %d", batches, len(resp.Batch), sniAutoBatchSize)
		}
		if batches <= 2 && len(resp.Batch) != sniAutoBatchSize {
			t.Fatalf("batch %d size = %d, want %d", batches, len(resp.Batch), sniAutoBatchSize)
		}
		for _, host := range resp.Batch {
			if containsString(checked, host) {
				t.Fatalf("batch %d repeated candidate %q already checked", batches, host)
			}
			if !containsString(hosts, host) {
				t.Fatalf("batch %d candidate %q is not a retained ru candidate", batches, host)
			}
		}
		for _, failure := range resp.Failures {
			if failure.Reason != sniAutoFailureUnreachable {
				t.Fatalf("failure reason for %s = %q, want unreachable", failure.Hostname, failure.Reason)
			}
		}
		checked = append(checked, resp.Batch...)
		if len(resp.Attempted) != len(checked) {
			t.Fatalf("echoed attempted = %d, want %d", len(resp.Attempted), len(checked))
		}
		if resp.Exhausted {
			break
		}
	}
	if len(checked) != len(hosts) || batches != 3 || len(resp.Failures) != 3 || resp.Remaining != 0 {
		t.Fatalf("run checked=%d batches=%d lastFailures=%d remaining=%d, want 23/3/3/0",
			len(checked), batches, len(resp.Failures), resp.Remaining)
	}
	// Every retained candidate was checked exactly once.
	seen := map[string]int{}
	for _, host := range checked {
		seen[host]++
	}
	for _, host := range hosts {
		if seen[host] != 1 {
			t.Errorf("candidate %q checked %d times, want 1", host, seen[host])
		}
	}
	// A request after exhaustion is an empty, scan-free exhausted response.
	measureBefore, resolveBefore := fixture.countMode("measure"), fixture.countMode("resolve")
	final := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoContinueBody(t, runID), models.RoleAdmin))
	if !final.Exhausted || len(final.Batch) != 0 || len(final.Attempted) != len(hosts) || final.Remaining != 0 {
		t.Fatalf("post-exhaustion response = %+v", final)
	}
	if fixture.countMode("measure") != measureBefore || fixture.countMode("resolve") != resolveBefore {
		t.Fatalf("post-exhaustion request ran scan commands: %v", fixture.commandsSnapshot())
	}
}

func TestSNIAutoScanAutoDownloadsSnapshotAndRespectsGate(t *testing.T) {
	csv := "origin,rank\nhttps://auto1.example,1000\nhttps://auto2.example,1000\n"
	newFixture := func(t *testing.T) (*Handlers, *database.DB, *sniCatalogFixtureServer) {
		t.Helper()
		fixture := newSNICatalogFixtureServer(t, map[string][]byte{
			"/data/country/ru":               sniCatalogListing(t, "202611.csv.gz"),
			"/data/country/ru/202611.csv.gz": sniCatalogGzipCSV(t, csv),
		})
		h, db := setupSNICatalogHandlersWithSwitch(t, fixture, sniCatalogHandlerNow, false)
		h.sniGeoDB = sniAutoTestGeoDB()
		return h, db, fixture
	}
	newScanFixture := func(t *testing.T) (func(command, _ string) scanExecReply, *database.DB) {
		t.Helper()
		// The scan fixture is attached to the server row below; this helper
		// only returns a handler that answers resolve/measure for the two
		// auto-downloaded candidates.
		return func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.1")}
			case "measure":
				return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
			}
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		}, nil
	}

	t.Run("disabled source reports the exact gate without fetching or scanning", func(t *testing.T) {
		h, db, fixture := newFixture(t)
		scanHandler, _ := newScanFixture(t)
		scanFixture, sshAddr, signer := startScanSSHExecFixture(t, nil, scanHandler)
		server := registerScanSSHServer(t, db, sshAddr, signer)
		requestsBefore := fixture.requests()

		w := callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin)
		if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), `"sni_catalog_disabled"`) {
			t.Fatalf("disabled refresh status = %d body = %s", w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), "SNI_CATALOG_REFRESH_ENABLED") {
			t.Fatalf("disabled refresh detail does not name the switch: %s", w.Body.String())
		}
		if fixture.requests() != requestsBefore {
			t.Fatal("disabled refresh gate still fetched the catalog")
		}
		if scanFixture.countMode("resolve") != 0 || scanFixture.countMode("measure") != 0 {
			t.Fatalf("disabled refresh gate still ran scan commands: %v", scanFixture.commandsSnapshot())
		}
		if snapshots, err := db.GetSNICatalogSnapshots(t.Context()); err != nil || len(snapshots) != 0 {
			t.Fatalf("disabled refresh gate stored snapshots: %+v err=%v", snapshots, err)
		}
	})

	t.Run("enabled source downloads, attributes and scans without re-fetching", func(t *testing.T) {
		h, db, fixture := newFixture(t)
		h.cfg.SNICatalogRefreshEnabled = true
		scanHandler, _ := newScanFixture(t)
		scanFixture, sshAddr, signer := startScanSSHExecFixture(t, nil, scanHandler)
		server := registerScanSSHServer(t, db, sshAddr, signer)
		requestsBefore := fixture.requests()

		resp := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
		if !resp.SnapshotRefreshed {
			t.Fatalf("snapshot_refreshed = false, want true after automatic download: %+v", resp)
		}
		wantSource := fixture.server.URL + "/data/country/ru/202611.csv.gz"
		if resp.Snapshot == nil || resp.Snapshot.Month != "202611" || resp.Snapshot.SourceURL != wantSource ||
			resp.Snapshot.Attribution != snicatalog.Attribution || !resp.Snapshot.ImportedAt.Equal(sniCatalogHandlerNow) {
			t.Fatalf("downloaded snapshot provenance = %+v", resp.Snapshot)
		}
		if fixture.requests()-requestsBefore != 2 {
			t.Fatalf("automatic download fetched %d catalog URLs, want directory + snapshot", fixture.requests()-requestsBefore)
		}
		if len(resp.Batch) != 2 || len(resp.Recommended) != 2 || !resp.Exhausted {
			t.Fatalf("batch after download = %+v", resp)
		}
		// Each of the two downloaded candidates is resolved once and measured
		// with the bounded default of three observation samples.
		if scanFixture.countMode("resolve") != 2 || scanFixture.countMode("measure") != 6 {
			t.Fatalf("scan commands after download = %v, want two candidate resolves and six bounded measures", scanFixture.commandsSnapshot())
		}
		// The downloaded snapshot is retained for the next batch.
		snapshots, err := db.GetSNICatalogSnapshots(t.Context())
		if err != nil || len(snapshots) != 1 || snapshots[0].EntryCount != 2 || snapshots[0].SourceURL != wantSource {
			t.Fatalf("retained snapshot after auto download = %+v err=%v", snapshots, err)
		}
		second := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
		if second.SnapshotRefreshed {
			t.Fatal("second batch re-downloaded a retained snapshot")
		}
		if fixture.requests()-requestsBefore != 2 {
			t.Fatalf("second batch fetched the catalog again: %d requests", fixture.requests()-requestsBefore)
		}
	})

	t.Run("failed download reports the refresh error without scanning", func(t *testing.T) {
		h, db, fixture := newFixture(t)
		h.cfg.SNICatalogRefreshEnabled = true
		fixture.setStatus("/data/country/ru/202611.csv.gz", http.StatusInternalServerError)
		scanHandler, _ := newScanFixture(t)
		scanFixture, sshAddr, signer := startScanSSHExecFixture(t, nil, scanHandler)
		server := registerScanSSHServer(t, db, sshAddr, signer)

		w := callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin)
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), `"sni_catalog_refresh_failed"`) {
			t.Fatalf("failed automatic download status = %d body = %s", w.Code, w.Body.String())
		}
		if scanFixture.countMode("resolve") != 0 || scanFixture.countMode("measure") != 0 {
			t.Fatalf("failed download still scanned: %v", scanFixture.commandsSnapshot())
		}
		if snapshots, err := db.GetSNICatalogSnapshots(t.Context()); err != nil || len(snapshots) != 0 {
			t.Fatalf("failed download stored snapshots: %+v err=%v", snapshots, err)
		}
	})
}

func TestSNIAutoScanBlockedAndBudgetStates(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	h.sniGeoDB = sniAutoTestGeoDB()
	seedSNIAutoCatalog(t, db, "site01.example", "site02.example")
	server := &models.Server{Name: "unknown-country", Host: "192.0.2.99", SSHPort: 22}
	id, err := db.CreateServer(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	server.ID = id

	t.Run("country unknown blocks without probe", func(t *testing.T) {
		resp := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
		if !resp.Blocked || resp.BlockedReason != sniAutoBlockedCountryUnknown || resp.Country != "" || resp.RunID != "" {
			t.Fatalf("unknown-country response = %+v", resp)
		}
		if len(resp.Batch) != 0 || len(resp.Recommended) != 0 || len(resp.Failures) != 0 || resp.Exhausted {
			t.Fatalf("unknown-country response ran a batch: %+v", resp)
		}
	})

	t.Run("budget reached server-side before drawing a batch", func(t *testing.T) {
		fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.1")}
		})
		scanServer := registerScanSSHServer(t, db, sshAddr, signer)
		hosts := make([]string, 0, sniAutoMaxAttempted+2)
		for i := 0; i < sniAutoMaxAttempted+2; i++ {
			hosts = append(hosts, fmt.Sprintf("budget%03d.example", i))
		}
		seedSNIAutoCatalog(t, db, hosts...)
		now := time.Now().UTC()
		run, err := db.CreateSNIAutoScanRun(t.Context(), scanServer.ID, "ru", now)
		if err != nil {
			t.Fatalf("create exhausted-run fixture: %v", err)
		}
		for i := 0; i < sniAutoMaxBatches; i++ {
			claim, err := db.ClaimSNIAutoScanBatch(t.Context(), scanServer.ID, run.RunID, now)
			if err != nil || claim.Status != database.SNIAutoClaimAcquired || len(claim.Batch) != sniAutoBatchSize {
				t.Fatalf("fixture batch %d claim = %+v err=%v", i+1, claim, err)
			}
			state, err := db.CommitSNIAutoScanBatch(t.Context(), run.RunID, claim.LeaseID, now)
			if err != nil || len(state.Attempted) != (i+1)*sniAutoBatchSize {
				t.Fatalf("fixture batch %d commit = %+v err=%v", i+1, state, err)
			}
		}
		resp := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, scanServer.ID, sniAutoContinueBody(t, run.RunID), models.RoleAdmin))
		if !resp.Exhausted || resp.Blocked || len(resp.Batch) != 0 || resp.Remaining != 0 ||
			len(resp.Attempted) != sniAutoMaxAttempted || resp.RunID != run.RunID {
			t.Fatalf("budget response = %+v, want exhausted with 100 authoritative attempted", resp)
		}
		if fixture.countMode("resolve") != 0 || fixture.countMode("measure") != 0 {
			t.Fatalf("budget-exhausted request scanned: %v", fixture.commandsSnapshot())
		}
	})

	t.Run("busy scan slot blocks without consuming candidates", func(t *testing.T) {
		fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.1")}
		})
		scanServer := registerScanSSHServer(t, db, sshAddr, signer)
		scanSlots <- struct{}{}
		scanSlots <- struct{}{}
		defer func() { <-scanSlots; <-scanSlots }()
		resp := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, scanServer.ID, sniAutoNewRunBody, models.RoleAdmin))
		if !resp.Blocked || resp.BlockedReason != sniAutoBlockedScanBusy || len(resp.Batch) != 0 || len(resp.Attempted) != 0 || resp.RunID == "" {
			t.Fatalf("busy response = %+v, want blocked with issued run id and no consumed candidates", resp)
		}
		if fixture.countMode("resolve") != 0 || fixture.countMode("measure") != 0 {
			t.Fatalf("busy request still scanned: %v", fixture.commandsSnapshot())
		}
	})
}

func TestSNIAutoScanValidationAndRoles(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	h.sniGeoDB = sniAutoTestGeoDB()
	seedSNIAutoCatalog(t, db, "site01.example")
	server := &models.Server{Name: "validation", Host: "127.0.0.1", SSHPort: 22}
	id, err := db.CreateServer(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	server.ID = id

	for name, body := range map[string]string{
		"empty body":             ``,
		"missing selector":       `{}`,
		"both selectors":         `{"new_run":true,"run_id":"abc"}`,
		"forged attempted only":  `{"attempted":["site01.example"]}`,
		"attempted with new run": `{"new_run":true,"attempted":["site01.example"]}`,
		"wrong type run_id":      `{"run_id":123}`,
		"whitespace run_id":      `{"run_id":" forged "}`,
		"unknown field":          `{"new_run":true,"extra":true}`,
		"trailing json":          `{"new_run":true} {}`,
		"not json":               `not json`,
	} {
		t.Run(name, func(t *testing.T) {
			w := callSNIAutoScan(t, h, server.ID, body, models.RoleAdmin)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("body %q status = %d, want 400; response=%s", body, w.Code, w.Body.String())
			}
		})
	}

	for _, role := range []models.UserRole{models.RoleSupport, models.RoleUser, ""} {
		w := callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, role)
		if w.Code != http.StatusForbidden {
			t.Errorf("role %q status = %d, want 403", role, w.Code)
		}
	}

	w := callSNIAutoScan(t, h, 999999, sniAutoNewRunBody, models.RoleAdmin)
	if w.Code != http.StatusNotFound {
		t.Fatalf("unknown server status = %d, want 404", w.Code)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/servers/abc/reality/auto-scan", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("server_id", "abc")
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	req = req.WithContext(middleware.WithSession(req.Context(), &models.SessionData{
		UserID: "admin-id", Username: "admin-user", Role: models.RoleAdmin,
	}))
	bad := httptest.NewRecorder()
	h.AutoScanRealitySNIBatchHandler(bad, req)
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("malformed server_id status = %d, want 400", bad.Code)
	}

	// Control: a new_run request issues a server run_id and reaches the
	// country-unknown block only because this fixture server is not resolvable
	// without a geo entry.
	h.sniGeoDB = sniAutoTestGeoDB()
	resp := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
	if resp.Country != "ru" {
		t.Fatalf("control request country = %q, want ru", resp.Country)
	}
	if resp.RunID == "" {
		t.Fatal("control new_run request did not issue a run_id")
	}
}

// Caller-supplied attempted history is refused; only the server-issued run_id
// advances a run, so a forged history cannot skip or extend the budget.
func TestSNIAutoScanRejectsCallerSuppliedAttemptedHistory(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	h.sniGeoDB = sniAutoTestGeoDB()
	seedSNIAutoCatalog(t, db, "site01.example", "site02.example")
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		if scanExecMode(command) == "resolve" {
			return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.1")}
		}
		return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), map[string]any{
			"status": "connect_failed", "attempts": 1, "failure": "connect_failed",
		})}
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)

	first := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
	if first.RunID == "" || len(first.Attempted) != 2 || !first.Exhausted {
		t.Fatalf("first new-run batch = %+v, want two checked candidates and a run id", first)
	}
	resolveBefore, measureBefore := fixture.countMode("resolve"), fixture.countMode("measure")
	for name, body := range map[string]string{
		"forged attempted on continuation": `{"run_id":"` + first.RunID + `","attempted":["forged.example"]}`,
		"attempted without selector":       `{"attempted":["site01.example"]}`,
		"attempted with new run":           `{"new_run":true,"attempted":["site01.example"]}`,
	} {
		t.Run(name, func(t *testing.T) {
			w := callSNIAutoScan(t, h, server.ID, body, models.RoleAdmin)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body=%s", w.Code, w.Body.String())
			}
		})
	}
	if fixture.countMode("resolve") != resolveBefore || fixture.countMode("measure") != measureBefore {
		t.Fatalf("rejected attempted history ran scan commands: %v", fixture.commandsSnapshot())
	}
	stored, err := db.GetSNIAutoScanRun(t.Context(), server.ID, first.RunID, time.Now().UTC())
	if err != nil || len(stored.Attempted) != 2 {
		t.Fatalf("stored run after rejected history = %+v err=%v, want authoritative two candidates", stored, err)
	}
}
