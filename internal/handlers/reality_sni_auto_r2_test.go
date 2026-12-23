package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/config"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// A retained snapshot older than the freshness window must be refreshed before
// sampling when the source is enabled. A failed refresh keeps the known-good
// persisted snapshot and reports the typed error without scanning; an explicit
// false serves the retained stale snapshot without downloading.
func TestSNIAutoScanRefreshesStaleSnapshot(t *testing.T) {
	staleNow := time.Date(2027, 2, 20, 0, 0, 0, 0, time.UTC)

	t.Run("enabled stale refreshes to the newer snapshot before sampling", func(t *testing.T) {
		csv := "origin,rank\nhttps://replacement.example,1000\n"
		upstream := newSNICatalogFixtureServer(t, map[string][]byte{
			"/data/country/ru":               sniCatalogListing(t, "202701.csv.gz"),
			"/data/country/ru/202701.csv.gz": sniCatalogGzipCSV(t, csv),
		})
		h, db := setupSNICatalogHandlersWithSwitch(t, upstream, staleNow, true)
		h.sniGeoDB = sniAutoTestGeoDB()
		seedSNIAutoCatalog(t, db, "obsolete.example")
		scanFixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.1")}
			case "measure":
				return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
			}
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		})
		server := registerScanSSHServer(t, db, sshAddr, signer)
		before := upstream.requests()

		resp := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
		if upstream.requests()-before != 2 {
			t.Fatalf("stale refresh fetched %d URLs, want directory + snapshot", upstream.requests()-before)
		}
		if !resp.SnapshotRefreshed || resp.Snapshot == nil || resp.Snapshot.Month != "202701" || resp.Snapshot.Stale {
			t.Fatalf("refreshed snapshot = %+v refreshed=%v, want fresh 202701", resp.Snapshot, resp.SnapshotRefreshed)
		}
		if len(resp.Batch) != 1 || resp.Batch[0] != "replacement.example" || len(resp.Recommended) != 1 || resp.Recommended[0] != "replacement.example" {
			t.Fatalf("batch after stale refresh = %+v", resp)
		}
		if scanFixture.countMode("resolve") != 1 || scanFixture.countMode("measure") != 3 {
			t.Fatalf("scan commands = %v, want one candidate resolve and three bounded measures", scanFixture.commandsSnapshot())
		}
		if retained, entries, _, err := db.ReadSNICountryCatalog(t.Context(), "ru", 50); err != nil || retained == nil ||
			retained.Snapshot != "202701" || len(entries) != 1 || entries[0].Hostname != "replacement.example" {
			t.Fatalf("retained catalog after stale refresh = %+v entries=%+v err=%v", retained, entries, err)
		}
	})

	t.Run("enabled stale refresh failure keeps the retained snapshot without scanning", func(t *testing.T) {
		csv := "origin,rank\nhttp://ineligible.example,1000\n"
		upstream := newSNICatalogFixtureServer(t, map[string][]byte{
			"/data/country/ru":               sniCatalogListing(t, "202701.csv.gz"),
			"/data/country/ru/202701.csv.gz": sniCatalogGzipCSV(t, csv),
		})
		h, db := setupSNICatalogHandlersWithSwitch(t, upstream, staleNow, true)
		h.sniGeoDB = sniAutoTestGeoDB()
		seedSNIAutoCatalog(t, db, "obsolete.example")
		scanFixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			t.Errorf("failed stale refresh must not run scan command %q", command)
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		})
		server := registerScanSSHServer(t, db, sshAddr, signer)

		w := callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin)
		if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), `"sni_catalog_refresh_failed"`) {
			t.Fatalf("failed stale refresh status = %d body = %s", w.Code, w.Body.String())
		}
		if scanFixture.countMode("resolve") != 0 || scanFixture.countMode("measure") != 0 {
			t.Fatalf("failed stale refresh scanned: %v", scanFixture.commandsSnapshot())
		}
		retained, entries, _, err := db.ReadSNICountryCatalog(t.Context(), "ru", 50)
		if err != nil || retained == nil || retained.Snapshot != "202611" || len(entries) != 1 || entries[0].Hostname != "obsolete.example" {
			t.Fatalf("retained snapshot after failed stale refresh = %+v entries=%+v err=%v", retained, entries, err)
		}
	})

	t.Run("explicit false serves the retained stale snapshot without downloading", func(t *testing.T) {
		csv := "origin,rank\nhttps://replacement.example,1000\n"
		upstream := newSNICatalogFixtureServer(t, map[string][]byte{
			"/data/country/ru":               sniCatalogListing(t, "202701.csv.gz"),
			"/data/country/ru/202701.csv.gz": sniCatalogGzipCSV(t, csv),
		})
		h, db := setupSNICatalogHandlersWithSwitch(t, upstream, staleNow, false)
		h.sniGeoDB = sniAutoTestGeoDB()
		seedSNIAutoCatalog(t, db, "obsolete.example")
		_, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.1")}
			case "measure":
				return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
			}
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		})
		server := registerScanSSHServer(t, db, sshAddr, signer)
		before := upstream.requests()

		resp := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
		if upstream.requests() != before {
			t.Fatalf("explicit false stale flow fetched %d URLs, want none", upstream.requests()-before)
		}
		if resp.SnapshotRefreshed || resp.Snapshot == nil || resp.Snapshot.Month != "202611" || !resp.Snapshot.Stale {
			t.Fatalf("disabled-source stale snapshot = %+v refreshed=%v, want retained stale 202611", resp.Snapshot, resp.SnapshotRefreshed)
		}
		if len(resp.Batch) != 1 || resp.Batch[0] != "obsolete.example" {
			t.Fatalf("batch from retained stale snapshot = %+v", resp)
		}
	})

	t.Run("fresh retained snapshot is sampled without downloading", func(t *testing.T) {
		upstream := newSNICatalogFixtureServer(t, map[string][]byte{
			"/data/country/ru":               sniCatalogListing(t, "202611.csv.gz"),
			"/data/country/ru/202611.csv.gz": sniCatalogGzipCSV(t, "origin,rank\nhttps://unused.example,1000\n"),
		})
		h, db := setupSNICatalogHandlersWithSwitch(t, upstream, sniCatalogHandlerNow, true)
		h.sniGeoDB = sniAutoTestGeoDB()
		seedSNIAutoCatalog(t, db, "fresh.example")
		_, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.1")}
			case "measure":
				return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
			}
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		})
		server := registerScanSSHServer(t, db, sshAddr, signer)

		resp := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
		if upstream.requests() != 0 || resp.SnapshotRefreshed {
			t.Fatalf("fresh retained snapshot fetched %d URLs refreshed=%v, want none", upstream.requests(), resp.SnapshotRefreshed)
		}
		if resp.Snapshot == nil || resp.Snapshot.Month != "202611" || resp.Snapshot.Stale {
			t.Fatalf("fresh snapshot = %+v", resp.Snapshot)
		}
	})

	t.Run("default configuration downloads a cold country without a 403", func(t *testing.T) {
		csv := "origin,rank\nhttps://cold1.example,1000\nhttps://cold2.example,1000\n"
		upstream := newSNICatalogFixtureServer(t, map[string][]byte{
			"/data/country/ru":               sniCatalogListing(t, "202611.csv.gz"),
			"/data/country/ru/202611.csv.gz": sniCatalogGzipCSV(t, csv),
		})
		h, db := setupSNICatalogHandlersWithSwitch(t, upstream, sniCatalogHandlerNow, false)
		h.sniGeoDB = sniAutoTestGeoDB()
		t.Setenv("DATA_DIR", t.TempDir())
		t.Setenv("SECRET_KEY", testSecretKey)
		t.Setenv("SNI_CATALOG_REFRESH_ENABLED", "")
		loaded, err := config.LoadConfig()
		if err != nil {
			t.Fatalf("LoadConfig default: %v", err)
		}
		if !loaded.SNICatalogRefreshEnabled {
			t.Fatal("default configuration left SNI_CATALOG_REFRESH_ENABLED off")
		}
		h.cfg.SNICatalogRefreshEnabled = loaded.SNICatalogRefreshEnabled
		_, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.1")}
			case "measure":
				return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
			}
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		})
		server := registerScanSSHServer(t, db, sshAddr, signer)

		resp := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
		if !resp.SnapshotRefreshed || resp.Snapshot == nil || resp.Snapshot.Month != "202611" || len(resp.Batch) != 2 {
			t.Fatalf("default cold response = %+v", resp)
		}
	})
}

// The automatic suitability filter must examine the complete admitted/resolved
// destination set: a candidate whose representative metadata is non-CDN but
// whose other resolved address is a known multi-region CDN is unsuitable. A
// direct-only peer remains recommended, and a CDN-only batch is reported as
// exhausted failures rather than a successful search.
func TestSNIAutoScanExcludesMixedKnownCDNAddressSet(t *testing.T) {
	t.Run("mixed known CDN address is unsuitable beside a direct-only recommendation", func(t *testing.T) {
		h, db, _ := setupTestHandlers(t)
		h.sniGeoDB = sniAutoTestGeoDB()
		seedSNIAutoCatalog(t, db, "direct.example", "mixed.example")
		fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				if scanExecArg(command, 3) == "mixed.example" {
					return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.1", "1.1.1.1")}
				}
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.2")}
			case "measure":
				return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
			}
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		})
		server := registerScanSSHServer(t, db, sshAddr, signer)

		resp := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
		if len(resp.Recommended) != 1 || resp.Recommended[0] != "direct.example" {
			t.Fatalf("recommended = %v, want only direct.example", resp.Recommended)
		}
		if fixture.countMode("measure") != 9 {
			t.Fatalf("measure commands = %d, want 9 (mixed two addresses plus direct three observations)", fixture.countMode("measure"))
		}
		reasons := map[string]string{}
		for _, failure := range resp.Failures {
			reasons[failure.Hostname] = failure.Reason
		}
		if reasons["mixed.example"] != sniAutoFailureCDN {
			t.Fatalf("failures = %+v, want mixed.example cdn", resp.Failures)
		}
		if resp.Report == nil || len(resp.Report.Results) != 2 {
			t.Fatalf("report = %+v, want two results", resp.Report)
		}
		for _, result := range resp.Report.Results {
			switch result.Domain {
			case "mixed.example":
				if result.Recommended || result.Status != "ok" || result.Compatibility != scanner.CompatibilityCompatible ||
					len(result.ResolvedIPs) != 2 {
					t.Fatalf("mixed result = %+v, want compatible measured but not recommended with both resolved IPs", result)
				}
			case "direct.example":
				if !result.Recommended {
					t.Fatalf("direct-only result was not recommended: %+v", result)
				}
			}
		}
	})

	t.Run("CDN-only batch ends exhausted without a recommendation", func(t *testing.T) {
		h, db, _ := setupTestHandlers(t)
		h.sniGeoDB = sniAutoTestGeoDB()
		seedSNIAutoCatalog(t, db, "cdn-only.example")
		_, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				return scanExecReply{stdout: scanResolveJSON(t, "1.1.1.1")}
			case "measure":
				return scanExecReply{stdout: scanMeasureJSON(t, scanAddressFromMeasureCommand(command), scanOKFields(2, 3, 1))}
			}
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		})
		server := registerScanSSHServer(t, db, sshAddr, signer)
		capture := captureAudit(t)

		resp := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
		if len(resp.Recommended) != 0 || !resp.Exhausted {
			t.Fatalf("CDN-only batch = %+v, want no recommendation and exhausted", resp)
		}
		if len(resp.Failures) != 1 || resp.Failures[0].Hostname != "cdn-only.example" || resp.Failures[0].Reason != sniAutoFailureCDN {
			t.Fatalf("CDN-only failures = %+v", resp.Failures)
		}
		for _, result := range resp.Report.Results {
			if result.Recommended {
				t.Fatalf("CDN-only result marked recommended: %+v", result)
			}
		}
		events := autoScanAuditEvents(capture)
		if len(events) != 1 || events[0]["recommended"] != int64(0) || events[0]["blocked"] != false || events[0]["checked"] != int64(1) {
			t.Fatalf("CDN-only auto audit = %+v", events)
		}
	})
}

func autoScanAuditEvents(capture *auditCapture) []map[string]any {
	var events []map[string]any
	for _, rec := range capture.all() {
		if event, _ := rec["event"].(string); event == "server.reality_sni_auto_scan" {
			events = append(events, rec)
		}
	}
	return events
}

// Before-candidate scanner failures carry a nil Go error and zero results, but
// they are not checked batches. They must be reported blocked with their
// actionable reason and preserved capability, and never counted as attempted.
func TestSNIAutoScanPreCandidateReportsBlocked(t *testing.T) {
	t.Run("ssh unavailable is blocked without counting drawn names", func(t *testing.T) {
		h, db, _ := setupTestHandlers(t)
		h.sniGeoDB = sniAutoTestGeoDB()
		seedSNIAutoCatalog(t, db, "control.example")
		id, err := db.CreateServer(t.Context(), &models.Server{Name: "unavailable", Host: "127.0.0.1", SSHPort: 1})
		if err != nil {
			t.Fatal(err)
		}
		capture := captureAudit(t)

		resp := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, id, sniAutoNewRunBody, models.RoleAdmin))
		if !resp.Blocked || resp.BlockedReason != sniAutoBlockedSSHUnavailable ||
			len(resp.Batch) != 0 || len(resp.Attempted) != 0 || len(resp.Failures) != 0 ||
			len(resp.Recommended) != 0 || resp.Report != nil || resp.Exhausted {
			t.Fatalf("ssh unavailable response = %+v, want typed blocked with no checked candidates", resp)
		}
		events := autoScanAuditEvents(capture)
		if len(events) != 1 || events[0]["blocked"] != true || events[0]["blocked_reason"] != sniAutoBlockedSSHUnavailable ||
			events[0]["checked"] != int64(0) || events[0]["batch"] != int64(0) {
			t.Fatalf("ssh unavailable audit = %+v", events)
		}
	})

	t.Run("fail-closed managed inventory failure is blocked and keeps capability", func(t *testing.T) {
		h, db, cfg := setupTestHandlers(t)
		h.sniGeoDB = sniAutoTestGeoDB()
		cfg.Host = "managed.example.test"
		h.scanPanelLookup = func(_ context.Context, family, host string) ([]netip.Addr, error) {
			return nil, errors.New("managed inventory lookup refused")
		}
		seedSNIAutoCatalog(t, db, "control.example")
		fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			if scanExecMode(command) == "measure" {
				t.Errorf("fail-closed managed inventory must not reach measure: %q", command)
			}
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		})
		server := registerScanSSHServer(t, db, sshAddr, signer)
		capture := captureAudit(t)

		resp := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
		if !resp.Blocked || resp.BlockedReason != sniAutoBlockedManagedInventory ||
			len(resp.Batch) != 0 || len(resp.Attempted) != 0 || len(resp.Failures) != 0 ||
			len(resp.Recommended) != 0 || resp.Report != nil {
			t.Fatalf("managed inventory response = %+v, want typed blocked with no checked candidates", resp)
		}
		if resp.HostCapability == nil {
			t.Fatal("blocked managed inventory response lost host_capability")
		}
		if fixture.countMode("measure") != 0 {
			t.Fatalf("managed inventory failure measured candidates: %v", fixture.commandsSnapshot())
		}
		events := autoScanAuditEvents(capture)
		if len(events) != 1 || events[0]["blocked"] != true || events[0]["blocked_reason"] != sniAutoBlockedManagedInventory ||
			events[0]["checked"] != int64(0) || events[0]["batch"] != int64(0) {
			t.Fatalf("managed inventory audit = %+v", events)
		}
	})
}
