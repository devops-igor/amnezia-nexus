package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/go-chi/chi/v5"
)

func realityEvidenceRequest(t *testing.T, h *Handlers, id string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/servers/"+id+"/reality/scan-evidence", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("server_id", id)
	w := httptest.NewRecorder()
	h.SNIEvidenceHandler(w, r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx)))
	return w
}

func TestScanEvidenceScopeSeparatesServerProfileHostAndConfiguration(t *testing.T) {
	h, _, cfg := setupTestHandlers(t)
	cfg.RealityScanDomains = "b.example.test, a.example.test"
	cfg.RealityScanExcluded = "198.51.100.0/24"
	server := &models.Server{ID: 7, Host: "Example.Host.", SSHPort: 22}

	base := h.sniEvidenceScope(server, scanner.EngineProfileLegacy)
	if base.ServerID != 7 || base.EngineProfile != "legacy" || base.DeploymentHost != "example.host" ||
		len(base.NetworkContext) != 64 {
		t.Fatalf("base scope = %+v", base)
	}
	// Order and spelling normalization must keep the same scope.
	reordered := &models.Server{ID: 7, Host: " example.host ", SSHPort: 22}
	cfg.RealityScanDomains = "a.example.test, b.example.test"
	if got := h.sniEvidenceScope(reordered, scanner.EngineProfileLegacy); got != base {
		t.Fatalf("same configuration after normalization = %+v, want %+v", got, base)
	}

	variants := map[string]struct {
		mutate func(*models.Server)
		cfg    func(*string)
		scope  func(models.SNIEvidenceScope) models.SNIEvidenceScope
	}{
		"other server": {
			mutate: func(s *models.Server) { s.ID = 8 },
			scope:  func(s models.SNIEvidenceScope) models.SNIEvidenceScope { return s },
		},
		"other profile": {
			scope: func(s models.SNIEvidenceScope) models.SNIEvidenceScope { return s },
		},
		"other host": {
			mutate: func(s *models.Server) { s.Host = "other.host" },
			scope:  func(s models.SNIEvidenceScope) models.SNIEvidenceScope { return s },
		},
		"other ssh port": {
			mutate: func(s *models.Server) { s.SSHPort = 2222 },
			scope:  func(s models.SNIEvidenceScope) models.SNIEvidenceScope { return s },
		},
		"other scan domains": {
			cfg:   func(raw *string) { *raw = "a.example.test, c.example.test" },
			scope: func(s models.SNIEvidenceScope) models.SNIEvidenceScope { return s },
		},
		"other excluded config": {
			cfg:   func(raw *string) { *raw = "198.51.100.0/24, 203.0.113.0/24" },
			scope: func(s models.SNIEvidenceScope) models.SNIEvidenceScope { return s },
		},
	}
	for name, tc := range variants {
		cfg.RealityScanDomains = "a.example.test, b.example.test"
		variantServer := *server
		if tc.mutate != nil {
			tc.mutate(&variantServer)
		}
		if tc.cfg != nil {
			tc.cfg(&cfg.RealityScanDomains)
		}
		profile := scanner.EngineProfileLegacy
		if name == "other profile" {
			profile = scanner.EngineProfileModernPQ
		}
		got := tc.scope(h.sniEvidenceScope(&variantServer, profile))
		if got == base {
			t.Fatalf("%s produced the same scope %+v", name, got)
		}
	}
}

func TestScanRealitySNIHandlerPersistsAndServesScopedEvidence(t *testing.T) {
	h, db, cfg := setupTestHandlers(t)
	cfg.RealityScanDomains = "example.com"
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		switch scanExecMode(command) {
		case "resolve":
			return scanExecReply{stdout: scanResolveJSON(t, "2600::9")}
		case "measure":
			return scanExecReply{stdout: scanMeasureJSON(t, "2600::9", scanOKFields(5, 7, 1))}
		default:
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		}
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)

	w := realityScanRequest(t, h, fmt.Sprint(server.ID), `{}`, false)
	if w.Code != http.StatusOK {
		t.Fatalf("scan HTTP %d body=%s", w.Code, w.Body.String())
	}
	var report scanner.ScanReport
	if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode scan report: %v", err)
	}
	if report.Outcome != scanner.OutcomeMeasured || len(report.Results) != 1 {
		t.Fatalf("report outcome=%s results=%d", report.Outcome, len(report.Results))
	}
	row := report.Results[0]
	if row.ObservationCount != 3 || row.SuccessCount != 3 || row.SuccessRate != 1 ||
		row.MedianMS == nil || *row.MedianMS != 12 || row.Recommended != true || row.ExpiresAt.IsZero() {
		t.Fatalf("fresh scan evidence row = %+v", row)
	}
	if len(fixture.commandsSnapshot()) == 0 {
		t.Fatal("fixture saw no helper commands")
	}

	scope := h.sniEvidenceScope(server, scanner.EngineProfileLegacy)
	records, err := db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
	if err != nil || len(records) != 1 {
		t.Fatalf("persisted records = %+v err=%v, want one eligible row", records, err)
	}
	if records[0].Domain != "example.com" || records[0].ObservationCount != 3 || records[0].ExpiresAt.IsZero() ||
		!records[0].ExpiresAt.After(records[0].ObservedAt) {
		t.Fatalf("persisted record = %+v", records[0])
	}

	// The read-only evidence endpoint reports cached state without probing.
	beforeCommands := len(fixture.commandsSnapshot())
	evw := realityEvidenceRequest(t, h, fmt.Sprint(server.ID))
	if evw.Code != http.StatusOK {
		t.Fatalf("evidence HTTP %d body=%s", evw.Code, evw.Body.String())
	}
	var cachedReport scanner.ScanReport
	if err := json.Unmarshal(evw.Body.Bytes(), &cachedReport); err != nil {
		t.Fatalf("decode evidence report: %v", err)
	}
	if !cachedReport.Cached || cachedReport.Stale || cachedReport.Outcome != scanner.OutcomeMeasured ||
		len(cachedReport.Results) != 1 {
		t.Fatalf("cached report = %+v", cachedReport)
	}
	cachedRow := cachedReport.Results[0]
	if !cachedRow.Cached || cachedRow.Stale || !cachedRow.Recommended ||
		cachedRow.ObservationCount != 3 || cachedRow.SuccessCount != 3 ||
		cachedRow.MedianMS == nil || *cachedRow.MedianMS != 12 ||
		cachedRow.Compatibility != scanner.CompatibilityCompatible {
		t.Fatalf("cached row = %+v", cachedRow)
	}
	if len(fixture.commandsSnapshot()) != beforeCommands {
		t.Fatal("serving cached evidence probed the deployment host")
	}

	// Expiry marks the cached row stale and removes the recommendation.
	pastObserved := time.Now().UTC().Add(-2 * models.SNIEvidenceTTL)
	if _, err := db.SQLDB().ExecContext(t.Context(),
		`UPDATE sni_evidence_cache SET observed_at = ?, expires_at = ?`,
		pastObserved.Format(time.RFC3339Nano), pastObserved.Add(models.SNIEvidenceTTL).Format(time.RFC3339Nano)); err != nil {
		t.Fatalf("age cached row: %v", err)
	}
	staleW := realityEvidenceRequest(t, h, fmt.Sprint(server.ID))
	var staleReport scanner.ScanReport
	if err := json.Unmarshal(staleW.Body.Bytes(), &staleReport); err != nil {
		t.Fatalf("decode stale evidence: %v", err)
	}
	if staleReport.Outcome != scanner.OutcomePartial || staleReport.Reason != "cached_evidence_stale" ||
		!staleReport.Stale || !staleReport.Cached || len(staleReport.Results) != 1 ||
		!staleReport.Results[0].Stale || staleReport.Results[0].Recommended {
		t.Fatalf("stale report = %+v", staleReport)
	}

	// A configuration change selects another scope: old evidence is invalidated.
	w = realityScanRequest(t, h, fmt.Sprint(server.ID), `{}`, false)
	if w.Code != http.StatusOK {
		t.Fatalf("reseed scan HTTP %d: %s", w.Code, w.Body.String())
	}
	cfg.RealityScanDomains = "other.example.com"
	invalidated := realityEvidenceRequest(t, h, fmt.Sprint(server.ID))
	var invalidReport scanner.ScanReport
	if err := json.Unmarshal(invalidated.Body.Bytes(), &invalidReport); err != nil {
		t.Fatalf("decode invalidated evidence: %v", err)
	}
	if invalidReport.Outcome != scanner.OutcomeUnavailable || invalidReport.Reason != "no_cached_evidence" ||
		len(invalidReport.Results) != 0 {
		t.Fatalf("invalidated report = %+v", invalidReport)
	}
}

func evidenceCandidateReport(outcome scanner.Outcome, results ...scanner.ScanResult) *scanner.ScanReport {
	return &scanner.ScanReport{
		Outcome:       outcome,
		Scope:         scanner.ScopeDeploymentHost,
		EngineProfile: scanner.EngineProfileLegacy,
		ScannedAt:     time.Now().UTC(),
		Results:       results,
	}
}

func eligibleEvidenceResult(domain string) scanner.ScanResult {
	median, minMS, maxMS := int64(12), int64(10), int64(14)
	return scanner.ScanResult{
		Domain:              domain,
		Status:              "ok",
		Compatibility:       scanner.CompatibilityCompatible,
		ResolvedIPs:         []string{"198.51.100.10"},
		TLS13:               true,
		Curve:               "X25519",
		X25519:              true,
		ALPN:                "h2",
		ALPNH2:              true,
		NegotiationMeasured: true,
		ObservationCount:    3,
		SuccessCount:        3,
		SuccessRate:         1,
		MedianMS:            &median,
		MinMS:               &minMS,
		MaxMS:               &maxMS,
		MeasuredAt:          time.Now().UTC(),
	}
}

func TestPersistRealityScanEvidenceOnlyValidatedPositiveCancellable(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	server := &models.Server{ID: 42, Host: "192.0.2.42", SSHPort: 22}
	scope := h.sniEvidenceScope(server, scanner.EngineProfileLegacy)

	eligible := eligibleEvidenceResult("good.example.test")
	partial := eligibleEvidenceResult("partial.example.test")
	partial.Partial = true
	incompatible := eligibleEvidenceResult("bad.example.test")
	incompatible.Status = "tls_failed"
	incompatible.Compatibility = scanner.CompatibilityProtocolIncompatible
	unknown := eligibleEvidenceResult("unknown.example.test")
	unknown.Compatibility = scanner.CompatibilityUnknownCapability
	report := evidenceCandidateReport(scanner.OutcomePartial, eligible, partial, incompatible, unknown)
	h.persistRealityScanEvidence(t.Context(), server, scanner.EngineProfileLegacy, report)

	records, err := db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
	if err != nil || len(records) != 1 || records[0].Domain != "good.example.test" {
		t.Fatalf("persisted records = %+v err=%v, want only good.example.test", records, err)
	}
	if report.Results[0].ExpiresAt.IsZero() || !report.Results[1].ExpiresAt.IsZero() ||
		!report.Results[2].ExpiresAt.IsZero() || !report.Results[3].ExpiresAt.IsZero() {
		t.Fatalf("expiry stamped on wrong results: %+v", report.Results)
	}

	// A canceled scan report must not replace the stored evidence.
	canceled := evidenceCandidateReport(scanner.OutcomePartial, func() scanner.ScanResult {
		r := eligibleEvidenceResult("canceled.example.test")
		r.Status = "canceled"
		r.Compatibility = scanner.CompatibilityUnknownCapability
		return r
	}())
	h.persistRealityScanEvidence(t.Context(), server, scanner.EngineProfileLegacy, canceled)
	records, err = db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
	if err != nil || len(records) != 1 || records[0].Domain != "good.example.test" {
		t.Fatalf("records after canceled report = %+v err=%v, want original preserved", records, err)
	}

	// A canceled context must not write a fresh cache entry.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	h.persistRealityScanEvidence(canceledCtx, server, scanner.EngineProfileLegacy,
		evidenceCandidateReport(scanner.OutcomeMeasured, eligibleEvidenceResult("after-cancel.example.test")))
	records, err = db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
	if err != nil || len(records) != 1 || records[0].Domain != "good.example.test" {
		t.Fatalf("records after canceled context = %+v err=%v, want original preserved", records, err)
	}

	// An inconclusive/failed scan leaves the previous cache untouched.
	h.persistRealityScanEvidence(t.Context(), server, scanner.EngineProfileLegacy,
		evidenceCandidateReport(scanner.OutcomeFailed, incompatible))
	records, err = db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
	if err != nil || len(records) != 1 || records[0].Domain != "good.example.test" {
		t.Fatalf("records after failed outcome = %+v err=%v, want original preserved", records, err)
	}

	// A completed scan that no longer validates any candidate clears the scope.
	h.persistRealityScanEvidence(t.Context(), server, scanner.EngineProfileLegacy,
		evidenceCandidateReport(scanner.OutcomeNoCompatibleTarget, incompatible))
	records, err = db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
	if err != nil || len(records) != 0 {
		t.Fatalf("records after no-compatible-target scan = %+v err=%v, want cleared", records, err)
	}
}

func TestScanRealitySNIMidScanCancellationWritesNoFreshCache(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	fixture, sshAddr, signer := startScanSSHExecFixture(t, func(command string) bool {
		return scanExecMode(command) == "measure"
	}, func(command, _ string) scanExecReply {
		if scanExecMode(command) == "resolve" {
			return scanExecReply{stdout: scanResolveJSON(t, "2600::9")}
		}
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)
	inventory, err := scanner.AdmitTargets([]string{"example.com"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 120*time.Millisecond)
	defer cancel()
	report, scanErr := h.measureRealityScan(ctx, server, scanner.ScannerOptions{
		Inventory: inventory, Timeout: 2 * time.Second,
	})
	if ctx.Err() == nil {
		t.Fatalf("scan returned before the deadline/cancellation: report=%+v err=%v", report, scanErr)
	}
	h.persistRealityScanEvidence(ctx, server, scanner.EngineProfileLegacy, report)
	scope := h.sniEvidenceScope(server, scanner.EngineProfileLegacy)
	records, err := db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
	if err != nil || len(records) != 0 {
		t.Fatalf("cache after canceled mid-scan = %+v err=%v, want no fresh entry", records, err)
	}
	if scanExecCount := len(fixture.commandsSnapshot()); scanExecCount == 0 {
		t.Fatal("fixture saw no scan command before cancellation")
	}
}

func TestScanEvidenceHandlerRefusesInvalidAndMissingServers(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	bad := realityEvidenceRequest(t, h, "abc")
	if bad.Code != http.StatusBadRequest || !strings.Contains(bad.Body.String(), "invalid_parameter") {
		t.Fatalf("bad id HTTP %d %s", bad.Code, bad.Body.String())
	}
	missing := realityEvidenceRequest(t, h, "9999")
	if missing.Code != http.StatusNotFound || !strings.Contains(missing.Body.String(), "not_found") {
		t.Fatalf("missing server HTTP %d %s", missing.Code, missing.Body.String())
	}
	server := &models.Server{ID: 5, Name: "empty", Host: "192.0.2.5", SSHPort: 22}
	id, err := db.CreateServer(t.Context(), server)
	if err != nil {
		t.Fatal(err)
	}
	empty := realityEvidenceRequest(t, h, fmt.Sprint(id))
	var report scanner.ScanReport
	if err := json.Unmarshal(empty.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if empty.Code != http.StatusOK || report.Outcome != scanner.OutcomeUnavailable ||
		report.Reason != "no_cached_evidence" || report.Results == nil {
		t.Fatalf("empty server evidence HTTP %d body=%s", empty.Code, empty.Body.String())
	}
}
