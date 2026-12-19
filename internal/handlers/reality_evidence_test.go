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

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/go-chi/chi/v5"
)

func realityEvidenceRequestWithContext(t *testing.T, h *Handlers, ctx context.Context, id string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api/servers/"+id+"/reality/scan-evidence", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("server_id", id)
	w := httptest.NewRecorder()
	h.SNIEvidenceHandler(w, r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx)))
	return w
}

func realityEvidenceRequest(t *testing.T, h *Handlers, id string) *httptest.ResponseRecorder {
	t.Helper()
	return realityEvidenceRequestWithContext(t, h, t.Context(), id)
}

func mustEvidenceScope(t *testing.T, h *Handlers, server *models.Server, profile string) models.SNIEvidenceScope {
	t.Helper()
	scope, _, err := h.sniEvidenceScope(t.Context(), server, profile)
	if err != nil {
		t.Fatalf("sniEvidenceScope: %v", err)
	}
	return scope
}

// testEvidenceFingerprint is a canonical OpenSSH SHA-256 fixture value.
const testEvidenceFingerprint = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"

// testEvidenceServer stores a literal-host server with a valid trusted host
// binding so its current v3 admission/identity scope is verifiable.
func testEvidenceServer(t *testing.T, db *database.DB, host string) *models.Server {
	t.Helper()
	server := &models.Server{Name: "evidence", Host: host, SSHPort: 22}
	id, err := db.CreateServer(t.Context(), server)
	if err != nil {
		t.Fatalf("create evidence server: %v", err)
	}
	server.ID = id
	if err := db.SaveKnownHostFingerprint(t.Context(), id, testEvidenceFingerprint); err != nil {
		t.Fatalf("save evidence host fingerprint: %v", err)
	}
	return server
}

// currentEvidenceAdmission builds the verified admission snapshot a real lane
// captures when its actual admission and identity match the current proof.
func currentEvidenceAdmission(t *testing.T, h *Handlers, server *models.Server, profile string) scanEvidenceAdmission {
	t.Helper()
	scope, verified, err := h.sniEvidenceScope(t.Context(), server, profile)
	if err != nil {
		t.Fatalf("sniEvidenceScope: %v", err)
	}
	if !verified {
		t.Fatalf("evidence scope is not verified: %+v", scope)
	}
	return scanEvidenceAdmission{captured: true, verified: true, scope: scope}
}

func TestScanEvidenceScopeSeparatesServerProfileHostAndConfiguration(t *testing.T) {
	h, _, cfg := setupTestHandlers(t)
	cfg.RealityScanDomains = "b.example.test, a.example.test"
	cfg.RealityScanExcluded = "198.51.100.0/24"
	server := &models.Server{ID: 7, Host: "Example.Host.", SSHPort: 22}

	base := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
	if base.ServerID != 7 || base.EngineProfile != "legacy" || base.DeploymentHost != "example.host" ||
		len(base.NetworkContext) != len("sni-evidence-v3:")+64 || !strings.HasPrefix(base.NetworkContext, "sni-evidence-v3:") {
		t.Fatalf("base scope = %+v", base)
	}
	// Order and spelling normalization must keep the same scope.
	reordered := &models.Server{ID: 7, Host: " example.host ", SSHPort: 22}
	cfg.RealityScanDomains = "a.example.test, b.example.test"
	if got := mustEvidenceScope(t, h, reordered, scanner.EngineProfileLegacy); got != base {
		t.Fatalf("same configuration after normalization = %+v, want %+v", got, base)
	}

	variants := map[string]struct {
		mutate func(*models.Server)
		cfg    func(*string)
		scope  func(*Handlers, *models.Server, string) models.SNIEvidenceScope
	}{
		"other server": {
			mutate: func(s *models.Server) { s.ID = 8 },
			scope: func(h *Handlers, s *models.Server, p string) models.SNIEvidenceScope {
				return mustEvidenceScope(t, h, s, p)
			},
		},
		"other profile": {
			scope: func(h *Handlers, s *models.Server, p string) models.SNIEvidenceScope {
				if p == scanner.EngineProfileLegacy {
					p = scanner.EngineProfileModernPQ
				}
				return mustEvidenceScope(t, h, s, p)
			},
		},
		"other host": {
			mutate: func(s *models.Server) { s.Host = "other.host" },
			scope: func(h *Handlers, s *models.Server, p string) models.SNIEvidenceScope {
				return mustEvidenceScope(t, h, s, p)
			},
		},
		"other ssh port": {
			mutate: func(s *models.Server) { s.SSHPort = 2222 },
			scope: func(h *Handlers, s *models.Server, p string) models.SNIEvidenceScope {
				return mustEvidenceScope(t, h, s, p)
			},
		},
		"other scan domains": {
			cfg: func(raw *string) { *raw = "a.example.test, c.example.test" },
			scope: func(h *Handlers, s *models.Server, p string) models.SNIEvidenceScope {
				return mustEvidenceScope(t, h, s, p)
			},
		},
		"other excluded config": {
			cfg: func(raw *string) { *raw = "198.51.100.0/24, 203.0.113.0/24" },
			scope: func(h *Handlers, s *models.Server, p string) models.SNIEvidenceScope {
				return mustEvidenceScope(t, h, s, p)
			},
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
		got := tc.scope(h, &variantServer, scanner.EngineProfileLegacy)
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

	scope := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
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
	server := testEvidenceServer(t, db, "192.0.2.42")
	scope := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
	admission := currentEvidenceAdmission(t, h, server, scanner.EngineProfileLegacy)

	eligible := eligibleEvidenceResult("good.example.test")
	partial := eligibleEvidenceResult("partial.example.test")
	partial.Partial = true
	incompatible := eligibleEvidenceResult("bad.example.test")
	incompatible.Status = "tls_failed"
	incompatible.Compatibility = scanner.CompatibilityProtocolIncompatible
	unknown := eligibleEvidenceResult("unknown.example.test")
	unknown.Compatibility = scanner.CompatibilityUnknownCapability
	report := evidenceCandidateReport(scanner.OutcomePartial, eligible, partial, incompatible, unknown)
	h.persistRealityScanEvidence(t.Context(), server, scanner.EngineProfileLegacy, report, admission)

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
	h.persistRealityScanEvidence(t.Context(), server, scanner.EngineProfileLegacy, canceled, admission)
	records, err = db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
	if err != nil || len(records) != 1 || records[0].Domain != "good.example.test" {
		t.Fatalf("records after canceled report = %+v err=%v, want original preserved", records, err)
	}

	// A canceled context must not write a fresh cache entry.
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	h.persistRealityScanEvidence(canceledCtx, server, scanner.EngineProfileLegacy,
		evidenceCandidateReport(scanner.OutcomeMeasured, eligibleEvidenceResult("after-cancel.example.test")), admission)
	records, err = db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
	if err != nil || len(records) != 1 || records[0].Domain != "good.example.test" {
		t.Fatalf("records after canceled context = %+v err=%v, want original preserved", records, err)
	}

	// An inconclusive/failed scan leaves the previous cache untouched.
	h.persistRealityScanEvidence(t.Context(), server, scanner.EngineProfileLegacy,
		evidenceCandidateReport(scanner.OutcomeFailed, incompatible), admission)
	records, err = db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
	if err != nil || len(records) != 1 || records[0].Domain != "good.example.test" {
		t.Fatalf("records after failed outcome = %+v err=%v, want original preserved", records, err)
	}

	// A completed scan that no longer validates any candidate clears the scope.
	h.persistRealityScanEvidence(t.Context(), server, scanner.EngineProfileLegacy,
		evidenceCandidateReport(scanner.OutcomeNoCompatibleTarget, incompatible), admission)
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
	admission := currentEvidenceAdmission(t, h, server, scanner.EngineProfileLegacy)
	h.persistRealityScanEvidence(ctx, server, scanner.EngineProfileLegacy, report, admission)
	scope := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
	records, err := db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
	if err != nil || len(records) != 0 {
		t.Fatalf("cache after canceled mid-scan = %+v err=%v, want no fresh entry", records, err)
	}
	if scanExecCount := len(fixture.commandsSnapshot()); scanExecCount == 0 {
		t.Fatal("fixture saw no scan command before cancellation")
	}
}

func installEvidenceFromCachedReport(report scanner.ScanReport, row scanner.ScanResult) models.VLESSTargetScanEvidence {
	evidence := models.VLESSTargetScanEvidence{
		Domain:              row.Domain,
		ResolvedIPs:         append([]string(nil), row.ResolvedIPs...),
		ScannedAt:           report.ScannedAt.Format(time.RFC3339Nano),
		Scope:               report.Scope,
		Status:              row.Status,
		TLS13:               row.TLS13,
		X25519:              row.X25519,
		ALPNH2:              row.ALPNH2,
		NegotiationMeasured: row.NegotiationMeasured,
		Compatibility:       string(row.Compatibility),
		EngineProfile:       row.EngineProfile,
		ObservationCount:    row.ObservationCount,
		SuccessCount:        row.SuccessCount,
		SuccessRate:         row.SuccessRate,
		Partial:             row.Partial,
		GroupUnobserved:     row.GroupUnobserved,
	}
	if !row.MeasuredAt.IsZero() {
		evidence.MeasuredAt = row.MeasuredAt.Format(time.RFC3339Nano)
	}
	if !row.ExpiresAt.IsZero() {
		evidence.ExpiresAt = row.ExpiresAt.Format(time.RFC3339Nano)
	}
	if row.MedianMS != nil {
		evidence.MedianMS = row.MedianMS
	}
	if row.MinMS != nil {
		evidence.MinMS = row.MinMS
	}
	if row.MaxMS != nil {
		evidence.MaxMS = row.MaxMS
	}
	if row.CertChainBytes != nil {
		evidence.CertChainBytes = *row.CertChainBytes
	}
	if row.PQCapable != nil {
		evidence.PQCapable = row.PQCapable
	}
	return evidence
}

func TestScanEvidenceCachePreservesPanelScanAnchorForInstallAdmission(t *testing.T) {
	for _, tc := range []struct {
		name       string
		hostOffset time.Duration
	}{
		{name: "earlier host observation clock", hostOffset: -2 * time.Minute},
		{name: "skewed ahead host observation clock", hostOffset: 2 * time.Minute},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, db, cfg := setupTestHandlers(t)
			cfg.RealityScanDomains = "anchor.example.test"
			hostMeasuredAt := time.Now().UTC().Add(tc.hostOffset).Truncate(time.Millisecond)
			_, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
				switch scanExecMode(command) {
				case "resolve":
					return scanExecReply{stdout: scanResolveJSON(t, "2600::9")}
				case "measure":
					fields := scanOKFields(5, 7, 1)
					fields["measured_at"] = hostMeasuredAt.Format(time.RFC3339Nano)
					return scanExecReply{stdout: scanMeasureJSON(t, "2600::9", fields)}
				default:
					return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
				}
			})
			server := registerScanSSHServer(t, db, sshAddr, signer)
			id := fmt.Sprint(server.ID)

			post := realityScanRequest(t, h, id, `{}`, false)
			if post.Code != http.StatusOK {
				t.Fatalf("POST HTTP %d body=%s", post.Code, post.Body.String())
			}
			var fresh scanner.ScanReport
			if err := json.Unmarshal(post.Body.Bytes(), &fresh); err != nil {
				t.Fatal(err)
			}
			if fresh.Outcome != scanner.OutcomeMeasured || len(fresh.Results) != 1 || !fresh.Results[0].Recommended ||
				!fresh.Results[0].MeasuredAt.Equal(hostMeasuredAt) {
				t.Fatalf("fresh POST report = %+v", fresh)
			}

			get := realityEvidenceRequest(t, h, id)
			var cached scanner.ScanReport
			if err := json.Unmarshal(get.Body.Bytes(), &cached); err != nil {
				t.Fatal(err)
			}
			if !cached.Cached || len(cached.Results) != 1 || !cached.Results[0].Recommended {
				t.Fatalf("cached GET report = %+v", cached)
			}
			cachedRow := cached.Results[0]
			if !cached.ScannedAt.Equal(fresh.ScannedAt) {
				t.Fatalf("GET scanned_at = %s, want POST panel anchor %s", cached.ScannedAt.Format(time.RFC3339Nano), fresh.ScannedAt.Format(time.RFC3339Nano))
			}
			if !cachedRow.MeasuredAt.Equal(hostMeasuredAt) || cachedRow.MeasuredAt.Equal(cached.ScannedAt) {
				t.Fatalf("GET measured_at = %s, want separate host time %s (panel anchor %s)", cachedRow.MeasuredAt.Format(time.RFC3339Nano), hostMeasuredAt.Format(time.RFC3339Nano), cached.ScannedAt.Format(time.RFC3339Nano))
			}
			lifetime := cachedRow.ExpiresAt.Sub(cached.ScannedAt)
			if lifetime <= 0 || lifetime > models.SNIEvidenceTTL {
				t.Fatalf("GET expiry interval = %s, want (0, %s]", lifetime, models.SNIEvidenceTTL)
			}

			evidence := installEvidenceFromCachedReport(cached, cachedRow)
			if err := xray.ValidateTargetScanEvidence(cachedRow.Domain, &evidence); err != nil {
				t.Fatalf("cached GET evidence refused by install time admission: %v", err)
			}
			hostAnchored := evidence
			hostAnchored.ScannedAt = hostMeasuredAt.Format(time.RFC3339Nano)
			if tc.hostOffset < 0 {
				if err := xray.ValidateTargetScanEvidence(cachedRow.Domain, &hostAnchored); err == nil ||
					!strings.Contains(err.Error(), "outside the bounded freshness window") {
					t.Fatalf("host-clock anchor control error = %v, want out-of-window refusal", err)
				}
			}
			stale := evidence
			stale.ExpiresAt = time.Now().UTC().Add(-time.Second).Format(time.RFC3339Nano)
			if err := xray.ValidateTargetScanEvidence(cachedRow.Domain, &stale); err == nil ||
				!strings.Contains(err.Error(), "outside the bounded freshness window") {
				t.Fatalf("stale expiry control error = %v, want out-of-window refusal", err)
			}
			outOfWindow := evidence
			outOfWindow.ExpiresAt = cached.ScannedAt.Add(models.SNIEvidenceTTL + time.Minute).Format(time.RFC3339Nano)
			if err := xray.ValidateTargetScanEvidence(cachedRow.Domain, &outOfWindow); err == nil ||
				!strings.Contains(err.Error(), "outside the bounded freshness window") {
				t.Fatalf("out-of-window expiry control error = %v, want refusal", err)
			}
		})
	}
}

func TestScanEvidenceCacheRequiresCurrentEffectiveAdmissionContext(t *testing.T) {
	t.Run("new managed endpoint invalidates cached recommendation", func(t *testing.T) {
		h, db, cfg := setupTestHandlers(t)
		cfg.RealityScanDomains = "fixture.example.test"
		const candidateIP = "2600::9"
		fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				return scanExecReply{stdout: scanResolveJSON(t, candidateIP)}
			case "measure":
				return scanExecReply{stdout: scanMeasureJSON(t, candidateIP, scanOKFields(5, 7, 1))}
			default:
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			}
		})
		server := registerScanSSHServer(t, db, sshAddr, signer)
		id := fmt.Sprint(server.ID)

		post := realityScanRequest(t, h, id, `{}`, false)
		var fresh scanner.ScanReport
		if err := json.Unmarshal(post.Body.Bytes(), &fresh); err != nil {
			t.Fatal(err)
		}
		if fresh.Outcome != scanner.OutcomeMeasured || len(fresh.Results) != 1 || !fresh.Results[0].Recommended {
			t.Fatalf("fresh POST report = %+v", fresh)
		}
		beforeCommands := len(fixture.commandsSnapshot())
		get := realityEvidenceRequest(t, h, id)
		var cached scanner.ScanReport
		if err := json.Unmarshal(get.Body.Bytes(), &cached); err != nil {
			t.Fatal(err)
		}
		if len(cached.Results) != 1 || !cached.Results[0].Recommended {
			t.Fatalf("unchanged-context cache GET = %+v, want recommended cached row", cached)
		}
		if len(fixture.commandsSnapshot()) != beforeCommands {
			t.Fatal("read-only cache GET probed the deployment host")
		}

		if _, err := db.CreateServer(t.Context(), &models.Server{
			Name: "new managed endpoint", Host: candidateIP, SSHPort: 22,
		}); err != nil {
			t.Fatalf("create managed endpoint: %v", err)
		}
		changed := realityEvidenceRequest(t, h, id)
		if changed.Code != http.StatusOK {
			t.Fatalf("changed-context GET HTTP %d body=%s", changed.Code, changed.Body.String())
		}
		var changedReport scanner.ScanReport
		if err := json.Unmarshal(changed.Body.Bytes(), &changedReport); err != nil {
			t.Fatal(err)
		}
		if changedReport.Outcome != scanner.OutcomeUnavailable || changedReport.Reason != "no_cached_evidence" ||
			len(changedReport.Results) != 0 {
			t.Fatalf("changed-context GET report = %+v, want unavailable/no_cached_evidence with no rows", changedReport)
		}
		for _, row := range changedReport.Results {
			if row.Recommended || scanner.EvidenceEligible(row) {
				t.Fatalf("cache returned recommendation-eligible row after managed endpoint change: %+v", row)
			}
		}
		if len(fixture.commandsSnapshot()) != beforeCommands {
			t.Fatal("changed-context cache GET probed the deployment host")
		}
		freshNow := realityScanRequest(t, h, id, `{}`, false)
		var current scanner.ScanReport
		if err := json.Unmarshal(freshNow.Body.Bytes(), &current); err != nil {
			t.Fatal(err)
		}
		if len(current.Results) != 1 || current.Results[0].Status != "rejected_destination" ||
			current.Results[0].Recommended {
			t.Fatalf("fresh scan after managed endpoint change = %+v, want excluded destination", current)
		}
	})

	t.Run("unknown admission context returns no recommendable rows", func(t *testing.T) {
		h, db, _ := setupTestHandlers(t)
		server := &models.Server{Name: "hostname server", Host: "panel.example.test", SSHPort: 22}
		id, err := db.CreateServer(t.Context(), server)
		if err != nil {
			t.Fatal(err)
		}
		server.ID = id
		scope, verified, err := h.sniEvidenceScope(t.Context(), server, scanner.EngineProfileLegacy)
		if err != nil {
			t.Fatalf("scope: %v", err)
		}
		if verified {
			t.Fatal("hostname admission host was reported as verified read-only")
		}
		// Seed a valid positive row under that unverified scope; the current
		// unverified context must still withhold any recommendation.
		now := time.Now().UTC()
		record := evidenceRecordFromResult(eligibleEvidenceResult("seed.example.test"), now, now.Add(scanner.EvidenceTTL))
		if err := db.ReplaceSNIEvidence(t.Context(), scope, []models.SNIEvidenceRecord{record}, now); err != nil {
			t.Fatalf("seed unverified scope: %v", err)
		}
		records, err := db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
		if err != nil || len(records) != 1 {
			t.Fatalf("seeded records = %+v err=%v, want one", records, err)
		}
		w := realityEvidenceRequest(t, h, fmt.Sprint(id))
		if w.Code != http.StatusOK {
			t.Fatalf("unverified GET HTTP %d body=%s", w.Code, w.Body.String())
		}
		var report scanner.ScanReport
		if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		if report.Reason != "cached_evidence_context_unverified" || len(report.Results) != 0 {
			t.Fatalf("unverified report = %+v, want no recommendation-eligible rows", report)
		}
		for _, row := range report.Results {
			if row.Recommended || scanner.EvidenceEligible(row) {
				t.Fatalf("unverified context returned recommendable row %+v", row)
			}
		}
	})

	t.Run("canceled GET returns no recommendation and writes nothing", func(t *testing.T) {
		h, db, cfg := setupTestHandlers(t)
		cfg.RealityScanDomains = "fixture.example.test"
		_, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
			switch scanExecMode(command) {
			case "resolve":
				return scanExecReply{stdout: scanResolveJSON(t, "11.0.0.9")}
			case "measure":
				return scanExecReply{stdout: scanMeasureJSON(t, "11.0.0.9", scanOKFields(5, 7, 1))}
			default:
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			}
		})
		server := registerScanSSHServer(t, db, sshAddr, signer)
		post := realityScanRequest(t, h, fmt.Sprint(server.ID), `{}`, false)
		if post.Code != http.StatusOK {
			t.Fatalf("POST HTTP %d", post.Code)
		}
		scope := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
		before, err := db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
		if err != nil || len(before) != 1 {
			t.Fatalf("before records = %+v err=%v", before, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		w := realityEvidenceRequestWithContext(t, h, ctx, fmt.Sprint(server.ID))
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "scan_evidence_unavailable") {
			t.Fatalf("canceled GET HTTP %d body=%s, want fail-closed unavailable", w.Code, w.Body.String())
		}
		after, err := db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
		if err != nil || len(after) != 1 || !after[0].ExpiresAt.Equal(before[0].ExpiresAt) {
			t.Fatalf("cache changed after canceled GET: before=%+v after=%+v err=%v", before, after, err)
		}
	})
}

func TestPersistRealityScanEvidenceCutShortSeriesDoesNotClearCache(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	server := testEvidenceServer(t, db, "192.0.2.42")
	scope := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
	admission := currentEvidenceAdmission(t, h, server, scanner.EngineProfileLegacy)
	h.persistRealityScanEvidence(t.Context(), server, scanner.EngineProfileLegacy,
		evidenceCandidateReport(scanner.OutcomeMeasured, eligibleEvidenceResult("old.example.test")), admission)
	records, err := db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
	if err != nil || len(records) != 1 || records[0].Domain != "old.example.test" {
		t.Fatalf("seeded records = %+v err=%v", records, err)
	}

	cutShort := eligibleEvidenceResult("cut-short.example.test")
	cutShort.Status = "measurement_unavailable"
	cutShort.Compatibility = scanner.CompatibilityUnknownCapability
	cutShort.Partial = true
	h.persistRealityScanEvidence(t.Context(), server, scanner.EngineProfileLegacy,
		evidenceCandidateReport(scanner.OutcomePartial, cutShort), admission)
	records, err = db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
	if err != nil || len(records) != 1 || records[0].Domain != "old.example.test" {
		t.Fatalf("records after cut-short scan = %+v err=%v, want previous positive preserved", records, err)
	}

	unknown := eligibleEvidenceResult("unknown.example.test")
	unknown.Compatibility = scanner.CompatibilityUnknownCapability
	unknown.Status = "tls_failed"
	h.persistRealityScanEvidence(t.Context(), server, scanner.EngineProfileLegacy,
		evidenceCandidateReport(scanner.OutcomePartial, unknown), admission)
	records, err = db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
	if err != nil || len(records) != 1 || records[0].Domain != "old.example.test" {
		t.Fatalf("records after inconclusive scan = %+v err=%v, want previous positive preserved", records, err)
	}

	rejected := eligibleEvidenceResult("rejected.example.test")
	rejected.Status = "tls_failed"
	rejected.Compatibility = scanner.CompatibilityProtocolIncompatible
	h.persistRealityScanEvidence(t.Context(), server, scanner.EngineProfileLegacy,
		evidenceCandidateReport(scanner.OutcomeNoCompatibleTarget, rejected), admission)
	records, err = db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
	if err != nil || len(records) != 0 {
		t.Fatalf("records after conclusive no-compatible-target scan = %+v err=%v, want cleared", records, err)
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
	if err := db.SaveKnownHostFingerprint(t.Context(), id, testEvidenceFingerprint); err != nil {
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
	// A server whose trusted identity is missing cannot establish a verified
	// context, so the read withholds rows as context-unverified.
	unbound := &models.Server{Name: "unbound", Host: "192.0.2.6", SSHPort: 22}
	unboundID, err := db.CreateServer(t.Context(), unbound)
	if err != nil {
		t.Fatal(err)
	}
	unverified := realityEvidenceRequest(t, h, fmt.Sprint(unboundID))
	var unverifiedReport scanner.ScanReport
	if err := json.Unmarshal(unverified.Body.Bytes(), &unverifiedReport); err != nil {
		t.Fatal(err)
	}
	if unverified.Code != http.StatusOK || unverifiedReport.Outcome != scanner.OutcomeUnavailable ||
		unverifiedReport.Reason != "cached_evidence_context_unverified" || len(unverifiedReport.Results) != 0 {
		t.Fatalf("unbound server evidence HTTP %d body=%s", unverified.Code, unverified.Body.String())
	}
}
