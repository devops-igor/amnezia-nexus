package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const sniEvidenceNetworkContextVersion = "sni-evidence-v1"

// sniEvidenceScope derives the exact evidence-cache scope for a server's
// current engine profile and deployment network context. Changing the engine
// profile, the deployment host or the scan/resolver configuration selects a
// different scope key, so previously cached rows are never reused for the
// changed configuration. No credentials or secret material enter the scope.
func (h *Handlers) sniEvidenceScope(server *models.Server, profile string) models.SNIEvidenceScope {
	return models.SNIEvidenceScope{
		ServerID:       server.ID,
		EngineProfile:  profile,
		DeploymentHost: normalizeEvidenceDeploymentHost(server.Host),
		NetworkContext: h.sniEvidenceNetworkContext(server),
	}
}

func normalizeEvidenceDeploymentHost(raw string) string {
	host := strings.TrimSpace(raw)
	host = strings.Trim(host, "[]")
	host = strings.TrimSuffix(host, ".")
	return strings.ToLower(host)
}

func (h *Handlers) sniEvidenceNetworkContext(server *models.Server) string {
	var domains, excluded []string
	if h != nil && h.cfg != nil {
		domains = sortedScanConfigList(h.cfg.RealityScanDomains)
		excluded = sortedScanConfigList(h.cfg.RealityScanExcluded)
	}
	payload, err := json.Marshal(struct {
		Version  string   `json:"version"`
		SSHPort  int      `json:"ssh_port"`
		Domains  []string `json:"domains"`
		Excluded []string `json:"excluded"`
	}{
		Version:  sniEvidenceNetworkContextVersion,
		SSHPort:  server.SSHPort,
		Domains:  domains,
		Excluded: excluded,
	})
	if err != nil {
		return ""
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:])
}

func sortedScanConfigList(raw string) []string {
	values := scanConfigList(raw)
	sort.Strings(values)
	return values
}

func evidenceRecordFromResult(result scanner.ScanResult, observedAt, expiresAt time.Time) models.SNIEvidenceRecord {
	return models.SNIEvidenceRecord{
		Domain:              result.Domain,
		Status:              result.Status,
		Compatibility:       string(result.Compatibility),
		ResolvedIPs:         append([]string(nil), result.ResolvedIPs...),
		TLS13:               result.TLS13,
		Curve:               result.Curve,
		X25519:              result.X25519,
		ALPN:                result.ALPN,
		ALPNH2:              result.ALPNH2,
		NegotiationMeasured: result.NegotiationMeasured,
		CertChainBytes:      result.CertChainBytes,
		PQCapable:           result.PQCapable,
		GroupUnobserved:     result.GroupUnobserved,
		ObservationCount:    result.ObservationCount,
		SuccessCount:        result.SuccessCount,
		SuccessRate:         result.SuccessRate,
		MedianMS:            copyInt64Ptr(result.MedianMS),
		MinMS:               copyInt64Ptr(result.MinMS),
		MaxMS:               copyInt64Ptr(result.MaxMS),
		MeasuredAt:          result.MeasuredAt.UTC(),
		ObservedAt:          observedAt.UTC(),
		ExpiresAt:           expiresAt.UTC(),
	}
}

// scanResultFromEvidence converts one cached record back into the additive
// scan result shape. Cached is set and Stale is the record's expiry state, so
// a stale row is visibly marked and can never be selected or recommended.
func scanResultFromEvidence(record models.SNIEvidenceRecord, scope models.SNIEvidenceScope) scanner.ScanResult {
	result := scanner.ScanResult{
		Domain:              record.Domain,
		ResolvedIPs:         append([]string(nil), record.ResolvedIPs...),
		TLS13:               record.TLS13,
		Curve:               record.Curve,
		X25519:              record.X25519,
		ALPN:                record.ALPN,
		ALPNH2:              record.ALPNH2,
		NegotiationMeasured: record.NegotiationMeasured,
		Compatibility:       scanner.Compatibility(record.Compatibility),
		EngineProfile:       scope.EngineProfile,
		CertChainBytes:      record.CertChainBytes,
		PQCapable:           record.PQCapable,
		GroupUnobserved:     record.GroupUnobserved,
		ObservationCount:    record.ObservationCount,
		SuccessCount:        record.SuccessCount,
		SuccessRate:         record.SuccessRate,
		MedianMS:            copyInt64Ptr(record.MedianMS),
		RTTMS:               copyInt64Ptr(record.MedianMS),
		MinMS:               copyInt64Ptr(record.MinMS),
		MaxMS:               copyInt64Ptr(record.MaxMS),
		MeasuredAt:          record.MeasuredAt.UTC(),
		ExpiresAt:           record.ExpiresAt.UTC(),
		Cached:              true,
		Stale:               record.Stale,
		Status:              record.Status,
	}
	if result.Stale {
		result.Reason = "cached evidence expired; run a fresh scan or deployment revalidation"
	}
	return result
}

func copyInt64Ptr(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

// persistRealityScanEvidence stores only sufficiently validated usable scan
// evidence for one completed scan in the server/profile/network scope, and
// stamps each eligible result with its expiry. Cancellation skips the write
// entirely so an interrupted scan can never leave a fresh cache entry, and
// inconclusive or failed scans leave the previous cache untouched.
func (h *Handlers) persistRealityScanEvidence(ctx context.Context, server *models.Server, profile string, report *scanner.ScanReport) {
	if !canRecordScanEvidence(ctx, h, server, report) {
		return
	}
	now := time.Now().UTC()
	observedAt, expiresAt, ok := scanEvidenceWindow(report.ScannedAt, now)
	if !ok {
		return
	}
	records, ok := collectEligibleScanEvidence(report, observedAt, expiresAt)
	if !ok {
		return
	}
	h.writeScopedScanEvidence(ctx, server, profile, records, now)
}

func canRecordScanEvidence(ctx context.Context, h *Handlers, server *models.Server, report *scanner.ScanReport) bool {
	if h == nil || h.db == nil || server == nil || report == nil || ctx.Err() != nil {
		return false
	}
	return scanOutcomeMayWriteEvidence(report.Outcome)
}

func (h *Handlers) writeScopedScanEvidence(ctx context.Context, server *models.Server, profile string, records []models.SNIEvidenceRecord, now time.Time) {
	scope := h.sniEvidenceScope(server, profile)
	if err := h.db.ReplaceSNIEvidence(ctx, scope, records, now); err != nil {
		slog.Warn("Could not persist scoped scan evidence", "server_id", server.ID, "err", err)
	}
}

func scanOutcomeMayWriteEvidence(outcome scanner.Outcome) bool {
	return outcome != scanner.OutcomeFailed && outcome != scanner.OutcomeUnavailable
}

func scanEvidenceWindow(scannedAt, now time.Time) (time.Time, time.Time, bool) {
	observedAt := scannedAt.UTC()
	if observedAt.IsZero() {
		observedAt = now
	}
	expiresAt := observedAt.Add(scanner.EvidenceTTL)
	if !expiresAt.After(now) {
		return time.Time{}, time.Time{}, false
	}
	return observedAt, expiresAt, true
}

func collectEligibleScanEvidence(report *scanner.ScanReport, observedAt, expiresAt time.Time) ([]models.SNIEvidenceRecord, bool) {
	records := make([]models.SNIEvidenceRecord, 0, len(report.Results))
	for index := range report.Results {
		result := &report.Results[index]
		if result.Status == "canceled" {
			return nil, false
		}
		if !scanner.EvidenceEligible(*result) {
			continue
		}
		result.ExpiresAt = expiresAt
		records = append(records, evidenceRecordFromResult(*result, observedAt, expiresAt))
	}
	return records, true
}

// SNIEvidenceHandler returns the cached, scoped scan evidence for a server
// without probing anything. Every returned row is marked Cached, and rows
// past their expiry are marked Stale and are never recommended or selectable.
func (h *Handlers) SNIEvidenceHandler(w http.ResponseWriter, r *http.Request) {
	server, profile, ok := h.evidenceTargetServer(w, r)
	if !ok {
		return
	}
	results, err := h.cachedEvidenceResults(r.Context(), h.sniEvidenceScope(server, profile), time.Now().UTC())
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "scan_evidence_unavailable", "Scan evidence unavailable")
		return
	}
	scanner.RankScanResults(results)
	h.JSON(w, http.StatusOK, cachedEvidenceReport(results, profile))
}

func (h *Handlers) evidenceTargetServer(w http.ResponseWriter, r *http.Request) (*models.Server, string, bool) {
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return nil, "", false
	}
	server, err := h.db.GetServer(r.Context(), serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return nil, "", false
	}
	if server.ProviderAbsent() {
		h.scanProviderAbsent(w, r, serverID)
		return nil, "", false
	}
	profile, supported := scanEngineProfile(server)
	if !supported {
		h.refuseUnsupportedEngineProfile(w, profile)
		return nil, "", false
	}
	return server, profile, true
}

func (h *Handlers) cachedEvidenceResults(ctx context.Context, scope models.SNIEvidenceScope, now time.Time) ([]scanner.ScanResult, error) {
	records, err := h.db.GetSNIEvidence(ctx, scope, now)
	if err != nil {
		return nil, err
	}
	results := make([]scanner.ScanResult, 0, len(records))
	for _, record := range records {
		results = append(results, scanResultFromEvidence(record, scope))
	}
	return results, nil
}

func cachedEvidenceReport(results []scanner.ScanResult, profile string) *scanner.ScanReport {
	allStale := len(results) > 0
	var scannedAt time.Time
	for _, result := range results {
		if !result.Stale {
			allStale = false
		}
		if result.MeasuredAt.After(scannedAt) {
			scannedAt = result.MeasuredAt
		}
	}
	report := &scanner.ScanReport{
		Cached:        true,
		Stale:         allStale,
		Scope:         scanner.ScopeDeploymentHost,
		EngineProfile: profile,
		ScannedAt:     scannedAt,
		Results:       results,
	}
	switch {
	case len(results) == 0:
		report.Outcome = scanner.OutcomeUnavailable
		report.Reason = "no_cached_evidence"
	case allStale:
		report.Outcome = scanner.OutcomePartial
		report.Reason = "cached_evidence_stale"
	default:
		report.Outcome = scanner.OutcomeMeasured
	}
	return report
}
