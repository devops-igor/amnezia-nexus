package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const sniEvidenceNetworkContextVersion = "sni-evidence-v2"

// sniEvidenceScope derives the exact evidence-cache scope for a server's
// current engine profile and effective scan-admission context. The scope binds
// the same material context that governs candidate admission: configured scan
// domains/exclusions and SSH port, managed infrastructure hosts, panel hosts
// and panel interface addresses. Changing any of them selects a different
// scope key, so previously cached rows are never reused for the changed
// context. The bool reports whether the effective admission context can be
// established without any probe: every admission host is a literal address.
// No credentials or secret material enter the scope.
func (h *Handlers) sniEvidenceScope(ctx context.Context, server *models.Server, profile string) (models.SNIEvidenceScope, bool, error) {
	if server == nil {
		return models.SNIEvidenceScope{}, false, errors.New("scan evidence scope needs a server")
	}
	networkContext, verified, err := h.sniEvidenceNetworkContext(ctx, server)
	if err != nil {
		return models.SNIEvidenceScope{}, false, err
	}
	return models.SNIEvidenceScope{
		ServerID:       server.ID,
		EngineProfile:  profile,
		DeploymentHost: normalizeEvidenceDeploymentHost(server.Host),
		NetworkContext: networkContext,
	}, verified, nil
}

func normalizeEvidenceDeploymentHost(raw string) string {
	host := strings.TrimSpace(raw)
	host = strings.Trim(host, "[]")
	host = strings.TrimSuffix(host, ".")
	return strings.ToLower(host)
}

func (h *Handlers) sniEvidenceNetworkContext(ctx context.Context, server *models.Server) (string, bool, error) {
	admissionHosts, verified, err := h.scanAdmissionHosts(ctx, server)
	if err != nil {
		return "", false, err
	}
	panelInterfaces, err := panelInterfaceAddressStrings()
	if err != nil {
		return "", false, err
	}
	var domains, excluded []string
	if h.cfg != nil {
		domains = sortedScanConfigList(h.cfg.RealityScanDomains)
		excluded = sortedScanConfigList(h.cfg.RealityScanExcluded)
	}
	payload, err := json.Marshal(struct {
		Version         string   `json:"version"`
		SSHPort         int      `json:"ssh_port"`
		Domains         []string `json:"domains"`
		Excluded        []string `json:"excluded"`
		AdmissionHosts  []string `json:"admission_hosts"`
		PanelInterfaces []string `json:"panel_interfaces"`
	}{
		Version:         sniEvidenceNetworkContextVersion,
		SSHPort:         server.SSHPort,
		Domains:         domains,
		Excluded:        excluded,
		AdmissionHosts:  admissionHosts,
		PanelInterfaces: panelInterfaces,
	})
	if err != nil {
		return "", false, err
	}
	digest := sha256.Sum256(payload)
	return hex.EncodeToString(digest[:]), verified, nil
}

// scanAdmissionHosts reads the panel-observable material host context that
// governs candidate admission: managed infrastructure hosts, panel hosts and
// the deployment host. It reads storage and configuration only.
func (h *Handlers) scanAdmissionHosts(ctx context.Context, server *models.Server) ([]string, bool, error) {
	if h == nil || h.db == nil {
		return nil, false, errors.New("scan admission context unavailable")
	}
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	managed, err := h.db.ReadScanInfrastructure(ctx, maxManagedScanHosts+1)
	if err != nil {
		return nil, false, fmt.Errorf("read managed scan infrastructure: %w", err)
	}
	if len(managed) > maxManagedScanHosts {
		return nil, false, errors.New("scan infrastructure exceeds host limit")
	}
	panelHosts, err := h.scanPanelHosts(ctx)
	if err != nil {
		return nil, false, err
	}
	allHosts := make([]string, 0, len(managed)+len(panelHosts)+1)
	allHosts = append(allHosts, managed...)
	allHosts = append(allHosts, panelHosts...)
	allHosts = append(allHosts, server.Host)
	hosts, verified := normalizeScanAdmissionHosts(allHosts)
	return hosts, verified, nil
}

func normalizeScanAdmissionHosts(raw []string) ([]string, bool) {
	hosts := make([]string, 0, len(raw))
	verified := true
	for _, entry := range raw {
		host, present, literal := normalizeScanAdmissionHost(entry)
		if !present {
			continue
		}
		if !literal {
			verified = false
		}
		hosts = append(hosts, host)
	}
	return sortedUniqueStrings(hosts), verified
}

func panelInterfaceAddressStrings() ([]string, error) {
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return nil, fmt.Errorf("read panel interface addresses: %w", err)
	}
	out := make([]string, 0, len(addresses))
	for _, address := range addresses {
		if address != nil {
			out = append(out, address.String())
		}
	}
	return sortedUniqueStrings(out), nil
}

// normalizeScanAdmissionHost canonicalizes one configured infrastructure host.
// A literal address is known without any network query; a hostname needs
// resolution, so the effective admission context cannot be established
// read-only from it.
func normalizeScanAdmissionHost(raw string) (string, bool, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", false, false
	}
	host := strings.TrimSpace(scanEndpointHost(trimmed))
	host = strings.Trim(host, "[]")
	if host == "" {
		return "", false, false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Unmap().String(), true, true
	}
	return strings.TrimSuffix(strings.ToLower(host), "."), true, false
}

func sortedUniqueStrings(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	sorted := append([]string(nil), values...)
	sort.Strings(sorted)
	out := make([]string, 0, len(sorted))
	for _, value := range sorted {
		if len(out) > 0 && out[len(out)-1] == value {
			continue
		}
		out = append(out, value)
	}
	return out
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
// evidence for one completed scan in the server/profile/effective-admission
// scope, and stamps each eligible result with its expiry. Cancellation skips
// the write entirely so an interrupted scan can never leave a fresh cache
// entry; inconclusive, cut-short or failed scans leave the previous cache
// untouched. Only a completed scan that conclusively validated no compatible
// target may clear older positives for the scope.
func (h *Handlers) persistRealityScanEvidence(ctx context.Context, server *models.Server, profile string, report *scanner.ScanReport) {
	if !canRecordScanEvidence(ctx, h, server, report) {
		return
	}
	scope, _, err := h.sniEvidenceScope(ctx, server, profile)
	if err != nil {
		slog.Warn("Could not establish scan evidence scope", "server_id", server.ID, "err", err)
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
	if len(records) == 0 && !scanReportConclusivelyInvalidates(report) {
		return
	}
	h.writeScopedScanEvidence(ctx, scope, records, now)
}

func canRecordScanEvidence(ctx context.Context, h *Handlers, server *models.Server, report *scanner.ScanReport) bool {
	if h == nil || h.db == nil || server == nil || report == nil || ctx.Err() != nil {
		return false
	}
	return scanOutcomeMayWriteEvidence(report.Outcome)
}

func (h *Handlers) writeScopedScanEvidence(ctx context.Context, scope models.SNIEvidenceScope, records []models.SNIEvidenceRecord, now time.Time) {
	if err := h.db.ReplaceSNIEvidence(ctx, scope, records, now); err != nil {
		slog.Warn("Could not persist scoped scan evidence", "server_id", scope.ServerID, "err", err)
	}
}

func scanOutcomeMayWriteEvidence(outcome scanner.Outcome) bool {
	return outcome != scanner.OutcomeFailed && outcome != scanner.OutcomeUnavailable
}

// scanReportConclusivelyInvalidates reports whether a completed scan proved
// that no candidate in the scope is eligible. A cut-short series or unproven
// absence is never conclusive, so it cannot clear older cached positives.
func scanReportConclusivelyInvalidates(report *scanner.ScanReport) bool {
	if report == nil || report.Outcome != scanner.OutcomeNoCompatibleTarget {
		return false
	}
	for _, result := range report.Results {
		if result.Partial || result.Status == "partial_evidence" {
			return false
		}
		if !result.Compatibility.Rejected() && result.Status != "rejected_destination" {
			return false
		}
	}
	return true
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
// without probing anything or writing any state. Every returned row is marked
// Cached, and rows past their expiry are marked Stale and are never
// recommended or selectable. When the effective deployment/admission context
// changed (a different scope has no rows) or cannot be established read-only,
// no recommendation-eligible row is returned. The report's scanned_at is the
// stored panel observation anchor, matching the fresh POST report; each row's
// measured_at keeps the deployment-host observation time separately.
func (h *Handlers) SNIEvidenceHandler(w http.ResponseWriter, r *http.Request) {
	server, profile, ok := h.evidenceTargetServer(w, r)
	if !ok {
		return
	}
	scope, verified, err := h.sniEvidenceScope(r.Context(), server, profile)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "scan_evidence_unavailable", "Scan evidence unavailable")
		return
	}
	if !verified {
		h.JSON(w, http.StatusOK, cachedEvidenceContextUnverifiedReport(profile))
		return
	}
	results, records, err := h.cachedEvidenceResults(r.Context(), scope, time.Now().UTC())
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "scan_evidence_unavailable", "Scan evidence unavailable")
		return
	}
	scanner.RankScanResults(results)
	h.JSON(w, http.StatusOK, cachedEvidenceReport(results, records, profile))
}

func (h *Handlers) evidenceTargetServer(w http.ResponseWriter, r *http.Request) (*models.Server, string, bool) {
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return nil, "", false
	}
	server, err := h.db.GetServer(r.Context(), serverID)
	if err != nil || server == nil {
		if r.Context().Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			h.JSONError(w, http.StatusInternalServerError, "scan_evidence_unavailable", "Scan evidence unavailable")
			return nil, "", false
		}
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

func (h *Handlers) cachedEvidenceResults(ctx context.Context, scope models.SNIEvidenceScope, now time.Time) ([]scanner.ScanResult, []models.SNIEvidenceRecord, error) {
	records, err := h.db.GetSNIEvidence(ctx, scope, now)
	if err != nil {
		return nil, nil, err
	}
	results := make([]scanner.ScanResult, 0, len(records))
	for _, record := range records {
		results = append(results, scanResultFromEvidence(record, scope))
	}
	return results, records, nil
}

func cachedEvidenceReport(results []scanner.ScanResult, records []models.SNIEvidenceRecord, profile string) *scanner.ScanReport {
	allStale := len(results) > 0
	for _, result := range results {
		if !result.Stale {
			allStale = false
		}
	}
	// The authoritative scan anchor is the stored panel observation time that
	// also anchored expiry; host observation clocks stay per-result
	// measured_at and never redefine freshness.
	var scannedAt time.Time
	for _, record := range records {
		if record.ObservedAt.After(scannedAt) {
			scannedAt = record.ObservedAt.UTC()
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

// cachedEvidenceContextUnverifiedReport refuses recommendation when the
// effective scan-admission context cannot be established without a probe
// (for example a hostname admission host whose resolution could change).
func cachedEvidenceContextUnverifiedReport(profile string) *scanner.ScanReport {
	return &scanner.ScanReport{
		Outcome:       scanner.OutcomeUnavailable,
		Reason:        "cached_evidence_context_unverified",
		Scope:         scanner.ScopeDeploymentHost,
		EngineProfile: profile,
		Cached:        true,
		Results:       []scanner.ScanResult{},
	}
}
