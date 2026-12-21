package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const sniEvidenceNetworkContextPrefix = "sni-evidence-v3:"

// sniEvidenceScope derives the exact evidence-cache scope for a server's
// current engine profile and effective scan-admission context. The scope binds
// the same material context that governs candidate admission: configured scan
// domains, effective literal exclusions, the authenticated SSH deployment
// endpoint/user and current persisted host fingerprint. Changing any of them
// selects a different scope key, so previously cached rows are never reused
// for the changed context. The bool reports whether that context could be
// established without any probe: every input is a literal address and the
// trusted binding is a canonical SHA-256 fingerprint. No credentials or secret
// material enter the scope.
func (h *Handlers) sniEvidenceScope(ctx context.Context, server *models.Server, profile string) (models.SNIEvidenceScope, bool, error) {
	if server == nil {
		return models.SNIEvidenceScope{}, false, errors.New("scan evidence scope needs a server")
	}
	networkContext, verified, err := h.sniEvidenceNetworkContext(ctx, server)
	if err != nil {
		return models.SNIEvidenceScope{}, false, err
	}
	_, deploymentHost, _ := scanDeploymentHost(server.Host)
	return models.SNIEvidenceScope{
		ServerID:       server.ID,
		EngineProfile:  profile,
		DeploymentHost: deploymentHost,
		NetworkContext: networkContext,
	}, verified, nil
}

func normalizeEvidenceDeploymentHost(raw string) string {
	host := strings.TrimSpace(raw)
	host = strings.Trim(host, "[]")
	host = strings.TrimSuffix(host, ".")
	return strings.ToLower(host)
}

// scanDeploymentHost returns the canonical configured deployment host: a
// literal IP is canonicalized by netip, while any other spelling stays the
// normalized hostname and reports false so it can never match a literal peer.
func scanDeploymentHost(raw string) (netip.Addr, string, bool) {
	normalized := normalizeEvidenceDeploymentHost(raw)
	ip, err := netip.ParseAddr(normalized)
	if err != nil {
		return netip.Addr{}, normalized, false
	}
	ip = ip.Unmap()
	return ip, ip.String(), true
}

type sniEvidenceContextFields struct {
	authorizedDomains  []string
	excludedPrefixes   []string
	sshEndpoint        string
	sshUser            string
	sshHostFingerprint string
}

// sniEvidenceNetworkContextValue is the single v3 network-context digest. The
// payload fields are fixed and normalized by their producers, so the digest
// changes only with the named admission and deployment-identity inputs.
func sniEvidenceNetworkContextValue(fields sniEvidenceContextFields) (string, error) {
	payload, err := json.Marshal(struct {
		AuthorizedDomains  []string `json:"authorized_domains"`
		ExcludedPrefixes   []string `json:"excluded_prefixes"`
		SSHEndpoint        string   `json:"ssh_endpoint"`
		SSHUser            string   `json:"ssh_user"`
		SSHHostFingerprint string   `json:"ssh_host_fingerprint"`
	}{
		AuthorizedDomains:  sortedUniqueStrings(fields.authorizedDomains),
		ExcludedPrefixes:   sortedUniqueStrings(fields.excludedPrefixes),
		SSHEndpoint:        fields.sshEndpoint,
		SSHUser:            fields.sshUser,
		SSHHostFingerprint: fields.sshHostFingerprint,
	})
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(payload)
	return sniEvidenceNetworkContextPrefix + hex.EncodeToString(digest[:]), nil
}

func (h *Handlers) sniEvidenceNetworkContext(ctx context.Context, server *models.Server) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	if h == nil || h.db == nil {
		return "", false, errors.New("scan admission context unavailable")
	}
	fields, verified, err := h.sniEvidenceAdmissionFields(ctx, server)
	if err != nil {
		return "", false, err
	}
	fingerprint, fingerprintVerified, err := h.sniEvidenceHostFingerprint(ctx, server.ID)
	if err != nil {
		return "", false, err
	}
	fields.sshHostFingerprint = fingerprint
	verified = verified && fingerprintVerified
	contextValue, err := sniEvidenceNetworkContextValue(fields)
	if err != nil {
		return "", false, err
	}
	return contextValue, verified, nil
}

// sniEvidenceAdmissionFields reads the locally provable admission inputs:
// configured authorized domains, literal deployment exclusions and the
// configured literal SSH endpoint/login. Any hostname or read failure marks
// the context unverified or returns the existing error.
func (h *Handlers) sniEvidenceAdmissionFields(ctx context.Context, server *models.Server) (sniEvidenceContextFields, bool, error) {
	var fields sniEvidenceContextFields
	verified := true
	// The effective authorized set is the global REALITY_SCAN_DOMAINS list plus
	// this server's explicit authorizations, so authorizing or revoking a
	// candidate selects a different scope key and stale-scope evidence is never
	// reused.
	effective, ok := h.effectiveAuthorizedScanDomains(ctx, server)
	if ok {
		fields.authorizedDomains = effective
	} else {
		verified = false
	}
	deploymentIP, endpoint, identityVerified := scanServerScopeIdentity(server)
	fields.sshEndpoint = endpoint
	fields.sshUser = effectiveSSHUser(server.SSHUser)
	verified = verified && identityVerified
	material, err := h.readScanExclusionMaterial(ctx, deploymentIP)
	if err != nil {
		return fields, false, err
	}
	excluded, excludedVerified := currentScanExclusionPrefixStrings(material)
	fields.excludedPrefixes = excluded
	verified = verified && excludedVerified
	return fields, verified, nil
}

// scanServerScopeIdentity resolves the literal configured deployment address,
// canonical SSH endpoint and effective login without any probe.
func scanServerScopeIdentity(server *models.Server) (netip.Addr, string, bool) {
	deploymentIP, _, literalHost := scanDeploymentHost(server.Host)
	endpoint, endpointOK := canonicalScanSSHEndpoint(server.Host, server.SSHPort)
	if !literalHost {
		deploymentIP = netip.Addr{}
	}
	return deploymentIP, endpoint, literalHost && endpointOK
}

func (h *Handlers) sniEvidenceHostFingerprint(ctx context.Context, serverID int64) (string, bool, error) {
	stored, err := h.db.GetKnownHostFingerprint(ctx, serverID)
	if err != nil {
		return "", false, err
	}
	fingerprint, ok := canonicalSSHHostFingerprint(stored)
	return fingerprint, ok, nil
}

func (h *Handlers) configuredAuthorizedScanDomains() ([]string, bool) {
	var configured []string
	if h != nil && h.cfg != nil {
		configured = scanConfigList(h.cfg.RealityScanDomains)
	}
	names, err := scanner.NormalizedAuthorizedTargets(configured)
	if err != nil {
		return nil, false
	}
	return names, true
}

// effectiveSSHUser is the SSH login the lane dials with: the configured user
// or NewClient's root default.
func effectiveSSHUser(user string) string {
	if user == "" {
		return "root"
	}
	return user
}

func effectiveSSHPort(port int) int {
	if port <= 0 {
		return 22
	}
	return port
}

// canonicalScanSSHEndpoint renders the literal configured SSH host and
// effective port in the same canonical form as the dialed peer endpoint. A
// hostname or invalid port reports false so it cannot match a captured peer.
func canonicalScanSSHEndpoint(host string, port int) (string, bool) {
	effectivePort := effectiveSSHPort(port)
	normalized := normalizeEvidenceDeploymentHost(host)
	if ip, err := netip.ParseAddr(normalized); err == nil && effectivePort <= 65535 {
		return net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(effectivePort)), true
	}
	return net.JoinHostPort(normalized, strconv.Itoa(effectivePort)), false
}

// canonicalSSHHostFingerprint accepts only a canonical OpenSSH SHA-256
// fingerprint, bare or with the "SHA256:" prefix. Base64 is case-sensitive;
// missing, malformed or legacy MD5 bindings are never a matchable token.
func canonicalSSHHostFingerprint(raw string) (string, bool) {
	value := strings.TrimPrefix(strings.TrimSpace(raw), "SHA256:")
	if len(value) != 43 {
		return "", false
	}
	key, err := base64.RawStdEncoding.Strict().DecodeString(value)
	if err != nil || len(key) != sha256.Size {
		return "", false
	}
	canonical := base64.RawStdEncoding.EncodeToString(key)
	if canonical != value {
		return "", false
	}
	return "SHA256:" + canonical, true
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

// scanEvidenceAdmission is the handler-local immutable admission/identity
// snapshot captured from the first scan generation that actually admitted a
// candidate. Only a verified snapshot whose current panel-visible proof still
// matches may persist reusable evidence.
type scanEvidenceAdmission struct {
	captured bool
	verified bool
	scope    models.SNIEvidenceScope
}

// persistRealityScanEvidence stores only sufficiently validated usable scan
// evidence for one completed scan, under the scope captured from its actual
// admission and authenticated deployment identity, and only while the current
// panel-visible scope still matches that capture. Cancellation, a whole-scan
// deadline cutoff, unverified or changed scope or inconclusive/failed scans
// skip the write entirely so an interrupted scan can never leave a fresh cache
// entry. Only a completed scan that conclusively validated no compatible target
// may clear older positives for the captured scope.
func (h *Handlers) persistRealityScanEvidence(ctx context.Context, server *models.Server, profile string, report *scanner.ScanReport, admission scanEvidenceAdmission) {
	if !canRecordScanEvidence(ctx, h, server, report) {
		return
	}
	if !admissionMatchesReportServer(admission, server, profile) {
		return
	}
	scope := admission.scope
	now := time.Now().UTC()
	observedAt, expiresAt, ok := scanEvidenceWindow(report.ScannedAt, now)
	if !ok {
		return
	}
	records, ok := scanPersistenceRecords(report, observedAt, expiresAt)
	if !ok {
		return
	}
	current, verified, err := h.currentScanEvidenceScope(ctx, scope.ServerID)
	if err != nil {
		slog.Warn("Could not establish current scan evidence scope", "server_id", scope.ServerID, "err", err)
		return
	}
	if !verified || current != scope {
		return
	}
	h.writeScopedScanEvidence(ctx, scope, records, now)
}

func admissionMatchesReportServer(admission scanEvidenceAdmission, server *models.Server, profile string) bool {
	if !admission.captured || !admission.verified || server == nil {
		return false
	}
	return admission.scope.ServerID == server.ID && admission.scope.EngineProfile == profile
}

// scanPersistenceRecords returns the eligible rows a report may persist, or
// false when the scan is inconclusive/failed and must leave the cache untouched.
func scanPersistenceRecords(report *scanner.ScanReport, observedAt, expiresAt time.Time) ([]models.SNIEvidenceRecord, bool) {
	records, ok := collectEligibleScanEvidence(report, observedAt, expiresAt)
	if !ok {
		return nil, false
	}
	if len(records) == 0 && !scanReportConclusivelyInvalidates(report) {
		return nil, false
	}
	return records, true
}

// currentScanEvidenceScope re-reads the server, resolves its VLESS engine
// profile and derives the current verified v3 scope. Any read failure,
// unverified identity or changed input withholds reuse or a fresh write.
func (h *Handlers) currentScanEvidenceScope(ctx context.Context, serverID int64) (models.SNIEvidenceScope, bool, error) {
	server, ok, err := h.currentEvidenceServer(ctx, serverID)
	if err != nil || !ok {
		return models.SNIEvidenceScope{}, false, err
	}
	profile, supported := scanEngineProfile(server)
	if !supported {
		return models.SNIEvidenceScope{}, false, nil
	}
	return h.sniEvidenceScope(ctx, server, profile)
}

func (h *Handlers) currentEvidenceServer(ctx context.Context, serverID int64) (*models.Server, bool, error) {
	if err := ctx.Err(); err != nil {
		return nil, false, err
	}
	if h == nil || h.db == nil {
		return nil, false, errors.New("scan evidence scope unavailable")
	}
	server, err := h.db.GetServer(ctx, serverID)
	if err != nil {
		return nil, false, err
	}
	if server == nil {
		return nil, false, nil
	}
	return server, true, nil
}

func canRecordScanEvidence(ctx context.Context, h *Handlers, server *models.Server, report *scanner.ScanReport) bool {
	if h == nil || h.db == nil || server == nil || report == nil || ctx.Err() != nil {
		return false
	}
	// The whole-budget cutoff is an explicit veto, not merely a failed outcome
	// or the absence of eligible rows: the scanner also has its own 60s cap.
	if report.Reason == scanner.ScanDeadlineExceededReason {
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
	if len(records) > 0 {
		// Recheck the current panel-visible scope before releasing any stored
		// row, so a change that landed during the lookup cannot be served as
		// current evidence.
		replacement, err := h.recheckCachedEvidenceScope(r.Context(), scope, profile)
		if err != nil {
			h.JSONError(w, http.StatusInternalServerError, "scan_evidence_unavailable", "Scan evidence unavailable")
			return
		}
		if replacement != nil {
			h.JSON(w, http.StatusOK, replacement)
			return
		}
	}
	scanner.RankScanResults(results)
	h.JSON(w, http.StatusOK, cachedEvidenceReport(results, records, profile))
}

// recheckCachedEvidenceScope compares the current verified scope with the one
// whose rows were read. A non-nil report replaces the response when the scope
// changed or can no longer be verified.
func (h *Handlers) recheckCachedEvidenceScope(ctx context.Context, scope models.SNIEvidenceScope, profile string) (*scanner.ScanReport, error) {
	current, verified, err := h.currentScanEvidenceScope(ctx, scope.ServerID)
	if err != nil {
		return nil, err
	}
	if !verified {
		return cachedEvidenceContextUnverifiedReport(profile), nil
	}
	if current != scope {
		return cachedEvidenceReport([]scanner.ScanResult{}, nil, profile), nil
	}
	return nil, nil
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
