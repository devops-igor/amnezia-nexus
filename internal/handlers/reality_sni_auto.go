package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/snicatalog"
)

// The automatic Find Best SNIs run: one request checks one random batch of
// retained-country CrUX candidates and reports the batch's recommendations and
// per-candidate failure reasons. The caller repeats the request, echoing the
// returned attempted hostnames, until a suitable non-CDN compatible candidate
// is found or the bounded budget is exhausted. The operator's click is the
// authorization for the run; nothing below writes a per-domain grant, changes
// a server's SNI target or probes anything outside the selected batch.
const (
	sniAutoBatchSize  = 10
	sniAutoMaxBatches = 10
	// sniAutoMaxAttempted is the whole-run budget in candidates: at most
	// sniAutoMaxBatches batches of sniAutoBatchSize candidates.
	sniAutoMaxAttempted = sniAutoBatchSize * sniAutoMaxBatches
	// A request carries at most sniAutoMaxAttempted hostnames of up to 253
	// bytes, plus the JSON envelope.
	sniAutoMaxBody = 40 * 1024
	// A batch request may download one catalog snapshot (up to 90s) and then
	// scan one bounded batch (up to 60s). The route context budget derives from
	// the same work budget (middleware.SNIAutoScanRequestTimeout) so the route
	// can never clip the handler below it.
	sniAutoTimeout = middleware.SNIAutoScanWorkTimeout
)

// Per-candidate failure vocabulary reported for a checked batch. Every scan
// result maps to exactly one of these or to a suitable recommendation.
const (
	sniAutoFailureDNS              = "dns"
	sniAutoFailureTooManyAddresses = "too_many_addresses"
	sniAutoFailureCDN              = "cdn"
	sniAutoFailureUnreachable      = "unreachable"
	sniAutoFailureIncompatible     = "incompatible"
	sniAutoFailurePartial          = "partial"
	sniAutoFailureUnknown          = "unknown"
	sniAutoFailureDisallowed       = "disallowed"
	sniAutoFailureCanceled         = "canceled"
)

// Blocked reasons report why no batch was checked.
const (
	sniAutoBlockedCountryUnknown     = "country_unknown"
	sniAutoBlockedProviderAbsent     = "provider_absent"
	sniAutoBlockedScanBusy           = "scan_busy"
	sniAutoBlockedMeasurementUnavail = "measurement_unavailable"
	sniAutoBlockedSSHUnavailable     = "ssh_unavailable"
	sniAutoBlockedManagedInventory   = "managed_inventory_unavailable"
	sniAutoBlockedScanFailed         = "scan_failed"
)

type sniAutoScanRequest struct {
	Attempted []string `json:"attempted"`
}

// sniAutoBatchFailure names why one checked candidate is not suitable.
type sniAutoBatchFailure struct {
	Hostname string `json:"hostname"`
	Reason   string `json:"reason"`
	Detail   string `json:"detail,omitempty"`
}

// sniAutoScanResponse is one automatic batch: the ensured snapshot provenance,
// the selected batch, the scan report and its derived recommendations and
// failures. Blocked responses carry no batch and no report.
type sniAutoScanResponse struct {
	ServerName string `json:"server_name"`
	// ServerID is internal only: it names the audited server row without
	// adding a field the panel does not need.
	ServerID          int64                         `json:"-"`
	Country           string                        `json:"country"`
	Snapshot          *sniWorkflowSnapshot          `json:"snapshot"`
	SnapshotRefreshed bool                          `json:"snapshot_refreshed"`
	Blocked           bool                          `json:"blocked"`
	BlockedReason     string                        `json:"blocked_reason,omitempty"`
	HostCapability    *scanner.HostCapabilityReport `json:"host_capability,omitempty"`
	Batch             []string                      `json:"batch"`
	// Attempted is the caller's attempted set plus this batch, sorted, for
	// the next request to echo back.
	Attempted     []string              `json:"attempted"`
	BatchSize     int                   `json:"batch_size"`
	MaxBatches    int                   `json:"max_batches"`
	MaxCandidates int                   `json:"max_candidates"`
	Remaining     int                   `json:"remaining"`
	Exhausted     bool                  `json:"exhausted"`
	Recommended   []string              `json:"recommended"`
	Failures      []sniAutoBatchFailure `json:"failures"`
	Report        *scanner.ScanReport   `json:"report,omitempty"`
}

// AutoScanRealitySNIBatchHandler handles
// POST /api/servers/{server_id}/reality/auto-scan {attempted: [...]}.
//
// After the server's country is known it ensures the retained country CrUX
// snapshot through the existing licensed refresh path (downloading when the
// snapshot is missing or stale and the refresh source is enabled; an explicit
// false disables downloads and still refuses a missing snapshot), draws one
// random batch of up to sniAutoBatchSize candidates from that snapshot without
// repeating any hostname in attempted, scans them through the existing
// deployment-host scanner and reports every candidate's failure reason plus
// the suitable non-CDN compatible recommendations. Any known CDN address in a
// candidate's complete resolved set makes it unsuitable automatically. A scan
// that ends before measuring any drawn candidate is reported blocked. Each
// request is bounded to one batch; the caller carries the attempted set and
// stops when a recommendation is returned or the run is exhausted.
func (h *Handlers) AutoScanRealitySNIBatchHandler(w http.ResponseWriter, r *http.Request) {
	if !h.requireSNICatalogAdmin(w, r) {
		return
	}
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return
	}
	attempted, ok := h.decodeSNIAutoScanRequest(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), sniAutoTimeout)
	defer cancel()
	server, err := h.db.GetServer(ctx, serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}
	profile, supported := scanEngineProfile(server)
	if !supported {
		h.refuseUnsupportedEngineProfile(w, profile)
		return
	}
	response := sniAutoScanResponse{
		ServerName:    server.Name,
		ServerID:      server.ID,
		Country:       h.sniWorkflowServerCountry(server),
		Attempted:     attempted,
		Batch:         []string{},
		BatchSize:     sniAutoBatchSize,
		MaxBatches:    sniAutoMaxBatches,
		MaxCandidates: sniAutoMaxAttempted,
		Recommended:   []string{},
		Failures:      []sniAutoBatchFailure{},
	}
	if response.Country == "" {
		response.Blocked = true
		response.BlockedReason = sniAutoBlockedCountryUnknown
		h.writeSNIAutoScanResponse(w, r, response)
		return
	}
	snapshot, refreshed, ensured := h.sniAutoEnsureCountrySnapshot(w, r, ctx, server.ID, response.Country)
	if !ensured {
		return
	}
	response.Snapshot = h.sniWorkflowSnapshotView(*snapshot)
	response.SnapshotRefreshed = refreshed
	h.runSNIAutoBatch(ctx, w, r, server, profile, &response)
}

// runSNIAutoBatch draws and scans one random batch, filling response and
// writing it. It acquires the shared scan slot before drawing candidates, so
// a busy panel leaves the caller's attempted set and budget untouched.
func (h *Handlers) runSNIAutoBatch(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	server *models.Server,
	profile string,
	response *sniAutoScanResponse,
) {
	if h.writeSNIAutoBudgetExhausted(ctx, w, r, response) {
		return
	}
	if server.ProviderAbsent() {
		h.writeSNIAutoBlocked(w, r, response, sniAutoBlockedProviderAbsent)
		return
	}
	release, acquired := sniAutoAcquireScanSlot()
	if !acquired {
		h.writeSNIAutoBlocked(w, r, response, sniAutoBlockedScanBusy)
		return
	}
	defer release()
	selected, available, sampled := h.sampleSNIAutoCandidates(ctx, w, response)
	if !sampled {
		return
	}
	if len(selected) == 0 {
		response.Exhausted = true
		h.writeSNIAutoScanResponse(w, r, *response)
		return
	}
	batch, inventory, prepared := h.sniAutoPrepareInventory(w, selected)
	if !prepared {
		return
	}
	h.runSNIAutoMeasuredBatch(ctx, w, r, server, profile, response, batch, inventory, available)
}

// runSNIAutoMeasuredBatch measures one prepared batch and writes the resulting
// response. The selected batch is the whole authorized inventory of this scan:
// an automatic run authorizes its own bounded batch instead of per-domain
// grants, and the scanner still enforces its destination, probe and resource
// limits. A scan that fails before any candidate row exists is reported
// blocked instead of counting the drawn hostnames as checked.
func (h *Handlers) runSNIAutoMeasuredBatch(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	server *models.Server,
	profile string,
	response *sniAutoScanResponse,
	batch []string,
	inventory scanner.TargetInventory,
	available int,
) {
	authorization := scanAuthorizationSet{domains: batch, global: batch}
	opts := scanner.ScannerOptions{Inventory: inventory, EngineProfile: profile}
	report, capability, _, err := h.measureRealityScanWithCapability(ctx, server, opts, authorization)
	response.HostCapability = capability
	if blockedReason := sniAutoScanBlockedReason(err); blockedReason != "" {
		h.writeSNIAutoBlocked(w, r, response, blockedReason)
		return
	}
	if blockedReason := sniAutoPreCandidateReportReason(report); blockedReason != "" {
		if response.HostCapability == nil && report != nil {
			response.HostCapability = report.HostCapability
		}
		h.writeSNIAutoBlocked(w, r, response, blockedReason)
		return
	}
	response.Batch = batch
	response.Attempted = mergeSNIAutoAttempted(response.Attempted, batch)
	response.Remaining = max(available-len(batch), 0)
	response.Exhausted = response.Remaining == 0 || len(response.Attempted) >= sniAutoMaxAttempted
	response.Recommended, response.Failures = classifySNIAutoReport(report)
	response.Report = report
	h.writeSNIAutoScanResponse(w, r, *response)
}

// writeSNIAutoBudgetExhausted answers a caller whose attempted set already
// reached the whole-run budget without drawing or probing anything. It reports
// whether it handled the request.
func (h *Handlers) writeSNIAutoBudgetExhausted(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	response *sniAutoScanResponse,
) bool {
	if len(response.Attempted) < sniAutoMaxAttempted {
		return false
	}
	_, available, err := h.db.SampleSNICountryCatalogCandidates(ctx, response.Country, response.Attempted, 0)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to read SNI catalog candidates")
		return true
	}
	response.Remaining = available
	response.Exhausted = true
	h.writeSNIAutoScanResponse(w, r, *response)
	return true
}

// sniAutoAcquireScanSlot takes one shared scan slot without queueing, so a
// busy panel reports scan_busy immediately and leaves the attempt set intact.
func sniAutoAcquireScanSlot() (func(), bool) {
	select {
	case scanSlots <- struct{}{}:
		return func() { <-scanSlots }, true
	default:
		return nil, false
	}
}

// sampleSNIAutoCandidates draws the next random batch. A database failure is
// answered here and reports false.
func (h *Handlers) sampleSNIAutoCandidates(
	ctx context.Context,
	w http.ResponseWriter,
	response *sniAutoScanResponse,
) ([]string, int, bool) {
	selected, available, err := h.db.SampleSNICountryCatalogCandidates(ctx, response.Country, response.Attempted, sniAutoBatchSize)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to read SNI catalog candidates")
		return nil, 0, false
	}
	return selected, available, true
}

// sniAutoPrepareInventory normalizes the sampled hostnames and admits exactly
// that bounded batch as this scan's inventory. A failure is answered here and
// reports false.
func (h *Handlers) sniAutoPrepareInventory(w http.ResponseWriter, selected []string) ([]string, scanner.TargetInventory, bool) {
	batch, err := scanner.NormalizedAuthorizedTargets(selected)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to prepare scan candidates")
		return nil, scanner.TargetInventory{}, false
	}
	inventory, err := scanner.AdmitTargets(batch, nil)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to prepare scan candidates")
		return nil, scanner.TargetInventory{}, false
	}
	return batch, inventory, true
}

// writeSNIAutoBlocked answers one blocked state and writes the response.
func (h *Handlers) writeSNIAutoBlocked(w http.ResponseWriter, r *http.Request, response *sniAutoScanResponse, reason string) {
	response.Blocked = true
	response.BlockedReason = reason
	h.writeSNIAutoScanResponse(w, r, *response)
}

// sniAutoScanBlockedReason names why a scan could not report a batch, or
// returns "" when the report is usable.
func sniAutoScanBlockedReason(err error) string {
	switch {
	case errors.Is(err, ssh.ErrProviderAbsent):
		return sniAutoBlockedProviderAbsent
	case errors.Is(err, scanner.ErrDeploymentProbeUnavailable):
		return sniAutoBlockedMeasurementUnavail
	case err != nil:
		return sniAutoBlockedScanFailed
	default:
		return ""
	}
}

// sniAutoPreCandidateReportReason reports a scan that ended before measuring
// any candidate of a non-empty batch (for example an SSH connection or managed
// exclusion inventory failure). Those reports carry a nil Go error and zero
// results; treating the drawn hostnames as a checked batch would falsely count
// unmeasured candidates. It returns "" when the report carries candidate rows.
func sniAutoPreCandidateReportReason(report *scanner.ScanReport) string {
	if report == nil {
		return sniAutoBlockedScanFailed
	}
	if len(report.Results) > 0 {
		return ""
	}
	switch report.Reason {
	case "ssh_unavailable":
		return sniAutoBlockedSSHUnavailable
	case "managed_inventory_unavailable":
		return sniAutoBlockedManagedInventory
	case "":
		if report.Outcome == scanner.OutcomeUnavailable {
			return sniAutoBlockedMeasurementUnavail
		}
		return sniAutoBlockedScanFailed
	default:
		return report.Reason
	}
}

// sniAutoEnsureCountrySnapshot returns the retained snapshot for one country,
// refreshing it through the existing licensed refresh path when it is missing
// or stale and the refresh source is enabled. A missing snapshot on the
// disabled source, or a failed download or validation, is answered with the
// same typed error the catalog refresh endpoint uses and leaves any retained
// snapshot intact; the final boolean reports whether the caller may continue.
func (h *Handlers) sniAutoEnsureCountrySnapshot(
	w http.ResponseWriter,
	r *http.Request,
	ctx context.Context,
	serverID int64,
	country string,
) (*models.SNICatalogSnapshot, bool, bool) {
	snapshots, err := h.db.GetSNICatalogSnapshots(ctx)
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to read the SNI catalog snapshot")
		return nil, false, false
	}
	var retained *models.SNICatalogSnapshot
	for i := range snapshots {
		if snapshots[i].Country == country {
			snapshot := snapshots[i]
			retained = &snapshot
			break
		}
	}
	if retained != nil && !snicatalog.SnapshotStale(retained.Snapshot, h.sniCatalogEvaluatedAt()) {
		return retained, false, true
	}
	if !h.sniCatalogRefreshEnabled() {
		if retained != nil {
			// An explicit false disables downloads; keep serving the retained
			// known-good snapshot with its stale freshness marker.
			return retained, false, true
		}
		h.JSONError(w, http.StatusForbidden, "sni_catalog_disabled", sniCatalogRefreshDisabledDetail)
		return nil, false, false
	}
	result, err := h.refreshSNICountryCatalog(ctx, country, "")
	if err != nil {
		h.writeSNICatalogRefreshError(w, err)
		return nil, false, false
	}
	snapshot := result.Snapshot
	h.audit(r, "sni_catalog.refresh", map[string]any{
		"country":   snapshot.Country,
		"snapshot":  snapshot.Snapshot,
		"imported":  snapshot.EntryCount,
		"trigger":   "find_best_snis",
		"server_id": serverID,
	})
	return &snapshot, true, true
}

// decodeSNIAutoScanRequest reads the bounded attempted set. An absent or empty
// body means no candidate has been checked yet. Every hostname must be a valid
// DNS hostname; duplicates are collapsed and the set is sorted so the echoed
// attempted set is deterministic.
func (h *Handlers) decodeSNIAutoScanRequest(w http.ResponseWriter, r *http.Request) ([]string, bool) {
	req := sniAutoScanRequest{Attempted: []string{}}
	if r.Body != nil && r.Body != http.NoBody {
		parsed, ok := h.readSNIAutoScanBody(w, r)
		if !ok {
			return nil, false
		}
		req = parsed
	}
	normalized, err := normalizeSNIAttempted(req.Attempted)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", err.Error())
		return nil, false
	}
	return normalized, true
}

// readSNIAutoScanBody reads and strictly decodes the bounded request body. A
// failure is answered here and reports false.
func (h *Handlers) readSNIAutoScanBody(w http.ResponseWriter, r *http.Request) (sniAutoScanRequest, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, sniAutoMaxBody))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		h.JSONError(w, http.StatusRequestEntityTooLarge, "request_too_large", "Request body is too large")
		return sniAutoScanRequest{}, false
	case err != nil:
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid request body")
		return sniAutoScanRequest{}, false
	}
	if len(bytes.TrimSpace(body)) == 0 {
		return sniAutoScanRequest{Attempted: []string{}}, true
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var req sniAutoScanRequest
	if err := decoder.Decode(&req); err != nil || !decodesToEOF(decoder) {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid request body")
		return sniAutoScanRequest{}, false
	}
	if req.Attempted == nil {
		req.Attempted = []string{}
	}
	return req, true
}

func decodesToEOF(decoder *json.Decoder) bool {
	return errors.Is(decoder.Decode(new(any)), io.EOF)
}

// normalizeSNIAttempted validates, de-duplicates and sorts one requested
// attempted set so the echoed set is deterministic.
func normalizeSNIAttempted(raw []string) ([]string, error) {
	if len(raw) > sniAutoMaxAttempted {
		return nil, errors.New("attempted carries more hostnames than one automatic run may check")
	}
	attempted := make([]string, 0, len(raw))
	for _, entry := range raw {
		name, err := snicatalog.NormalizeHostname(entry)
		if err != nil {
			return nil, errors.New("attempted must carry valid DNS hostnames")
		}
		if !slices.Contains(attempted, name) {
			attempted = append(attempted, name)
		}
	}
	slices.Sort(attempted)
	return attempted, nil
}

// mergeSNIAutoAttempted returns the sorted union of the attempted set and the
// drawn batch.
func mergeSNIAutoAttempted(attempted, batch []string) []string {
	merged := append([]string{}, attempted...)
	for _, hostname := range batch {
		if !slices.Contains(merged, hostname) {
			merged = append(merged, hostname)
		}
	}
	slices.Sort(merged)
	return merged
}

// The automatic finder's failure vocabulary as data: one table per scan
// vocabulary, so a new status or compatibility class is either named here or
// falls through to the unknown failure rather than silently becoming suitable.
var sniAutoStatusReasons = map[string]string{
	"rejected_destination":    sniAutoFailureDisallowed,
	"canceled":                sniAutoFailureCanceled,
	"family_unsupported":      sniAutoFailureUnknown,
	"measurement_unavailable": sniAutoFailureUnknown,
}

var sniAutoCompatibilityReasons = map[scanner.Compatibility]string{
	scanner.CompatibilityProtocolIncompatible: sniAutoFailureIncompatible,
	scanner.CompatibilityCertificateFailure:   sniAutoFailureIncompatible,
	scanner.CompatibilityTransportFailure:     sniAutoFailureUnreachable,
	scanner.CompatibilityUnknownCapability:    sniAutoFailureUnknown,
}

// sniAutoResultReason classifies one scan result into the automatic finder's
// single failure vocabulary, or returns "" when the candidate is a suitable
// non-CDN compatible recommendation. A multi-region CDN candidate is never
// suitable, even when its TLS profile is compatible.
func sniAutoResultReason(result scanner.ScanResult) string {
	if result.Stale {
		return sniAutoFailureUnknown
	}
	if result.Partial || result.Status == "partial_evidence" {
		return sniAutoFailurePartial
	}
	if result.Status == "dns_failed" {
		return sniAutoDNSReason(result.Reason)
	}
	if reason, found := sniAutoStatusReasons[result.Status]; found {
		return reason
	}
	if reason, found := sniAutoCompatibilityReasons[result.Compatibility]; found {
		return reason
	}
	if !sniAutoEvidenceCompatible(result) {
		return sniAutoFailureUnknown
	}
	return sniAutoSuitability(result)
}

// sniAutoDNSReason separates the helper's explicit over-cap answer refusal from
// a generic DNS lookup failure.
func sniAutoDNSReason(reason string) string {
	if reason == scanner.CandidateTooManyAddressesReason {
		return sniAutoFailureTooManyAddresses
	}
	return sniAutoFailureDNS
}

// sniAutoEvidenceCompatible reports whether one result is a compatible target
// with a complete, usable observation sample.
func sniAutoEvidenceCompatible(result scanner.ScanResult) bool {
	return result.Status == "ok" && result.Compatibility == scanner.CompatibilityCompatible &&
		scanner.EvidenceEligible(result)
}

// sniAutoSuitability returns the failure for a candidate whose complete
// admitted/resolved destination set includes a known multi-region CDN address
// (never suitable automatically), or "" when the candidate is recommendable.
// Representative metadata stays as-is for display and evidence ordering.
func sniAutoSuitability(result scanner.ScanResult) string {
	if sniAutoKnownCDNAddress(result) {
		return sniAutoFailureCDN
	}
	return ""
}

// sniAutoKnownCDNAddress reports whether the representative ASN or any address
// in the complete resolved destination set belongs to a known multi-region
// CDN. Unenriched addresses do not prove CDN membership.
func sniAutoKnownCDNAddress(result scanner.ScanResult) bool {
	if geodb.IsMultiRegionCDNASN(result.ASN) {
		return true
	}
	geo, err := geodb.DefaultGeoDB()
	if err != nil {
		return false
	}
	for _, raw := range sniAutoResolvedAddresses(result) {
		if sniAutoAddressKnownCDN(geo, raw) {
			return true
		}
	}
	return false
}

// sniAutoResolvedAddresses returns the complete admitted address set the
// scanner recorded, falling back to the measured address rows.
func sniAutoResolvedAddresses(result scanner.ScanResult) []string {
	if len(result.ResolvedIPs) > 0 {
		return result.ResolvedIPs
	}
	addresses := make([]string, 0, len(result.Addresses))
	for _, measurement := range result.Addresses {
		addresses = append(addresses, measurement.Address)
	}
	return addresses
}

// sniAutoAddressKnownCDN looks up one resolved address in the usable GeoDB and
// reports a known multi-region CDN ASN.
func sniAutoAddressKnownCDN(geo *geodb.GeoDB, raw string) bool {
	ip := net.ParseIP(strings.TrimSpace(raw))
	if ip == nil {
		return false
	}
	asn, _, found := geo.Lookup(ip)
	return found && geodb.IsMultiRegionCDNASN(asn)
}

// classifySNIAutoReport splits a batch report into suitable recommendations
// (scan rank order) and per-candidate failures, and rewrites each result's
// Recommended marker so the report and the recommendation list cannot
// disagree: only suitable non-CDN candidates are marked recommended.
func classifySNIAutoReport(report *scanner.ScanReport) ([]string, []sniAutoBatchFailure) {
	recommended := []string{}
	failures := []sniAutoBatchFailure{}
	if report == nil {
		return recommended, failures
	}
	for i := range report.Results {
		result := &report.Results[i]
		reason := sniAutoResultReason(*result)
		if reason == "" {
			result.Recommended = true
			recommended = append(recommended, result.Domain)
			continue
		}
		result.Recommended = false
		failures = append(failures, sniAutoBatchFailure{
			Hostname: result.Domain,
			Reason:   reason,
			Detail:   strings.TrimSpace(result.Reason),
		})
	}
	return recommended, failures
}

// writeSNIAutoScanResponse audits the batch attempt and writes the response.
// checked counts only candidates this request measured (the accepted batch), so
// every blocked or scan-free request audits zero; attempted separately reports
// the cumulative caller-carried set the response echoes back.
func (h *Handlers) writeSNIAutoScanResponse(w http.ResponseWriter, r *http.Request, response sniAutoScanResponse) {
	h.audit(r, "server.reality_sni_auto_scan", map[string]any{
		"server_id":      response.ServerID,
		"country":        response.Country,
		"blocked":        response.Blocked,
		"blocked_reason": response.BlockedReason,
		"batch":          len(response.Batch),
		"checked":        len(response.Batch),
		"attempted":      len(response.Attempted),
		"recommended":    len(response.Recommended),
		"failures":       len(response.Failures),
		"exhausted":      response.Exhausted,
	})
	h.JSON(w, http.StatusOK, response)
}
