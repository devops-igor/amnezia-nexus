package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/middleware"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/snicatalog"
)

// The automatic Find Best SNIs run: the server issues an opaque run_id and
// persists each run's attempted hostname set and checked-batch count. One
// request checks one random server-drawn batch of retained-country CrUX
// candidates and reports the batch's recommendations and per-candidate
// failure reasons. The panel echoes only the run_id; the server derives the
// remaining budget and next random batch from its own stored state, never from
// caller-supplied history, and caps a run at 10 checked batches / 100 distinct
// candidates. A blocked or failed-before-check request releases its reserved
// batch, so a request that did no candidate work consumes no budget; once a
// scan may have checked its candidates, the durable reservation stays spent
// even if its accounting write fails or its lease expires. The operator's
// click is the authorization for the run; nothing below writes a per-domain
// grant, changes a server's SNI target or probes anything outside the selected
// batch.
const (
	sniAutoBatchSize  = models.SNIAutoBatchSize
	sniAutoMaxBatches = models.SNIAutoMaxBatches
	// sniAutoMaxAttempted is the whole-run budget in candidates: at most
	// sniAutoMaxBatches batches of sniAutoBatchSize candidates.
	sniAutoMaxAttempted = models.SNIAutoMaxCandidates
	// A run request carries only a run_id or new_run flag, with a bounded body.
	sniAutoMaxBody = 40 * 1024
	// A batch request may download one catalog snapshot (up to 90s) and then
	// scan one bounded batch (up to 60s). The route context budget derives from
	// the same work budget (middleware.SNIAutoScanRequestTimeout) so the route
	// can never clip the handler below it.
	sniAutoTimeout = middleware.SNIAutoScanWorkTimeout
	// Reservation release/commit runs under its own bounded context so a
	// canceled request can still release or record its batch.
	sniAutoRunStateTimeout = 5 * time.Second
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
	// sniAutoBlockedRunBusy reports another continuation already holds the
	// run's batch reservation; nothing was drawn or consumed.
	sniAutoBlockedRunBusy = "run_busy"
)

type sniAutoScanRequest struct {
	// RunID names a server-issued automatic run to continue. NewRun starts a
	// fresh server-issued run instead. Caller-supplied attempted history is
	// not accepted; the server owns the run's attempted set.
	RunID  string `json:"run_id"`
	NewRun bool   `json:"new_run"`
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
	// RunID is the opaque server-issued identifier of this automatic run.
	// Continuations send it back unchanged; blocked-before-run responses carry
	// an empty id because no run state was created.
	RunID string `json:"run_id"`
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
	// Attempted is the server-persisted cumulative set of candidates checked
	// in this run (sorted), echoed for display; continuations never send it.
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
// POST /api/servers/{server_id}/reality/auto-scan with either
// {new_run: true} to start a server-issued automatic run or {run_id: "..."} to
// continue one.
//
// After the server's country is known it ensures the retained country CrUX
// snapshot through the existing licensed refresh path (downloading when the
// snapshot is missing or stale and the refresh source is enabled; an explicit
// false disables downloads and still refuses a missing snapshot). A new run is
// persisted server-side with a fresh opaque run_id; a continuation is validated
// against that server's stored run before any catalog acquisition or probe.
// The server then reserves one random batch of up to sniAutoBatchSize
// candidates from the retained catalog excluding the run's own persisted
// attempted set, scans them through the existing deployment-host scanner and
// reports every candidate's failure reason plus the suitable non-CDN
// compatible recommendations. Any known CDN address in a candidate's complete
// resolved set makes it unsuitable automatically. A scan that ends before
// measuring any drawn candidate releases its reservation and is reported
// blocked without consuming budget. The server caps a run at 10 checked batches
// / 100 distinct candidates; the panel continues with the returned run_id until
// a recommendation is returned or the run is exhausted.
func (h *Handlers) AutoScanRealitySNIBatchHandler(w http.ResponseWriter, r *http.Request) {
	serverID, ok := h.sniAutoRequireAdminAndServerID(w, r)
	if !ok {
		return
	}
	req, ok := h.decodeSNIAutoScanRequest(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), sniAutoTimeout)
	defer cancel()
	server, profile, ok := h.sniAutoLoadServerForScan(ctx, w, serverID)
	if !ok {
		return
	}
	response := newSNIAutoScanResponse(server, h.sniWorkflowServerCountry(server))
	if !h.sniAutoValidateContinuation(ctx, w, server.ID, req, &response) {
		return
	}
	if h.sniAutoBlockUnknownCountry(w, r, &response) {
		return
	}
	snapshot, refreshed, ensured := h.sniAutoEnsureCountrySnapshot(w, r, ctx, server.ID, response.Country)
	if !ensured {
		return
	}
	response.Snapshot = h.sniWorkflowSnapshotView(*snapshot)
	response.SnapshotRefreshed = refreshed
	runID, ok := h.sniAutoStartRunIfRequested(ctx, w, server.ID, req, &response)
	if !ok {
		return
	}
	h.runSNIAutoBatch(ctx, w, r, server, profile, &response, runID)
}

func (h *Handlers) sniAutoRequireAdminAndServerID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	if !h.requireSNICatalogAdmin(w, r) {
		return 0, false
	}
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return 0, false
	}
	return serverID, true
}

func (h *Handlers) sniAutoLoadServerForScan(ctx context.Context, w http.ResponseWriter, serverID int64) (*models.Server, string, bool) {
	server, err := h.db.GetServer(ctx, serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return nil, "", false
	}
	profile, supported := scanEngineProfile(server)
	if !supported {
		h.refuseUnsupportedEngineProfile(w, profile)
		return nil, "", false
	}
	return server, profile, true
}

func newSNIAutoScanResponse(server *models.Server, country string) sniAutoScanResponse {
	return sniAutoScanResponse{
		ServerName:    server.Name,
		ServerID:      server.ID,
		Country:       country,
		Attempted:     []string{},
		Batch:         []string{},
		BatchSize:     sniAutoBatchSize,
		MaxBatches:    sniAutoMaxBatches,
		MaxCandidates: sniAutoMaxAttempted,
		Recommended:   []string{},
		Failures:      []sniAutoBatchFailure{},
	}
}

func (h *Handlers) sniAutoValidateContinuation(ctx context.Context, w http.ResponseWriter, serverID int64, req sniAutoScanRequest, response *sniAutoScanResponse) bool {
	if req.NewRun {
		return true
	}
	run, err := h.db.GetSNIAutoScanRun(ctx, serverID, req.RunID, h.sniCatalogEvaluatedAt())
	if err != nil {
		h.writeSNIAutoRunStateError(w, err, "Failed to read automatic run state")
		return false
	}
	if strings.TrimSpace(run.Country) != response.Country {
		h.JSONError(w, http.StatusConflict, "sni_auto_run_invalid", "Automatic run no longer matches this server's country")
		return false
	}
	response.RunID = run.RunID
	response.Attempted = run.Attempted
	return true
}

func (h *Handlers) sniAutoBlockUnknownCountry(w http.ResponseWriter, r *http.Request, response *sniAutoScanResponse) bool {
	if response.Country != "" {
		return false
	}
	response.Blocked = true
	response.BlockedReason = sniAutoBlockedCountryUnknown
	h.writeSNIAutoScanResponse(w, r, *response)
	return true
}

func (h *Handlers) sniAutoStartRunIfRequested(ctx context.Context, w http.ResponseWriter, serverID int64, req sniAutoScanRequest, response *sniAutoScanResponse) (string, bool) {
	if !req.NewRun {
		return response.RunID, true
	}
	run, err := h.db.CreateSNIAutoScanRun(ctx, serverID, response.Country, h.sniCatalogEvaluatedAt())
	if err != nil {
		if errors.Is(err, database.ErrSNIAutoRunLimit) {
			h.JSONError(w, http.StatusTooManyRequests, "sni_auto_run_limit",
				fmt.Sprintf("%d automatic runs are already retained for this server", models.SNIAutoMaxActiveRunsPerServer))
			return "", false
		}
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to start automatic run")
		return "", false
	}
	response.RunID = run.RunID
	response.Attempted = run.Attempted
	return run.RunID, true
}

// runSNIAutoBatch reserves and scans one random batch from the persisted run
// state, filling response and writing it. It acquires the shared scan slot
// before claiming, so a busy panel leaves the run's reservation and budget
// untouched.
func (h *Handlers) runSNIAutoBatch(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	server *models.Server,
	profile string,
	response *sniAutoScanResponse,
	runID string,
) {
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

	claim, err := h.db.ClaimSNIAutoScanBatch(ctx, server.ID, runID, h.sniCatalogEvaluatedAt())
	if err != nil {
		h.writeSNIAutoRunStateError(w, err, "Failed to reserve the automatic batch")
		return
	}
	if !h.sniAutoHandleClaimStatus(w, r, response, claim) {
		return
	}
	response.Attempted = claim.Attempted
	response.Remaining = claim.PreviousRemaining
	response.Exhausted = false

	batch, inventory, err := prepareSNIAutoInventory(claim.Batch)
	if err != nil {
		h.releaseSNIAutoRunClaim(ctx, claim)
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to prepare scan candidates")
		return
	}
	h.runSNIAutoMeasuredBatch(ctx, w, r, server, profile, response, claim, batch, inventory)
}

// sniAutoHandleClaimStatus answers non-acquired claim outcomes and reports
// whether the caller should continue scanning the acquired batch.
func (h *Handlers) sniAutoHandleClaimStatus(w http.ResponseWriter, r *http.Request, response *sniAutoScanResponse, claim database.SNIAutoBatchClaim) bool {
	switch claim.Status {
	case database.SNIAutoClaimBusy:
		response.Attempted = claim.Attempted
		response.Remaining = claim.Remaining
		response.Exhausted = claim.Exhausted
		h.writeSNIAutoBlocked(w, r, response, sniAutoBlockedRunBusy)
		return false
	case database.SNIAutoClaimExhausted:
		response.Attempted = claim.Attempted
		response.Remaining = claim.Remaining
		response.Exhausted = true
		h.writeSNIAutoScanResponse(w, r, *response)
		return false
	case database.SNIAutoClaimAcquired:
		return true
	default:
		h.writeSNIAutoRunStateError(w, errors.New("sni auto run: unexpected claim status"), "Failed to reserve the automatic batch")
		return false
	}
}

// runSNIAutoMeasuredBatch measures one reserved batch and writes the resulting
// response. The selected batch is the whole authorized inventory of this scan:
// an automatic run authorizes its own bounded batch instead of per-domain
// grants, and the scanner still enforces its destination, probe and resource
// limits. Only a scan proven to have done no candidate work releases its
// reservation: a pre-flight refusal or a pre-candidate report. Once candidate
// probing could have started, the reservation stays durably spent, so a failed
// or unavailable accounting write can never re-admit checked candidates.
func (h *Handlers) runSNIAutoMeasuredBatch(
	ctx context.Context,
	w http.ResponseWriter,
	r *http.Request,
	server *models.Server,
	profile string,
	response *sniAutoScanResponse,
	claim database.SNIAutoBatchClaim,
	batch []string,
	inventory scanner.TargetInventory,
) {
	authorization := scanAuthorizationSet{domains: batch, global: batch}
	opts := scanner.ScannerOptions{Inventory: inventory, EngineProfile: profile}
	report, capability, _, probingStarted, err := h.measureRealityScanWithPhase(ctx, server, opts, authorization)
	response.HostCapability = capability
	if err != nil {
		blockedReason := sniAutoScanBlockedReason(err)
		if probingStarted {
			// Candidate work may have run before the scan aborted. Never
			// refund the reserved batch as if it were unused; the durable
			// reservation keeps it spent and an expired lease seals it. The
			// request-local checked count is unknown here, while attempted is
			// the persisted set that includes the reserved batch.
			h.auditSNIAutoScanFailure(r, response, "scan_failed", 0, false,
				len(claim.ReservedAttempted), len(claim.Batch))
			h.JSONError(w, http.StatusInternalServerError, "scan_failed",
				"Automatic scan failed after candidate work started; the reserved batch remains counted")
			return
		}
		h.releaseSNIAutoRunClaim(ctx, claim)
		response.Batch = []string{}
		response.Attempted = claim.Attempted
		response.Remaining = claim.PreviousRemaining
		response.Exhausted = false
		h.writeSNIAutoBlocked(w, r, response, blockedReason)
		return
	}
	blockedReason := sniAutoPreCandidateReportReason(report)
	if blockedReason != "" {
		if response.HostCapability == nil && report != nil {
			response.HostCapability = report.HostCapability
		}
		h.releaseSNIAutoRunClaim(ctx, claim)
		response.Batch = []string{}
		response.Attempted = claim.Attempted
		response.Remaining = claim.PreviousRemaining
		response.Exhausted = false
		h.writeSNIAutoBlocked(w, r, response, blockedReason)
		return
	}
	commitCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sniAutoRunStateTimeout)
	defer cancel()
	state, err := h.db.CommitSNIAutoScanBatch(commitCtx, claim.RunID, claim.LeaseID, h.sniCatalogEvaluatedAt())
	if err != nil {
		// The batch was already checked. Do not release the reservation: it
		// stays durably spent and an expired lease seals it as a completed
		// batch instead of refunding names that may have been checked.
		detail := "Failed to record the checked automatic batch"
		_, failureCode, _ := sniAutoRunStateErrorResponse(err, detail)
		h.auditSNIAutoScanFailure(r, response, failureCode, len(batch), true,
			len(claim.ReservedAttempted), len(claim.Batch))
		h.writeSNIAutoRunStateError(w, err, detail)
		return
	}
	response.Batch = batch
	response.Attempted = state.Attempted
	response.Remaining = state.Remaining
	response.Exhausted = state.Exhausted
	response.Recommended, response.Failures = classifySNIAutoReport(report)
	response.Report = report
	h.writeSNIAutoScanResponse(w, r, *response)
}

// releaseSNIAutoRunClaim rolls back an uncommitted batch reservation under its
// own bounded context, so a canceled or blocked request proven to have done no
// work cannot leave budget consumed. Only a matching lease may release a
// reservation; missing, committed or superseded releases are safe no-ops.
// Never call this for a batch that may already have been checked.
func (h *Handlers) releaseSNIAutoRunClaim(ctx context.Context, claim database.SNIAutoBatchClaim) {
	releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sniAutoRunStateTimeout)
	defer cancel()
	if err := h.db.ReleaseSNIAutoScanBatch(releaseCtx, claim.RunID, claim.LeaseID); err != nil {
		slog.Error("Failed to release automatic SNI run batch reservation",
			"run_id", claim.RunID, "err", err)
	}
}

// writeSNIAutoRunStateError answers a persisted automatic run state failure
// with a safe typed response.
func (h *Handlers) writeSNIAutoRunStateError(w http.ResponseWriter, err error, fallbackDetail string) {
	status, code, detail := sniAutoRunStateErrorResponse(err, fallbackDetail)
	h.JSONError(w, status, code, detail)
}

// sniAutoRunStateErrorResponse maps a persisted run-state error to its HTTP
// status, error code and safe detail once, so the response and the failure
// audit event cannot disagree about why the request ended.
func sniAutoRunStateErrorResponse(err error, fallbackDetail string) (int, string, string) {
	switch {
	case errors.Is(err, database.ErrSNIAutoRunNotFound):
		return http.StatusNotFound, "sni_auto_run_not_found", "Automatic run was not found for this server"
	case errors.Is(err, database.ErrSNIAutoRunExpired):
		return http.StatusGone, "sni_auto_run_expired", "Automatic run expired; start a new run"
	case errors.Is(err, database.ErrSNIAutoRunLeaseLost):
		return http.StatusConflict, "sni_auto_run_conflict", "Automatic run changed while this batch was being recorded"
	default:
		return http.StatusInternalServerError, "database_error", fallbackDetail
	}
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

// prepareSNIAutoInventory normalizes the reserved hostnames and admits exactly
// that bounded batch as this scan's inventory.
func prepareSNIAutoInventory(selected []string) ([]string, scanner.TargetInventory, error) {
	batch, err := scanner.NormalizedAuthorizedTargets(selected)
	if err != nil {
		return nil, scanner.TargetInventory{}, err
	}
	inventory, err := scanner.AdmitTargets(batch, nil)
	if err != nil {
		return nil, scanner.TargetInventory{}, err
	}
	return batch, inventory, nil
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

// decodeSNIAutoScanRequest reads the bounded run selector: either new_run to
// start a fresh server-issued automatic run or a non-empty run_id to continue
// one. Caller-supplied attempted history and any other unknown field are
// rejected, so the server's stored state is the sole budget authority.
func (h *Handlers) decodeSNIAutoScanRequest(w http.ResponseWriter, r *http.Request) (sniAutoScanRequest, bool) {
	body, ok := h.readSNIAutoScanRequestBody(w, r)
	if !ok {
		return sniAutoScanRequest{}, false
	}
	return h.parseSNIAutoScanRequestBody(w, body)
}

func (h *Handlers) readSNIAutoScanRequestBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, sniAutoMaxBody))
	if err == nil {
		return body, true
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		h.JSONError(w, http.StatusRequestEntityTooLarge, "request_too_large", "Request body is too large")
		return nil, false
	}
	h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid request body")
	return nil, false
}

func (h *Handlers) parseSNIAutoScanRequestBody(w http.ResponseWriter, body []byte) (sniAutoScanRequest, bool) {
	if len(bytes.TrimSpace(body)) == 0 {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "run_id is required to continue an automatic run; set new_run to start one")
		return sniAutoScanRequest{}, false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var req sniAutoScanRequest
	if err := decoder.Decode(&req); err != nil || !decodesToEOF(decoder) {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid request body")
		return sniAutoScanRequest{}, false
	}
	if err := validateSNIAutoScanSelector(req); err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", err.Error())
		return sniAutoScanRequest{}, false
	}
	return req, true
}

func validateSNIAutoScanSelector(req sniAutoScanRequest) error {
	switch {
	case req.NewRun:
		if req.RunID != "" {
			return errors.New("run_id and new_run cannot be combined")
		}
		return nil
	case req.RunID == "":
		return errors.New("run_id is required to continue an automatic run; set new_run to start one")
	case len(req.RunID) > 128 || strings.TrimSpace(req.RunID) != req.RunID:
		return errors.New("run_id is invalid")
	default:
		return nil
	}
}

func decodesToEOF(decoder *json.Decoder) bool {
	return errors.Is(decoder.Decode(new(any)), io.EOF)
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
// the authoritative server-persisted attempted count for the run (not
// caller-supplied history).
func (h *Handlers) writeSNIAutoScanResponse(w http.ResponseWriter, r *http.Request, response sniAutoScanResponse) {
	h.audit(r, "server.reality_sni_auto_scan", map[string]any{
		"server_id":      response.ServerID,
		"country":        response.Country,
		"failed":         false,
		"blocked":        response.Blocked,
		"blocked_reason": response.BlockedReason,
		"batch":          len(response.Batch),
		"checked":        len(response.Batch),
		"checked_known":  true,
		"attempted":      len(response.Attempted),
		"reserved":       0,
		"recommended":    len(response.Recommended),
		"failures":       len(response.Failures),
		"exhausted":      response.Exhausted,
	})
	h.JSON(w, http.StatusOK, response)
}

// auditSNIAutoScanFailure emits the same structured automatic-scan event for a
// post-start error response that bypasses writeSNIAutoScanResponse. checked is
// the request-local measured count when checkedKnown is true, or zero/unknown
// when candidate probing aborted; attempted is the authoritative persisted
// attempted set including the uncommitted reservation, and reserved is how
// many of those names belong to this request's still-spent lease.
func (h *Handlers) auditSNIAutoScanFailure(r *http.Request, response *sniAutoScanResponse, failureCode string, checked int, checkedKnown bool, attempted, reserved int) {
	h.audit(r, "server.reality_sni_auto_scan", map[string]any{
		"server_id":      response.ServerID,
		"country":        response.Country,
		"failed":         true,
		"failure_code":   failureCode,
		"blocked":        false,
		"blocked_reason": "",
		"batch":          0,
		"checked":        checked,
		"checked_known":  checkedKnown,
		"attempted":      attempted,
		"reserved":       reserved,
		"recommended":    0,
		"failures":       0,
		"exhausted":      false,
	})
}
