package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn"
)

const (
	maxScanBody  = 12 * 1024 // Enough for MaxCandidates full-length DNS names.
	scanDeadline = 60 * time.Second
	// One SSH connection is guaranteed to support at least one session, so the
	// scan serializes helper sessions and counts a session until its channel
	// is closed. A peer's transient capacity refusal is retried briefly and,
	// if it persists, reported for that candidate instead of aborting the scan.
	maxDeploymentSessionsPerConnection = 1
	deploymentSessionAttempts          = 3
	deploymentSessionRetryDelay        = 50 * time.Millisecond
)

// No queue: bound concurrent scan requests across all servers in the panel.
var scanSlots = make(chan struct{}, 2)

// ScanRealitySNIRequest optionally narrows the configured inventory and sets
// per-candidate resource limits. The request cannot authorize a new domain.
type ScanRealitySNIRequest struct {
	Domains     json.RawMessage `json:"domains,omitempty"`
	Concurrency int             `json:"concurrency,omitempty"`
	TimeoutSec  int             `json:"timeout_sec,omitempty"`
}

// ScanRealitySNIHandler measures configured candidates using SSH direct-tcpip.
func (h *Handlers) ScanRealitySNIHandler(w http.ResponseWriter, r *http.Request) {
	serverID, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), scanDeadline)
	defer cancel()
	server, err := h.db.GetServer(ctx, serverID)
	if err != nil || server == nil {
		h.JSONError(w, http.StatusNotFound, "not_found", "Server not found")
		return
	}
	if server.ProviderAbsent() {
		h.scanProviderAbsent(w, r, serverID)
		return
	}
	h.runRealityScan(ctx, w, r, server)
}

func (h *Handlers) runRealityScan(ctx context.Context, w http.ResponseWriter, r *http.Request, server *models.Server) {
	opts, authorization, ok := h.scanOptions(w, r.WithContext(ctx), server.ID)
	if !ok {
		return
	}
	profile, supported := scanEngineProfile(server)
	if !supported {
		h.refuseUnsupportedEngineProfile(w, profile)
		return
	}
	opts.EngineProfile = profile
	if opts.Inventory.Empty() {
		h.writeScanReport(w, r, server.ID, scanReport(scanner.OutcomeUnavailable, "no_authorized_targets"))
		return
	}
	select {
	case scanSlots <- struct{}{}:
		defer func() { <-scanSlots }()
	default:
		h.writeScanReport(w, r, server.ID, scanReport(scanner.OutcomeUnavailable, "scan_busy"))
		return
	}

	report, capability, admission, err := h.measureRealityScanWithCapability(ctx, server, opts, authorization)
	if err == nil && report != nil {
		h.persistRealityScanEvidence(ctx, server, profile, report, admission)
	}
	// A scan deadline may already have elapsed. Give the final authoritative
	// observation its own short budget without detaching from the HTTP request.
	h.writeScanOutcome(w, r, server.ID, report, capability, err)
}

// writeScanOutcome reports the authoritative observation after a scan attempt:
// provider absence and an unavailable deployment-host path are their own
// outcomes, a failed measurement stays explicit, and only a completed scan
// returns its report. The normalized capability observation is retained on
// the explicit failure reports so a host whose Python helper cannot start is
// still diagnosable; provider absence still wins and publishes no host
// diagnosis.
func (h *Handlers) writeScanOutcome(w http.ResponseWriter, r *http.Request, serverID int64, report *scanner.ScanReport, capability *scanner.HostCapabilityReport, err error) {
	readCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	absent, readErr := h.db.IsServerProviderAbsent(readCtx, serverID)
	switch {
	case absent || errors.Is(err, ssh.ErrProviderAbsent):
		h.scanProviderAbsent(w, r, serverID)
	case readErr != nil:
		h.writeScanReport(w, r, serverID, scanReport(scanner.OutcomeFailed, "provider_observation_unavailable"))
	case errors.Is(err, scanner.ErrDeploymentProbeUnavailable):
		unavailable := scanReport(scanner.OutcomeUnavailable, "server_measurement_unavailable")
		unavailable.HostCapability = capability
		h.writeScanReport(w, r, serverID, unavailable)
	case err != nil:
		h.writeScanReport(w, r, serverID, scanReport(scanner.OutcomeFailed, "scan_failed"))
	default:
		h.writeScanReport(w, r, serverID, report)
	}
}

func (h *Handlers) scanOptions(w http.ResponseWriter, r *http.Request, serverID int64) (scanner.ScannerOptions, scanAuthorizationSet, bool) {
	req, domains, err := readScanRequest(w, r)
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		h.JSONError(w, http.StatusRequestEntityTooLarge, "scan_body_too_large", "Scan request is too large")
	case err != nil:
		h.JSONError(w, http.StatusBadRequest, "invalid_scan_request", "Invalid scan request")
	default:
		return h.admitScanOptions(w, r, serverID, req, domains)
	}
	return scanner.ScannerOptions{}, scanAuthorizationSet{}, false
}

func (h *Handlers) admitScanOptions(w http.ResponseWriter, r *http.Request, serverID int64, req ScanRealitySNIRequest, domains []string) (scanner.ScannerOptions, scanAuthorizationSet, bool) {
	authorization, err := h.scanAuthorization(r.Context(), serverID)
	if errors.Is(err, scanner.ErrInvalidConfiguration) {
		h.writeScanReport(w, r, serverID, scanReport(scanner.OutcomeFailed, "invalid_authorized_inventory"))
		return scanner.ScannerOptions{}, scanAuthorizationSet{}, false
	}
	if err != nil {
		h.JSONError(w, http.StatusInternalServerError, "database_error", "Failed to read scan authorizations")
		return scanner.ScannerOptions{}, scanAuthorizationSet{}, false
	}
	inventory, err := scanner.AdmitTargets(authorization.domains, domains)
	switch {
	case errors.Is(err, scanner.ErrInvalidConfiguration):
		h.writeScanReport(w, r, serverID, scanReport(scanner.OutcomeFailed, "invalid_authorized_inventory"))
	case errors.Is(err, scanner.ErrUnauthorizedTarget):
		h.JSONError(w, http.StatusForbidden, "unauthorized_scan_target", "Scan target is not authorized")
	case err != nil:
		h.JSONError(w, http.StatusBadRequest, "invalid_scan_inventory", "Invalid scan inventory")
	default:
		return scanner.ScannerOptions{Inventory: inventory, Concurrency: req.Concurrency, Timeout: time.Duration(req.TimeoutSec) * time.Second}, authorization, true
	}
	return scanner.ScannerOptions{}, scanAuthorizationSet{}, false
}

func readScanRequest(w http.ResponseWriter, r *http.Request) (ScanRealitySNIRequest, []string, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return ScanRealitySNIRequest{}, nil, nil
	}
	var req *ScanRealitySNIRequest
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxScanBody))
	if err != nil {
		return ScanRealitySNIRequest{}, nil, err
	}
	if len(body) == 0 {
		return ScanRealitySNIRequest{}, nil, nil
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil || req == nil {
		return ScanRealitySNIRequest{}, nil, errors.New("expected a JSON scan object")
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return ScanRealitySNIRequest{}, nil, errors.New("unexpected trailing scan data")
	}
	return scanRequestOptions(*req)
}

func scanRequestOptions(req ScanRealitySNIRequest) (ScanRealitySNIRequest, []string, error) {
	if req.Concurrency < 0 || req.Concurrency > scanner.MaxConcurrency || req.TimeoutSec < 0 || req.TimeoutSec > scanner.MaxTimeoutSec {
		return req, nil, errors.New("invalid scan resource limit")
	}
	var domains []string
	if req.Domains != nil {
		if err := json.Unmarshal(req.Domains, &domains); err != nil || domains == nil {
			return req, nil, errors.New("domains must be an array of hostnames")
		}
	}
	return req, domains, nil
}

func (h *Handlers) measureRealityScan(ctx context.Context, server *models.Server, opts scanner.ScannerOptions) (*scanner.ScanReport, error) {
	authorization, _ := h.scanAuthorization(ctx, server.ID)
	report, _, _, err := h.measureRealityScanWithCapability(ctx, server, opts, authorization)
	return report, err
}

// measureRealityScanWithCapability runs the scan and separately returns the
// normalized capability observation snapshot so the HTTP outcome writer can
// attach it to an explicit failure response. It also returns the handler-local
// admission/identity snapshot captured from the first generation that actually
// admitted a candidate, for the POST persistence scope proof. Direct callers
// keep the original single-report contract: the successful report and the
// managed-inventory failure report already carry HostCapability internally.
func (h *Handlers) measureRealityScanWithCapability(
	ctx context.Context,
	server *models.Server,
	opts scanner.ScannerOptions,
	authorization scanAuthorizationSet,
) (*scanner.ScanReport, *scanner.HostCapabilityReport, scanEvidenceAdmission, error) {
	report, capability, admission, _, err := h.measureRealityScanWithPhase(ctx, server, opts, authorization)
	return report, capability, admission, err
}

// measureRealityScanWithPhase is measureRealityScanWithCapability plus whether
// the scan reached candidate probing. Callers that must decide whether a
// reserved batch may already have done work use that fact instead of guessing
// from the error value: an error after candidate probing started is not proof
// that no candidate was measured, while a preflight error is.
func (h *Handlers) measureRealityScanWithPhase(
	ctx context.Context,
	server *models.Server,
	opts scanner.ScannerOptions,
	authorization scanAuthorizationSet,
) (*scanner.ScanReport, *scanner.HostCapabilityReport, scanEvidenceAdmission, bool, error) {
	// This scan owns one serial connection generation. Whole-scan cancellation
	// closes the current transport; one candidate's timeout cancels only its
	// own helper invocation, with the capacity owner transferring the slot to
	// bounded peer retirement before the next candidate is admitted. The
	// helper source arrives on stdin and creates no temporary files.
	lane, report, err := newScanSSHLane(ctx, h, server, opts.EngineProfile, opts.Timeout, authorization)
	if err != nil {
		return nil, nil, scanEvidenceAdmission{}, false, err
	}
	if report != nil {
		return report, report.HostCapability, scanEvidenceAdmission{}, false, nil
	}
	defer lane.close()
	stop := context.AfterFunc(ctx, lane.close)
	defer stop()

	lane.mu.Lock()
	gen := lane.current
	endpoint := gen.endpoint
	excluded := append([]netip.Prefix(nil), gen.excluded...)
	lane.mu.Unlock()

	// The lane has now authenticated the SSH peer. Local grants are eligible
	// only when the recorded host and verified fingerprint match that
	// authenticated generation; anything unknown or mismatched fails closed
	// before any candidate work, while independently configured global
	// targets stay authorized.
	initialFingerprint := gen.fingerprint
	opts.Inventory = opts.Inventory.Excluding(authorization.ineligibleLocalDomains(server.Host, initialFingerprint))
	authorization = authorization.bindToAuthenticatedHost(server.Host, initialFingerprint)
	lane.authorization = authorization
	if opts.Inventory.Empty() {
		capability := lane.capability.Snapshot()
		unavailable := scanReport(scanner.OutcomeUnavailable, "no_authorized_targets")
		unavailable.HostCapability = capability
		return unavailable, capability, scanEvidenceAdmission{}, false, nil
	}

	opts.Deployment = lane.deploymentProbe()
	opts.CapabilityTracker = lane.capability
	opts.AdmitCandidate = lane.admitCandidate
	opts.Excluded = excluded
	// The connection admits one helper session at a time; candidates are
	// serialized to that single scan-owned lane. Admission completes the
	// predecessor's settlement/replacement, managed exclusions and the next
	// candidate's first accepted session before its budget starts. Resolution
	// happens on the deployment host as part of the same native helper, so no
	// panel-side resolver or tunnel dial is configured for this scan.
	opts.Concurrency = maxDeploymentSessionsPerConnection
	scanReport, scanErr := scanner.ScanSNI(ctx, endpoint.Addr(), opts)
	return scanReport, lane.capability.Snapshot(), lane.capturedAdmission(), true, scanErr
}

func scanConfigList(setting string) []string {
	if strings.TrimSpace(setting) == "" {
		return nil
	}
	values := strings.Split(setting, ",")
	for i := range values {
		values[i] = strings.TrimSpace(values[i])
	}
	return values
}

// refuseUnsupportedEngineProfile answers with the configured profile named:
// scanning it as the default profile would report a compatibility verdict for
// a profile the server is not configured for.
func (h *Handlers) refuseUnsupportedEngineProfile(w http.ResponseWriter, profile string) {
	h.JSONError(w, http.StatusUnprocessableEntity, "unsupported_engine_profile",
		fmt.Sprintf("server engine profile %q is not supported by the scanner (supported: %s, %s)",
			profile, scanner.EngineProfileLegacy, scanner.EngineProfileModernPQ))
}

// scanEngineProfile resolves the server's configured engine profile into the
// profile name the scan validates. The deployment default applies when the
// server records none; a configured profile this build does not support is
// returned unchanged with false so the handler refuses it explicitly instead
// of silently scanning the server as the default profile.
func scanEngineProfile(server *models.Server) (string, bool) {
	raw := vpn.ResolveServerEngineProfile(server, models.ProtocolVLESS)
	info, err := xray.ResolveEngineProfile(raw)
	if err != nil {
		return raw, false
	}
	return string(info.Name), true
}

func scanReport(outcome scanner.Outcome, reason string) *scanner.ScanReport {
	return &scanner.ScanReport{Outcome: outcome, Reason: reason, Results: []scanner.ScanResult{}}
}

func (h *Handlers) writeScanReport(w http.ResponseWriter, r *http.Request, serverID int64, report *scanner.ScanReport) {
	h.audit(r, "server.reality_scan_sni", map[string]any{
		"server_id": serverID,
		"outcome":   report.Outcome,
		"results":   len(report.Results),
	})
	h.JSON(w, http.StatusOK, report)
}

func (h *Handlers) scanProviderAbsent(w http.ResponseWriter, r *http.Request, serverID int64) {
	h.audit(r, "server.reality_scan_sni", map[string]any{"server_id": serverID, "outcome": scanner.OutcomeUnavailable})
	h.JSON(w, http.StatusOK, map[string]any{
		"outcome":         scanner.OutcomeUnavailable,
		"status":          models.ProviderAbsentStatus,
		"not_measured":    true,
		"provider_absent": true,
		"results":         []scanner.ScanResult{},
	})
}
