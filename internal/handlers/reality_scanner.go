package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	gossh "golang.org/x/crypto/ssh"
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
	opts, ok := h.scanOptions(w, r, server.ID)
	if !ok {
		return
	}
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

	report, err := h.measureRealityScan(ctx, server, opts)
	// A scan deadline may already have elapsed. Give the final authoritative
	// observation its own short budget without detaching from the HTTP request.
	readCtx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	absent, readErr := h.db.IsServerProviderAbsent(readCtx, server.ID)
	switch {
	case absent || errors.Is(err, ssh.ErrProviderAbsent):
		h.scanProviderAbsent(w, r, server.ID)
	case readErr != nil:
		h.writeScanReport(w, r, server.ID, scanReport(scanner.OutcomeFailed, "provider_observation_unavailable"))
	case errors.Is(err, scanner.ErrDeploymentProbeUnavailable):
		h.writeScanReport(w, r, server.ID, scanReport(scanner.OutcomeUnavailable, "server_measurement_unavailable"))
	case err != nil:
		h.writeScanReport(w, r, server.ID, scanReport(scanner.OutcomeFailed, "scan_failed"))
	default:
		h.writeScanReport(w, r, server.ID, report)
	}
}

func (h *Handlers) scanOptions(w http.ResponseWriter, r *http.Request, serverID int64) (scanner.ScannerOptions, bool) {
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
	return scanner.ScannerOptions{}, false
}

func (h *Handlers) admitScanOptions(w http.ResponseWriter, r *http.Request, serverID int64, req ScanRealitySNIRequest, domains []string) (scanner.ScannerOptions, bool) {
	var authorized []string
	if h.cfg != nil {
		authorized = scanConfigList(h.cfg.RealityScanDomains)
	}
	inventory, err := scanner.AdmitTargets(authorized, domains)
	switch {
	case errors.Is(err, scanner.ErrInvalidConfiguration):
		h.writeScanReport(w, r, serverID, scanReport(scanner.OutcomeFailed, "invalid_authorized_inventory"))
	case errors.Is(err, scanner.ErrUnauthorizedTarget):
		h.JSONError(w, http.StatusForbidden, "unauthorized_scan_target", "Scan target is not authorized")
	case err != nil:
		h.JSONError(w, http.StatusBadRequest, "invalid_scan_inventory", "Invalid scan inventory")
	default:
		return scanner.ScannerOptions{Inventory: inventory, Concurrency: req.Concurrency, Timeout: time.Duration(req.TimeoutSec) * time.Second}, true
	}
	return scanner.ScannerOptions{}, false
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
	// This scan owns the connection. Whole-scan cancellation closes the
	// transport, while one candidate's timeout cancels only its own helper
	// invocation so the remaining candidates keep measuring on the same
	// connection. The helper source arrives on stdin and creates no temporary
	// files; SSH sessions are owned and closed by ssh.RunSession.
	sshCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	client, err := ssh.DialFromServer(sshCtx, server, h.db)
	cancel()
	if errors.Is(err, ssh.ErrProviderAbsent) {
		return nil, err
	}
	if err != nil {
		return scanReport(scanner.OutcomeUnavailable, "ssh_unavailable"), nil
	}
	var closeOnce sync.Once
	closeTransport := func() { closeOnce.Do(func() { _ = client.Close() }) }
	stop := context.AfterFunc(ctx, closeTransport)
	defer func() {
		stop()
		closeTransport()
	}()
	raw := client.GetUnderlyingClient()
	if raw == nil {
		return scanReport(scanner.OutcomeUnavailable, "ssh_unavailable"), nil
	}
	endpoint, err := netip.ParseAddrPort(raw.RemoteAddr().String())
	if err != nil {
		return nil, err
	}
	gate := ssh.NewSessionGate(maxDeploymentSessionsPerConnection)
	opts.Deployment = scanner.NewSSHDeploymentProbe(func(execCtx context.Context, command, script string) (string, string, int, error) {
		return runDeploymentExec(execCtx, gate, raw, command, script)
	})
	opts.Excluded, err = h.scanExclusions(ctx, endpoint.Addr(), opts.Deployment)
	if err != nil {
		return scanReport(scanner.OutcomeFailed, "managed_inventory_unavailable"), nil
	}
	// The connection admits maxDeploymentSessionsPerConnection helper session
	// at a time, so candidates are serialized to that lane: extra workers would
	// only queue behind the session gate and spend their own per-candidate
	// budgets waiting instead of measuring. With one candidate at a time each
	// candidate starts its budget once the lane reaches it, after any canceled
	// predecessor's session has been retired. Resolution happens on the
	// deployment host as part of the same native helper, so no panel-side
	// resolver or tunnel dial is configured for this scan.
	opts.Concurrency = maxDeploymentSessionsPerConnection
	return scanner.ScanSNI(ctx, endpoint.Addr(), opts)
}

func runDeploymentExec(ctx context.Context, gate *ssh.SessionGate, client *gossh.Client, command, script string) (string, string, int, error) {
	for attempt := 1; ; attempt++ {
		stdout, stderr, code, err := gate.Run(ctx, client, command, strings.NewReader(script))
		if err == nil || !errors.Is(err, ssh.ErrSessionUnavailable) || attempt >= deploymentSessionAttempts || ctx.Err() != nil {
			return stdout, stderr, code, err
		}
		timer := time.NewTimer(time.Duration(attempt) * deploymentSessionRetryDelay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", "", -1, ctx.Err()
		case <-timer.C:
		}
	}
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
