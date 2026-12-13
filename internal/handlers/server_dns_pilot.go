package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const (
	dnsFileBudget  = ssh.DNSPilotCallTimeout
	dnsApplyBudget = ssh.DNSPilotApplyTimeout
	dnsReadBudget  = 4 * dnsFileBudget

	// DNSPilotSubmitTimeout covers two prepublication SOA reads, five write
	// steps, four read-back calls, and 20s for checkout and panel bookkeeping.
	DNSPilotSubmitTimeout = 6*dnsFileBudget + dnsApplyBudget + dnsReadBudget + 20*time.Second
)

// serverConfigBody returns bytes only for well-framed legacy requests. A
// malformed object, any DNS tag, or an untagged pilot DNS selector is handled
// here, before a legacy DTO, path resolver, database lookup or checkout runs.
func (h *Handlers) serverConfigBody(w http.ResponseWriter, r *http.Request, id int64, kind string) ([]byte, bool) {
	body, fields, err := readServerConfigBody(r.Body)
	if errors.Is(err, errDNSDuplicateField) {
		w.Header().Set("Cache-Control", "no-store")
		h.JSONError(w, http.StatusBadRequest, "dns_invalid", "Ambiguous configuration request")
		return nil, false
	}
	if err != nil {
		w.Header().Set("Cache-Control", "no-store")
		h.JSONError(w, http.StatusBadRequest, "validation_failed", "Invalid request body")
		return nil, false
	}
	dns, protocol, ambiguous := configSelectors(fields)
	if ambiguous {
		w.Header().Set("Cache-Control", "no-store")
		h.JSONError(w, http.StatusBadRequest, "dns_invalid", "Ambiguous configuration request")
		return nil, false
	}
	if dns {
		h.serveDNSPilot(w, r, id, kind, fields)
		return nil, false
	}
	if h.isDNSPilotRow(id) && models.NormalizeProtocol(protocol) == "dns" {
		w.Header().Set("Cache-Control", "no-store")
		h.JSONError(w, http.StatusConflict, "dns_editor_refresh_required", "Managed DNS requires a versioned request")
		return nil, false
	}
	return body, true
}

func readServerConfigBody(body io.ReadCloser) ([]byte, map[string]json.RawMessage, error) {
	if body == nil {
		return nil, nil, errDNSWire
	}
	defer body.Close()
	raw, err := io.ReadAll(io.LimitReader(body, dnsBodyLimit+1))
	if err != nil || len(raw) > dnsBodyLimit {
		return nil, nil, errDNSWire
	}
	fields, err := dnsObject(raw)
	return raw, fields, err
}

func configSelectors(fields map[string]json.RawMessage) (bool, string, bool) {
	selected := make(map[string]json.RawMessage, 3)
	for name, raw := range fields {
		for _, selector := range []string{"dns", "protocol", "config"} {
			if !strings.EqualFold(name, selector) {
				continue
			}
			if selected[selector] != nil {
				return false, "", true
			}
			selected[selector] = raw
			break
		}
	}
	var protocol string
	if raw := selected["protocol"]; raw != nil && json.Unmarshal(raw, &protocol) != nil {
		protocol = "" // Invalid legacy type still fails the legacy DTO.
	}
	return selected["dns"] != nil, protocol, false
}

// Optional on the existing pool dependency; never substitute generic checkout
// if strict checkout is unavailable.
type dnsPilotPool interface {
	GetDNSPilot(context.Context, *models.Server, ssh.DNSPilotBinding) (*ssh.Client, error)
}

func (h *Handlers) serveDNSPilot(w http.ResponseWriter, r *http.Request, id int64, kind string, fields map[string]json.RawMessage) {
	w.Header().Set("Cache-Control", "no-store")
	if session := h.GetSession(r); session == nil || !session.IsAdmin() {
		h.JSONError(w, http.StatusForbidden, "forbidden", "Admin privileges required")
		return
	}
	request, err := decodeDNSRequest(fields, kind)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "dns_invalid", "Invalid managed DNS request")
		return
	}
	if !h.isDNSPilotRow(id) || request.Incarnation != h.dnsPilot.Incarnation {
		h.writeDNSFailure(w, r, id, request, dnsUnavailable(kind))
		return
	}
	payload, code := h.exchangeDNSPilot(r.Context(), id, request)
	if code != "" {
		h.writeDNSFailure(w, r, id, request, code)
		return
	}
	h.writeDNSResult(w, r, id, request, payload)
}

func dnsUnavailable(kind string) string {
	if kind == "submit" {
		return "dns_not_submitted"
	}
	return "dns_status_unavailable"
}

func (h *Handlers) exchangeDNSPilot(ctx context.Context, id int64, request dnsRequest) (any, string) {
	if request.Kind == "submit" {
		return h.submitDNSPilot(ctx, id, request)
	}
	return h.readDNSPilot(ctx, id, request)
}

func (h *Handlers) submitDNSPilot(ctx context.Context, id int64, request dnsRequest) (any, string) {
	ctx, cancel := context.WithTimeout(ctx, DNSPilotSubmitTimeout)
	defer cancel()
	op := request.operation(id)
	client, err := h.prepareDNSOperation(ctx, op)
	switch {
	case errors.Is(err, database.ErrDNSOperationIDConflict):
		return dnsRefused{dnsAnswer: request.answer("refused"), Reason: "id_conflict"}, ""
	case errors.Is(err, database.ErrDNSOperationUnsettled):
		return dnsRefused{dnsAnswer: request.answer("refused"), Reason: "busy"}, ""
	case errors.Is(err, database.ErrDNSOperationStale):
		return dnsRefused{dnsAnswer: request.answer("refused"), Reason: "stale"}, ""
	case err != nil:
		return nil, "dns_not_submitted"
	case client == nil:
		return dnsSubmitAnswer(request, op, "replay")
	}
	if op.State == database.DNSStateRefusedSerial {
		return dnsSubmitAnswer(request, op, "new")
	}
	state, reason := h.dispatchDNSOperation(ctx, client, op)
	if !h.settleDNSOperation(ctx, op, state, reason) {
		return nil, "dns_outcome_unknown"
	}
	return dnsSubmitAnswer(request, op, "new")
}

// Replays and ineligible drafts never read the host. Reservation rechecks
// admission atomically after the live read in case another submit won the race.
func (h *Handlers) prepareDNSOperation(ctx context.Context, op *database.DNSOperation) (*ssh.Client, error) {
	if h.db == nil {
		return nil, errors.New("DNS operation store unavailable")
	}
	retained, beforeRead, err := h.db.CheckDNSOperation(ctx, op)
	if err != nil {
		return nil, err
	}
	if retained != nil {
		*op = *retained
		return nil, nil
	}
	client, err := h.checkoutDNSPilot(ctx, op.ServerID)
	if err != nil {
		return nil, err
	}
	h.prepareDNSCandidate(ctx, client, op)
	if op.State == database.DNSStateRefusedSerial {
		// The read cannot have changed the host. Keep its refusal even if
		// the request ended, with the same local-only budget as settlement.
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
	}
	replay, err := h.db.ReserveDNSOperation(ctx, op, beforeRead)
	if replay || err != nil {
		return nil, err
	}
	return client, nil
}

func (h *Handlers) prepareDNSCandidate(ctx context.Context, client *ssh.Client, op *database.DNSOperation) {
	serial, ok := h.readDNSSerial(ctx, client)
	switch {
	case !ok:
		op.State, op.Reason = database.DNSStateRefusedSerial, dnsReasonSerialUnavailable
	case serial == math.MaxUint32:
		op.State, op.Reason = database.DNSStateRefusedSerial, database.DNSReasonSerialNotIncreasing
	default:
		op.State, op.Serial = database.DNSStatePending, serial+1
		op.Candidate = dnsZoneBytes(op.Serial, op.ExpectedIPv4)
		op.CandidateSHA256 = dnsZoneDigest(op.Candidate)
	}
}

func (h *Handlers) readDNSSerial(ctx context.Context, client *ssh.Client) (int64, bool) {
	stepCtx, cancel := context.WithTimeout(ctx, dnsFileBudget)
	defer cancel()
	out, _, exit, err := client.RunDNSPilotStep(stepCtx, h.dnsPilot, ssh.DNSPilotSerialAnswer, nil)
	if err != nil || exit != 0 {
		return 0, false
	}
	return parseDNSApexSOA(out)
}

func (r dnsRequest) operation(id int64) *database.DNSOperation {
	return &database.DNSOperation{OperationID: r.OperationID, ServerID: id, BaseToken: r.BaseToken,
		Incarnation: r.Incarnation, ExpectedIPv4: r.ExpectedIPv4}
}

const (
	dnsReasonValidation        = "validation"
	dnsReasonPublication       = "publication_failure"
	dnsReasonPrepublication    = "prepublication"
	dnsReasonSerialUnavailable = "serial_unavailable"
)

func dnsSubmitAnswer(request dnsRequest, op *database.DNSOperation, admission string) (any, string) {
	switch op.State {
	case database.DNSStateRefusedValidation:
		if op.Reason == dnsReasonPrepublication && admission == "new" {
			return nil, "dns_not_submitted"
		}
		return dnsRefused{dnsAnswer: request.answer("refused"), Reason: dnsReasonValidation}, ""
	case database.DNSStateUnresolved:
		return dnsRefused{dnsAnswer: request.answer("refused"), Reason: "unresolved"}, ""
	case database.DNSStateRefusedSerial:
		return dnsRefused{dnsAnswer: request.answer("refused"), Reason: op.Reason}, ""
	case database.DNSStateUnknown:
		if admission == "new" {
			return nil, "dns_outcome_unknown"
		}
	}
	return dnsAccepted{dnsAnswer: request.answer("accepted"), Admission: admission}, ""
}

// Stop at the first failed write. In particular, a refused apply cannot undo
// a successful publish, and a lost reply is not permission to resend.
func (h *Handlers) dispatchDNSOperation(ctx context.Context, client *ssh.Client, op *database.DNSOperation) (string, string) {
	for _, command := range ssh.DNSPilotWriteCommands() {
		if command == ssh.DNSPilotPublishCandidate {
			// Read the running zone just before the rename, while this
			// operation still owns the panel's only publication slot.
			serial, ok := h.readDNSSerial(ctx, client)
			if !ok {
				return database.DNSStateRefusedSerial, dnsReasonSerialUnavailable
			}
			if op.Serial <= serial {
				return database.DNSStateRefusedSerial, database.DNSReasonSerialNotIncreasing
			}
		}
		budget := dnsFileBudget
		if command == ssh.DNSPilotRecreate {
			budget = dnsApplyBudget
		}
		var stdin io.Reader
		if command == ssh.DNSPilotInstallCandidate {
			stdin = bytes.NewReader(op.Candidate)
		}
		stepCtx, cancel := context.WithTimeout(ctx, budget)
		_, _, exit, err := client.RunDNSPilotStep(stepCtx, h.dnsPilot, command, stdin)
		cancel()
		if err != nil || exit != 0 {
			return dnsWriteFailure(command, err)
		}
	}
	return h.observeDNSOperation(ctx, client, op)
}

func dnsWriteFailure(command string, err error) (string, string) {
	switch {
	case ssh.CommandOutcomeUnknown(err):
		return database.DNSStateUnknown, ""
	case command == ssh.DNSPilotRecreate:
		return database.DNSStateUnresolved, dnsReasonPublication // The rename already succeeded.
	case errors.Is(err, ssh.ErrDNSPilotAuthority), errors.Is(err, ssh.ErrProviderAbsent):
		return database.DNSStateRefusedValidation, dnsReasonPrepublication // Refused before executing this step.
	case command == ssh.DNSPilotPublishCandidate:
		return database.DNSStateUnresolved, dnsReasonPublication
	default:
		return database.DNSStateRefusedValidation, dnsReasonValidation
	}
}

// observeDNSOperation keeps missing status separate from a completed command
// that failed or returned nonmatching evidence. Stop on lost status; a zero
// exit is necessary but never enough to verify an operation.
func (h *Handlers) observeDNSOperation(ctx context.Context, client *ssh.Client, op *database.DNSOperation) (string, string) {
	matches := true
	for _, command := range ssh.DNSPilotReadCommands() {
		stepCtx, cancel := context.WithTimeout(ctx, dnsFileBudget)
		out, _, exit, err := client.RunDNSPilotStep(stepCtx, h.dnsPilot, command, nil)
		cancel()
		if err != nil || exit < 0 {
			return database.DNSStateUnknown, ""
		}
		if exit != 0 {
			matches = false
			continue
		}
		observed, match := matchDNSObservation(command, out, op)
		if !observed {
			return database.DNSStateUnknown, ""
		}
		matches = matches && match
	}
	if !matches {
		return database.DNSStateUnresolved, dnsReasonPublication
	}
	return database.DNSStateVerified, ""
}

func matchDNSObservation(command, out string, op *database.DNSOperation) (observed, match bool) {
	switch command {
	case ssh.DNSPilotPublishedDigest:
		digest, ok := parseDNSDigest(out)
		return ok, ok && digest == op.CandidateSHA256
	case ssh.DNSPilotContainerState:
		healthy, ok := parseDNSContainer(out)
		return ok, healthy
	case ssh.DNSPilotApexAnswer:
		apex, ok := parseDNSApexA(out)
		return true, ok && apex == op.ExpectedIPv4
	case ssh.DNSPilotSerialAnswer:
		serial, ok := parseDNSApexSOA(out)
		return true, ok && serial == op.Serial
	default:
		return false, false
	}
}

func (h *Handlers) readDNSPilot(ctx context.Context, id int64, request dnsRequest) (any, string) {
	ctx, cancel := context.WithTimeout(ctx, dnsReadBudget)
	defer cancel()
	if h.db == nil {
		return nil, "dns_status_unavailable"
	}
	op, err := h.db.GetDNSOperation(ctx, id, request.OperationID)
	if err != nil {
		return nil, "dns_status_unavailable"
	}
	if op == nil || !op.MatchesIntent(request.operation(id)) {
		return request.answer("receipt_not_observed"), ""
	}
	if op.State == database.DNSStatePending || op.State == database.DNSStateUnknown {
		// Mixed or unavailable evidence never clears the outstanding slot.
		if !h.resolveDNSOperation(ctx, op) {
			return nil, "dns_status_unavailable"
		}
	}
	return dnsReceiptFrom(request, op), ""
}

func (h *Handlers) resolveDNSOperation(ctx context.Context, op *database.DNSOperation) bool {
	client, err := h.checkoutDNSPilot(ctx, op.ServerID)
	if err != nil {
		return true
	}
	state, reason := h.observeDNSOperation(ctx, client, op)
	return state != database.DNSStateVerified || h.settleDNSOperation(ctx, op, state, reason)
}

func dnsReceiptFrom(request dnsRequest, op *database.DNSOperation) dnsReceipt {
	receipt := dnsReceipt{
		dnsAnswer: request.answer("operation"),
		State:     op.State, Serial: op.Serial, CandidateSHA256: op.CandidateSHA256,
	}
	receipt.ObservedAt = dnsObservedAt(op.ObservedAt)
	if op.Reason != "" {
		reason := op.Reason
		receipt.Reason = &reason
	}
	return receipt
}

// Save locally even when the caller stops waiting for SSH. This budget is
// only for SQLite; no further remote work runs outside the request context.
func (h *Handlers) settleDNSOperation(ctx context.Context, op *database.DNSOperation, state, reason string) bool {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	var observed time.Time
	if state != database.DNSStateUnknown {
		observed = time.Now().UTC().Truncate(time.Second)
	}
	changed, err := h.db.SettleDNSOperation(ctx, op, state, reason, observed)
	if err != nil {
		return false
	}
	if changed {
		op.State, op.Reason, op.ObservedAt = state, reason, observed
		return true
	}
	stored, err := h.db.GetDNSOperation(ctx, op.ServerID, op.OperationID)
	if err != nil || stored == nil {
		return false
	}
	*op = *stored // A concurrent by-ID observation may have settled first.
	return true
}

func (h *Handlers) checkoutDNSPilot(ctx context.Context, id int64) (*ssh.Client, error) {
	pool, ok := h.sshPool.(dnsPilotPool)
	if !ok || h.db == nil {
		return nil, errors.New("strict DNS checkout unavailable")
	}
	server, err := h.db.GetServer(ctx, id)
	if err != nil {
		return nil, err
	}
	return pool.GetDNSPilot(ctx, server, h.dnsPilot)
}

type dnsHTTPReply struct {
	ServerID string `json:"server_id"`
	DNS      any    `json:"dns"`
	Error    string `json:"error,omitempty"`
}

func (h *Handlers) writeDNSFailure(w http.ResponseWriter, r *http.Request, id int64, request dnsRequest, code string) {
	if request.Kind == "submit" {
		classification := "refused"
		if code == "dns_outcome_unknown" {
			classification = "unknown"
		}
		h.auditDNSSubmit(r, id, request.OperationID, classification, code)
	}
	h.JSON(w, http.StatusServiceUnavailable, dnsHTTPReply{
		ServerID: strconv.FormatInt(id, 10), Error: code, DNS: request.answer("error"),
	})
}

func (h *Handlers) writeDNSResult(w http.ResponseWriter, r *http.Request, id int64, request dnsRequest, payload any) {
	response := dnsHTTPReply{ServerID: strconv.FormatInt(id, 10), DNS: payload}
	status := http.StatusOK
	switch reply := payload.(type) {
	case dnsAccepted:
		status = http.StatusAccepted
		h.auditDNSSubmit(r, id, request.OperationID, "accepted", reply.Admission)
	case dnsRefused:
		status = http.StatusConflict
		switch reply.Reason {
		case "unresolved":
			status = http.StatusBadGateway
		case dnsReasonSerialUnavailable:
			status = http.StatusServiceUnavailable
		}
		response.Error = "dns_" + reply.Reason
		h.auditDNSSubmit(r, id, request.OperationID, dnsAuditResult(reply.Reason), reply.Reason)
	}
	h.JSON(w, status, response)
}

func dnsAuditResult(reason string) string {
	if reason == "unresolved" {
		return "unresolved"
	}
	return "refused"
}

func (h *Handlers) auditDNSSubmit(r *http.Request, id int64, operationID, result, reason string) {
	h.audit(r, "server.dns_config_submit", map[string]any{
		"server_id": id, "operation_id": operationID, "result": result, "reason": reason,
	})
}

func (h *Handlers) isDNSPilotRow(id int64) bool {
	return id > 0 && h.dnsPilot.ServerID == id
}

// Whole-host mutations are never a lifecycle action for the fixed pilot.
func (h *Handlers) parseMutableServerID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return 0, false
	}
	return id, h.allowLegacyProtocolAction(w, r, id, "dns")
}

func (h *Handlers) allowLegacyProtocolAction(w http.ResponseWriter, r *http.Request, id int64, protocol string) bool {
	switch protocol {
	case "dns":
		if h.isDNSPilotRow(id) {
			h.JSONError(w, http.StatusConflict, "dns_legacy_action_disabled", "Legacy DNS actions are disabled on the reserved server")
			return false
		}
	case models.ProtocolVLESS, models.ProtocolNaive:
		if session := h.GetSession(r); session == nil || !session.IsAdmin() {
			h.JSONError(w, http.StatusForbidden, "forbidden", "Admin privileges required")
			return false
		}
	}
	return true
}

func (h *Handlers) parseCheckServerID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := parseServerID(r)
	if err != nil {
		h.JSONError(w, http.StatusBadRequest, "invalid_parameter", "Invalid server_id")
		return 0, false
	}
	if h.isDNSPilotRow(id) {
		h.JSON(w, http.StatusOK, map[string]any{"not_measured": true, "reason": "dns_pilot_container_check_disabled"})
		return 0, false
	}
	return id, true
}
