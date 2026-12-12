package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const (
	// The contract bounds each file/check/read call at ten seconds and the one
	// apply at sixty. One submit dispatches five commands and then four reads,
	// so its budget is their sum and not a single call's timeout.
	dnsFileBudget   = ssh.DNSPilotCallTimeout
	dnsApplyBudget  = ssh.DNSPilotApplyTimeout
	dnsReadBudget   = 4 * dnsFileBudget
	dnsSubmitBudget = 4*dnsFileBudget + dnsApplyBudget + dnsReadBudget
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

// submitDNSPilot commits one operation and only then dispatches it. The strict
// transport is checked out first because a failed checkout has sent nothing: it
// is a refusal, not a committed operation that the next attempt must sit behind.
func (h *Handlers) submitDNSPilot(ctx context.Context, id int64, request dnsRequest) (any, string) {
	ctx, cancel := context.WithTimeout(ctx, dnsSubmitBudget)
	defer cancel()
	client, err := h.checkoutDNSPilot(ctx, id)
	if err != nil {
		return nil, "dns_not_submitted"
	}
	if h.db == nil {
		return nil, "dns_not_submitted"
	}
	op := &database.DNSOperation{
		OperationID: request.OperationID, ServerID: id, BaseToken: request.BaseToken,
		Incarnation: request.Incarnation, ExpectedIPv4: request.ExpectedIPv4,
		Commands: ssh.DNSPilotWriteCommands(),
	}
	replay, err := h.db.ReserveDNSOperation(ctx, op, func(serial int64) ([]byte, string, error) {
		zone := dnsZoneBytes(serial, request.ExpectedIPv4)
		return zone, dnsZoneDigest(zone), nil
	})
	switch {
	case errors.Is(err, database.ErrDNSOperationIDConflict):
		return dnsRefused{dnsAnswer: request.answer("refused"), Reason: "id_conflict"}, ""
	case errors.Is(err, database.ErrDNSOperationUnsettled):
		return dnsRefused{dnsAnswer: request.answer("refused"), Reason: "busy"}, ""
	case err != nil:
		return nil, "dns_not_submitted"
	}
	if replay {
		return retainedDNSAnswer(request, op), ""
	}
	return h.dispatchDNSOperation(ctx, client, request, op)
}

// retainedDNSAnswer reports what the retained operation already is. A replay
// never dispatches again, so a terminal refusal is answered as itself instead
// of as a fresh admission.
func retainedDNSAnswer(request dnsRequest, op *database.DNSOperation) any {
	switch op.State {
	case database.DNSStateRefusedValidation:
		return dnsRefused{dnsAnswer: request.answer("refused"), Reason: "validation"}
	case database.DNSStateUnresolved:
		return dnsRefused{dnsAnswer: request.answer("refused"), Reason: "unresolved"}
	default:
		return dnsAccepted{dnsAnswer: request.answer("accepted"), Admission: "replay"}
	}
}

// dispatchDNSOperation runs the contract's commands in order and stops on the
// first failure. A lost reply is never retried, recreated or compensated: the
// operation is recorded unknown and only a later by-ID read may settle it.
func (h *Handlers) dispatchDNSOperation(ctx context.Context, client *ssh.Client, request dnsRequest, op *database.DNSOperation) (any, string) {
	for step, command := range op.Commands {
		stepCtx, cancel := context.WithTimeout(ctx, dnsStepBudget(step))
		var stdin io.Reader
		if step == 0 {
			stdin = bytes.NewReader(op.Candidate)
		}
		_, _, exit, err := client.RunDNSPilotStep(stepCtx, h.dnsPilot, command, stdin)
		cancel()
		if err == nil && exit == 0 {
			continue
		}
		if errors.Is(err, ssh.ErrDNSPilotAuthority) || errors.Is(err, ssh.ErrProviderAbsent) {
			// The authority check refused before exec: nothing was dispatched.
			h.settleDNSOperation(ctx, op, database.DNSStateRefusedValidation, dnsReasonPrepublication, time.Now().UTC(), false)
			return nil, "dns_not_submitted"
		}
		if ssh.CommandOutcomeUnknown(err) {
			h.settleDNSOperation(ctx, op, database.DNSStateUnknown, "", time.Time{}, false)
			return nil, "dns_outcome_unknown"
		}
		return h.failedDNSOperation(ctx, request, op, step)
	}
	return h.verifyDNSOperation(ctx, client, request, op)
}

func dnsStepBudget(step int) time.Duration {
	if step == len(ssh.DNSPilotWriteCommands())-1 {
		return dnsApplyBudget
	}
	return dnsFileBudget
}

// failedDNSOperation records an observed failure at the contract's boundary:
// before the publish rename the previous bytes are still serving, so the change
// was refused; at or after it the panel has no rollback to claim.
func (h *Handlers) failedDNSOperation(ctx context.Context, request dnsRequest, op *database.DNSOperation, step int) (any, string) {
	now := time.Now().UTC()
	if step < ssh.DNSPilotPublishStep {
		h.settleDNSOperation(ctx, op, database.DNSStateRefusedValidation, dnsReasonValidation, now, false)
		return dnsRefused{dnsAnswer: request.answer("refused"), Reason: dnsReasonValidation}, ""
	}
	h.settleDNSOperation(ctx, op, database.DNSStateUnresolved, dnsReasonPublication, now, false)
	return dnsRefused{dnsAnswer: request.answer("refused"), Reason: "unresolved"}, ""
}

const (
	dnsReasonValidation     = "validation"
	dnsReasonPublication    = "publication_failure"
	dnsReasonPrepublication = "prepublication"
)

// verifyDNSOperation reads the result back and parses it rather than trusting
// exit codes. Only all four observations identify the requested record.
func (h *Handlers) verifyDNSOperation(ctx context.Context, client *ssh.Client, request dnsRequest, op *database.DNSOperation) (any, string) {
	evidence := h.readDNSEvidence(ctx, client, op.ExpectedIPv4)
	if !evidence.readable() {
		h.settleDNSOperation(ctx, op, database.DNSStateUnknown, "", time.Time{}, false)
		return nil, "dns_outcome_unknown"
	}
	if !dnsEvidenceMatches(op, evidence) {
		h.settleDNSOperation(ctx, op, database.DNSStateUnresolved, dnsReasonPublication, time.Now().UTC(), false)
		return dnsRefused{dnsAnswer: request.answer("refused"), Reason: "unresolved"}, ""
	}
	h.settleDNSOperation(ctx, op, database.DNSStateVerified, "", time.Now().UTC(), true)
	return dnsAccepted{dnsAnswer: request.answer("accepted"), Admission: "new"}, ""
}

// readDNSEvidence runs the contract's four read commands. A command that could
// not be run leaves zero evidence, which is reported as unreadable rather than
// as a mismatch: not observing the server is not observing a bad answer.
func (h *Handlers) readDNSEvidence(ctx context.Context, client *ssh.Client, expectedIPv4 string) dnsEvidence {
	outputs := make([]string, 0, len(ssh.DNSPilotReadCommands()))
	for _, command := range ssh.DNSPilotReadCommands() {
		stepCtx, cancel := context.WithTimeout(ctx, dnsFileBudget)
		stdout, _, exit, err := client.RunDNSPilotStep(stepCtx, h.dnsPilot, command, nil)
		cancel()
		if err != nil || exit != 0 {
			// A read command that could not answer contributes no observation;
			// whether that is "could not observe" or "observed the wrong thing"
			// is decided by the reads that did answer.
			stdout = ""
		}
		outputs = append(outputs, stdout)
	}
	evidence := parseDNSEvidence(outputs)
	apex, apexOK := parseDNSApexA(outputs[2])
	evidence.apexOK = apexOK && apex == expectedIPv4
	return evidence
}

func dnsEvidenceMatches(op *database.DNSOperation, evidence dnsEvidence) bool {
	return evidence.digest == op.CandidateSHA256 && evidence.healthy &&
		evidence.apexOK && evidence.serial == op.Serial
}

// readDNSPilot answers a by-ID receipt. An unsettled operation is resolved by a
// read-back that matches the recorded intent; any other outcome leaves the
// record as it is, because mixed, absent or unavailable evidence proves nothing.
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
	if op == nil || !dnsOperationMatches(op, request) {
		return request.answer("receipt_not_observed"), ""
	}
	if op.State == database.DNSStatePending || op.State == database.DNSStateUnknown {
		op = h.resolveDNSOperation(ctx, id, op)
	}
	return dnsReceiptFrom(request, op), ""
}

func dnsOperationMatches(op *database.DNSOperation, request dnsRequest) bool {
	return op.BaseToken == request.BaseToken && op.Incarnation == request.Incarnation &&
		op.ExpectedIPv4 == request.ExpectedIPv4
}

func (h *Handlers) resolveDNSOperation(ctx context.Context, id int64, op *database.DNSOperation) *database.DNSOperation {
	client, err := h.checkoutDNSPilot(ctx, id)
	if err != nil {
		return op
	}
	evidence := h.readDNSEvidence(ctx, client, op.ExpectedIPv4)
	if !evidence.readable() || !dnsEvidenceMatches(op, evidence) {
		return op
	}
	if h.settleDNSOperation(ctx, op, database.DNSStateVerified, "", time.Now().UTC(), true) {
		if settled, err := h.db.GetDNSOperation(ctx, id, op.OperationID); err == nil && settled != nil {
			return settled
		}
	}
	return op
}

func dnsReceiptFrom(request dnsRequest, op *database.DNSOperation) dnsReceipt {
	receipt := dnsReceipt{
		dnsAnswer: request.answer("operation"),
		State:     op.State, Serial: op.Serial, CandidateSHA256: op.CandidateSHA256,
	}
	if op.ObservedAt != (time.Time{}) {
		receipt.ObservedAt = dnsObservedAt(op.ObservedAt)
	}
	if op.Reason != "" {
		reason := op.Reason
		receipt.Reason = &reason
	}
	return receipt
}

// settleDNSOperation applies a state transition and mirrors it onto the
// in-memory record. A concurrent transition that already answered is not an
// error: the durable row is the authority the caller must read back.
func (h *Handlers) settleDNSOperation(ctx context.Context, op *database.DNSOperation, state, reason string, observed time.Time, fromUnknown bool) bool {
	from := []string{database.DNSStatePending}
	if fromUnknown {
		from = append(from, database.DNSStateUnknown)
	}
	changed, err := h.db.SettleDNSOperation(ctx, op.ServerID, op.OperationID, from, state, reason, observed)
	if err != nil {
		return false
	}
	if changed {
		op.State, op.Reason, op.ObservedAt = state, reason, observed
	}
	return changed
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
		if reply.Reason == "unresolved" {
			status = http.StatusBadGateway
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
