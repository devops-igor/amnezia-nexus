package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/config"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

const (
	dnsSubmitBudget = 20 * time.Second
	dnsReadBudget   = 8 * time.Second
)

// serverConfigBody returns bytes only for well-framed legacy requests. A
// malformed object, any DNS tag, or an untagged pilot DNS selector is handled
// here, before a legacy DTO, path resolver, database lookup or checkout runs.
func (h *Handlers) serverConfigBody(w http.ResponseWriter, r *http.Request, id int64, kind string) ([]byte, bool) {
	body, fields, err := readServerConfigBody(r.Body)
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
	dns := foldedConfigFieldCount(fields, "dns")
	protocol := foldedConfigFieldCount(fields, "protocol")
	config := foldedConfigFieldCount(fields, "config")
	return dns.count != 0, protocol.value, dns.count > 1 || protocol.count > 1 || config.count > 1
}

type configField struct {
	value string
	count int
}

func foldedConfigFieldCount(fields map[string]json.RawMessage, selector string) configField {
	var found configField
	for name, raw := range fields {
		if strings.EqualFold(name, selector) {
			found.count++
			if selector == "protocol" && json.Unmarshal(raw, &found.value) != nil {
				found.value = "" // Invalid legacy type still fails the legacy DTO.
			}
		}
	}
	return found
}

// Optional on the existing pool dependency; never substitute generic checkout
// if strict checkout is unavailable.
type dnsPilotPool interface {
	GetDNSPilot(context.Context, *models.Server, config.DNSPilotEnrollment) (*ssh.Client, error)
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

func (h *Handlers) exchangeDNSPilot(ctx context.Context, id int64, request dnsRequest) (any, string) {
	budget := dnsReadBudget
	if request.Kind == "submit" {
		budget = dnsSubmitBudget
	}
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	frame, err := request.frame()
	if err != nil {
		return nil, dnsUnavailable(request.Kind)
	}
	client, err := h.checkoutDNSPilot(ctx, id)
	if err != nil {
		return nil, dnsUnavailable(request.Kind)
	}
	stdout, stderr, exit, err := client.RunDNSPilot(ctx, h.dnsPilot, frame)
	return dnsExchangeResult(request, stdout, stderr, exit, err)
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

func dnsUnavailable(kind string) string {
	if kind == "submit" {
		return "dns_not_submitted"
	}
	return "dns_status_unavailable"
}

func dnsExchangeResult(request dnsRequest, stdout, stderr string, exit int, err error) (any, string) {
	if err != nil && !errors.Is(err, ssh.ErrCommandOutcomeUnknown) {
		return nil, dnsUnavailable(request.Kind)
	}
	if err == nil && exit == 0 {
		if reply, decodeErr := decodeDNSReply(request.dnsExchangeID, stdout, stderr); decodeErr == nil {
			return reply, ""
		}
	}
	// A nonzero exit can settle the SSH command without settling admission.
	if request.Kind == "submit" {
		return nil, "dns_outcome_unknown"
	}
	return nil, "dns_status_unavailable"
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
		ServerID: strconv.FormatInt(id, 10), Error: code, DNS: dnsResult{dnsExchangeID: request.dnsExchangeID, Result: "error"},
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
		response.Error = "dns_" + reply.Reason
		h.auditDNSSubmit(r, id, request.OperationID, "refused", reply.Reason)
	}
	h.JSON(w, status, response)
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
