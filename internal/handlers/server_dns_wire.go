package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	dnsBodyLimit      = 1 << 20
	dnsCandidateLimit = 64 << 10
	dnsStdoutLimit    = 96 << 10
	dnsStderrLimit    = 4 << 10
	dnsHeaderLimit    = 256
)

var (
	errDNSWire           = errors.New("invalid DNS API message")
	errDNSDuplicateField = errors.New("duplicate DNS API field")
	dnsShortToken        = regexp.MustCompile(`^[0-9a-f]{32}$`)
	dnsDigest            = regexp.MustCompile(`^[0-9a-f]{64}$`)
	dnsRevisionID        = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// dnsObject keeps field names and presence until the variant has been checked.
// encoding/json's struct matching would otherwise accept case aliases and
// last-wins duplicates before we could classify a request's intent.
func dnsObject(raw []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(raw) {
		return nil, errDNSWire
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil, errDNSWire
	}
	fields := make(map[string]json.RawMessage)
	for d.More() {
		if err := readDNSField(d, fields); err != nil {
			return nil, err
		}
	}
	if _, err := d.Token(); err != nil {
		return nil, errDNSWire
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errDNSWire
	}
	return fields, nil
}

func readDNSField(d *json.Decoder, fields map[string]json.RawMessage) error {
	token, err := d.Token()
	key, ok := token.(string)
	if err != nil || !ok {
		return errDNSWire
	}
	if fields[key] != nil {
		return errDNSDuplicateField
	}
	var value json.RawMessage
	if err := d.Decode(&value); err != nil {
		return errDNSWire
	}
	fields[key] = value
	return nil
}

func exactDNSFields(fields map[string]json.RawMessage, groups ...[]string) bool {
	count := 0
	for _, group := range groups {
		for _, key := range group {
			if fields[key] == nil {
				return false
			}
			count++
		}
	}
	return len(fields) == count
}

type dnsExchangeID struct {
	Version     int    `json:"version"`
	Kind        string `json:"kind"`
	RequestID   string `json:"request_id"`
	Incarnation string `json:"incarnation"`
	dnsOperationID
}

type dnsOperationID struct {
	OperationID     string `json:"operation_id"`
	BaseToken       string `json:"base_token"`
	CandidateSHA256 string `json:"candidate_sha256"`
	ExpectedIPv4    string `json:"expected_ipv4"`
}

type dnsRequest struct {
	dnsExchangeID
	Candidate string `json:"candidate"`
}

// No case-folded field is accepted for a managed request, including "dns".
func decodeDNSRequest(fields map[string]json.RawMessage, kind string) (dnsRequest, error) {
	var request dnsRequest
	if !exactDNSFields(fields, []string{"protocol", "dns"}) || !dnsProtocol(fields["protocol"]) {
		return request, errDNSWire
	}
	raw := fields["dns"]
	inner, err := dnsObject(raw)
	if err != nil || !dnsRequestFields(inner, kind) {
		return request, errDNSWire
	}
	if err := json.Unmarshal(raw, &request); err != nil || !request.valid(kind) {
		return request, errDNSWire
	}
	return request, nil
}

func dnsProtocol(raw json.RawMessage) bool {
	var protocol string
	return json.Unmarshal(raw, &protocol) == nil && protocol == "dns"
}

func dnsRequestFields(inner map[string]json.RawMessage, kind string) bool {
	common := []string{"version", "kind", "request_id", "incarnation", "operation_id", "base_token", "candidate_sha256", "expected_ipv4"}
	if kind == "submit" {
		return exactDNSFields(inner, common, []string{"candidate"})
	}
	return exactDNSFields(inner, common)
}

func (r dnsRequest) valid(kind string) bool {
	if !r.dnsExchangeID.valid(kind) {
		return false
	}
	return kind != "submit" || validDNSCandidate(r.Candidate, r.CandidateSHA256)
}

func (id dnsExchangeID) valid(kind string) bool {
	return id.Version == 1 && id.Kind == kind && id.RequestID != id.OperationID &&
		dnsShortToken.MatchString(id.RequestID) && dnsShortToken.MatchString(id.Incarnation) && id.dnsOperationID.valid()
}

func (id dnsOperationID) valid() bool {
	ip, err := netip.ParseAddr(id.ExpectedIPv4)
	return dnsShortToken.MatchString(id.OperationID) && dnsShortToken.MatchString(id.BaseToken) &&
		dnsDigest.MatchString(id.CandidateSHA256) && err == nil && ip.Is4() && ip.String() == id.ExpectedIPv4
}

func validDNSCandidate(candidate, claimedDigest string) bool {
	// encoding/json replaces invalid surrogate escapes with U+FFFD. Reject
	// that character even when literal, rather than hashing repaired bytes.
	return len(candidate) > 0 && len(candidate) <= dnsCandidateLimit &&
		!strings.ContainsAny(candidate, "\x00\uFFFD") && dnsCandidateDigest(candidate) == claimedDigest
}

func dnsCandidateDigest(candidate string) string {
	digest := sha256.Sum256([]byte(candidate))
	return hex.EncodeToString(digest[:])
}

func (r dnsRequest) frame() (io.Reader, error) {
	digest := r.CandidateSHA256 // Receipt identity comes from the retained handle.
	if r.Kind == "submit" {
		digest = dnsCandidateDigest(r.Candidate)
	}
	header := strings.Join([]string{"NEXUS-DNS/1", r.Kind, r.RequestID, r.Incarnation,
		r.OperationID, r.BaseToken, digest, r.ExpectedIPv4}, " ")
	if r.Kind == "submit" {
		header += " " + strconv.Itoa(len(r.Candidate))
	}
	header += "\n"
	if len(header) > dnsHeaderLimit {
		return nil, errDNSWire
	}
	return io.MultiReader(strings.NewReader(header), strings.NewReader(r.Candidate)), nil
}

type dnsResult struct {
	dnsExchangeID
	Result string `json:"result"`
}

type dnsAccepted struct {
	dnsResult
	Admission string `json:"admission"`
}

type dnsRefused struct {
	dnsResult
	Reason string `json:"reason"`
}

type dnsReceipt struct {
	dnsResult
	State             string  `json:"state"`
	ObservedAt        string  `json:"observed_at"`
	CandidateRevision *string `json:"candidate_revision"`
	VerifiedRevision  *string `json:"verified_revision"`
	Reason            *string `json:"reason"`
}

func decodeDNSReply(request dnsExchangeID, stdout, stderr string) (any, error) {
	if len(stdout) > dnsStdoutLimit || len(stderr) > dnsStderrLimit {
		return nil, errDNSWire
	}
	raw := []byte(stdout)
	fields, err := dnsObject(raw)
	var result dnsResult
	if err != nil || json.Unmarshal(raw, &result) != nil || result.dnsExchangeID != request {
		return nil, errDNSWire
	}
	common := []string{"version", "kind", "request_id", "incarnation", "operation_id", "base_token", "candidate_sha256", "expected_ipv4", "result"}
	if request.Kind == "submit" {
		return decodeDNSAdmission(raw, result.Result, fields, common)
	}
	return decodeDNSReceipt(raw, result, fields, common)
}

func decodeDNSAdmission(raw []byte, result string, fields map[string]json.RawMessage, common []string) (any, error) {
	switch result {
	case "accepted":
		var accepted dnsAccepted
		if exactDNSFields(fields, common, []string{"admission"}) && json.Unmarshal(raw, &accepted) == nil &&
			(accepted.Admission == "new" || accepted.Admission == "replay") {
			return accepted, nil
		}
	case "refused":
		var refused dnsRefused
		if exactDNSFields(fields, common, []string{"reason"}) && json.Unmarshal(raw, &refused) == nil && validDNSRefusal(refused.Reason) {
			return refused, nil
		}
	}
	return nil, errDNSWire
}

func validDNSRefusal(reason string) bool {
	switch reason {
	case "stale", "busy", "id_conflict", "repair_required", "retired", "capacity":
		return true
	default:
		return false
	}
}

func decodeDNSReceipt(raw []byte, result dnsResult, fields map[string]json.RawMessage, common []string) (any, error) {
	switch result.Result {
	case "receipt_not_observed":
		if exactDNSFields(fields, common) {
			return result, nil
		}
	case "operation":
		var receipt dnsReceipt
		if exactDNSFields(fields, common, []string{"state", "observed_at", "candidate_revision", "verified_revision", "reason"}) &&
			json.Unmarshal(raw, &receipt) == nil && receipt.valid() {
			return receipt, nil
		}
	}
	return nil, errDNSWire
}

func (r dnsReceipt) valid() bool {
	observed, err := time.Parse(time.RFC3339, r.ObservedAt)
	_, offset := observed.Zone()
	return err == nil && offset == 0 && validDNSRevision(r.CandidateRevision) &&
		validDNSRevision(r.VerifiedRevision) && r.validState()
}

func validDNSRevision(revision *string) bool {
	return revision == nil || dnsRevisionID.MatchString(*revision)
}

func (r dnsReceipt) validState() bool {
	switch r.State {
	case "pending":
		return r.Reason == nil && r.VerifiedRevision == nil
	case "verified":
		return r.Reason == nil && r.CandidateRevision != nil && r.VerifiedRevision != nil && *r.CandidateRevision == *r.VerifiedRevision
	case "restored":
		return r.hasReason("verification_failed")
	case "refused_validation":
		return r.VerifiedRevision == nil && r.hasReason("validation")
	case "unresolved":
		return r.VerifiedRevision == nil && r.hasReason("recovery_unproven")
	default:
		return false
	}
}

func (r dnsReceipt) hasReason(reason string) bool {
	return r.Reason != nil && *r.Reason == reason
}
