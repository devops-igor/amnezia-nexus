package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	dnsBodyLimit   = 1 << 20
	dnsOutputLimit = 96 << 10
)

const (
	dnsZonePath   = "/srv/nexus-dns/config/poc.nexus.test.zone"
	dnsZoneOrigin = "poc.nexus.test."
)

var (
	errDNSWire           = errors.New("invalid DNS API message")
	errDNSDuplicateField = errors.New("duplicate DNS API field")
	dnsShortToken        = regexp.MustCompile(`^[0-9a-f]{32}$`)
	dnsDigestPattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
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

// dnsRequest is one managed DNS request. The panel owns the zone bytes: an
// operator supplies only the apex address it wants served, and the serial is
// reserved by the operation record, so no caller-supplied bytes or digest are
// accepted here.
type dnsRequest struct {
	Version      int    `json:"version"`
	Kind         string `json:"kind"`
	RequestID    string `json:"request_id"`
	Incarnation  string `json:"incarnation"`
	OperationID  string `json:"operation_id"`
	BaseToken    string `json:"base_token"`
	ExpectedIPv4 string `json:"expected_ipv4"`
}

func dnsRequestFields() []string {
	return []string{"version", "kind", "request_id", "incarnation", "operation_id", "base_token", "expected_ipv4"}
}

// No case-folded field is accepted for a managed request, including "dns".
func decodeDNSRequest(fields map[string]json.RawMessage, kind string) (dnsRequest, error) {
	var request dnsRequest
	if !exactDNSFields(fields, []string{"protocol", "dns"}) || !dnsProtocol(fields["protocol"]) {
		return request, errDNSWire
	}
	inner, err := dnsObject(fields["dns"])
	if err != nil || !exactDNSFields(inner, dnsRequestFields()) {
		return request, errDNSWire
	}
	if err := json.Unmarshal(fields["dns"], &request); err != nil || !request.valid(kind) {
		return request, errDNSWire
	}
	return request, nil
}

func dnsProtocol(raw json.RawMessage) bool {
	var protocol string
	return json.Unmarshal(raw, &protocol) == nil && protocol == "dns"
}

func (r dnsRequest) valid(kind string) bool {
	return r.versionValid(kind) && r.addressValid()
}

func (r dnsRequest) versionValid(kind string) bool {
	return r.Version == 1 && r.Kind == kind && r.RequestID != r.OperationID &&
		dnsShortToken.MatchString(r.RequestID) && dnsShortToken.MatchString(r.Incarnation) &&
		dnsShortToken.MatchString(r.OperationID) && dnsShortToken.MatchString(r.BaseToken)
}

func (r dnsRequest) addressValid() bool {
	ip, err := netip.ParseAddr(r.ExpectedIPv4)
	return err == nil && ip.Is4() && ip.String() == r.ExpectedIPv4
}

// dnsAnswer is the identity every managed reply echoes back to its request.
type dnsAnswer struct {
	dnsRequest
	Result string `json:"result"`
}

func (r dnsRequest) answer(result string) dnsAnswer {
	return dnsAnswer{dnsRequest: r, Result: result}
}

type dnsAccepted struct {
	dnsAnswer
	Admission string `json:"admission"`
}

type dnsRefused struct {
	dnsAnswer
	Reason string `json:"reason"`
}

type dnsReceipt struct {
	dnsAnswer
	State           string  `json:"state"`
	Serial          int64   `json:"serial"`
	CandidateSHA256 string  `json:"candidate_sha256"`
	ObservedAt      *string `json:"observed_at"`
	Reason          *string `json:"reason,omitempty"`
}

// dnsZoneBytes renders the contract's fixed zone shape. The serial was reserved
// in the operation record before this ran, and the apex address passed request
// validation, so both interpolations are validated values rather than free text.
func dnsZoneBytes(serial int64, ipv4 string) []byte {
	return []byte(fmt.Sprintf("$ORIGIN %s\n$TTL 30\n@ IN SOA ns.%s hostmaster.%s ( %d 60 60 3600 30 )\n"+
		"@ IN NS ns.%s\nns IN A 127.0.0.1\n@ IN A %s\n",
		dnsZoneOrigin, dnsZoneOrigin, dnsZoneOrigin, serial, dnsZoneOrigin, ipv4))
}

func dnsZoneDigest(zone []byte) string {
	digest := sha256.Sum256(zone)
	return hex.EncodeToString(digest[:])
}

// parseDNSDigest reads `sha256sum` output for the published zone file and
// requires it to name that exact path.
func parseDNSDigest(out string) (string, bool) {
	if len(out) > dnsOutputLimit {
		return "", false
	}
	fields := strings.Fields(out)
	if len(fields) != 2 || !dnsDigestPattern.MatchString(fields[0]) || fields[1] != dnsZonePath {
		return "", false
	}
	return fields[0], true
}

// The pinned Compose formatter writes one JSON object per service row. Only
// one row for the pilot service can establish its state.
func parseDNSContainer(out string) (healthy, observed bool) {
	var row struct {
		Service string `json:"Service"`
		State   string `json:"State"`
		Health  string `json:"Health"`
	}
	if len(out) > dnsOutputLimit || json.Unmarshal([]byte(out), &row) != nil || row.Service != "dns" {
		return false, false
	}
	return row.State == "running" && row.Health == "healthy", true
}

// dnsAuthoritativeAnswer requires a NOERROR header carrying the authoritative
// flag and returns the answer-section record lines.
func dnsAuthoritativeAnswer(out string) ([]string, bool) {
	if len(out) > dnsOutputLimit {
		return nil, false
	}
	records := dnsAnswerSection(out)
	if !dnsAnswerHeader(out) || len(records) == 0 {
		return nil, false
	}
	return records, true
}

// dnsAnswerHeader reports a NOERROR status carrying the authoritative flag. A
// failed dig has no header at all, so both markers have to be seen.
func dnsAnswerHeader(out string) bool {
	header, flags := false, false
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, ";; ->>HEADER<<-"):
			if !strings.Contains(line, "status: NOERROR") {
				return false
			}
			header = true
		case strings.HasPrefix(line, ";; flags:"):
			if !dnsHasFlag(line, "aa") {
				return false
			}
			flags = true
		}
	}
	return header && flags
}

// dnsAnswerSection returns the record lines of the answer section, if present.
func dnsAnswerSection(out string) []string {
	records := []string{}
	inAnswer := false
	for line := range strings.SplitSeq(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, ";; ANSWER SECTION:"):
			inAnswer = true
		case inAnswer && line == "":
			inAnswer = false
		case inAnswer && !strings.HasPrefix(line, ";"):
			records = append(records, line)
		}
	}
	return records
}

func dnsHasFlag(line, want string) bool {
	fields := strings.Fields(strings.TrimPrefix(line, ";; flags:"))
	for _, field := range fields {
		for _, flag := range strings.Split(field, ";") {
			if flag == want {
				return true
			}
		}
	}
	return false
}

func dnsApexFields(out, kind string) []string {
	records, ok := dnsAuthoritativeAnswer(out)
	if !ok || len(records) != 1 {
		return nil
	}
	fields := strings.Fields(records[0])
	if len(fields) < 4 || fields[0] != dnsZoneOrigin || fields[2] != "IN" || fields[3] != kind {
		return nil
	}
	return fields
}

func parseDNSApexA(out string) (string, bool) {
	fields := dnsApexFields(out, "A")
	if len(fields) != 5 {
		return "", false
	}
	ip, err := netip.ParseAddr(fields[4])
	return fields[4], err == nil && ip.Is4() && ip.String() == fields[4]
}

func parseDNSApexSOA(out string) (int64, bool) {
	fields := dnsApexFields(out, "SOA")
	if len(fields) < 7 {
		return 0, false
	}
	serial, err := strconv.ParseInt(fields[6], 10, 64)
	return serial, err == nil && serial > 0
}

func dnsObservedAt(observed time.Time) *string {
	if observed.IsZero() {
		return nil
	}
	value := observed.UTC().Format(time.RFC3339)
	return &value
}
