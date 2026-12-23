package scanner

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"
)

type deploymentResolveReply struct {
	Status   string                     `json:"status"`
	Answers  *[]deploymentResolveAnswer `json:"answers"`
	Families *deploymentResolveFamilies `json:"families"`
	// Reason is the helper's explicit refusal token for a dns_failed reply;
	// only the bounded answer-cap refusal is defined.
	Reason *string `json:"reason"`
}

type deploymentResolveFamilies struct {
	IPv4 *string `json:"ipv4"`
	IPv6 *string `json:"ipv6"`
}

type deploymentResolveAnswer struct {
	Address string `json:"address"`
	Family  string `json:"family"`
}

type deploymentMeasureReply struct {
	Status              string `json:"status"`
	Family              string `json:"family,omitempty"`
	MeasuredAt          string `json:"measured_at,omitempty"`
	Attempts            int    `json:"attempts,omitempty"`
	ConnectMS           *int64 `json:"connect_ms,omitempty"`
	TLSMS               *int64 `json:"tls_ms,omitempty"`
	NegotiationMeasured bool   `json:"negotiation_measured,omitempty"`
	TLS13               bool   `json:"tls13,omitempty"`
	Curve               string `json:"curve,omitempty"`
	X25519              bool   `json:"x25519,omitempty"`
	ALPN                string `json:"alpn,omitempty"`
	ALPNH2              bool   `json:"alpn_h2,omitempty"`
	CertValid           bool   `json:"cert_valid,omitempty"`
	CertFailureKind     string `json:"cert_failure_kind,omitempty"`
	CertChainBytes      *int   `json:"cert_chain_bytes,omitempty"`
	GroupUnobserved     bool   `json:"group_unobserved,omitempty"`
	CurveInconclusive   bool   `json:"curve_inconclusive,omitempty"`
	Failure             string `json:"failure,omitempty"`
}

func decodeDeploymentReply(raw []byte, out any) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(out); err != nil {
		return err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing deployment reply data")
	}
	return nil
}

func deploymentReplyMalformed(kind string) error {
	return fmt.Errorf("%w: invalid %s reply from deployment host", ErrDeploymentProbeUnavailable, kind)
}

func parseResolveReply(raw []byte) (ResolveObservation, error) {
	if err := validateResolveJSON(raw); err != nil {
		return ResolveObservation{}, deploymentReplyMalformed("resolve")
	}
	var reply deploymentResolveReply
	if err := decodeDeploymentReply(raw, &reply); err != nil {
		return ResolveObservation{}, deploymentReplyMalformed("resolve")
	}
	switch reply.Status {
	case "ok":
		if reply.Reason != nil {
			return ResolveObservation{}, deploymentReplyMalformed("resolve")
		}
		return parseResolvedObservation(reply)
	case "dns_failed":
		return parseDNSFailureReply(reply)
	default:
		return ResolveObservation{}, deploymentReplyMalformed("resolve")
	}
}

// parseDNSFailureReply validates the dns_failed envelope. The helper refuses a
// resolver answer that exceeds the bounded answer cap with the explicit
// too_many_addresses token, which names an unusable candidate rather than an
// unavailable helper.
func parseDNSFailureReply(reply deploymentResolveReply) (ResolveObservation, error) {
	if reply.Answers != nil || reply.Families != nil {
		return ResolveObservation{}, deploymentReplyMalformed("resolve")
	}
	if reply.Reason == nil {
		return ResolveObservation{}, errCandidateDNS
	}
	if *reply.Reason != "too_many_addresses" {
		return ResolveObservation{}, deploymentReplyMalformed("resolve")
	}
	return ResolveObservation{}, errCandidateTooManyAddresses
}

func parseResolvedObservation(reply deploymentResolveReply) (ResolveObservation, error) {
	ipv4, ipv6, err := parseResolveFamilies(reply.Families)
	if err != nil {
		return ResolveObservation{}, err
	}
	answers, err := parseResolveAnswers(reply.Answers)
	if err != nil {
		return ResolveObservation{}, err
	}
	observation := ResolveObservation{Addresses: answers, IPv4Status: ipv4, IPv6Status: ipv6}
	if err := observation.Validate(); err != nil {
		return ResolveObservation{}, deploymentReplyMalformed("resolve")
	}
	return observation, nil
}

func parseResolveFamilies(families *deploymentResolveFamilies) (FamilyStatus, FamilyStatus, error) {
	if families == nil || families.IPv4 == nil || families.IPv6 == nil {
		return "", "", deploymentReplyMalformed("resolve")
	}
	ipv4 := FamilyStatus(*families.IPv4)
	ipv6 := FamilyStatus(*families.IPv6)
	if !ipv4.Valid() || !ipv6.Valid() {
		return "", "", deploymentReplyMalformed("resolve")
	}
	return ipv4, ipv6, nil
}

func parseResolveAnswers(rawAnswers *[]deploymentResolveAnswer) ([]netip.Addr, error) {
	if rawAnswers == nil {
		return nil, deploymentReplyMalformed("resolve")
	}
	answers := *rawAnswers
	if len(answers) > maxDNSAnswers {
		return nil, deploymentReplyMalformed("resolve")
	}
	parsed := make([]netip.Addr, 0, len(answers))
	for _, answer := range answers {
		address, ok := parseResolvedAnswer(answer)
		if !ok {
			return nil, deploymentReplyMalformed("resolve")
		}
		parsed = append(parsed, address)
	}
	return parsed, nil
}

// validateResolveJSON rejects nulls and repeated or non-exact member names.
// Go's struct decoder alone accepts case aliases and last-value-wins updates.
// The struct decoder still checks that members occur in the proper object.
func validateResolveJSON(raw []byte) error {
	scanner := &resolveJSONScanner{decoder: json.NewDecoder(bytes.NewReader(raw))}
	scanner.decoder.UseNumber()
	if err := scanner.walk(); err != nil {
		return err
	}
	if _, err := scanner.decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

type resolveJSONScanner struct {
	decoder *json.Decoder
}

func (s *resolveJSONScanner) walk() error {
	token, err := s.decoder.Token()
	if err != nil {
		return err
	}
	if token == nil {
		return errors.New("unexpected null in resolve reply")
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		return s.walkObject()
	case '[':
		return s.walkArray()
	default:
		return errors.New("unexpected JSON delimiter")
	}
}

func (s *resolveJSONScanner) walkObject() error {
	seen := map[string]bool{}
	for s.decoder.More() {
		key, err := s.objectKey()
		if err != nil {
			return err
		}
		if seen[key] {
			return fmt.Errorf("duplicate JSON member %q", key)
		}
		seen[key] = true
		if err := s.walk(); err != nil {
			return err
		}
	}
	return s.expectDelimiter('}')
}

func (s *resolveJSONScanner) objectKey() (string, error) {
	keyToken, err := s.decoder.Token()
	if err != nil {
		return "", err
	}
	switch key, _ := keyToken.(string); key {
	case "status", "answers", "families", "ipv4", "ipv6", "address", "family", "reason":
		return key, nil
	default:
		return "", errors.New("unexpected resolve reply member name")
	}
}

func (s *resolveJSONScanner) walkArray() error {
	for s.decoder.More() {
		if err := s.walk(); err != nil {
			return err
		}
	}
	return s.expectDelimiter(']')
}

func (s *resolveJSONScanner) expectDelimiter(expected rune) error {
	closing, err := s.decoder.Token()
	if err != nil || closing != json.Delim(expected) {
		return errors.New("unterminated JSON container")
	}
	return nil
}

func parseResolvedAnswer(answer deploymentResolveAnswer) (netip.Addr, bool) {
	address, err := netip.ParseAddr(answer.Address)
	if err != nil {
		return netip.Addr{}, false
	}
	if address.Is4In6() {
		address = address.Unmap()
	}
	if answer.Family != addressFamilyLabel(address) || answer.Address != address.String() {
		return netip.Addr{}, false
	}
	return address, true
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func parseMeasureReply(raw []byte, address netip.Addr) (AddressMeasurement, error) {
	var reply deploymentMeasureReply
	if err := decodeDeploymentReply(raw, &reply); err != nil {
		return AddressMeasurement{}, deploymentReplyMalformed("measure")
	}
	measuredAt, err := time.Parse(time.RFC3339Nano, reply.MeasuredAt)
	if err != nil || reply.Family != addressFamilyLabel(address) {
		return AddressMeasurement{}, deploymentReplyMalformed("measure")
	}
	alpn, ok := safeALPN(reply.ALPN)
	if !ok {
		return AddressMeasurement{}, deploymentReplyMalformed("measure")
	}
	measurement, ok := buildAddressMeasurement(reply, address, alpn, measuredAt.UTC())
	if !ok {
		return AddressMeasurement{}, deploymentReplyMalformed("measure")
	}
	measurement.Reason = measureFailureReason(reply, alpn)
	return measurement, nil
}

func buildAddressMeasurement(reply deploymentMeasureReply, address netip.Addr, alpn string, measuredAt time.Time) (AddressMeasurement, bool) {
	measurement := AddressMeasurement{
		Address:             address.String(),
		Family:              addressFamilyLabel(address),
		Origin:              OriginDeploymentHost,
		MeasuredAt:          measuredAt,
		Status:              reply.Status,
		Failure:             reply.Failure,
		ConnectMS:           reply.ConnectMS,
		TLSMS:               reply.TLSMS,
		TLS13:               reply.TLS13,
		Curve:               reply.Curve,
		X25519:              reply.X25519,
		ALPN:                alpn,
		ALPNH2:              reply.ALPNH2,
		NegotiationMeasured: reply.NegotiationMeasured,
		CertValid:           reply.CertValid,
		CertFailureKind:     reply.CertFailureKind,
		CertChainBytes:      reply.CertChainBytes,
		GroupUnobserved:     reply.GroupUnobserved,
		CurveInconclusive:   reply.CurveInconclusive,
		Attempts:            reply.Attempts,
	}
	switch reply.Status {
	case "ok":
		return measurement, validOKMeasurement(reply, alpn)
	case "tls_failed":
		return measurement, validTLSFailedMeasurement(reply, alpn)
	case "connect_failed":
		return measurement, validConnectFailedMeasurement(reply)
	case "family_unsupported":
		return measurement, validFamilyUnsupportedMeasurement(reply)
	case "unavailable":
		return measurement, validUnavailableMeasurement(reply)
	default:
		return AddressMeasurement{}, false
	}
}

func validDuration(value *int64) bool {
	return value == nil || *value >= 0
}

func validOKMeasurement(reply deploymentMeasureReply, alpn string) bool {
	if !validDurations(reply.Attempts, reply) {
		return false
	}
	if !validOKFlags(reply) {
		return false
	}
	if reply.CertFailureKind != "" || !validCertChainBytes(reply.CertChainBytes) {
		return false
	}
	if alpn != "h2" || !reply.ALPNH2 {
		return false
	}
	return acceptedGroupObserved(reply)
}

// acceptedGroupObserved requires a completed negotiation to name its accepted
// key-exchange group truthfully: either the classical X25519 group, or an
// explicitly recorded unobserved group (the deployment host stack's default
// group list cannot name the modern_pq hybrid offer's choice). A reply that
// silently omits the group, or claims X25519 without naming it, is invalid.
func acceptedGroupObserved(reply deploymentMeasureReply) bool {
	if reply.GroupUnobserved {
		return !reply.X25519 && reply.Curve == ""
	}
	return reply.X25519 && reply.Curve == "X25519"
}

// noCertObservation rejects certificate evidence on an outcome that observed
// no certificate: only a negotiation or a certificate verification failure may
// carry a chain length or a failure kind.
func noCertObservation(reply deploymentMeasureReply) bool {
	return reply.CertFailureKind == "" && reply.CertChainBytes == nil
}

func validOKFlags(reply deploymentMeasureReply) bool {
	return reply.NegotiationMeasured && reply.TLS13 && reply.CertValid &&
		!reply.CurveInconclusive && reply.Failure == ""
}

func validTLSFailedMeasurement(reply deploymentMeasureReply, alpn string) bool {
	if !validFailedDurations(reply) || !validTLSFailureShape(reply) {
		return false
	}
	return validTLSFailureVerdict(reply, alpn)
}

func validDurations(attempts int, reply deploymentMeasureReply) bool {
	return attempts >= 1 && reply.ConnectMS != nil && reply.TLSMS != nil &&
		validDuration(reply.ConnectMS) && validDuration(reply.TLSMS)
}

func validFailedDurations(reply deploymentMeasureReply) bool {
	if reply.Attempts < 1 || !validDuration(reply.ConnectMS) || !validDuration(reply.TLSMS) {
		return false
	}
	if reply.Failure == "retry_connect_timeout" || reply.Failure == "retry_connect_failed" {
		return reply.ConnectMS == nil && reply.TLSMS == nil
	}
	return reply.ConnectMS != nil
}

func validTLSFailureShape(reply deploymentMeasureReply) bool {
	if !containsString(tlsFailureTokens, reply.Failure) {
		return false
	}
	if reply.NegotiationMeasured != (reply.TLSMS != nil) {
		return false
	}
	return validCurveEvidence(reply) && validCertificateEvidence(reply)
}

// validCurveEvidence keeps the accepted-group observation consistent: an
// unobserved group carries no curve name and no X25519 claim, an X25519 claim
// names the X25519 curve, and every present name belongs to the closed set.
func validCurveEvidence(reply deploymentMeasureReply) bool {
	if reply.GroupUnobserved {
		return !reply.X25519 && reply.Curve == ""
	}
	if reply.X25519 && reply.Curve != "X25519" {
		return false
	}
	_, known := knownCurveNames[reply.Curve]
	return known
}

// validCertificateEvidence bounds the certificate observations: a failure kind
// belongs to a certificate verification failure only, the chain length is
// bounded, and neither appears on an observation that completed no handshake.
func validCertificateEvidence(reply deploymentMeasureReply) bool {
	if reply.CertFailureKind != "" &&
		(reply.Failure != "cert_verification_failed" || !validCertFailureKind(reply.CertFailureKind)) {
		return false
	}
	if !validCertChainBytes(reply.CertChainBytes) {
		return false
	}
	return reply.CertChainBytes == nil || reply.NegotiationMeasured
}

// tlsFailureVerdictRules holds the per-token consistency rules of a failed
// measurement that completed a negotiation. A token absent from the table
// carries no further shape constraint.
var tlsFailureVerdictRules = map[string]func(reply deploymentMeasureReply, alpn string) bool{
	"x25519_retry_inconclusive": func(deploymentMeasureReply, string) bool { return false },
	"alpn_mismatch": func(reply deploymentMeasureReply, alpn string) bool {
		return reply.NegotiationMeasured && reply.TLS13 && alpn != "h2" && !reply.ALPNH2
	},
	"tls_version": func(reply deploymentMeasureReply, _ string) bool {
		return reply.NegotiationMeasured && !reply.TLS13
	},
	"curve_incompatible": func(reply deploymentMeasureReply, _ string) bool {
		return reply.NegotiationMeasured && reply.TLS13 && !reply.X25519 && reply.Curve == "P-256" && reply.ALPNH2
	},
}

func validTLSFailureVerdict(reply deploymentMeasureReply, alpn string) bool {
	if reply.CurveInconclusive {
		return reply.Failure == "x25519_retry_inconclusive" && reply.NegotiationMeasured && !reply.X25519
	}
	rule, ok := tlsFailureVerdictRules[reply.Failure]
	if !ok {
		return true
	}
	return rule(reply, alpn)
}

// knownCurveNames is the closed set of key-exchange groups a measurement reply
// may name. A group outside it is an unexpected reply, never evidence.
var knownCurveNames = map[string]struct{}{
	"":               {},
	"X25519":         {},
	"X25519MLKEM768": {},
	"P-256":          {},
}

// Certificate failure kinds: the verifier reasons the helper classifies. The
// vocabulary is closed; an absent kind is valid because a host stack may
// report a message the helper does not recognize.
const (
	certFailureHostname  = "hostname"
	certFailureUntrusted = "untrusted"
	certFailureExpired   = "expired"
	// maxCertChainBytes is the largest reportable presented-chain DER sum. It
	// is far above both profile budgets so an over-budget chain is preserved
	// as positive evidence rather than dropped into "missing"; it only bounds
	// a malformed reply.
	maxCertChainBytes = 16 << 20
)

func validCertFailureKind(kind string) bool {
	switch kind {
	case certFailureHostname, certFailureUntrusted, certFailureExpired:
		return true
	default:
		return false
	}
}

func validCertChainBytes(bytes *int) bool {
	return bytes == nil || (*bytes > 0 && *bytes <= maxCertChainBytes)
}

var tlsFailureTokens = []string{
	"tls_timeout",
	"tls_handshake_failed",
	"cert_verification_failed",
	"tls_unavailable",
	"tls_version",
	"alpn_mismatch",
	"curve_incompatible",
	"x25519_retry_inconclusive",
	"retry_connect_timeout",
	"retry_connect_failed",
	"retry_tls_timeout",
}

// validConnectFailedMeasurement accepts a dial failure that never reached a
// TLS handshake, including a retry attempt's dial failure after a completed
// earlier attempt (the retry token stays row-local transport evidence). A
// duration, certificate observation, negotiation or group claim on a reply
// that never connected is inconsistent and rejected.
func validConnectFailedMeasurement(reply deploymentMeasureReply) bool {
	if reply.Attempts < 1 || reply.ConnectMS != nil || reply.TLSMS != nil || reply.NegotiationMeasured {
		return false
	}
	return noNegotiatedGroupClaim(reply) && noCertObservation(reply) && connectFailureToken(reply.Failure)
}

// noNegotiatedGroupClaim rejects curve, X25519 or unobserved-group evidence on
// an outcome that never negotiated a TLS session.
func noNegotiatedGroupClaim(reply deploymentMeasureReply) bool {
	return reply.Curve == "" && !reply.X25519 && !reply.GroupUnobserved && !reply.CurveInconclusive
}

// connectFailureToken reports whether a connect_failed outcome names a dial
// failure, including the bounded retry tokens of a later attempt.
func connectFailureToken(failure string) bool {
	switch failure {
	case "connect_timeout", "connect_failed", "retry_connect_timeout", "retry_connect_failed":
		return true
	default:
		return false
	}
}

func validFamilyUnsupportedMeasurement(reply deploymentMeasureReply) bool {
	// Attempts 0 means the family socket could not be created; attempts 1
	// means one connect attempt observed a family-level unreachability error
	// such as ENETUNREACH. Larger counts or durations are not this outcome.
	if !noCertObservation(reply) {
		return false
	}
	return (reply.Attempts == 0 || reply.Attempts == 1) && reply.ConnectMS == nil && reply.TLSMS == nil &&
		!reply.NegotiationMeasured && (reply.Failure == "" || reply.Failure == "family_unsupported")
}

func validUnavailableMeasurement(reply deploymentMeasureReply) bool {
	if !noCertObservation(reply) {
		return false
	}
	return reply.Attempts >= 1 && reply.ConnectMS == nil && reply.TLSMS == nil &&
		!reply.NegotiationMeasured && (reply.Failure == "" || reply.Failure == "timeout")
}

func measureFailureReason(reply deploymentMeasureReply, alpn string) string {
	switch reply.Status {
	case "ok":
		return ""
	case "family_unsupported":
		return familyUnsupportedReason(reply.Family)
	case "unavailable":
		return "deployment-host measurement timed out"
	case "connect_failed", "tls_failed":
		return failureTokenReason(reply, alpn)
	default:
		return "deployment-host measurement failed"
	}
}

var fixedFailureReasons = map[string]string{
	"connect_timeout":           "tcp dial timed out",
	"connect_failed":            "tcp dial failed",
	"tls_timeout":               "tls handshake timed out",
	"tls_handshake_failed":      "tls handshake failed",
	"cert_verification_failed":  "tls handshake failed: certificate verification failed",
	"tls_unavailable":           "deployment host cannot perform the required TLS observation",
	"tls_version":               "unsupported TLS version (requires TLS 1.3)",
	"curve_incompatible":        "negotiated P-256 without X25519 support",
	"x25519_retry_inconclusive": "X25519 retry inconclusive: tls handshake failed",
	"retry_connect_timeout":     "retry inconclusive: tcp dial timed out",
	"retry_connect_failed":      "retry inconclusive: tcp dial failed",
	"retry_tls_timeout":         "retry inconclusive: tls handshake timed out",
}

func failureTokenReason(reply deploymentMeasureReply, alpn string) string {
	switch reply.Failure {
	case "alpn_mismatch":
		return fmt.Sprintf("negotiated ALPN %q instead of h2", alpn)
	case "family_unsupported":
		return familyUnsupportedReason(reply.Family)
	case "tls_unavailable":
		if reply.NegotiationMeasured {
			return "presented certificate chain size was not measured; the profile handshake budget cannot be verified"
		}
	}
	if reason, ok := fixedFailureReasons[reply.Failure]; ok {
		return reason
	}
	return "tls handshake failed"
}

func familyUnsupportedReason(family string) string {
	switch family {
	case "ipv4":
		return "IPv4 is not available on the deployment host"
	case "ipv6":
		return "IPv6 is not available on the deployment host"
	default:
		return "address family is not available on the deployment host"
	}
}

func unsupportedFamiliesReason(families []string) string {
	if len(families) == 0 {
		return familyUnsupportedReason("")
	}
	if len(families) == 1 {
		return familyUnsupportedReason(families[0])
	}
	parts := make([]string, 0, len(families))
	for _, family := range families {
		switch family {
		case "ipv4":
			parts = append(parts, "IPv4")
		case "ipv6":
			parts = append(parts, "IPv6")
		default:
			parts = append(parts, family)
		}
	}
	return strings.Join(parts, " and ") + " are not available on the deployment host"
}

func safeALPN(raw string) (string, bool) {
	if raw == "" {
		return "", true
	}
	if len(raw) > 32 {
		return "", false
	}
	for _, char := range []byte(raw) {
		if char < 0x20 || char > 0x7e {
			return "", false
		}
	}
	return raw, true
}

func addressFamilyLabel(address netip.Addr) string {
	if address.Unmap().Is4() {
		return "ipv4"
	}
	return "ipv6"
}
