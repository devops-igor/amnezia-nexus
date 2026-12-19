package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"time"
)

// HostCapabilityCommand is the fixed shell command of the one read-only
// capability observation; its script arrives on standard input the same way
// the measurement helper source does. The command works when python3 is
// missing, so a host without Python still produces a diagnosable reply.
const HostCapabilityCommand = "sh -s"

const (
	maxHostCapabilityOutputBytes        = 4 * 1024
	hostCapabilityObservationMaxTimeout = 5 * time.Second
)

// Capability report status tokens.
const (
	HostCapabilityStatusObserved = "observed"
	HostCapabilityStatusUnknown  = "unknown"
)

// Chain mechanism tokens name what will actually decide the presented
// certificate-chain measurement. native_api is the Python 3.13+
// get_unverified_chain path; openssl_client is the single deciding
// profile-shaped host openssl s_client exchange used below Python 3.13, whose
// fenced first-frame summary is admitted only when the same exchange's -msg
// trace corroborates it; none means no usable route exists; unknown means the
// observation could not establish it.
const (
	ChainMechanismNativeAPI     = "native_api"
	ChainMechanismOpenSSLClient = "openssl_client"
	ChainMechanismNone          = "none"
	ChainMechanismUnknown       = "unknown"
)

// Evidence envelope limit tokens. They are additive operator wording for the
// fixed fail-closed boundaries of the accepted measurement producer; they are
// not observations of any candidate and never gate, rank or reclassify a row.
const (
	EvidenceLimitClientCertUnavailableBelow313  = "unavailable_below_python_313"
	EvidenceLimitTruncatedCollectorInconclusive = "inconclusive_below_python_313"
	EvidenceLimitRequiredChainSizeMeasured      = "measured"
)

// Profile availability tokens.
const (
	ProfileAvailabilityMeasurable  = "measurable"
	ProfileAvailabilityUnavailable = "unavailable"
	ProfileAvailabilityUnknown     = "unknown"
)

// Terminal-negative confirmation capability tokens.
const (
	TerminalNegativeAvailable   = "available"
	TerminalNegativeUnavailable = "unavailable"
	TerminalNegativeUnknown     = "unknown"
)

// Normalized capability reasons. These are local machine tokens derived from a
// validated reply or from the observation context; raw remote output never
// reaches the report.
const (
	CapabilityReasonPythonMissing              = "python3_missing"
	CapabilityReasonPythonUnusable             = "python3_unusable"
	CapabilityReasonChainMechanismMissing      = "certificate_chain_mechanism_missing"
	CapabilityReasonChainMechanismUnknown      = "certificate_chain_mechanism_unknown"
	CapabilityReasonLegacyGroupNotOffered      = "legacy_group_not_offered"
	CapabilityReasonGroupAcceptanceUnknown     = "group_acceptance_unknown"
	CapabilityReasonHybridOfferMissing         = "hybrid_group_not_offered"
	CapabilityReasonHybridOfferUnknown         = "hybrid_group_offer_unknown"
	CapabilityReasonNativeGateNotOffered       = "native_tls13_x25519_not_offered"
	CapabilityReasonNativeGateUnknown          = "native_tls13_x25519_unknown"
	CapabilityReasonObservationCanceled        = "observation_canceled"
	CapabilityReasonObservationTimeout         = "observation_timeout"
	CapabilityReasonTransportLost              = "transport_lost"
	CapabilityReasonInvalidReply               = "invalid_reply"
	CapabilityReasonObservationFailed          = "observation_failed"
	CapabilityReasonTransportGenerationChanged = "transport_generation_changed"
	CapabilityReasonDNSUtilityMissing          = "dns_utility_missing"
	capabilityPythonProbeOK                    = "ok"
	capabilityPythonProbeMissing               = "missing"
	capabilityPythonProbeFailed                = "failed"
	capabilityCLIFlagsSupported                = "supported"
	capabilityCLIFlagsUnsupported              = "unsupported"
	capabilityCLIFlagsUnknown                  = "unknown"
	capabilityCLIGroupOffered                  = "offered"
	capabilityCLIGroupNotOffered               = "not_offered"
	capabilityCLIGroupUnknown                  = "unknown"
)

// HostCapabilityProbe is implemented by a deployment probe that can perform
// the single bounded read-only host capability observation through the same
// transport generation the measurement uses.
type HostCapabilityProbe interface {
	ObserveCapabilities(ctx context.Context) (HostCapabilityObservation, error)
}

// HostCapabilityObservation is the validated production-side result of one
// capability observation. Every string is normalized; a malformed remote value
// becomes empty or invalidates the reply instead of reaching the report.
type HostCapabilityObservation struct {
	// TransportGeneration is the session generation identity the probe was
	// bound to when it observed, when the caller supplies one. It is never
	// carried into the report; it only fences a stale positive.
	TransportGeneration  string
	PythonProbe          string
	Python3Version       string
	PythonOpenSSLVersion string
	NativeChainAPI       bool
	NativeTLS13X25519    string
	OffersHybridGroup    string
	CLIOpenSSLAvailable  bool
	CLIOpenSSLVersion    string
	CLIOpenSSLFlags      string
	CLILegacyGroup       string
	CLIModernPQGroup     string
	HostAvailable        bool
	DigAvailable         bool
}

// PythonCapability describes the observed python3 interpreter and its linked
// TLS stack. OffersHybridGroup is the tri-state effective in-memory
// ClientHello observation of the hybrid group (offered, not_offered or
// unknown), not a version inference. NativeTLS13X25519 is the effective
// in-memory ClientHello state of the TLS 1.3 X25519 gate context the native
// measurement producer uses before any profile offer (offered, not_offered or
// unknown).
type PythonCapability struct {
	Available            bool   `json:"available"`
	Version              string `json:"version,omitempty"`
	LinkedOpenSSLVersion string `json:"linked_openssl_version,omitempty"`
	NativeChainAPI       bool   `json:"native_chain_api"`
	NativeTLS13X25519    string `json:"native_tls13_x25519,omitempty"`
	OffersHybridGroup    string `json:"offers_hybrid_group,omitempty"`
}

// OpenSSLCLICapability describes the host's optional openssl command. The
// flag support and profile group acceptance are diagnostics of the deciding
// client exchange, not handshake evidence.
type OpenSSLCLICapability struct {
	Available     bool   `json:"available"`
	Version       string `json:"version,omitempty"`
	SClientFlags  string `json:"s_client_flags,omitempty"`
	LegacyGroup   string `json:"legacy_group,omitempty"`
	ModernPQGroup string `json:"modern_pq_group,omitempty"`
}

// TerminalNegativeCapability reports whether the host has a DNS utility that
// can prove a per-family terminal negative answer. Its absence never fails a
// profile: complete family answers stay complete and ambiguous answers stay
// ambiguous.
type TerminalNegativeCapability struct {
	State         string `json:"state"`
	Reason        string `json:"reason,omitempty"`
	Tool          string `json:"tool,omitempty"`
	HostAvailable bool   `json:"host_available"`
	DigAvailable  bool   `json:"dig_available"`
}

// ProfileAvailability is one profile's diagnostic readiness.
type ProfileAvailability struct {
	State  string `json:"state"`
	Reason string `json:"reason,omitempty"`
}

// HostCapabilityEvidenceLimits states the fixed fail-closed boundaries of the
// measurement evidence envelope the capability report describes. None of them
// is a verdict about any candidate address: the preflight dials no candidate
// and the limits only tell the operator what the accepted producer cannot
// measure.
type HostCapabilityEvidenceLimits struct {
	// ClientCertificateRequest is unavailable_below_python_313: below Python
	// 3.13 a server CertificateRequest, optional or mandatory, yields an
	// unavailable, non-selectable observation on the deciding openssl-client
	// lane.
	ClientCertificateRequest string `json:"client_certificate_request"`
	// TruncatedCollectorOutput is inconclusive_below_python_313: below Python
	// 3.13 the deciding exchange's bounded collector output that reaches its
	// retained limit supplies no measurement.
	TruncatedCollectorOutput string `json:"truncated_collector_output"`
	// RequiredChainSize is measured: a profile row needs a measured presented
	// chain size inside that profile's handshake budget.
	RequiredChainSize string `json:"required_chain_size"`
	// ChainBudgetBytes is the per-profile presented-chain DER budget a
	// measured chain must fit, derived from the scanner's own budget table.
	ChainBudgetBytes map[string]int `json:"chain_budget_bytes"`
}

// HostCapabilityReport is the additive scan-start readout of what the
// deployment host can measure. It never decides, changes or gates a row's
// compatibility class or selection; it only explains the host's capability
// under the same login, PATH, resolver context and session generation used by
// the measurement.
type HostCapabilityReport struct {
	Status            string                         `json:"status"`
	Reason            string                         `json:"reason,omitempty"`
	ObservedAt        time.Time                      `json:"observed_at,omitzero"`
	ConfiguredProfile string                         `json:"configured_profile,omitempty"`
	ConfiguredState   string                         `json:"configured_state,omitempty"`
	Python3           *PythonCapability              `json:"python3,omitempty"`
	CLIOpenSSL        *OpenSSLCLICapability          `json:"openssl_cli,omitempty"`
	ChainMechanism    string                         `json:"chain_mechanism,omitempty"`
	TerminalNegative  *TerminalNegativeCapability    `json:"terminal_negative_confirmation,omitempty"`
	Availability      map[string]ProfileAvailability `json:"availability,omitempty"`
	EvidenceLimits    *HostCapabilityEvidenceLimits  `json:"evidence_limits,omitempty"`
}

type capabilityFailure struct {
	reason string
}

func (f capabilityFailure) Error() string {
	return "host capability observation unavailable: " + f.reason
}

func capabilityFailureReason(err error) string {
	var failure capabilityFailure
	if errors.As(err, &failure) && failure.reason != "" {
		return failure.reason
	}
	return CapabilityReasonObservationFailed
}

func capabilityContextFailure(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return capabilityFailure{reason: CapabilityReasonObservationTimeout}
	}
	return capabilityFailure{reason: CapabilityReasonObservationCanceled}
}

// ObserveCapabilities performs the single bounded, read-only capability
// observation through the same authenticated exec path and session generation
// the measurement helper uses. It dials no candidate, writes no file and
// reports only normalized facts. The caller shares the request deadline by
// passing a bounded context; observation failure never aborts a scan.
func (p *SSHDeploymentProbe) ObserveCapabilities(ctx context.Context) (HostCapabilityObservation, error) {
	if p == nil || p.exec == nil {
		return HostCapabilityObservation{}, capabilityFailure{reason: CapabilityReasonTransportLost}
	}
	if err := ctx.Err(); err != nil {
		return HostCapabilityObservation{}, capabilityContextFailure(ctx)
	}
	stdout, code, err := p.runCapabilityCommand(ctx)
	if err != nil {
		return HostCapabilityObservation{}, err
	}
	return decodeCapabilityOutput(stdout, code)
}

func (p *SSHDeploymentProbe) runCapabilityCommand(ctx context.Context) (string, int, error) {
	stdout, _, code, err := p.exec(ctx, HostCapabilityCommand, deploymentCapabilityScript)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", 0, capabilityContextFailure(ctx)
		}
		return "", 0, capabilityFailure{reason: CapabilityReasonTransportLost}
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", 0, capabilityContextFailure(ctx)
	}
	return stdout, code, nil
}

func decodeCapabilityOutput(stdout string, code int) (HostCapabilityObservation, error) {
	if code != 0 || len(stdout) == 0 || len(stdout) > maxHostCapabilityOutputBytes {
		return HostCapabilityObservation{}, capabilityFailure{reason: CapabilityReasonInvalidReply}
	}
	observation, parseErr := parseCapabilityReply([]byte(strings.TrimSpace(stdout)))
	if parseErr != nil {
		return HostCapabilityObservation{}, capabilityFailure{reason: CapabilityReasonInvalidReply}
	}
	return observation, nil
}

type capabilityReplyPayload struct {
	Status               string `json:"status"`
	PythonProbe          string `json:"python_probe"`
	Python3Version       string `json:"python3_version"`
	PythonOpenSSLVersion string `json:"python_openssl_version"`
	NativeChainAPI       bool   `json:"native_chain_api"`
	NativeTLS13X25519    string `json:"native_tls13_x25519"`
	OffersHybridGroup    string `json:"offers_hybrid_group"`
	CLIOpenSSLAvailable  bool   `json:"openssl_cli_available"`
	CLIOpenSSLVersion    string `json:"openssl_cli_version"`
	CLIOpenSSLFlags      string `json:"openssl_cli_flags"`
	CLILegacyGroup       string `json:"openssl_cli_legacy_group"`
	CLIModernPQGroup     string `json:"openssl_cli_modern_pq_group"`
	HostAvailable        bool   `json:"host_available"`
	DigAvailable         bool   `json:"dig_available"`
}

var capabilityReplyKeys = map[string]struct{}{
	"status":                      {},
	"python_probe":                {},
	"python3_version":             {},
	"python_openssl_version":      {},
	"native_chain_api":            {},
	"native_tls13_x25519":         {},
	"offers_hybrid_group":         {},
	"openssl_cli_available":       {},
	"openssl_cli_version":         {},
	"openssl_cli_flags":           {},
	"openssl_cli_legacy_group":    {},
	"openssl_cli_modern_pq_group": {},
	"host_available":              {},
	"dig_available":               {},
}

var capabilityVersionPattern = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,4}){1,3}[a-z]?$`)

func normalizeCapabilityVersion(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || !capabilityVersionPattern.MatchString(trimmed) {
		return ""
	}
	return trimmed
}

// parseCapabilityReply decodes the flat capability reply strictly: exact key
// allowlist, no duplicates, no nulls, no nested values, no trailing data and
// every required member present. An ambiguous reply is never interpreted.
func parseCapabilityReply(raw []byte) (HostCapabilityObservation, error) {
	payload, err := decodeCapabilityReply(raw)
	if err != nil {
		return HostCapabilityObservation{}, err
	}
	observation, err := validateCapabilityPayload(payload)
	if err != nil {
		return HostCapabilityObservation{}, err
	}
	return observation, nil
}

func decodeCapabilityReply(raw []byte) (capabilityReplyPayload, error) {
	if err := validateCapabilityReplyJSON(raw); err != nil {
		return capabilityReplyPayload{}, err
	}
	var payload capabilityReplyPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return capabilityReplyPayload{}, errors.New("capability reply member has an unexpected type")
	}
	return payload, nil
}

// validateCapabilityReplyJSON enforces the flat reply shape before typed
// decoding: exact member allowlist, no duplicates, no null or nested values,
// no trailing data and every required member present.
func validateCapabilityReplyJSON(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := expectCapabilityDelimiter(decoder, '{'); err != nil {
		return err
	}
	seen, err := walkCapabilityMembers(decoder)
	if err != nil {
		return err
	}
	if err := expectCapabilityDelimiter(decoder, '}'); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("capability reply has trailing data")
	}
	if len(seen) != len(capabilityReplyKeys) {
		return errors.New("capability reply is missing a member")
	}
	return nil
}

func expectCapabilityDelimiter(decoder *json.Decoder, want json.Delim) error {
	token, err := decoder.Token()
	if err != nil {
		return errors.New("capability reply is not valid JSON")
	}
	if delim, ok := token.(json.Delim); !ok || delim != want {
		return errors.New("capability reply has an unexpected structure")
	}
	return nil
}

func walkCapabilityMembers(decoder *json.Decoder) (map[string]struct{}, error) {
	seen := make(map[string]struct{}, len(capabilityReplyKeys))
	for decoder.More() {
		key, err := capabilityMemberKey(decoder)
		if err != nil {
			return nil, err
		}
		if _, duplicate := seen[key]; duplicate {
			return nil, errors.New("capability reply repeats a member")
		}
		seen[key] = struct{}{}
		if err := checkCapabilityMemberValue(decoder); err != nil {
			return nil, err
		}
	}
	return seen, nil
}

func capabilityMemberKey(decoder *json.Decoder) (string, error) {
	token, err := decoder.Token()
	if err != nil {
		return "", errors.New("capability reply member name is unreadable")
	}
	key, ok := token.(string)
	if !ok {
		return "", errors.New("capability reply member name is not a string")
	}
	if _, allowed := capabilityReplyKeys[key]; !allowed {
		return "", errors.New("capability reply has an unexpected member")
	}
	return key, nil
}

func checkCapabilityMemberValue(decoder *json.Decoder) error {
	value, err := decoder.Token()
	if err != nil || value == nil {
		return errors.New("capability reply member has no scalar value")
	}
	if _, nested := value.(json.Delim); nested {
		return errors.New("capability reply has a nested value")
	}
	return nil
}

func validateCapabilityPayload(payload capabilityReplyPayload) (HostCapabilityObservation, error) {
	if payload.Status != HostCapabilityStatusObserved {
		return HostCapabilityObservation{}, errors.New("capability reply status is not observed")
	}
	if err := validatePythonProbe(payload); err != nil {
		return HostCapabilityObservation{}, err
	}
	if err := validateNativeGateState(payload); err != nil {
		return HostCapabilityObservation{}, err
	}
	if err := validateCLIFields(payload); err != nil {
		return HostCapabilityObservation{}, err
	}
	observation := capabilityObservationFromPayload(payload)
	if err := validateNormalizedPython(payload, observation); err != nil {
		return HostCapabilityObservation{}, err
	}
	return observation, nil
}

func validateNativeGateState(payload capabilityReplyPayload) error {
	if !validCapabilityCLIGroupState(payload.NativeTLS13X25519) {
		return errors.New("capability reply native tls13 x25519 state is unrecognized")
	}
	if !validCapabilityCLIGroupState(payload.OffersHybridGroup) {
		return errors.New("capability reply native hybrid offer state is unrecognized")
	}
	if payload.PythonProbe != capabilityPythonProbeOK &&
		(payload.NativeTLS13X25519 != capabilityCLIGroupUnknown || payload.OffersHybridGroup != capabilityCLIGroupUnknown) {
		return errors.New("capability reply carries python facts without python")
	}
	return nil
}

func capabilityObservationFromPayload(payload capabilityReplyPayload) HostCapabilityObservation {
	return HostCapabilityObservation{
		PythonProbe:          payload.PythonProbe,
		Python3Version:       normalizeCapabilityVersion(payload.Python3Version),
		PythonOpenSSLVersion: normalizeCapabilityVersion(payload.PythonOpenSSLVersion),
		NativeChainAPI:       payload.NativeChainAPI,
		NativeTLS13X25519:    payload.NativeTLS13X25519,
		OffersHybridGroup:    payload.OffersHybridGroup,
		CLIOpenSSLAvailable:  payload.CLIOpenSSLAvailable,
		CLIOpenSSLVersion:    normalizeCapabilityVersion(payload.CLIOpenSSLVersion),
		CLIOpenSSLFlags:      payload.CLIOpenSSLFlags,
		CLILegacyGroup:       payload.CLILegacyGroup,
		CLIModernPQGroup:     payload.CLIModernPQGroup,
		HostAvailable:        payload.HostAvailable,
		DigAvailable:         payload.DigAvailable,
	}
}

func validatePythonProbe(payload capabilityReplyPayload) error {
	if !validPythonProbe(payload.PythonProbe) {
		return errors.New("capability reply python_probe is unknown")
	}
	if payload.PythonProbe == capabilityPythonProbeOK {
		return nil
	}
	if carriesPythonFacts(payload) {
		return errors.New("capability reply carries python facts without python")
	}
	return nil
}

func validPythonProbe(probe string) bool {
	return probe == capabilityPythonProbeOK || probe == capabilityPythonProbeMissing || probe == capabilityPythonProbeFailed
}

func carriesPythonFacts(payload capabilityReplyPayload) bool {
	if payload.Python3Version != "" || payload.PythonOpenSSLVersion != "" {
		return true
	}
	if payload.NativeChainAPI {
		return true
	}
	return payload.OffersHybridGroup != capabilityCLIGroupUnknown
}

func validateCLIFields(payload capabilityReplyPayload) error {
	if !validCapabilityCLIFlags(payload.CLIOpenSSLFlags) {
		return errors.New("capability reply openssl cli flags value is unknown")
	}
	if !validCapabilityCLIGroupState(payload.CLILegacyGroup) || !validCapabilityCLIGroupState(payload.CLIModernPQGroup) {
		return errors.New("capability reply openssl cli group state is unknown")
	}
	if payload.CLIOpenSSLAvailable {
		return nil
	}
	if payload.CLIOpenSSLVersion != "" || payload.CLIOpenSSLFlags != capabilityCLIFlagsUnknown ||
		payload.CLILegacyGroup != capabilityCLIGroupUnknown || payload.CLIModernPQGroup != capabilityCLIGroupUnknown {
		return errors.New("capability reply carries openssl cli facts without the cli")
	}
	return nil
}

func validCapabilityCLIFlags(flags string) bool {
	return flags == capabilityCLIFlagsSupported || flags == capabilityCLIFlagsUnsupported || flags == capabilityCLIFlagsUnknown
}

func validCapabilityCLIGroupState(state string) bool {
	return state == capabilityCLIGroupOffered || state == capabilityCLIGroupNotOffered || state == capabilityCLIGroupUnknown
}

func validateNormalizedPython(payload capabilityReplyPayload, observation HostCapabilityObservation) error {
	if payload.PythonProbe != capabilityPythonProbeOK {
		return nil
	}
	if observation.Python3Version == "" || payload.Python3Version != observation.Python3Version {
		return errors.New("capability reply has no usable python3 version")
	}
	return nil
}

func hostChainMechanism(observation HostCapabilityObservation) string {
	if observation.PythonProbe != capabilityPythonProbeOK {
		return ChainMechanismUnknown
	}
	if observation.NativeChainAPI {
		return ChainMechanismNativeAPI
	}
	if !observation.CLIOpenSSLAvailable || observation.CLIOpenSSLFlags == capabilityCLIFlagsUnsupported {
		return ChainMechanismNone
	}
	if observation.CLIOpenSSLFlags != capabilityCLIFlagsSupported {
		return ChainMechanismUnknown
	}
	return ChainMechanismOpenSSLClient
}

func terminalNegativeCapability(observation HostCapabilityObservation) *TerminalNegativeCapability {
	terminal := &TerminalNegativeCapability{
		HostAvailable: observation.HostAvailable,
		DigAvailable:  observation.DigAvailable,
	}
	switch {
	case observation.HostAvailable:
		terminal.State = TerminalNegativeAvailable
		terminal.Tool = string(hostResolverToolHost)
	case observation.DigAvailable:
		terminal.State = TerminalNegativeAvailable
		terminal.Tool = string(hostResolverToolDig)
	default:
		terminal.State = TerminalNegativeUnavailable
		terminal.Reason = CapabilityReasonDNSUtilityMissing
	}
	return terminal
}

func hostProfileAvailability(observation HostCapabilityObservation) map[string]ProfileAvailability {
	if observation.PythonProbe != capabilityPythonProbeOK {
		return uniformProfileAvailability(ProfileAvailabilityUnavailable, pythonProbeFailureReason(observation.PythonProbe))
	}
	switch hostChainMechanism(observation) {
	case ChainMechanismNone:
		return uniformProfileAvailability(ProfileAvailabilityUnavailable, CapabilityReasonChainMechanismMissing)
	case ChainMechanismUnknown:
		return uniformProfileAvailability(ProfileAvailabilityUnknown, CapabilityReasonChainMechanismUnknown)
	}
	if observation.NativeChainAPI {
		return nativeProfileAvailability(observation)
	}
	// Below Python 3.13 the host openssl client performs the single deciding
	// profile-shaped exchange. Each profile's availability follows whether
	// the client implements that profile's required -groups argument, not
	// Python's in-memory offer.
	return map[string]ProfileAvailability{
		EngineProfileLegacy:   clientProfileAvailability(observation.CLILegacyGroup, CapabilityReasonLegacyGroupNotOffered),
		EngineProfileModernPQ: clientProfileAvailability(observation.CLIModernPQGroup, CapabilityReasonHybridOfferMissing),
	}
}

func pythonProbeFailureReason(probe string) string {
	if probe == capabilityPythonProbeFailed {
		return CapabilityReasonPythonUnusable
	}
	return CapabilityReasonPythonMissing
}

func uniformProfileAvailability(state, reason string) map[string]ProfileAvailability {
	return map[string]ProfileAvailability{
		EngineProfileLegacy:   {State: state, Reason: reason},
		EngineProfileModernPQ: {State: state, Reason: reason},
	}
}

func nativeProfileAvailability(observation HostCapabilityObservation) map[string]ProfileAvailability {
	// The native producer's gate context offers TLS 1.3 with the named X25519
	// group before any profile exchange. Absence of that proof leaves both
	// profiles unproven; only a parsed offer carrying X25519 can make the
	// native path measurable, and modern_pq additionally needs its hybrid
	// offer on the same effective stack. A hybrid offer that was positively
	// observed absent is unavailability; an offer the observation could not
	// read stays unknown instead of claiming the host cannot offer it.
	switch observation.NativeTLS13X25519 {
	case capabilityCLIGroupOffered:
		availability := map[string]ProfileAvailability{
			EngineProfileLegacy: {State: ProfileAvailabilityMeasurable},
		}
		switch observation.OffersHybridGroup {
		case capabilityCLIGroupOffered:
			availability[EngineProfileModernPQ] = ProfileAvailability{State: ProfileAvailabilityMeasurable}
		case capabilityCLIGroupNotOffered:
			availability[EngineProfileModernPQ] = ProfileAvailability{
				State:  ProfileAvailabilityUnavailable,
				Reason: CapabilityReasonHybridOfferMissing,
			}
		default:
			availability[EngineProfileModernPQ] = ProfileAvailability{
				State:  ProfileAvailabilityUnknown,
				Reason: CapabilityReasonHybridOfferUnknown,
			}
		}
		return availability
	case capabilityCLIGroupNotOffered:
		return uniformProfileAvailability(ProfileAvailabilityUnavailable, CapabilityReasonNativeGateNotOffered)
	default:
		return uniformProfileAvailability(ProfileAvailabilityUnknown, CapabilityReasonNativeGateUnknown)
	}
}

func clientProfileAvailability(groupState, notOfferedReason string) ProfileAvailability {
	switch groupState {
	case capabilityCLIGroupOffered:
		return ProfileAvailability{State: ProfileAvailabilityMeasurable}
	case capabilityCLIGroupNotOffered:
		return ProfileAvailability{State: ProfileAvailabilityUnavailable, Reason: notOfferedReason}
	default:
		return ProfileAvailability{State: ProfileAvailabilityUnknown, Reason: CapabilityReasonGroupAcceptanceUnknown}
	}
}

// capabilityEvidenceLimits returns the fixed evidence envelope wording. The
// chain budgets come from the scanner's own profile budget table, so the
// readout cannot drift from the requirement that decides a measured row.
func capabilityEvidenceLimits() *HostCapabilityEvidenceLimits {
	return &HostCapabilityEvidenceLimits{
		ClientCertificateRequest: EvidenceLimitClientCertUnavailableBelow313,
		TruncatedCollectorOutput: EvidenceLimitTruncatedCollectorInconclusive,
		RequiredChainSize:        EvidenceLimitRequiredChainSizeMeasured,
		ChainBudgetBytes: map[string]int{
			EngineProfileLegacy:   legacyMaxChainBytes,
			EngineProfileModernPQ: modernPQMaxChainBytes,
		},
	}
}

func buildHostCapabilityReport(
	configuredProfile string,
	observation HostCapabilityObservation,
	err error,
	observedAt time.Time,
) HostCapabilityReport {
	if err != nil {
		return unknownHostCapabilityReport(configuredProfile, capabilityFailureReason(err), observedAt)
	}
	availability := hostProfileAvailability(observation)
	return HostCapabilityReport{
		Status:            HostCapabilityStatusObserved,
		ObservedAt:        observedAt,
		ConfiguredProfile: configuredProfile,
		ConfiguredState:   availability[configuredProfile].State,
		Python3: &PythonCapability{
			Available:            observation.PythonProbe != capabilityPythonProbeMissing,
			Version:              observation.Python3Version,
			LinkedOpenSSLVersion: observation.PythonOpenSSLVersion,
			NativeChainAPI:       observation.NativeChainAPI,
			NativeTLS13X25519:    observation.NativeTLS13X25519,
			OffersHybridGroup:    observation.OffersHybridGroup,
		},
		CLIOpenSSL: &OpenSSLCLICapability{
			Available:     observation.CLIOpenSSLAvailable,
			Version:       observation.CLIOpenSSLVersion,
			SClientFlags:  observation.CLIOpenSSLFlags,
			LegacyGroup:   observation.CLILegacyGroup,
			ModernPQGroup: observation.CLIModernPQGroup,
		},
		ChainMechanism:   hostChainMechanism(observation),
		TerminalNegative: terminalNegativeCapability(observation),
		Availability:     availability,
		EvidenceLimits:   capabilityEvidenceLimits(),
	}
}

func unknownHostCapabilityReport(configuredProfile, reason string, observedAt time.Time) HostCapabilityReport {
	availability := map[string]ProfileAvailability{
		EngineProfileLegacy:   {State: ProfileAvailabilityUnknown, Reason: reason},
		EngineProfileModernPQ: {State: ProfileAvailabilityUnknown, Reason: reason},
	}
	return HostCapabilityReport{
		Status:            HostCapabilityStatusUnknown,
		Reason:            reason,
		ObservedAt:        observedAt,
		ConfiguredProfile: configuredProfile,
		ConfiguredState:   ProfileAvailabilityUnknown,
		TerminalNegative: &TerminalNegativeCapability{
			State:  TerminalNegativeUnknown,
			Reason: reason,
		},
		Availability:   availability,
		EvidenceLimits: capabilityEvidenceLimits(),
	}
}

// HostCapabilityTracker owns the one observation of a scan and fences its
// positive against a transport generation change observed while candidates
// are admitted. A nil tracker means the deployment probe did not offer the
// capability observation; no report is added then. A caller that must run the
// observation before Python-dependent work shares the same tracker through
// ScannerOptions.CapabilityTracker so ScanSNI does not observe a second time.
type HostCapabilityTracker struct {
	mu                sync.Mutex
	configuredProfile string
	observedAt        time.Time
	generation        string
	report            HostCapabilityReport
	generationChanged bool
}

func capabilityObservationBound(configured time.Duration) time.Duration {
	if configured <= 0 || configured > hostCapabilityObservationMaxTimeout {
		return hostCapabilityObservationMaxTimeout
	}
	return configured
}

// BeginHostCapabilityObservation performs the one bounded capability
// observation for a probe bound to the current session generation. It is the
// same observation ScanSNI performs itself when no tracker is supplied; the
// configured profile is normalized so the default matches the scan's profile.
func BeginHostCapabilityObservation(
	parent context.Context,
	configuredProfile string,
	timeout time.Duration,
	probe HostCapabilityProbe,
) *HostCapabilityTracker {
	if probe == nil {
		return nil
	}
	if normalized, ok := normalizeEngineProfile(configuredProfile); ok {
		configuredProfile = normalized
	}
	observedAt := time.Now().UTC()
	ctx, cancel := context.WithTimeout(parent, capabilityObservationBound(timeout))
	defer cancel()
	observation, err := probe.ObserveCapabilities(ctx)
	return &HostCapabilityTracker{
		configuredProfile: configuredProfile,
		observedAt:        observedAt,
		generation:        observation.TransportGeneration,
		report:            buildHostCapabilityReport(configuredProfile, observation, err, observedAt),
	}
}

func beginHostCapabilityObservation(parent context.Context, opts ScannerOptions) *HostCapabilityTracker {
	if opts.Deployment == nil {
		return nil
	}
	probe, ok := opts.Deployment.(HostCapabilityProbe)
	if !ok {
		return nil
	}
	return BeginHostCapabilityObservation(parent, opts.EngineProfile, opts.Timeout, probe)
}

// wrapAdmission fences the capability observation against the transport
// generation each admitted candidate uses. A positive observed on one
// generation is never reported as current after a candidate starts measuring
// on another; it becomes an explicit unknown with a normalized reason.
func (t *HostCapabilityTracker) wrapAdmission(admit func(context.Context) (CandidateAdmission, error)) func(context.Context) (CandidateAdmission, error) {
	if t == nil || admit == nil || t.generation == "" {
		return admit
	}
	return func(ctx context.Context) (CandidateAdmission, error) {
		admission, err := admit(ctx)
		if err == nil && admission.TransportGeneration != "" && admission.TransportGeneration != t.generation {
			t.markTransportGenerationChanged()
		}
		return admission, err
	}
}

func (t *HostCapabilityTracker) markTransportGenerationChanged() {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.invalidateObservedLocked()
}

// FenceTransportGeneration fences the observation against the generation that
// became current after a guarded replacement. A positive observed on an earlier
// generation is invalidated even when candidate admission fails afterwards and
// only an error response is written; an observation from the same generation
// or an already-unknown report is left unchanged.
func (t *HostCapabilityTracker) FenceTransportGeneration(generation string) {
	if t == nil || generation == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.generation == "" || t.generation == generation {
		return
	}
	t.invalidateObservedLocked()
}

func (t *HostCapabilityTracker) invalidateObservedLocked() {
	if t.generationChanged || t.report.Status != HostCapabilityStatusObserved {
		return
	}
	t.generationChanged = true
	t.report = unknownHostCapabilityReport(t.configuredProfile, CapabilityReasonTransportGenerationChanged, t.observedAt)
}

// Snapshot returns a copy of the tracker's current normalized report. It is
// safe to call after the scan finishes so callers can attach the observation
// to an explicit failure response; a nil tracker returns nil.
func (t *HostCapabilityTracker) Snapshot() *HostCapabilityReport {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	report := t.report
	return &report
}

func assembleScanReport(serverIP netip.Addr, opts ScannerOptions, results []ScanResult, tracker *HostCapabilityTracker) *ScanReport {
	serverASN, serverCountry, _ := opts.GeoDB.Lookup(serverIP.AsSlice())
	RankScanResults(results)
	scope := "ssh_tunneled_proximity"
	if opts.Deployment != nil {
		scope = ScopeDeploymentHost
	}
	outcome := scanOutcome(results)
	return &ScanReport{
		Outcome:        outcome,
		Reason:         scanReportReason(outcome, results),
		Scope:          scope,
		EngineProfile:  opts.EngineProfile,
		ScannedAt:      time.Now().UTC(),
		ServerIP:       serverIP.String(),
		ServerCountry:  serverCountry,
		ServerASN:      serverASN,
		Results:        results,
		HostCapability: tracker.Snapshot(),
	}
}
