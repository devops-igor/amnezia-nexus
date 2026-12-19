package scanner

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// Outcome describes the scan as a whole, separately from individual candidates.
type Outcome string

const (
	OutcomeMeasured           Outcome = "measured"
	OutcomeUnavailable        Outcome = "unavailable"
	OutcomePartial            Outcome = "partial"
	OutcomeNoCompatibleTarget Outcome = "no-compatible-target"
	OutcomeFailed             Outcome = "failed"
)

// Engine profiles a measurement can validate. They match the Xray engine
// profile names the deployment uses; the scanner does not own their image
// pins, only the probe shape each one requires.
const (
	EngineProfileLegacy   = "legacy"
	EngineProfileModernPQ = "modern_pq"
)

// DefaultEngineProfile is the profile a scan validates when the caller names
// none: the Legacy Compatibility Baseline, the deployment default.
const DefaultEngineProfile = EngineProfileLegacy

// normalizeEngineProfile returns the profile a measurement validates and
// whether this build supports it. An empty profile means the default; any
// other value is refused rather than approximated.
func normalizeEngineProfile(raw string) (string, bool) {
	switch strings.TrimSpace(raw) {
	case "", EngineProfileLegacy:
		return EngineProfileLegacy, true
	case EngineProfileModernPQ:
		return EngineProfileModernPQ, true
	default:
		return "", false
	}
}

// Compatibility is the single compatibility vocabulary of target
// classification. It is derived once per candidate from the observed evidence
// and carried in the scan result, so the badge, the summary counts, the
// selection gate and the next action cannot disagree about one candidate.
type Compatibility string

const (
	// CompatibilityCompatible: every admitted address was positively validated
	// under the profile and the whole resolved destination was observed.
	CompatibilityCompatible Compatibility = "compatible"
	// CompatibilityProtocolIncompatible: a completed negotiation or an
	// attribution handshake proved the target lacks a requirement of the
	// profile (TLS 1.3, ALPN h2, an accepted key-exchange group, or the
	// profile's handshake size limit). Conclusive.
	CompatibilityProtocolIncompatible Compatibility = "protocol_incompatible"
	// CompatibilityCertificateFailure: the verifier affirmatively rejected the
	// presented certificate (untrusted chain, expired, or wrong hostname).
	// Conclusive.
	CompatibilityCertificateFailure Compatibility = "certificate_failure"
	// CompatibilityTransportFailure: no TLS handshake could be exchanged
	// (dial timeout or refusal, handshake timeout, reset, generic peer alert
	// before a ServerHello). Incomplete evidence, never a confirmed rejection.
	CompatibilityTransportFailure Compatibility = "transport_failure"
	// CompatibilityUnknownCapability: the capability was not measured or not
	// attributable (deployment helper unavailable, session capacity,
	// unsupported address family, inconclusive curve retry, incomplete
	// destination evidence). Never a rejection and never selectable.
	CompatibilityUnknownCapability Compatibility = "unknown_capability"
)

// Valid reports whether the class is one of the five defined values.
func (c Compatibility) Valid() bool {
	switch c {
	case CompatibilityCompatible, CompatibilityProtocolIncompatible, CompatibilityCertificateFailure,
		CompatibilityTransportFailure, CompatibilityUnknownCapability:
		return true
	default:
		return false
	}
}

// Rejected reports whether the class is a conclusive rejection: the target
// was measured and proved incompatible, never merely unmeasured.
func (c Compatibility) Rejected() bool {
	return c == CompatibilityProtocolIncompatible || c == CompatibilityCertificateFailure
}

// failureCompatibility maps a validated failure token to its class. Every
// failure token of the deployment reply vocabulary appears here, so a new
// token cannot silently fall back to an unrelated class.
var failureCompatibility = map[string]Compatibility{
	"tls_version":               CompatibilityProtocolIncompatible,
	"alpn_mismatch":             CompatibilityProtocolIncompatible,
	"curve_incompatible":        CompatibilityProtocolIncompatible,
	"cert_verification_failed":  CompatibilityCertificateFailure,
	"connect_timeout":           CompatibilityTransportFailure,
	"connect_failed":            CompatibilityTransportFailure,
	"tls_timeout":               CompatibilityTransportFailure,
	"tls_handshake_failed":      CompatibilityTransportFailure,
	"retry_connect_timeout":     CompatibilityTransportFailure,
	"retry_connect_failed":      CompatibilityTransportFailure,
	"retry_tls_timeout":         CompatibilityTransportFailure,
	"x25519_retry_inconclusive": CompatibilityUnknownCapability,
	"tls_unavailable":           CompatibilityUnknownCapability,
	"family_unsupported":        CompatibilityUnknownCapability,
}

// ScanResult contains diagnostic and compatibility information for a candidate domain.
//
// Presence is explicit: NegotiationMeasured says whether a TLS handshake
// completed, and only then are TLS13/X25519/ALPN/ALPNH2 observations (including
// an observed false). RTTMS is a pointer so an observed 0 ms stays distinct from
// a duration that was not measured. SampleCount sums the attempt counts of the
// candidate's observations: the Go probe and the Python helper count each dial
// attempt, while below Python 3.13 the host openssl-client exchange counts one
// only after it reached a TCP connection (a pre-connect group refusal is zero).
// It is absent when the candidate was never probed.
type ScanResult struct {
	cause  error
	Domain string `json:"domain"`
	// ResolvedIPs is the sorted set returned by the resolving environment. The
	// native scan samples at most four addresses from this set; the tunneled
	// proof tests every admitted address. It is absent when resolution failed.
	ResolvedIPs         []string `json:"resolved_ips,omitempty"`
	Country             string   `json:"country,omitempty"`
	ASN                 uint32   `json:"asn,omitempty"`
	RTTMS               *int64   `json:"rtt_ms,omitempty"`
	TLS13               bool     `json:"tls13"`
	Curve               string   `json:"curve,omitempty"`
	X25519              bool     `json:"x25519"`
	ALPN                string   `json:"alpn,omitempty"`
	ALPNH2              bool     `json:"alpn_h2"`
	NegotiationMeasured bool     `json:"negotiation_measured"`
	// CurveIncompatible is a conclusive key-exchange rejection measured by a
	// completed negotiation; CurveInconclusive records that a negotiation was
	// observed but the attribution could not decide the cause. Generic peer
	// alerts never set CurveIncompatible.
	CurveIncompatible bool `json:"curve_incompatible,omitempty"`
	CurveInconclusive bool `json:"curve_inconclusive,omitempty"`
	// Compatibility is the single compatibility class derived once for this
	// candidate from the observed evidence. Status keeps its own outcome
	// vocabulary (ok, partial_evidence, tls_failed, dns_failed, ...).
	Compatibility Compatibility `json:"compatibility,omitempty"`
	// EngineProfile names the profile this observation validated.
	EngineProfile   string `json:"engine_profile,omitempty"`
	CertFailureKind string `json:"cert_failure_kind,omitempty"`
	CertChainBytes  *int   `json:"cert_chain_bytes,omitempty"`
	PQCapable       *bool  `json:"pq_capable,omitempty"`
	// GroupUnobserved records a completed negotiation whose accepted group
	// the measuring stack could not name (the deployment host stack offering
	// its default group list for the modern_pq hybrid offer). It is
	// descriptive evidence, never a negative claim about X25519.
	GroupUnobserved bool `json:"group_unobserved,omitempty"`
	ProximityScore  int  `json:"proximity_score,omitempty"`
	SampleCount     int  `json:"sample_count,omitempty"`
	// Bounded observation evidence for this candidate: ObservationCount is
	// the number of observations performed, SuccessCount the positively
	// validated ones, SuccessRate their ratio, and MedianMS/MinMS/MaxMS the
	// observed connect+TLS durations over the positive observations.
	// MeasuredAt is the latest observation time and Partial marks an
	// observation series that was incomplete or cut short. Cached/Stale
	// describe evidence served from the scoped evidence cache; ExpiresAt is
	// the end of its bounded freshness window. Recommended is set only for
	// the best eligible fresh compatible candidate (see RankScanResults).
	ObservationCount    int                  `json:"observation_count,omitempty"`
	SuccessCount        int                  `json:"success_count,omitempty"`
	SuccessRate         float64              `json:"success_rate,omitempty"`
	MedianMS            *int64               `json:"median_ms,omitempty"`
	MinMS               *int64               `json:"min_ms,omitempty"`
	MaxMS               *int64               `json:"max_ms,omitempty"`
	MeasuredAt          time.Time            `json:"measured_at,omitzero"`
	Partial             bool                 `json:"partial,omitempty"`
	Cached              bool                 `json:"cached,omitempty"`
	Stale               bool                 `json:"stale,omitempty"`
	ExpiresAt           time.Time            `json:"expires_at,omitzero"`
	Recommended         bool                 `json:"recommended,omitempty"`
	Status              string               `json:"status"` // "ok", "partial_evidence", "tls_failed", "dns_failed", "rejected_destination", "family_unsupported", "measurement_unavailable", "canceled"
	Reason              string               `json:"reason,omitempty"`
	Addresses           []AddressMeasurement `json:"addresses,omitempty"`
	UnsupportedFamilies []string             `json:"unsupported_families,omitempty"`
}

// ScanReport encapsulates scan results against a target server.
//
// ScopeDeploymentHost means DNS resolution, TCP connect and the TLS handshake
// were observed on the deployment host itself; each AddressMeasurement carries
// its own server-side timestamp and native connect/TLS durations. The tunneled
// revalidation path reports its own scope and probes the resolved addresses
// through the supplied transport.
type ScanReport struct {
	Outcome Outcome `json:"outcome"`
	Reason  string  `json:"reason,omitempty"`
	Scope   string  `json:"scope,omitempty"`
	// EngineProfile names the profile this scan validated every candidate for.
	EngineProfile string    `json:"engine_profile,omitempty"`
	ScannedAt     time.Time `json:"scanned_at,omitzero"`
	ServerIP      string    `json:"server_ip,omitempty"`
	ServerCountry string    `json:"server_country,omitempty"`
	ServerASN     uint32    `json:"server_asn,omitempty"`
	// Cached/Stale mark a report built from the scoped evidence cache rather
	// than live probing; Stale means every returned entry outlived its expiry.
	Cached  bool         `json:"cached,omitempty"`
	Stale   bool         `json:"stale,omitempty"`
	Results []ScanResult `json:"results"`
	// HostCapability is the additive scan-start capability readout of the
	// deployment host; nil when the probe did not offer the observation.
	HostCapability *HostCapabilityReport `json:"host_capability,omitempty"`
}

// CandidateAdmission is the capacity owner's readiness answer for the next
// native candidate: the session lane is reusable (or has been replaced and its
// managed exclusions rebuilt) and a first session was accepted for this
// candidate's resolve. Release runs when the candidate finishes, including on
// early cancellation, before the next candidate is admitted.
type CandidateAdmission struct {
	Release             func()
	Excluded            []netip.Prefix
	UnsupportedFamilies []string
	// TransportGeneration identifies the session generation this admission
	// measures on, when the lane supplies one. The capability observation is
	// fenced against it so a positive never crosses generations.
	TransportGeneration string
}

// ScannerOptions configures the worker pool and candidate selection.
//
//nolint:revive
type ScannerOptions struct {
	Concurrency int
	Timeout     time.Duration
	Inventory   TargetInventory
	Excluded    []netip.Prefix
	// AdmitCandidate, when set, runs before a native deployment candidate's
	// own timeout starts. Its exclusion snapshot replaces Excluded for that
	// candidate and its UnsupportedFamilies are folded into admission.
	AdmitCandidate func(ctx context.Context) (CandidateAdmission, error)
	// EngineProfile names the profile this scan validates. Empty means the
	// default (legacy) profile; an unknown profile fails the scan rather than
	// probing with a different hello shape.
	EngineProfile string
	// GeoDB only supplies descriptive country/ASN metadata and the ranking
	// score; it never vetoes a compatible target.
	GeoDB       *geodb.GeoDB
	RootCAs     *x509.CertPool
	DialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	// LookupIP defaults to the panel resolver; only TCP is tunneled in this scan.
	LookupIP func(context.Context, string, string) ([]netip.Addr, error)
	// ResolveDomain resolves a candidate domain to addresses. When set it takes
	// precedence over LookupIP so the reported addresses are the ones the
	// deployment host resolves. Nil uses LookupIP (the panel resolver by
	// default).
	ResolveDomain func(ctx context.Context, domain string) ([]net.IP, error)
	// Deployment is the one bounded server-side native measurement path. When
	// set it is the measurement origin for the scan; nil leaves the tunneled
	// path (used by target revalidation) in charge.
	Deployment DeploymentProbe
	// ObservationSamples bounds repeated deployment-host observations per
	// admitted address within one candidate deadline. Zero applies the fixed
	// bounded default (observationSamples); an outside-range value is refused.
	// The tunneled revalidation path performs one bounded fresh probe per
	// address regardless.
	ObservationSamples int
	// CapabilityTracker, when set, is the already-performed host capability
	// observation for this scan. ScanSNI reuses its single observation and
	// generation fence instead of observing a second time; callers that must
	// observe before Python-dependent setup share the same tracker here.
	CapabilityTracker *HostCapabilityTracker
}

// calculateProximityScore has moved to evidence.go.

// ScanSNI measures admitted candidates in the deployment environment. A
// deployment probe measures natively on the deployment host; otherwise the
// supplied SSH transport is used by target revalidation. Neither available
// means unavailable, never an implicit dial from the panel.
func ScanSNI(ctx context.Context, serverIP netip.Addr, opts ScannerOptions) (*ScanReport, error) {
	if opts.Inventory.Empty() || (opts.Deployment == nil && opts.DialContext == nil) {
		return &ScanReport{Outcome: OutcomeUnavailable, Results: []ScanResult{}}, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if !serverIP.IsValid() {
		return nil, errors.New("missing measurement server address")
	}
	if err := prepareScannerOptions(&opts); err != nil {
		return nil, err
	}
	tracker := opts.CapabilityTracker
	if tracker == nil {
		tracker = beginHostCapabilityObservation(ctx, opts)
	}
	opts.AdmitCandidate = tracker.wrapAdmission(opts.AdmitCandidate)
	results, err := probeCandidates(ctx, serverIP.Unmap(), opts)
	if err != nil {
		return nil, err
	}
	return assembleScanReport(serverIP, opts, results, tracker), nil
}

func prepareScannerOptions(opts *ScannerOptions) error {
	if err := applyScanDefaults(opts); err != nil {
		return err
	}
	if err := applyEngineProfile(opts); err != nil {
		return err
	}
	if opts.ResolveDomain == nil && opts.LookupIP == nil {
		opts.LookupIP = net.DefaultResolver.LookupNetIP
	}
	if opts.GeoDB == nil {
		var err error
		opts.GeoDB, err = geodb.DefaultGeoDB()
		if err != nil {
			return fmt.Errorf("load default geodb: %w", err)
		}
	}
	return nil
}

// applyScanDefaults fills the worker and timeout defaults and enforces the
// resource limits one scan may request.
func applyScanDefaults(opts *ScannerOptions) error {
	if opts.Concurrency == 0 {
		opts.Concurrency = 5
	}
	if opts.Timeout == 0 {
		opts.Timeout = 5 * time.Second
	}
	if err := validateScanResourceLimits(opts); err != nil {
		return err
	}
	return applyObservationSampleDefault(opts)
}

func validateScanResourceLimits(opts *ScannerOptions) error {
	if opts.Concurrency < 1 || opts.Concurrency > MaxConcurrency {
		return errors.New("scan settings exceed resource limits")
	}
	if opts.Timeout < 0 || opts.Timeout > MaxTimeoutSec*time.Second {
		return errors.New("scan settings exceed resource limits")
	}
	return nil
}

func applyObservationSampleDefault(opts *ScannerOptions) error {
	if opts.ObservationSamples == 0 {
		opts.ObservationSamples = observationSamples
	}
	if opts.ObservationSamples < 1 || opts.ObservationSamples > maxObservationSamples {
		return errors.New("scan settings exceed resource limits")
	}
	return nil
}

// applyEngineProfile normalizes the requested profile into the option the scan
// validates, refusing an unknown profile instead of approximating it.
func applyEngineProfile(opts *ScannerOptions) error {
	profile, ok := normalizeEngineProfile(opts.EngineProfile)
	if !ok {
		return fmt.Errorf("unsupported engine profile %q", opts.EngineProfile)
	}
	opts.EngineProfile = profile
	return nil
}

// scanAbortCause reports errors that stop the whole scan: provider refusal
// and an unavailable deployment-host observation path.
func scanAbortCause(err error) bool {
	return errors.Is(err, ssh.ErrProviderAbsent) || errors.Is(err, ErrDeploymentProbeUnavailable)
}

func probeCandidates(ctx context.Context, serverIP netip.Addr, opts ScannerOptions) ([]ScanResult, error) {
	domains := opts.Inventory.domains
	jobs := make(chan string, len(domains))
	results := make(chan ScanResult, len(domains))
	for _, domain := range domains {
		jobs <- domain
	}
	close(jobs)

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	for range min(opts.Concurrency, len(domains)) {
		wg.Go(func() {
			for domain := range jobs {
				res := scanCandidateDomain(ctx, domain, serverIP, opts)
				res.EngineProfile = opts.EngineProfile
				results <- res
				if scanAbortCause(res.cause) {
					cancel()
				}
			}
		})
	}
	wg.Wait()
	close(results)

	out := make([]ScanResult, 0, len(domains))
	for res := range results {
		if scanAbortCause(res.cause) {
			return nil, res.cause
		}
		out = append(out, res)
	}
	return out, nil
}

func scanOutcome(results []ScanResult) Outcome {
	counts := countScanOutcomes(results)
	switch {
	case len(results) > 0 && counts.compatible == len(results):
		return OutcomeMeasured
	case len(results) > 0 && counts.compatible == 0 && counts.conclusive == len(results):
		return OutcomeNoCompatibleTarget
	case counts.partialEvidence > 0 && !wholeBudgetZeroEvidence(results):
		return OutcomePartial
	case counts.conclusive == 0, wholeBudgetZeroEvidence(results):
		return OutcomeFailed
	default:
		return OutcomePartial
	}
}

type scanOutcomeCounts struct {
	compatible      int
	conclusive      int
	partialEvidence int
}

func countScanOutcomes(results []ScanResult) scanOutcomeCounts {
	var counts scanOutcomeCounts
	for _, r := range results {
		// Partial evidence never counts as compatible or conclusive; a fully
		// canceled row stays failed unless the whole-scan deadline marked it.
		if scanResultCountsAsPartialEvidence(r) {
			counts.partialEvidence++
			continue
		}
		switch r.Compatibility {
		case CompatibilityCompatible:
			counts.compatible++
			counts.conclusive++
		case CompatibilityProtocolIncompatible, CompatibilityCertificateFailure:
			counts.conclusive++
		}
		if r.Status == "rejected_destination" {
			counts.conclusive++
		}
	}
	return counts
}

// probeDuration returns the observed handshake duration only when a TLS
// handshake completed; a dial or handshake failure has no measurement.
func probeDuration(p ProbeResult) *int64 {
	if !p.Negotiated {
		return nil
	}
	ms := p.RTTMS
	return &ms
}

// scanCandidateDomain dispatches to the measurement origin the options name:
// a native deployment-host observation when a Deployment probe is supplied,
// otherwise the tunneled SSH path target revalidation uses.
func scanCandidateDomain(ctx context.Context, domain string, serverIP netip.Addr, opts ScannerOptions) ScanResult {
	if opts.Deployment != nil {
		return scanDeploymentCandidate(ctx, domain, serverIP, opts)
	}
	return scanTunneledCandidate(ctx, domain, serverIP, opts)
}

func scanTunneledCandidate(ctx context.Context, domain string, serverIP netip.Addr, opts ScannerOptions) ScanResult {
	candidateCtx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	if err := candidateCtx.Err(); err != nil {
		return ScanResult{Domain: domain, Status: "canceled", Reason: err.Error()}
	}

	addrs, err := resolveCandidateAddresses(candidateCtx, opts, domain)
	if errors.Is(err, errUnsafeDestination) {
		return ScanResult{Domain: domain, Status: "rejected_destination", Reason: errUnsafeDestination.Error()}
	}
	if err != nil {
		reason := errCandidateDNS.Error()
		if opts.ResolveDomain != nil && !errors.Is(err, errCandidateDNS) {
			reason = fmt.Sprintf("DNS resolution failed: %v", err)
		}
		return ScanResult{Domain: domain, Status: "dns_failed", Reason: reason}
	}
	resolvedIPs := addrStrings(addrs)
	candIP := addrs[0]

	// Country and ASN are descriptive metadata: they are recorded for display
	// and ranking and never veto a target that satisfies the profile's
	// measured requirements.
	geo := candidateGeoMetadata(serverIP, candIP, opts.GeoDB)

	// Probe every resolved address: the hostname stays in the config, and any
	// address the deployment host resolves must serve the REALITY profile.
	outcome := probeResolvedAddresses(candidateCtx, domain, addrs, opts)
	if outcome.providerAbsent {
		return ScanResult{Domain: domain, cause: ssh.ErrProviderAbsent}
	}
	if outcome.failed {
		return tlsFailedScanResult(domain, resolvedIPs, geo, outcome, opts.EngineProfile)
	}
	return compatibleScanResult(domain, resolvedIPs, geo, outcome, opts.EngineProfile)
}

// resolveCandidateAddresses resolves a candidate through the deployment-host
// resolver when one is configured, otherwise through LookupIP, and validates
// every resolved address against the destination boundary before any probe.
func resolveCandidateAddresses(ctx context.Context, opts ScannerOptions, domain string) ([]netip.Addr, error) {
	if opts.ResolveDomain != nil {
		ips, err := opts.ResolveDomain(ctx, domain)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 || len(ips) > maxDNSAnswers {
			return nil, errCandidateDNS
		}
		addrs := make([]netip.Addr, 0, len(ips))
		for _, ip := range ips {
			addr, ok := netip.AddrFromSlice(ip)
			if !ok {
				return nil, errCandidateDNS
			}
			addrs = append(addrs, addr.Unmap())
		}
		for _, addr := range addrs {
			if !DestinationAllowed(addr, opts.Excluded) {
				return nil, errUnsafeDestination
			}
		}
		return canonicalAddrSet(addrs), nil
	}
	return resolveCandidate(ctx, opts.LookupIP, domain, opts.Excluded)
}

// candidateGeoMetadata records the server and candidate country and ASN
// together with the descriptive proximity note. It is informational only: the
// scanner never vetoes a target on geographic grounds.
func candidateGeoMetadata(serverIP, candIP netip.Addr, geoDB *geodb.GeoDB) candidateGeo {
	_, serverCountry, candCountry, serverASN, candASN, reason := geoDB.ValidateGeoProximity(serverIP.AsSlice(), candIP.AsSlice())
	return candidateGeo{serverCountry: serverCountry, candCountry: candCountry, serverASN: serverASN, candASN: candASN, reason: reason}
}

// addressProbeOutcome aggregates the probes of one candidate's resolved
// addresses. probe is the first failing probe (with failedIP) or the first
// address's probe when every address is compatible; attempts and rttMS cover
// all probes actually performed.
type addressProbeOutcome struct {
	probe          ProbeResult
	failedIP       netip.Addr
	failed         bool
	providerAbsent bool
	attempts       int
	rttMS          *int64
}

// addressProbe pairs one resolved address with its tunneled probe result.
type addressProbe struct {
	ip    netip.Addr
	probe ProbeResult
}

func probeResolvedAddresses(ctx context.Context, domain string, addrs []netip.Addr, opts ScannerOptions) addressProbeOutcome {
	var (
		probes   []addressProbe
		attempts int
		rttMS    *int64
	)
	for _, ip := range addrs {
		probeRes := ProbeTLSH2(ctx, domain, ProbeOptions{
			Timeout:       opts.Timeout,
			RootCAs:       opts.RootCAs,
			TargetIP:      ip.AsSlice(),
			DialContext:   guardedDial(opts.DialContext, ip, opts.Excluded),
			EngineProfile: opts.EngineProfile,
		})
		if errors.Is(probeRes.cause, ssh.ErrProviderAbsent) {
			return addressProbeOutcome{providerAbsent: true}
		}
		attempts += probeRes.Attempts
		rttMS = maxMeasuredRTT(rttMS, probeDuration(probeRes))
		probes = append(probes, addressProbe{ip: ip, probe: probeRes})
		if probeIncompatible(opts.EngineProfile, probeRes) {
			return addressProbeOutcome{probe: probeRes, failedIP: ip, failed: true, attempts: attempts, rttMS: rttMS}
		}
	}
	if len(probes) == 0 {
		return addressProbeOutcome{attempts: attempts, rttMS: rttMS}
	}
	// Every resolved address was probed: evaluate the certificate chain budget
	// per address on the deciding handshake before accepting the candidate or
	// choosing a representative, so a later DNS answer with an over-budget
	// chain cannot pass the all-address claim. A required measurement that is
	// absent is classified as incomplete evidence, never compatible.
	if over, ok := chainOverBudgetAddress(opts.EngineProfile, probes); ok {
		return addressProbeOutcome{probe: over.probe, failedIP: over.ip, failed: true, attempts: attempts, rttMS: rttMS}
	}
	return addressProbeOutcome{probe: probes[0].probe, attempts: attempts, rttMS: rttMS}
}

// chainOverBudgetAddress returns the first probed address whose positively
// measured presented certificate chain exceeds the profile's mirrored
// handshake budget.
func chainOverBudgetAddress(profile string, probes []addressProbe) (addressProbe, bool) {
	for _, observed := range probes {
		if exceedsProfileChainLimit(profile, observed.probe.CertChainBytes) {
			return observed, true
		}
	}
	return addressProbe{}, false
}

// keyExchangeAccepted reports whether a completed negotiation selected a
// key-exchange group the profile accepts: classical X25519, or the hybrid
// group the modern_pq profile also accepts.
func keyExchangeAccepted(profile string, probe ProbeResult) bool {
	if probe.X25519 {
		return true
	}
	return profile == EngineProfileModernPQ && probe.PQCapable != nil && *probe.PQCapable
}

// probeIncompatible reports whether one address's probe is a conclusive
// rejection of the profile: an error, a missing TLS 1.3, key-exchange or ALPN
// requirement. The chain budget is evaluated per address once every resolved
// address has been probed, before the candidate can be accepted or a
// representative chosen.
func probeIncompatible(profile string, p ProbeResult) bool {
	return p.Error != "" || !p.TLS13 || !keyExchangeAccepted(profile, p) || p.ALPN != "h2"
}

func maxMeasuredRTT(current, observed *int64) *int64 {
	if observed == nil {
		return current
	}
	if current == nil || *observed > *current {
		return observed
	}
	return current
}

func probeFailureReason(profile string, p ProbeResult) string {
	if p.Error != "" {
		return p.Error
	}
	switch {
	case !p.TLS13:
		return "requires TLS 1.3"
	case !keyExchangeAccepted(profile, p):
		return "requires X25519 key exchange"
	case p.ALPN != "h2":
		return "requires ALPN h2 negotiation"
	case exceedsProfileChainLimit(profile, p.CertChainBytes):
		return chainLimitReason(profile, p.CertChainBytes)
	default:
		return "incompatible TLS configuration"
	}
}

// probeFailureDetail keeps the reason category without returning a
// peer-controlled error or the numeric destination address contained in a raw
// transport error.
func probeFailureDetail(profile string, p ProbeResult) string {
	switch {
	case p.cause != nil:
		return "tcp dial failed"
	case p.Failure == "tls_unavailable" && p.Error != "":
		// The probe's own statement that this host stack could not perform a
		// required observation, never peer-controlled text.
		return p.Error
	case !p.Negotiated:
		return "tls handshake failed"
	case p.Error != "":
		return p.Error
	default:
		return probeFailureReason(profile, p)
	}
}

func tlsFailedScanResult(domain string, resolvedIPs []string, geo candidateGeo, outcome addressProbeOutcome, profile string) ScanResult {
	reason := probeFailureDetail(profile, outcome.probe)
	if len(resolvedIPs) > 1 && outcome.failedIP.IsValid() {
		reason = fmt.Sprintf("address %s: %s", outcome.failedIP.String(), reason)
	}
	measurement := probeMeasurement(domain, outcome.probe)
	result := ScanResult{
		Domain:              domain,
		ResolvedIPs:         resolvedIPs,
		Country:             geo.candCountry,
		ASN:                 geo.candASN,
		RTTMS:               outcome.rttMS,
		TLS13:               outcome.probe.TLS13,
		Curve:               outcome.probe.Curve,
		X25519:              outcome.probe.X25519,
		ALPN:                outcome.probe.ALPN,
		ALPNH2:              outcome.probe.ALPN == "h2",
		NegotiationMeasured: outcome.probe.Negotiated,
		CurveIncompatible:   outcome.probe.CurveIncompatible,
		CurveInconclusive:   outcome.probe.CurveInconclusive,
		Compatibility:       deriveCompatibility(profile, "tls_failed", []AddressMeasurement{measurement}),
		EngineProfile:       profile,
		CertFailureKind:     outcome.probe.CertFailureKind,
		CertChainBytes:      outcome.probe.CertChainBytes,
		PQCapable:           outcome.probe.PQCapable,
		SampleCount:         outcome.attempts,
		Status:              "tls_failed",
		Reason:              reason,
	}
	applyObservationSummary(&result, tunneledEvidenceSummary(profile, outcome.probe, result.Status))
	return result
}

func compatibleScanResult(domain string, resolvedIPs []string, geo candidateGeo, outcome addressProbeOutcome, profile string) ScanResult {
	measurement := probeMeasurement(domain, outcome.probe)
	result := ScanResult{
		Domain:              domain,
		ResolvedIPs:         resolvedIPs,
		Country:             geo.candCountry,
		ASN:                 geo.candASN,
		RTTMS:               outcome.rttMS,
		TLS13:               outcome.probe.TLS13,
		Curve:               outcome.probe.Curve,
		X25519:              outcome.probe.X25519,
		ALPN:                outcome.probe.ALPN,
		ALPNH2:              outcome.probe.ALPN == "h2",
		NegotiationMeasured: outcome.probe.Negotiated,
		Compatibility:       deriveCompatibility(profile, "ok", []AddressMeasurement{measurement}),
		EngineProfile:       profile,
		CertChainBytes:      outcome.probe.CertChainBytes,
		PQCapable:           outcome.probe.PQCapable,
		ProximityScore:      calculateProximityScore(geo.serverCountry, geo.serverASN, geo.candCountry, geo.candASN),
		SampleCount:         outcome.attempts,
		Status:              "ok",
		Reason:              geo.reason,
	}
	if result.Compatibility != CompatibilityCompatible {
		if result.Compatibility.Rejected() {
			// The negotiation itself succeeded; the profile's
			// mirrored-handshake budget did not. A completed negotiation that
			// exceeds the limit is a conclusive protocol incompatibility.
			result.Status = "tls_failed"
			result.Reason = chainLimitReason(profile, outcome.probe.CertChainBytes)
		} else {
			// A required criterion was not measured: incomplete evidence.
			reason := missingRequiredEvidence(profile, measurement)
			if reason == "" {
				reason = "required handshake evidence was not measured"
			}
			result.Status = "measurement_unavailable"
			result.Reason = reason
		}
	}
	applyObservationSummary(&result, tunneledEvidenceSummary(profile, outcome.probe, result.Status))
	return result
}

func canonicalIPs(ips []net.IP) []net.IP {
	addrs := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		if addr, ok := netip.AddrFromSlice(ip); ok {
			addrs = append(addrs, addr)
		}
	}
	set := canonicalAddrSet(addrs)
	out := make([]net.IP, 0, len(set))
	for _, addr := range set {
		out = append(out, net.IP(addr.AsSlice()))
	}
	return out
}

// canonicalAddrSet normalizes, deduplicates and sorts an address set. IPv4
// sorts before IPv6 and ordering never depends on resolver answer order.
func canonicalAddrSet(addrs []netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]struct{}, len(addrs))
	out := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		addr = addr.Unmap()
		if !addr.IsValid() {
			continue
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Compare(out[j]) < 0 })
	return out
}

// CanonicalIPStrings returns the sorted, deduplicated address set as canonical
// strings (IPv4 before IPv6), ignoring entries that are not IP addresses. It is
// the single normalization used for scan results and evidence comparison, so
// the two cannot drift apart.
func CanonicalIPStrings(raw []string) []string {
	addrs := make([]netip.Addr, 0, len(raw))
	for _, entry := range raw {
		if addr, err := netip.ParseAddr(strings.TrimSpace(entry)); err == nil {
			addrs = append(addrs, addr)
		}
	}
	set := canonicalAddrSet(addrs)
	out := make([]string, 0, len(set))
	for _, addr := range set {
		out = append(out, addr.String())
	}
	return out
}

func addrStrings(addrs []netip.Addr) []string {
	out := make([]string, 0, len(addrs))
	for _, addr := range addrs {
		out = append(out, addr.Unmap().String())
	}
	return out
}

func ipStrings(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		if addr, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, addr.Unmap().String())
		}
	}
	return out
}

// addressFamily names one DNS address family observed on the deployment host.
// Its value is the DNS record type, which is also the host(1) and dig(1) query
// type.
type addressFamily string

const (
	addressFamilyV4 addressFamily = "A"
	addressFamilyV6 addressFamily = "AAAA"
)

func (f addressFamily) description() string {
	if f == addressFamilyV6 {
		return "IPv6 (AAAA)"
	}
	return "IPv4 (A)"
}

func familyOfIP(ip net.IP) addressFamily {
	if ip.To4() != nil {
		return addressFamilyV4
	}
	return addressFamilyV6
}

// hostResolverTool is the deployment-host DNS utility used for per-family
// observation. Both report the resolver's own status for one address family,
// which an aggregate lookup cannot: glibc's `getent ahosts` exits 0 when one
// family fails, and `getent`'s per-family queries exit 2 for both "no records"
// and "lookup failed".
type hostResolverTool string

const (
	hostResolverToolHost hostResolverTool = "host"
	hostResolverToolDig  hostResolverTool = "dig"
)

// hostResolverProbeCommand reports which status-capable DNS utility the
// deployment host has, without querying any name.
const hostResolverProbeCommand = "command -v host 2>/dev/null || command -v dig 2>/dev/null || echo none"

// ResolveOnHost returns a candidate resolver that observes each DNS address
// family separately on the deployment host over SSH. A family that resolves
// contributes every address it returned; a family the resolver authoritatively
// reports as empty contributes none; a family whose lookup could not be
// classified (resolver failure, unexpected output, no status-capable DNS
// utility on the host) is an error, so the observation refuses rather than
// treating unknown coverage as complete. Scan evidence and revalidation use
// one resolver so both describe what the deployment host resolves. Remote
// stderr is never carried into an error.
type hostCommandRunner interface {
	RunCommand(ctx context.Context, cmd string) (stdout string, stderr string, exitCode int, err error)
}

func ResolveOnHost(client ssh.SSHClient) func(ctx context.Context, host string) ([]net.IP, error) {
	var (
		once    sync.Once
		tool    hostResolverTool
		toolErr error
	)
	return func(ctx context.Context, host string) ([]net.IP, error) {
		if client == nil {
			return nil, errors.New("no SSH client for deployment host resolution")
		}
		once.Do(func() { tool, toolErr = detectHostResolverTool(ctx, client) })
		if toolErr != nil {
			return nil, fmt.Errorf("resolve %s on deployment host: %w", host, toolErr)
		}
		var ips []net.IP
		for _, family := range []addressFamily{addressFamilyV4, addressFamilyV6} {
			familyIPs, err := lookupAddressFamilyOnHost(ctx, client, tool, host, family)
			if err != nil {
				return nil, err
			}
			ips = append(ips, familyIPs...)
		}
		canonical := canonicalIPs(ips)
		if len(canonical) == 0 {
			return nil, fmt.Errorf("resolve %s on deployment host: no address", host)
		}
		return canonical, nil
	}
}

// detectHostResolverTool selects the deployment-host DNS utility that can
// report one address family's resolver status. A host with neither utility
// cannot distinguish an empty family from a failed lookup, so it refuses.
func detectHostResolverTool(ctx context.Context, runner hostCommandRunner) (hostResolverTool, error) {
	out, _, code, err := runner.RunCommand(ctx, hostResolverProbeCommand)
	if err != nil {
		return "", fmt.Errorf("probe deployment host resolver utilities: %w", err)
	}
	if code != 0 {
		return "", fmt.Errorf("probe deployment host resolver utilities: command exited %d", code)
	}
	first := strings.TrimSpace(strings.SplitN(strings.TrimSpace(out), "\n", 2)[0])
	name := hostResolverTool(path.Base(first))
	switch name {
	case hostResolverToolHost, hostResolverToolDig:
		return name, nil
	default:
		return "", errors.New("deployment host has no DNS utility that reports per-family status (need host or dig)")
	}
}

// hostFamilyLookupCommand builds the single-family query for the chosen
// utility. Both forms print the complete resolver reply — header status, flags
// and the answer and authority sections — because a terminal negative answer is
// proven by the SOA record in the authority section, which the short `host`
// form and an authority-less `dig` invocation hide. The query name is always
// the absolute (root-dot) authorized hostname so the deployment resolver's
// search list and ndots setting cannot substitute a suffix-expanded name for
// the authorized one; dig keeps the explicit +search flag to apply the same
// search list as the system resolver, which the absolute name makes inert.
// LC_ALL=C keeps host(1) messages predictable; dig(1) reports its DNS status
// word untranslated.
func hostFamilyLookupCommand(tool hostResolverTool, host string, family addressFamily) string {
	target := ssh.EscapeShellArg(AbsoluteQueriedDNSName(host))
	if tool == hostResolverToolDig {
		return fmt.Sprintf("LC_ALL=C dig +noall +comments +answer +authority +search -t %s %s", family, target)
	}
	return fmt.Sprintf("LC_ALL=C host -v -t %s %s", family, target)
}

// lookupAddressFamilyOnHost runs one family-specific lookup on the deployment
// host. A nil error with no addresses means the resolver proved a terminal
// negative answer for this family; every other outcome is an error, so an
// empty family is never inferred from a lookup that did not finish.
func lookupAddressFamilyOnHost(
	ctx context.Context,
	runner hostCommandRunner,
	tool hostResolverTool,
	host string,
	family addressFamily,
) ([]net.IP, error) {
	cmd := hostFamilyLookupCommand(tool, host, family)
	out, _, code, err := runner.RunCommand(ctx, cmd)
	if err != nil {
		return nil, fmt.Errorf("resolve %s on deployment host: %s lookup failed: %w", host, family.description(), err)
	}
	ips, parseErr := parseFamilyObservation(host, family, out, code)
	if parseErr != nil {
		return nil, fmt.Errorf("resolve %s on deployment host: %s lookup could not be classified: %v", host, family.description(), parseErr)
	}
	return ips, nil
}
