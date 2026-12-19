package xray

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// targetRevalidationTimeout bounds one deployment-equivalent revalidation
// probe. It matches the scanner's default probe timeout.
const targetRevalidationTimeout = 5 * time.Second

// ErrTargetRevalidation reports that the chosen Xray/VLESS target could not be
// revalidated from the deployment-equivalent environment: the target changed
// materially since the scan, is no longer compatible, or the evidence could not
// be checked. The configuration is not touched when this error is returned.
var ErrTargetRevalidation = errors.New("selected target revalidation failed")

// RealityEndpointScope is the effective endpoint the deployment-host proof must
// measure for the configuration install applies. The narrowed managed template
// has one SNI and one dial tuple: plain TCP to that host on port 443, with no
// PROXY framing, so the endpoint the probe must prove is the selected hostname.
// EngineProfile names the profile being installed; empty means the default.
type RealityEndpointScope struct {
	Target        string
	EngineProfile string
}

// TargetRevalidatorFn revalidates a selected SNI target before an Xray
// configuration change is applied. Nil uses the SSH-backed deployment
// environment of the server's connection. The scope is the endpoint the
// applied configuration compiles.
type TargetRevalidatorFn func(ctx context.Context, client ssh.SSHClient, serverHost string, scope RealityEndpointScope, evidence *models.VLESSTargetScanEvidence) error

// targetRevalidationEnv is the deployment-equivalent environment a target is
// revalidated in: address resolution as the deployment host performs it, and the
// TCP path from that host (the SSH tunnel the SNI scan already uses).
type targetRevalidationEnv struct {
	resolveHost func(ctx context.Context, host string) ([]net.IP, error)
	dialContext func(ctx context.Context, network, addr string) (net.Conn, error)
	rootCAs     *x509.CertPool
	geoDB       *geodb.GeoDB
}

func (m *XrayManager) revalidateTarget(ctx context.Context, client ssh.SSHClient, serverHost string, scope RealityEndpointScope, evidence *models.VLESSTargetScanEvidence) error {
	m.mu.Lock()
	fn := m.targetRevalidator
	m.mu.Unlock()
	if fn == nil {
		fn = revalidateTargetOnDeploymentHost
	}
	return fn(ctx, client, serverHost, scope, evidence)
}

// revalidateTargetOnDeploymentHost revalidates the target in the server's own
// deployment environment. It fails closed when the SSH tunnel or the deployment
// host's resolver cannot be reached: the check must be completed there, not
// approximated from the panel.
func revalidateTargetOnDeploymentHost(ctx context.Context, client ssh.SSHClient, serverHost string, scope RealityEndpointScope, evidence *models.VLESSTargetScanEvidence) error {
	if client == nil {
		return fmt.Errorf("%w: no SSH client to the deployment host", ErrTargetRevalidation)
	}
	underlying := client.GetUnderlyingClient()
	if underlying == nil {
		return fmt.Errorf("%w: SSH tunnel to the deployment host is unavailable", ErrTargetRevalidation)
	}
	return revalidateSelectedTarget(ctx, serverHost, scope, evidence, targetRevalidationEnv{
		resolveHost: scanner.ResolveOnHost(client),
		dialContext: underlying.DialContext,
	})
}

// revalidateSelectedTarget checks the selected target through the existing scan
// path in the deployment-equivalent environment. A scan-selected target must
// still resolve to the scanned address set and present the same compatible TLS
// profile; a manually entered target (no evidence) must pass the same fresh
// compatibility check. Every resolved address is probed. Anything that cannot
// be checked is refused.
func revalidateSelectedTarget(
	ctx context.Context,
	serverHost string,
	scope RealityEndpointScope,
	evidence *models.VLESSTargetScanEvidence,
	env targetRevalidationEnv,
) error {
	target := normalizeRealityServerName(scope.Target)
	if target == "" {
		return fmt.Errorf("%w: no target hostname was selected", ErrTargetRevalidation)
	}
	if err := models.ValidateTLSDomain(target); err != nil {
		return fmt.Errorf("%w: invalid target hostname: %v", ErrTargetRevalidation, err)
	}
	if env.dialContext == nil || env.resolveHost == nil {
		return fmt.Errorf("%w: deployment-equivalent environment is unavailable", ErrTargetRevalidation)
	}
	if evidence != nil {
		if err := validateTargetEvidence(target, evidence); err != nil {
			return fmt.Errorf("%w: %v", ErrTargetRevalidation, err)
		}
	}
	profile, err := revalidationEngineProfile(scope, evidence)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrTargetRevalidation, err)
	}

	result, err := probeTargetFromDeployment(ctx, serverHost, target, env, profile)
	if err != nil {
		return err
	}
	return compareTargetEvidence(target, evidence, result)
}

// revalidationEngineProfile decides which engine profile the fresh
// revalidation validates. The installed profile is authoritative; a manual
// target without one falls back to the profile recorded in the scan evidence,
// and then to the default. Evidence recorded for a different profile is
// refused rather than re-read as proof for this one.
func revalidationEngineProfile(scope RealityEndpointScope, evidence *models.VLESSTargetScanEvidence) (string, error) {
	evidenceProfile := ""
	if evidence != nil {
		evidenceProfile = strings.TrimSpace(evidence.EngineProfile)
	}
	if evidenceProfile != "" && !validEngineProfile(evidenceProfile) {
		return "", fmt.Errorf("scan evidence names unsupported engine profile %q", evidenceProfile)
	}
	profile := strings.TrimSpace(scope.EngineProfile)
	if profile == "" {
		profile = evidenceProfile
	}
	if profile == "" {
		profile = scanner.DefaultEngineProfile
	}
	if !validEngineProfile(profile) {
		return "", fmt.Errorf("unsupported engine profile %q", profile)
	}
	if evidenceProfile != "" && evidenceProfile != profile {
		return "", fmt.Errorf("scan evidence was recorded for engine profile %q, not %q", evidenceProfile, profile)
	}
	return profile, nil
}

// validEngineProfile reports whether a profile name is one the scanner can
// validate.
func validEngineProfile(profile string) bool {
	return profile == scanner.EngineProfileLegacy || profile == scanner.EngineProfileModernPQ
}

// probeTargetFromDeployment runs the existing scan path for the one selected
// target and returns the fresh deployment-environment observation, validated
// under the named engine profile.
func probeTargetFromDeployment(ctx context.Context, serverHost, target string, env targetRevalidationEnv, profile string) (*scanner.ScanResult, error) {
	inventory, err := scanner.AdmitTargets([]string{target}, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: target %q is not a valid scan target: %v", ErrTargetRevalidation, target, err)
	}
	serverIP, err := resolveRevalidationServerIP(ctx, serverHost)
	if err != nil {
		return nil, fmt.Errorf("%w: could not resolve server host %q: %v", ErrTargetRevalidation, serverHost, err)
	}
	report, err := scanner.ScanSNI(ctx, serverIP, scanner.ScannerOptions{
		Concurrency:   1,
		Timeout:       targetRevalidationTimeout,
		Inventory:     inventory,
		EngineProfile: profile,
		GeoDB:         env.geoDB,
		RootCAs:       env.rootCAs,
		DialContext:   env.dialContext,
		ResolveDomain: env.resolveHost,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: could not revalidate target %q from the deployment host: %v", ErrTargetRevalidation, target, err)
	}
	if report.Scope != "ssh_tunneled_proximity" {
		return nil, fmt.Errorf("%w: target %q was not measured from the deployment host", ErrTargetRevalidation, target)
	}
	result := findScanResult(report, target)
	if result == nil {
		return nil, fmt.Errorf("%w: revalidation returned no evidence for target %q", ErrTargetRevalidation, target)
	}
	if result.Status == "dns_failed" {
		reason := strings.TrimSpace(result.Reason)
		if reason == "" {
			reason = "resolution failed"
		}
		return nil, fmt.Errorf("%w: target %q could not be resolved from the deployment host: %s", ErrTargetRevalidation, target, reason)
	}
	if result.Status == "rejected_destination" {
		reason := strings.TrimSpace(result.Reason)
		if reason == "" {
			reason = "destination address is not permitted"
		}
		return nil, fmt.Errorf("%w: target %q resolved to a destination that is not permitted: %s", ErrTargetRevalidation, target, reason)
	}
	if len(canonicalTargetIPs(result.ResolvedIPs)) == 0 {
		return nil, fmt.Errorf("%w: target %q returned no resolved addresses from the deployment host", ErrTargetRevalidation, target)
	}
	return result, nil
}

// resolveRevalidationServerIP preserves the server-address acquisition the
// scanner used for a revalidation report: a literal address is used directly,
// otherwise the configured hostname is resolved. Target compatibility is
// measured on the candidate's deployment-resolved addresses, never this value.
func resolveRevalidationServerIP(ctx context.Context, serverHost string) (netip.Addr, error) {
	clean := strings.TrimSpace(serverHost)
	if h, _, err := net.SplitHostPort(clean); err == nil {
		clean = h
	}
	if addr, err := netip.ParseAddr(clean); err == nil {
		return addr.Unmap(), nil
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", clean)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("resolve server host %q: %w", clean, err)
	}
	if len(ips) == 0 {
		return netip.Addr{}, fmt.Errorf("resolve server host %q: no address", clean)
	}
	return ips[0], nil
}

// compareTargetEvidence checks the fresh deployment-environment observation for
// compatibility and, when the target was chosen from a scan, that its resolved
// address set is unchanged across every resolved address.
func compareTargetEvidence(target string, evidence *models.VLESSTargetScanEvidence, result *scanner.ScanResult) error {
	if !targetResultCompatible(result) {
		reason := targetFailureReason(result)
		if evidence != nil {
			return fmt.Errorf("%w: target %q TLS profile changed since the scan: %s", ErrTargetRevalidation, target, reason)
		}
		return fmt.Errorf("%w: target %q is not compatible from the deployment host: %s", ErrTargetRevalidation, target, reason)
	}
	if evidence == nil {
		return nil
	}
	scannedIPs := canonicalTargetIPs(evidence.ResolvedIPs)
	if len(scannedIPs) == 0 {
		return fmt.Errorf("%w: scan evidence for target %q carries no resolved address", ErrTargetRevalidation, target)
	}
	freshIPs := canonicalTargetIPs(result.ResolvedIPs)
	if !equalStringSlices(scannedIPs, freshIPs) {
		return fmt.Errorf("%w: target %q resolved address set changed since the scan (scanned %v, deployment host resolves %v)",
			ErrTargetRevalidation, target, scannedIPs, freshIPs)
	}
	return nil
}

// deploymentHostEvidenceScopes names the scan origins measured from the
// deployment host: the native per-address observation path and the legacy
// tunneled path existing evidence was recorded with. Any other origin is
// refused, so panel-side or unlabelled measurements cannot stand in.
var deploymentHostEvidenceScopes = map[string]struct{}{
	scanner.ScopeDeploymentHost: {},
	"ssh_tunneled_proximity":    {},
}

// ValidateTargetScanEvidence applies the install-time scan evidence admission
// gate: identity, bounded freshness, partial evidence and positive observation
// sample requirements, compatibility class and resolved address list. It is
// the same validation revalidation runs before any deployment-host probe.
func ValidateTargetScanEvidence(target string, evidence *models.VLESSTargetScanEvidence) error {
	return validateTargetEvidence(target, evidence)
}

// validateTargetEvidence rejects evidence that cannot be compared: wrong
// domain, an origin other than the deployment host, a malformed measurement
// time, stale evidence past its expiry (or the bounded freshness window),
// partial evidence or a record with no positive observation sample, an address
// set that is missing or not IP addresses, or a scan result that was not
// itself compatible. Fresh evidence is still compared against a fresh
// deployment-host observation.
func validateTargetEvidence(target string, evidence *models.VLESSTargetScanEvidence) error {
	if evidence == nil {
		return nil
	}
	if err := validateEvidenceIdentity(target, evidence); err != nil {
		return err
	}
	scannedAt, err := time.Parse(time.RFC3339, evidence.ScannedAt)
	if err != nil {
		return errors.New("scan evidence has no valid measurement time")
	}
	if err := validateTargetEvidenceFreshness(evidence, scannedAt); err != nil {
		return err
	}
	if err := validateTargetEvidenceUsability(evidence); err != nil {
		return err
	}
	return validateEvidenceAddressList(evidence.ResolvedIPs)
}

func validateEvidenceIdentity(target string, evidence *models.VLESSTargetScanEvidence) error {
	evidenceDomain := strings.TrimSuffix(strings.TrimSpace(evidence.Domain), ".")
	if !strings.EqualFold(evidenceDomain, target) {
		return fmt.Errorf("scan evidence is for %q, not the selected target %q", evidence.Domain, target)
	}
	if _, ok := deploymentHostEvidenceScopes[evidence.Scope]; !ok {
		return errors.New("scan evidence was not measured from the deployment host")
	}
	return nil
}

func validateTargetEvidenceUsability(evidence *models.VLESSTargetScanEvidence) error {
	if evidence.Partial {
		return errors.New("scan evidence is partial and cannot authorize deployment")
	}
	if !evidenceHasPositiveObservationSample(evidence) {
		return errors.New("scan evidence has no positive observation sample")
	}
	if !evidenceCompatible(evidence) {
		return errors.New("scan evidence does not describe a compatible target")
	}
	if evidence.Compatibility != "" && evidence.Compatibility != string(scanner.CompatibilityCompatible) {
		return fmt.Errorf("scan evidence records compatibility class %q for the target", evidence.Compatibility)
	}
	return nil
}

// evidenceHasPositiveObservationSample accepts truly legacy evidence that
// predates the Phase 5 observation counters (both counters omitted). Once the
// payload claims observation samples, at least one observation and one
// positive sample within the observation count are required; an explicitly
// supplied zero or missing counter is refused.
func evidenceHasPositiveObservationSample(evidence *models.VLESSTargetScanEvidence) bool {
	if !evidence.ObservationSamplesSpecified() {
		return true
	}
	return evidence.ObservationCount > 0 && evidence.SuccessCount > 0 && evidence.SuccessCount <= evidence.ObservationCount
}

// validateTargetEvidenceFreshness refuses stale evidence: an explicit expiry
// must still be in the future and within the bounded evidence lifetime of the
// measurement time; without one, the measurement time plus the same bounded
// lifetime is the deadline.
func validateTargetEvidenceFreshness(evidence *models.VLESSTargetScanEvidence, scannedAt time.Time) error {
	now := time.Now().UTC()
	if rawExpiry := strings.TrimSpace(evidence.ExpiresAt); rawExpiry != "" {
		expiresAt, err := time.Parse(time.RFC3339, rawExpiry)
		if err != nil {
			return errors.New("scan evidence has no valid expiry time")
		}
		if !expiresAt.After(scannedAt) || expiresAt.Sub(scannedAt) > scanner.EvidenceTTL {
			return errors.New("scan evidence expiry is outside the bounded freshness window")
		}
		if !expiresAt.After(now) {
			return errors.New("scan evidence is stale (expired); run a fresh scan")
		}
		return nil
	}
	if !scannedAt.Add(scanner.EvidenceTTL).After(now) {
		return errors.New("scan evidence is stale (older than the bounded freshness window); run a fresh scan")
	}
	return nil
}

func validateEvidenceAddressList(addresses []string) error {
	if len(addresses) == 0 {
		return errors.New("scan evidence carries no resolved address set")
	}
	for _, raw := range addresses {
		if _, err := netip.ParseAddr(strings.TrimSpace(raw)); err != nil {
			return fmt.Errorf("scan evidence carries an invalid resolved address %q", raw)
		}
	}
	return nil
}

func findScanResult(report *scanner.ScanReport, target string) *scanner.ScanResult {
	for i := range report.Results {
		if strings.EqualFold(strings.TrimSuffix(strings.TrimSpace(report.Results[i].Domain), "."), target) {
			return &report.Results[i]
		}
	}
	return nil
}

// evidenceCompatible keeps the evidence predicate: an ok status whose
// negotiation measured TLS 1.3, ALPN h2 and an accepted key-exchange group.
// The group is classical X25519, accepted by both profiles; the hybrid group
// the modern_pq profile also accepts; or, for a modern_pq deployment-host
// measurement, an explicitly recorded unobserved group (the host stack's
// default group list cannot name the hybrid offer's choice).
func evidenceCompatible(evidence *models.VLESSTargetScanEvidence) bool {
	if evidence == nil {
		return false
	}
	return evidence.Status == "ok" && evidence.NegotiationMeasured && evidence.TLS13 && evidence.ALPNH2 &&
		acceptedGroup(evidence.EngineProfile, evidence.X25519, evidence.PQCapable, evidence.GroupUnobserved)
}

func targetResultCompatible(result *scanner.ScanResult) bool {
	if result == nil {
		return false
	}
	return result.Status == "ok" && result.NegotiationMeasured && result.TLS13 &&
		result.ALPNH2 && result.ALPN == "h2" &&
		acceptedGroup(result.EngineProfile, result.X25519, result.PQCapable, result.GroupUnobserved)
}

// acceptedGroup is the one accepted-key-exchange decision shared by the
// evidence and fresh-observation predicates: classical X25519, the modern
// hybrid group, or an explicit unobserved group recorded for modern_pq.
func acceptedGroup(profile string, x25519 bool, pq *bool, unobserved bool) bool {
	return x25519 || pqCapable(pq) ||
		(unobserved && profile == scanner.EngineProfileModernPQ)
}

// pqCapable reports the descriptive hybrid-group observation when a probe
// recorded one; it is the modern_pq profile's accepted alternative to X25519.
func pqCapable(observed *bool) bool {
	return observed != nil && *observed
}

func targetFailureReason(result *scanner.ScanResult) string {
	if strings.TrimSpace(result.Reason) != "" {
		return result.Reason
	}
	switch {
	case !result.NegotiationMeasured || result.Status == "tls_failed":
		return "TLS negotiation failed"
	case !result.TLS13:
		return "requires TLS 1.3"
	case !result.X25519:
		return "requires X25519 key exchange"
	case !result.ALPNH2:
		return "requires ALPN h2 negotiation"
	default:
		return "target is not compatible"
	}
}

// canonicalTargetIPs returns the canonical sorted IPv4/IPv6 address set using
// the scanner's own normalization, so evidence and fresh observations are
// deduplicated and ordered identically.
func canonicalTargetIPs(addresses []string) []string {
	return scanner.CanonicalIPStrings(addresses)
}

func equalStringSlices(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

// extractVLESSTargetEvidence returns the scan evidence carried by the install
// request's vless_options, if any.
func extractVLESSTargetEvidence(vo any) *models.VLESSTargetScanEvidence {
	switch opt := vo.(type) {
	case *models.VLESSInstallOptions:
		if opt != nil {
			return opt.ScanEvidence
		}
	case models.VLESSInstallOptions:
		return opt.ScanEvidence
	}
	return nil
}
