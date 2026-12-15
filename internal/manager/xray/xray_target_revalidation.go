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

// TargetRevalidatorFn revalidates a selected SNI target before an Xray
// configuration change is applied. Nil uses the SSH-backed deployment
// environment of the server's connection. The scope is the endpoint set the
// applied configuration compiles: the target hostname and the dial network of
// every REALITY listener that dials it.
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
// compatibility check. The proof measures only the resolved addresses the
// applied configuration's dial networks can use: every endpoint the runtime
// could dial is verified, and a dial network with no usable resolved address
// is refused before any configuration change. Anything that cannot be checked
// is refused.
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
	if err := scope.validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrTargetRevalidation, err)
	}
	if evidence != nil {
		if err := validateTargetEvidence(target, evidence); err != nil {
			return fmt.Errorf("%w: %v", ErrTargetRevalidation, err)
		}
	}

	result, err := probeTargetFromDeployment(ctx, serverHost, target, scope, env)
	if err != nil {
		return err
	}
	return compareTargetEvidence(target, scope, evidence, result)
}

// usableDialResolver narrows a deployment-host resolver to the addresses the
// applied dial networks can use, so the scan probes only endpoints the runtime
// could dial and refuses a resolution that contains no such endpoint.
func usableDialResolver(scope RealityEndpointScope, resolve func(context.Context, string) ([]net.IP, error)) func(context.Context, string) ([]net.IP, error) {
	return func(ctx context.Context, host string) ([]net.IP, error) {
		ips, err := resolve(ctx, host)
		if err != nil {
			return nil, err
		}
		if err := scope.requireUsable(ips); err != nil {
			return nil, err
		}
		return scope.usableIPs(ips), nil
	}
}

// probeTargetFromDeployment runs the existing scan path for the one selected
// target and returns the fresh deployment-environment observation. The
// resolver handed to the scan is narrowed to the addresses the applied dial
// networks can use, so only usable endpoints are probed and a network with no
// usable resolved address refuses here instead of being approximated by
// another family.
func probeTargetFromDeployment(ctx context.Context, serverHost, target string, scope RealityEndpointScope, env targetRevalidationEnv) (*scanner.ScanResult, error) {
	report, err := scanner.ScanSNI(ctx, serverHost, scanner.ScannerOptions{
		Concurrency:   1,
		Timeout:       targetRevalidationTimeout,
		Domains:       []string{target},
		GeoDB:         env.geoDB,
		RootCAs:       env.rootCAs,
		DialContext:   env.dialContext,
		ResolveDomain: usableDialResolver(scope, env.resolveHost),
		// Geography is a discovery heuristic: a compatible manually entered
		// or retained target is measured by deployment DNS and TLS alone.
		SkipGeoFilter: true,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: could not revalidate target %q from the deployment host: %v", ErrTargetRevalidation, target, err)
	}
	if report.Scope != "ssh_tunneled_proximity" || report.FallbackToPanel {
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
	if len(canonicalTargetIPs(result.ResolvedIPs)) == 0 {
		return nil, fmt.Errorf("%w: target %q returned no resolved addresses from the deployment host", ErrTargetRevalidation, target)
	}
	return result, nil
}

// compareTargetEvidence checks the fresh deployment-environment observation for
// compatibility and, when the target was chosen from a scan, that its resolved
// address set is unchanged. Both sides are compared over the addresses the
// applied dial networks can use: an address family no listener can dial is not
// an endpoint of this configuration, and the list must not be empty.
func compareTargetEvidence(target string, scope RealityEndpointScope, evidence *models.VLESSTargetScanEvidence, result *scanner.ScanResult) error {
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
	scannedIPs := canonicalTargetIPs(scope.usableAddressStrings(evidence.ResolvedIPs))
	if len(scannedIPs) == 0 {
		return fmt.Errorf("%w: scan evidence for target %q carries no address the applied %s dial network can use",
			ErrTargetRevalidation, target, scope.describeNetworks())
	}
	freshIPs := canonicalTargetIPs(result.ResolvedIPs)
	if !equalStringSlices(scannedIPs, freshIPs) {
		return fmt.Errorf("%w: target %q resolved address set changed since the scan (scanned %v, deployment host resolves %v)",
			ErrTargetRevalidation, target, scannedIPs, freshIPs)
	}
	return nil
}

// validateTargetEvidence rejects evidence that cannot be compared: wrong
// domain, an origin other than the deployment host, a malformed measurement
// time, an address set that is missing or not IP addresses, or a scan result
// that was not itself compatible. Evidence is compared against a fresh
// deployment-host observation, so an age window is not used; the fresh
// observation is the authority on the target's current state.
func validateTargetEvidence(target string, evidence *models.VLESSTargetScanEvidence) error {
	if evidence == nil {
		return nil
	}
	evidenceDomain := strings.TrimSuffix(strings.TrimSpace(evidence.Domain), ".")
	if !strings.EqualFold(evidenceDomain, target) {
		return fmt.Errorf("scan evidence is for %q, not the selected target %q", evidence.Domain, target)
	}
	if evidence.Scope != "ssh_tunneled_proximity" {
		return errors.New("scan evidence was not measured from the deployment host")
	}
	if _, err := time.Parse(time.RFC3339, evidence.ScannedAt); err != nil {
		return errors.New("scan evidence has no valid measurement time")
	}
	if !evidenceCompatible(evidence) {
		return errors.New("scan evidence does not describe a compatible target")
	}
	return validateEvidenceAddressList(evidence.ResolvedIPs)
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

func evidenceCompatible(evidence *models.VLESSTargetScanEvidence) bool {
	return evidence.Status == "ok" && evidence.NegotiationMeasured &&
		evidence.TLS13 && evidence.X25519 && evidence.ALPNH2
}

func targetResultCompatible(result *scanner.ScanResult) bool {
	return result.Status == "ok" && result.NegotiationMeasured && result.TLS13 && result.X25519 && result.ALPNH2 && result.ALPN == "h2"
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
