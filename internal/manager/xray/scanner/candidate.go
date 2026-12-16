package scanner

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// deploymentSessionUnavailableReason names a transient SSH session-capacity
// refusal, which is reported for the affected candidate instead of aborting
// the scan as helper loss.
const deploymentSessionUnavailableReason = "deployment host session capacity unavailable"

type candidateGeo struct {
	serverCountry string
	candCountry   string
	serverASN     uint32
	candASN       uint32
	reason        string
}

func scanDeploymentCandidate(parent context.Context, domain string, serverIP netip.Addr, opts ScannerOptions) ScanResult {
	var inventoryUnsupported []string
	if opts.AdmitCandidate != nil {
		admission, err := opts.AdmitCandidate(parent)
		if err != nil {
			return classifyAdmissionFailure(parent, domain, err)
		}
		if admission.Release != nil {
			defer admission.Release()
		}
		opts.Excluded = admission.Excluded
		inventoryUnsupported = admission.UnsupportedFamilies
	}
	ctx, cancel := context.WithTimeout(parent, opts.Timeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return ScanResult{Domain: domain, Status: "canceled", Reason: err.Error()}
	}
	observation, err := opts.Deployment.Resolve(ctx, domain)
	if err != nil {
		return classifyResolutionFailure(ctx, parent, domain, err)
	}
	return evaluateCandidate(ctx, parent, domain, serverIP, observation, inventoryUnsupported, opts)
}

func classifyAdmissionFailure(parent context.Context, domain string, err error) ScanResult {
	if errors.Is(err, ssh.ErrProviderAbsent) || errors.Is(err, ErrDeploymentProbeUnavailable) {
		return ScanResult{Domain: domain, cause: err}
	}
	if errors.Is(err, ssh.ErrSessionUnavailable) {
		return ScanResult{Domain: domain, Status: "measurement_unavailable", Reason: deploymentSessionUnavailableReason}
	}
	if parent.Err() != nil {
		return ScanResult{Domain: domain, Status: "canceled", Reason: parent.Err().Error()}
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return ScanResult{Domain: domain, Status: "canceled", Reason: err.Error()}
	}
	return ScanResult{Domain: domain, cause: fmt.Errorf("%w: candidate admission failed", ErrDeploymentProbeUnavailable)}
}

func evaluateCandidate(ctx, parent context.Context, domain string, serverIP netip.Addr, observation ResolveObservation, inventoryUnsupported []string, opts ScannerOptions) ScanResult {
	if err := observation.Validate(); err != nil {
		return ScanResult{Domain: domain, Status: "dns_failed", Reason: errCandidateDNS.Error()}
	}
	if len(observation.UnresolvedFamilies()) > 0 {
		return ScanResult{Domain: domain, Status: "dns_failed", Reason: errCandidateDNS.Error()}
	}
	unsupported := observation.UnsupportedFamilies()
	if len(observation.Addresses) == 0 {
		return candidateWithoutAddresses(domain, unsupported)
	}
	if contradictsInventoryFamilies(observation.Addresses, inventoryUnsupported) {
		return ScanResult{
			Domain:              domain,
			Status:              "rejected_destination",
			Reason:              "managed exclusions are incomplete for an address family reported unavailable during inventory",
			UnsupportedFamilies: unsupported,
		}
	}
	addresses, rejected := admittedCandidateAddresses(domain, observation, opts.Excluded)
	if rejected != nil {
		return *rejected
	}
	resolvedIPs := addrStrings(canonicalAddrSet(addresses))
	geo, geoRejected, passed := geoCheckedCandidate(domain, serverIP, addresses, resolvedIPs, unsupported, opts)
	if !passed {
		return geoRejected
	}
	return measuredCandidate(ctx, parent, domain, addresses, resolvedIPs, geo, unsupported, opts)
}

// contradictsInventoryFamilies refuses a candidate that now resolves an
// address in a family the managed-exclusion inventory reported unavailable:
// its exclusions for that family were never built, so dialing it would skip
// the managed-infrastructure boundary.
func contradictsInventoryFamilies(addresses []netip.Addr, inventoryUnsupported []string) bool {
	for _, address := range addresses {
		if slices.Contains(inventoryUnsupported, addressFamilyLabel(address)) {
			return true
		}
	}
	return false
}

func candidateWithoutAddresses(domain string, families []string) ScanResult {
	if len(families) > 0 {
		return ScanResult{
			Domain:              domain,
			Status:              "family_unsupported",
			Reason:              unsupportedFamiliesReason(families),
			UnsupportedFamilies: families,
		}
	}
	return ScanResult{Domain: domain, Status: "dns_failed", Reason: errCandidateDNS.Error()}
}

func admittedCandidateAddresses(domain string, observation ResolveObservation, excluded []netip.Prefix) ([]netip.Addr, *ScanResult) {
	addresses, status, reason := admitResolvedAddresses(observation.Addresses, excluded)
	if status == "" {
		return addresses, nil
	}
	return nil, &ScanResult{
		Domain:              domain,
		Status:              status,
		Reason:              reason,
		UnsupportedFamilies: observation.UnsupportedFamilies(),
	}
}

func geoCheckedCandidate(domain string, serverIP netip.Addr, addresses []netip.Addr, resolvedIPs []string, unsupported []string, opts ScannerOptions) (candidateGeo, ScanResult, bool) {
	geoAddress := geoRepresentative(addresses)
	passed, serverCountry, candCountry, serverASN, candASN, reason := opts.GeoDB.ValidateGeoProximity(serverIP.AsSlice(), geoAddress.AsSlice())
	geo := candidateGeo{serverCountry: serverCountry, candCountry: candCountry, serverASN: serverASN, candASN: candASN, reason: reason}
	if passed {
		return geo, ScanResult{}, true
	}
	return geo, ScanResult{
		Domain:              domain,
		ResolvedIPs:         resolvedIPs,
		Country:             candCountry,
		ASN:                 candASN,
		Status:              "rejected_geo_mismatch",
		Reason:              reason,
		UnsupportedFamilies: unsupported,
	}, false
}

func measuredCandidate(ctx, parent context.Context, domain string, addresses []netip.Addr, resolvedIPs []string, geo candidateGeo, unsupported []string, opts ScannerOptions) ScanResult {
	tested := testedCandidateAddresses(addresses)
	measurements, cause, rejected, canceled := measureDeploymentAddresses(ctx, parent, domain, tested, opts)
	if cause != nil {
		return ScanResult{Domain: domain, cause: cause}
	}
	if rejected {
		return ScanResult{Domain: domain, Status: "rejected_destination", Reason: errUnsafeDestination.Error()}
	}
	if canceled {
		result := canceledCandidateResult(domain, measurements, unsupported)
		result.ResolvedIPs = resolvedIPs
		return result
	}
	result := aggregateCandidate(domain, geo.serverCountry, geo.candCountry, geo.serverASN, geo.candASN, geo.reason, measurements, addresses, unsupported)
	result.ResolvedIPs = resolvedIPs
	return result
}

// testedCandidateAddresses bounds how many admitted addresses one candidate
// measures. When the resolver returned both families, one address from each is
// reserved before the remaining budget is filled in resolver order, so four
// IPv4 answers cannot eliminate the IPv6 observation. Single-family lists and
// lists within the cap keep their resolver order.
func testedCandidateAddresses(addresses []netip.Addr) []netip.Addr {
	if len(addresses) <= maxMeasuredAddresses {
		return addresses
	}
	v4 := firstAddressOfFamily(addresses, netip.Addr.Is4)
	v6 := firstAddressOfFamily(addresses, netip.Addr.Is6)
	if !v4.IsValid() || !v6.IsValid() {
		return addresses[:maxMeasuredAddresses]
	}
	selected := make([]netip.Addr, 0, maxMeasuredAddresses)
	selected = append(selected, v4, v6)
	for _, address := range addresses {
		if len(selected) == maxMeasuredAddresses {
			break
		}
		if address == v4 || address == v6 {
			continue
		}
		selected = append(selected, address)
	}
	return selected
}

func firstAddressOfFamily(addresses []netip.Addr, matches func(netip.Addr) bool) netip.Addr {
	for _, address := range addresses {
		if matches(address) {
			return address
		}
	}
	return netip.Addr{}
}

func canceledCandidateResult(domain string, measurements []AddressMeasurement, unsupported []string) ScanResult {
	return ScanResult{
		Domain:              domain,
		Status:              "canceled",
		Reason:              "measurement canceled",
		Addresses:           measurements,
		SampleCount:         countAttempts(measurements),
		PassedGeoFilter:     true,
		UnsupportedFamilies: unsupported,
	}
}

func classifyResolutionFailure(ctx, parent context.Context, domain string, err error) ScanResult {
	if errors.Is(err, ssh.ErrProviderAbsent) || errors.Is(err, ErrDeploymentProbeUnavailable) {
		return ScanResult{Domain: domain, cause: err}
	}
	if errors.Is(err, ssh.ErrSessionUnavailable) {
		return ScanResult{Domain: domain, Status: "measurement_unavailable", Reason: deploymentSessionUnavailableReason}
	}
	if errors.Is(err, errCandidateDNS) {
		return ScanResult{Domain: domain, Status: "dns_failed", Reason: errCandidateDNS.Error()}
	}
	if parent.Err() != nil {
		return ScanResult{Domain: domain, Status: "canceled", Reason: parent.Err().Error()}
	}
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return ScanResult{Domain: domain, Status: "dns_failed", Reason: errCandidateDNS.Error()}
	}
	return ScanResult{Domain: domain, Status: "dns_failed", Reason: errCandidateDNS.Error()}
}

func admitResolvedAddresses(raw []netip.Addr, excluded []netip.Prefix) ([]netip.Addr, string, string) {
	if len(raw) == 0 || len(raw) > maxDNSAnswers {
		return nil, "dns_failed", errCandidateDNS.Error()
	}
	seen := make(map[netip.Addr]bool, len(raw))
	admitted := make([]netip.Addr, 0, len(raw))
	for _, address := range raw {
		if address.Is4In6() {
			address = address.Unmap()
		}
		if !DestinationAllowed(address, excluded) {
			return nil, "rejected_destination", errUnsafeDestination.Error()
		}
		if seen[address] {
			continue
		}
		seen[address] = true
		admitted = append(admitted, address)
	}
	if len(admitted) == 0 {
		return nil, "dns_failed", errCandidateDNS.Error()
	}
	return admitted, "", ""
}

func geoRepresentative(addresses []netip.Addr) netip.Addr {
	for _, address := range addresses {
		if address.Is4() {
			return address
		}
	}
	return addresses[0]
}

func measureDeploymentAddresses(ctx, parent context.Context, domain string, addresses []netip.Addr, opts ScannerOptions) ([]AddressMeasurement, error, bool, bool) {
	deadline, hasDeadline := ctx.Deadline()
	measurements := make([]AddressMeasurement, 0, len(addresses))
	for _, address := range addresses {
		// The address handed to the helper is the same literal address that
		// passed the admission check; it is rechecked here immediately before
		// the measurement request.
		if !DestinationAllowed(address, opts.Excluded) {
			return measurements, nil, true, false
		}
		if parent.Err() != nil {
			return interruptedMeasurements(measurements, address, "canceled", "measurement canceled", true)
		}
		timeout, ok := remainingMeasureTimeout(opts.Timeout, deadline, hasDeadline)
		if !ok {
			return interruptedMeasurements(measurements, address, "unavailable", "deployment-host measurement timed out", false)
		}
		measurement, err := opts.Deployment.Measure(ctx, domain, address, timeout)
		if err != nil {
			return handleMeasurementError(measurements, ctx, parent, address, err)
		}
		if !validMeasurementIdentity(address, measurement) {
			return measurements, fmt.Errorf("%w: helper observation does not match the admitted address", ErrDeploymentProbeUnavailable), false, false
		}
		measurements = append(measurements, measurement)
	}
	return measurements, nil, false, false
}

func remainingMeasureTimeout(configured time.Duration, deadline time.Time, hasDeadline bool) (time.Duration, bool) {
	if !hasDeadline {
		return configured, true
	}
	remaining := time.Until(deadline)
	if remaining <= 0 {
		return 0, false
	}
	if remaining < configured {
		return remaining, true
	}
	return configured, true
}

func validMeasurementIdentity(address netip.Addr, measurement AddressMeasurement) bool {
	return measurement.Address == address.String() && measurement.Origin == OriginDeploymentHost
}

func interruptedMeasurements(measurements []AddressMeasurement, address netip.Addr, status, reason string, canceled bool) ([]AddressMeasurement, error, bool, bool) {
	measurements = append(measurements, interruptedAddress(address, status, reason))
	return measurements, nil, false, canceled
}

func handleMeasurementError(measurements []AddressMeasurement, ctx, parent context.Context, address netip.Addr, err error) ([]AddressMeasurement, error, bool, bool) {
	if errors.Is(err, ssh.ErrProviderAbsent) || errors.Is(err, ErrDeploymentProbeUnavailable) {
		return measurements, err, false, false
	}
	if errors.Is(err, ssh.ErrSessionUnavailable) {
		return interruptedMeasurements(measurements, address, "unavailable", deploymentSessionUnavailableReason, false)
	}
	if parent.Err() != nil {
		return interruptedMeasurements(measurements, address, "canceled", "measurement canceled", true)
	}
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		return interruptedMeasurements(measurements, address, "unavailable", "deployment-host measurement timed out", false)
	}
	if errors.Is(err, context.Canceled) {
		return interruptedMeasurements(measurements, address, "canceled", "measurement canceled", true)
	}
	return measurements, fmt.Errorf("%w: deployment helper failed", ErrDeploymentProbeUnavailable), false, false
}

func interruptedAddress(address netip.Addr, status, reason string) AddressMeasurement {
	return AddressMeasurement{
		Address:  address.String(),
		Family:   addressFamilyLabel(address),
		Origin:   OriginDeploymentHost,
		Status:   status,
		Attempts: 1,
		Reason:   reason,
	}
}

func countAttempts(measurements []AddressMeasurement) int {
	total := 0
	for _, measurement := range measurements {
		total += measurement.Attempts
	}
	return total
}

func aggregateCandidate(domain, serverCountry, candCountry string, serverASN, candASN uint32, geoReason string, measurements []AddressMeasurement, resolved []netip.Addr, resolverUnsupported []string) ScanResult {
	unsupported := mergeUnsupportedFamilies(resolverUnsupported, measurements)
	result := ScanResult{
		Domain:              domain,
		Country:             candCountry,
		ASN:                 candASN,
		SampleCount:         countAttempts(measurements),
		PassedGeoFilter:     true,
		Addresses:           measurements,
		UnsupportedFamilies: unsupported,
	}
	classification := classifyMeasurements(measurements, unsupported, resolved)
	result.Status = classification.status
	result.Reason = classification.reason
	if classification.hasRepresentative {
		applyRepresentative(&result, classification.representative)
	}
	if result.Status == "ok" {
		result.Reason = geoReason
		result.ProximityScore = calculateProximityScore(serverCountry, serverASN, candCountry, candASN)
	}
	return result
}

type measurementClassification struct {
	status            string
	reason            string
	representative    AddressMeasurement
	hasRepresentative bool
}

type failureStatusRule struct {
	matches []string
	status  string
}

var failureStatusRules = []failureStatusRule{
	{matches: []string{"tls_failed", "connect_failed"}, status: "tls_failed"},
	{matches: []string{"unavailable"}, status: "measurement_unavailable"},
	{matches: []string{"canceled"}, status: "canceled"},
}

func classifyMeasurements(measurements []AddressMeasurement, unsupported []string, resolved []netip.Addr) measurementClassification {
	_, fastest, hasOK := summarizeOKMeasurements(measurements)
	if hasOK {
		// A positive observation is only overridden by a proved
		// incompatibility. An unmeasured or timed-out address is missing
		// coverage, not a rejection, so the candidate keeps its positive
		// representative as partial evidence.
		if classification, ok := classifyConclusiveIncompatibility(measurements); ok {
			return classification
		}
		return classifyPositiveSamples(measurements, resolved, unsupported, fastest)
	}
	if classification, ok := classifyFailedMeasurements(measurements); ok {
		return classification
	}
	if len(measurements) == 0 {
		return measurementClassification{status: "measurement_unavailable", reason: "deployment host returned no observation"}
	}
	if countMeasurementStatus(measurements, "family_unsupported") == len(measurements) {
		return measurementClassification{
			status:            "family_unsupported",
			reason:            unsupportedFamiliesReason(unsupported),
			representative:    measurements[0],
			hasRepresentative: true,
		}
	}
	return selectedMeasurement("measurement_unavailable", measurements[0])
}

// affirmativeTLSFailureTokens name the tls_failed observations that reject an
// endpoint before any TLS negotiation completed. These are explicit verifier
// outcomes, not absent evidence; timeouts, generic peer alerts, host
// limitations and inconclusive retries are deliberately absent and remain
// incomplete evidence when a sibling address is compatible.
var affirmativeTLSFailureTokens = []string{"cert_verification_failed"}

// classifyConclusiveIncompatibility reports an observation that proved the
// endpoint does not offer the compatible profile: either an affirmative
// pre-negotiation verifier rejection (an expired, untrusted or wrong-host
// certificate) or a completed TLS negotiation that measured an incompatible
// version or ALPN. Dial failures, handshake timeouts, generic alerts and
// inconclusive retries measured no incompatibility and do not qualify.
func classifyConclusiveIncompatibility(measurements []AddressMeasurement) (measurementClassification, bool) {
	for _, measurement := range measurements {
		if !conclusiveTLSFailure(measurement) {
			continue
		}
		return selectedMeasurement("tls_failed", measurement), true
	}
	return measurementClassification{}, false
}

func conclusiveTLSFailure(measurement AddressMeasurement) bool {
	if measurement.Status != "tls_failed" {
		return false
	}
	if slices.Contains(affirmativeTLSFailureTokens, measurement.Failure) {
		return true
	}
	return measurement.NegotiationMeasured && !measurement.CurveInconclusive
}

func classifyPositiveSamples(measurements []AddressMeasurement, resolved []netip.Addr, unsupported []string, fastest AddressMeasurement) measurementClassification {
	result := measurementClassification{status: "ok", representative: fastest, hasRepresentative: true}
	if !completeDestinationObservation(measurements, resolved) {
		result.status = "partial_evidence"
		result.reason = fmt.Sprintf("incomplete destination evidence: %d of %d resolved addresses positively compatible", positiveObservationCount(measurements, resolved), len(canonicalAddrSet(resolved)))
	} else if len(unsupported) > 0 {
		// All returned addresses were measured, but unavailable sockets can
		// prevent a family's DNS lookup. That does not prove DNS absence.
		result.status = "partial_evidence"
		result.reason = "incomplete destination evidence: DNS coverage unverified for an unavailable address family"
	}
	return result
}

// completeDestinationObservation requires the exact canonical resolved
// address set to equal the set of positively compatible per-address
// observations. Identities, not counts, decide coverage: skipped, unsupported
// or inconclusive observations never stand in for a compatible endpoint.
func completeDestinationObservation(measurements []AddressMeasurement, resolved []netip.Addr) bool {
	resolvedSet := canonicalAddrSet(resolved)
	if len(resolvedSet) == 0 {
		return false
	}
	positive := make(map[netip.Addr]struct{}, len(resolvedSet))
	for _, measurement := range measurements {
		if measurement.Status != "ok" {
			continue
		}
		address, err := netip.ParseAddr(measurement.Address)
		if err != nil {
			return false
		}
		address = address.Unmap()
		if !slices.Contains(resolvedSet, address) {
			return false
		}
		positive[address] = struct{}{}
	}
	if len(positive) != len(resolvedSet) {
		return false
	}
	for _, address := range resolvedSet {
		if _, observed := positive[address]; !observed {
			return false
		}
	}
	return true
}

func positiveObservationCount(measurements []AddressMeasurement, resolved []netip.Addr) int {
	resolvedSet := canonicalAddrSet(resolved)
	positive := map[netip.Addr]struct{}{}
	for _, measurement := range measurements {
		if measurement.Status != "ok" {
			continue
		}
		if address, err := netip.ParseAddr(measurement.Address); err == nil {
			address = address.Unmap()
			if slices.Contains(resolvedSet, address) {
				positive[address] = struct{}{}
			}
		}
	}
	return len(positive)
}

func summarizeOKMeasurements(measurements []AddressMeasurement) (int, AddressMeasurement, bool) {
	count := 0
	var fastest AddressMeasurement
	hasFastest := false
	for _, measurement := range measurements {
		if measurement.Status != "ok" {
			continue
		}
		count++
		if !hasFastest || totalIsFaster(measurement, fastest) {
			fastest, hasFastest = measurement, true
		}
	}
	return count, fastest, hasFastest
}

func classifyFailedMeasurements(measurements []AddressMeasurement) (measurementClassification, bool) {
	for _, rule := range failureStatusRules {
		if measurement, ok := firstMeasurementWithStatus(measurements, rule.matches); ok {
			return selectedMeasurement(rule.status, measurement), true
		}
	}
	return measurementClassification{}, false
}

func firstMeasurementWithStatus(measurements []AddressMeasurement, statuses []string) (AddressMeasurement, bool) {
	for _, measurement := range measurements {
		if slices.Contains(statuses, measurement.Status) {
			return measurement, true
		}
	}
	return AddressMeasurement{}, false
}

func countMeasurementStatus(measurements []AddressMeasurement, status string) int {
	count := 0
	for _, measurement := range measurements {
		if measurement.Status == status {
			count++
		}
	}
	return count
}

func selectedMeasurement(status string, measurement AddressMeasurement) measurementClassification {
	reason := measurement.Reason
	if reason == "" {
		reason = "deployment-host measurement failed"
	}
	return measurementClassification{status: status, reason: reason, representative: measurement, hasRepresentative: true}
}

func totalIsFaster(candidate, current AddressMeasurement) bool {
	candidateTotal, ok := totalDuration(candidate)
	if !ok {
		return false
	}
	currentTotal, ok := totalDuration(current)
	if !ok {
		return true
	}
	return candidateTotal < currentTotal
}

func totalDuration(measurement AddressMeasurement) (int64, bool) {
	if measurement.ConnectMS == nil || measurement.TLSMS == nil {
		return 0, false
	}
	return *measurement.ConnectMS + *measurement.TLSMS, true
}

func applyRepresentative(result *ScanResult, representative AddressMeasurement) {
	result.TLS13 = representative.TLS13
	result.Curve = representative.Curve
	result.X25519 = representative.X25519
	result.ALPN = representative.ALPN
	result.ALPNH2 = representative.ALPNH2
	result.NegotiationMeasured = representative.NegotiationMeasured
	result.CurveInconclusive = representative.CurveInconclusive
	if representative.NegotiationMeasured {
		if total, ok := totalDuration(representative); ok {
			result.RTTMS = &total
		}
	}
}

func mergeUnsupportedFamilies(resolver []string, measurements []AddressMeasurement) []string {
	merged := make([]string, 0, len(resolver))
	for _, family := range resolver {
		if !containsString(merged, family) {
			merged = append(merged, family)
		}
	}
	for _, measurement := range measurements {
		if measurement.Status == "family_unsupported" && !containsString(merged, measurement.Family) {
			merged = append(merged, measurement.Family)
		}
	}
	return merged
}
