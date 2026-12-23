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
		return canceledByParent(domain, parent, err.Error())
	}
	observation, err := opts.Deployment.Resolve(ctx, domain)
	if err != nil {
		return classifyResolutionFailure(ctx, parent, domain, err)
	}
	return evaluateCandidate(ctx, parent, domain, serverIP, observation, inventoryUnsupported, opts)
}

// canceledByParent classifies a row canceled before measurement could run. It
// carries the whole-scan deadline marker only when that parent budget stopped
// it; an ordinary caller cancellation stays an unmarked canceled row.
func canceledByParent(domain string, parent context.Context, reason string) ScanResult {
	return markWholeScanDeadline(ScanResult{Domain: domain, Status: "canceled", Reason: reason}, parent)
}

// markWholeScanDeadline attaches the non-wire whole-scan deadline marker when
// the scan parent budget stopped this row. A candidate timer, helper timeout
// or caller cancellation leaves the result unmarked.
func markWholeScanDeadline(result ScanResult, parent context.Context) ScanResult {
	if wholeScanDeadlineExpired(parent) {
		result.cause = context.DeadlineExceeded
	}
	return result
}

// wholeScanDeadlineExpired reports that the whole-scan parent budget has
// expired, including the window after its deadline passed but before the
// timer's cancellation is observed. Only the whole-scan parent is inspected,
// so a helper timeout, candidate timer or a completed run cannot become a
// whole-scan deadline stop.
func wholeScanDeadlineExpired(parent context.Context) bool {
	if parent == nil {
		return false
	}
	if errors.Is(parent.Err(), context.DeadlineExceeded) {
		return true
	}
	if parent.Err() != nil {
		return false
	}
	deadline, ok := parent.Deadline()
	return ok && !time.Now().Before(deadline)
}

func classifyAdmissionFailure(parent context.Context, domain string, err error) ScanResult {
	if errors.Is(err, ssh.ErrProviderAbsent) || errors.Is(err, ErrDeploymentProbeUnavailable) {
		return ScanResult{Domain: domain, cause: err}
	}
	if errors.Is(err, ssh.ErrSessionUnavailable) {
		return ScanResult{Domain: domain, Status: "measurement_unavailable", Reason: deploymentSessionUnavailableReason}
	}
	if parent.Err() != nil {
		return canceledByParent(domain, parent, parent.Err().Error())
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return canceledByParent(domain, parent, err.Error())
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
	// Country and ASN are descriptive metadata for the representative address;
	// they never veto a candidate that satisfies the profile's requirements.
	geo := candidateGeoMetadata(serverIP, geoRepresentative(addresses), opts.GeoDB)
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

func measuredCandidate(ctx, parent context.Context, domain string, addresses []netip.Addr, resolvedIPs []string, geo candidateGeo, unsupported []string, opts ScannerOptions) ScanResult {
	tested := testedCandidateAddresses(addresses)
	series, cause, rejected, canceled := measureDeploymentAddresses(ctx, parent, domain, tested, opts)
	if cause != nil {
		return ScanResult{Domain: domain, cause: cause}
	}
	if rejected {
		return ScanResult{Domain: domain, Status: "rejected_destination", Reason: errUnsafeDestination.Error()}
	}
	measurements := seriesMeasurements(series)
	summary := summarizeSeries(opts.EngineProfile, series)
	if canceled {
		result := canceledCandidateResult(domain, measurements, unsupported, opts.EngineProfile)
		result.ResolvedIPs = resolvedIPs
		applyObservationSummary(&result, summary)
		result.Partial = true
		if seriesDeadlineStopped(series) {
			result.cause = context.DeadlineExceeded
		}
		return result
	}
	result := aggregateCandidate(domain, geo, measurements, addresses, unsupported, opts.EngineProfile)
	result.ResolvedIPs = resolvedIPs
	applyObservationSummary(&result, summary)
	if result.Status == "partial_evidence" {
		result.Partial = true
	}
	return result
}

func seriesMeasurements(series []addressObservationSeries) []AddressMeasurement {
	measurements := make([]AddressMeasurement, 0, len(series))
	for _, entry := range series {
		measurements = append(measurements, entry.measurement)
	}
	return measurements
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

func canceledCandidateResult(domain string, measurements []AddressMeasurement, unsupported []string, profile string) ScanResult {
	return ScanResult{
		Domain:              domain,
		Status:              "canceled",
		Compatibility:       CompatibilityUnknownCapability,
		EngineProfile:       profile,
		Reason:              "measurement canceled",
		Addresses:           measurements,
		SampleCount:         countAttempts(measurements),
		UnsupportedFamilies: unsupported,
	}
}

func resolutionAbortCause(err error) bool {
	return errors.Is(err, ssh.ErrProviderAbsent) || errors.Is(err, ErrDeploymentProbeUnavailable)
}

func resolutionFailureDeadlineReason(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func classifyResolutionFailure(ctx, parent context.Context, domain string, err error) ScanResult {
	if resolutionAbortCause(err) {
		return ScanResult{Domain: domain, cause: err}
	}
	if errors.Is(err, ssh.ErrSessionUnavailable) {
		return ScanResult{Domain: domain, Status: "measurement_unavailable", Reason: deploymentSessionUnavailableReason}
	}
	if errors.Is(err, errCandidateTooManyAddresses) {
		return ScanResult{Domain: domain, Status: "dns_failed", Reason: errCandidateTooManyAddresses.Error()}
	}
	if errors.Is(err, errCandidateDNS) {
		return ScanResult{Domain: domain, Status: "dns_failed", Reason: errCandidateDNS.Error()}
	}
	if parent.Err() != nil {
		return markWholeScanDeadline(ScanResult{Domain: domain, Status: "canceled", Reason: parent.Err().Error()}, parent)
	}
	if resolutionFailureDeadlineReason(ctx, err) {
		return markWholeScanDeadline(ScanResult{Domain: domain, Status: "dns_failed", Reason: errCandidateDNS.Error()}, parent)
	}
	return ScanResult{Domain: domain, Status: "dns_failed", Reason: errCandidateDNS.Error()}
}

func admitResolvedAddresses(raw []netip.Addr, excluded []netip.Prefix) ([]netip.Addr, string, string) {
	if len(raw) == 0 {
		return nil, "dns_failed", errCandidateDNS.Error()
	}
	if len(raw) > maxDNSAnswers {
		return nil, "dns_failed", errCandidateTooManyAddresses.Error()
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

// measureDeploymentAddresses measures each admitted address with the bounded
// observation series, sequentially inside the candidate deadline. It stops at
// the first address that is rejected, fails the scan, is cut short by the
// deadline or is canceled. Each address's observations are aggregated into one
// AddressMeasurement for the existing classification rules, while the raw
// series carries the observed success rate and durations.
func measureDeploymentAddresses(ctx, parent context.Context, domain string, addresses []netip.Addr, opts ScannerOptions) ([]addressObservationSeries, error, bool, bool) {
	deadline, hasDeadline := ctx.Deadline()
	planned := opts.ObservationSamples
	if planned < 1 {
		planned = observationSamples
	}
	series := make([]addressObservationSeries, 0, len(addresses))
	for _, address := range addresses {
		// The address handed to the helper is the same literal address that
		// passed the admission check; it is rechecked here immediately before
		// the measurement request.
		if !DestinationAllowed(address, opts.Excluded) {
			return series, nil, true, false
		}
		result := measureAddressObservations(ctx, parent, domain, address, deadline, hasDeadline, planned, opts)
		if len(result.observations) > 0 {
			series = append(series, addressObservationSeries{
				measurement:  aggregateObservationSeries(opts.EngineProfile, result.observations),
				observations: result.observations,
				incomplete:   result.incomplete,
				deadlineStop: result.deadlineStop,
			})
		}
		if result.cause != nil {
			return series, result.cause, false, false
		}
		if result.canceled {
			return series, nil, false, true
		}
		if result.stop {
			return series, nil, false, false
		}
	}
	return series, nil, false, false
}

type addressSeriesResult struct {
	observations []AddressMeasurement
	cause        error
	canceled     bool
	stop         bool
	// incomplete marks a series stopped before its full planned sample count
	// was observed (interruption, deadline, error or terminal unproven result).
	incomplete bool
	// deadlineStop marks a series stopped by the whole-scan deadline.
	deadlineStop bool
}

func measureAddressObservations(ctx, parent context.Context, domain string, address netip.Addr, deadline time.Time, hasDeadline bool, planned int, opts ScannerOptions) addressSeriesResult {
	observations := make([]AddressMeasurement, 0, planned)
	for performed := 0; performed < planned; performed++ {
		if wholeScanDeadlineExpired(parent) {
			// The between-calls stop is the same whole-scan deadline stop even
			// when the parent timer's cancellation has not been observed yet.
			observations = append(observations, unissuedInterruption(address, "canceled", "measurement canceled"))
			return addressSeriesResult{observations: observations, canceled: true, stop: true, incomplete: true, deadlineStop: true}
		}
		if parent.Err() != nil {
			observations = append(observations, unissuedInterruption(address, "canceled", "measurement canceled"))
			return addressSeriesResult{observations: observations, canceled: true, stop: true, incomplete: true}
		}
		timeout, ok := remainingMeasureTimeout(opts.Timeout, deadline, hasDeadline)
		if !ok {
			observations = append(observations, unissuedInterruption(address, "unavailable", "deployment-host measurement timed out"))
			return addressSeriesResult{observations: observations, stop: true, incomplete: true}
		}
		measurement, err := opts.Deployment.Measure(ctx, domain, address, timeout, opts.EngineProfile)
		if err != nil {
			return handleMeasurementError(observations, ctx, parent, address, err)
		}
		if !validMeasurementIdentity(address, measurement) {
			return addressSeriesResult{observations: observations, cause: fmt.Errorf("%w: helper observation does not match the admitted address", ErrDeploymentProbeUnavailable), stop: true, incomplete: true}
		}
		observations = append(observations, measurement)
		// A terminal unproven observation (the helper cannot perform the
		// required TLS observation) ends measurement of this address. Its
		// evidence stays in the series, so a preceding positive sample cannot
		// turn the address into a recommendation. Other admitted addresses may
		// still be measured.
		if terminalUnprovenObservation(measurement) {
			return addressSeriesResult{observations: observations, incomplete: performed+1 < planned}
		}
	}
	return addressSeriesResult{observations: observations}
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

func handleMeasurementError(observations []AddressMeasurement, ctx, parent context.Context, address netip.Addr, err error) addressSeriesResult {
	if errors.Is(err, ssh.ErrProviderAbsent) || errors.Is(err, ErrDeploymentProbeUnavailable) {
		return addressSeriesResult{observations: observations, cause: err, stop: true, incomplete: true}
	}
	if errors.Is(err, ssh.ErrSessionUnavailable) {
		observations = append(observations, interruptedAddress(address, "unavailable", deploymentSessionUnavailableReason))
		return addressSeriesResult{observations: observations, stop: true, incomplete: true}
	}
	if wholeScanDeadlineExpired(parent) {
		observations = append(observations, interruptedAddress(address, "canceled", "measurement canceled"))
		return addressSeriesResult{observations: observations, canceled: true, stop: true, incomplete: true, deadlineStop: true}
	}
	if parent.Err() != nil {
		observations = append(observations, interruptedAddress(address, "canceled", "measurement canceled"))
		return addressSeriesResult{observations: observations, canceled: true, stop: true, incomplete: true}
	}
	if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
		observations = append(observations, interruptedAddress(address, "unavailable", "deployment-host measurement timed out"))
		return addressSeriesResult{observations: observations, stop: true, incomplete: true}
	}
	if errors.Is(err, context.Canceled) {
		observations = append(observations, interruptedAddress(address, "canceled", "measurement canceled"))
		return addressSeriesResult{observations: observations, canceled: true, stop: true, incomplete: true}
	}
	return addressSeriesResult{observations: observations, cause: fmt.Errorf("%w: deployment helper failed", ErrDeploymentProbeUnavailable), stop: true, incomplete: true}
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

// unissuedInterruption records that the series stopped before another Measure
// call was issued. It keeps the diagnostic address row without counting a
// sample or a probe attempt that never happened.
func unissuedInterruption(address netip.Addr, status, reason string) AddressMeasurement {
	measurement := interruptedAddress(address, status, reason)
	measurement.Attempts = 0
	measurement.UnissuedInterruption = true
	return measurement
}

// terminalUnprovenObservation reports a helper failure that declares the
// required TLS observation could not be performed (for example a below-3.13
// client-certificate request or truncated deciding exchange). Repeating that
// address cannot establish its capability, so the series must not measure it
// again and their aggregated evidence stays unknown rather than positive.
func terminalUnprovenObservation(measurement AddressMeasurement) bool {
	return measurement.Status == "tls_failed" &&
		failureCompatibility[measurement.Failure] == CompatibilityUnknownCapability
}

func countAttempts(measurements []AddressMeasurement) int {
	total := 0
	for _, measurement := range measurements {
		total += measurement.Attempts
	}
	return total
}

func aggregateCandidate(domain string, geo candidateGeo, measurements []AddressMeasurement, resolved []netip.Addr, resolverUnsupported []string, profile string) ScanResult {
	unsupported := mergeUnsupportedFamilies(resolverUnsupported, measurements)
	result := ScanResult{
		Domain:              domain,
		Country:             geo.candCountry,
		ASN:                 geo.candASN,
		SampleCount:         countAttempts(measurements),
		Addresses:           measurements,
		UnsupportedFamilies: unsupported,
		EngineProfile:       profile,
	}
	classification := classifyMeasurements(profile, measurements, unsupported, resolved)
	result.Status = classification.status
	result.Reason = classification.reason
	if classification.hasRepresentative {
		applyRepresentative(&result, classification.representative)
	}
	result.Compatibility = deriveCompatibility(profile, result.Status, measurements)
	if result.Status == "ok" {
		result.Reason = geo.reason
		result.ProximityScore = calculateProximityScore(geo.serverCountry, geo.serverASN, geo.candCountry, geo.candASN)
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

func classifyMeasurements(profile string, measurements []AddressMeasurement, unsupported []string, resolved []netip.Addr) measurementClassification {
	if classification, ok := classifyChainLimitIncompatibility(profile, measurements); ok {
		return classification
	}
	_, fastest, hasOK := summarizeOKMeasurements(measurements)
	if hasOK {
		// A positive observation is only overridden by a proved
		// incompatibility. An unmeasured or timed-out address is missing
		// coverage, not a rejection, so the candidate keeps its positive
		// representative as partial evidence. A required criterion the host
		// could not measure is incomplete evidence too, never compatible.
		if classification, ok := classifyConclusiveIncompatibility(measurements); ok {
			return classification
		}
		if classification, ok := classifyMissingRequiredEvidence(profile, measurements); ok {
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
// inconclusive retries measured no incompatibility and do not qualify, and a
// token the failure vocabulary maps to unknown capability is never conclusive
// even when the host recorded a completed negotiation.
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
	if failureCompatibility[measurement.Failure] == CompatibilityUnknownCapability {
		return false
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
	result.CurveIncompatible = representative.Failure == "curve_incompatible"
	result.CurveInconclusive = representative.CurveInconclusive
	result.CertFailureKind = representative.CertFailureKind
	result.CertChainBytes = representative.CertChainBytes
	result.PQCapable = representative.PQCapable
	result.GroupUnobserved = representative.GroupUnobserved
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

// Largest presented certificate chain the profile's REALITY server can mirror:
// the pinned handshake byte budget of each profile. The gate measures the
// presented chain's DER length, which is a lower-bound proxy for the mirror
// flight (TLS framing and extensions are not counted) and rejects a positively
// measured chain above the budget. A target whose chain exceeds it is
// incompatible even though TLS 1.3, ALPN and the key exchange negotiated; a
// required measurement that is absent leaves the candidate inconclusive
// (unknown capability), never compatible.
const (
	legacyMaxChainBytes   = 8 * 1024
	modernPQMaxChainBytes = 17 * 1024
)

func profileChainLimit(profile string) int {
	if profile == EngineProfileModernPQ {
		return modernPQMaxChainBytes
	}
	return legacyMaxChainBytes
}

func exceedsProfileChainLimit(profile string, chainBytes *int) bool {
	return chainBytes != nil && *chainBytes > profileChainLimit(profile)
}

func chainLimitReason(profile string, chainBytes *int) string {
	size := 0
	if chainBytes != nil {
		size = *chainBytes
	}
	return fmt.Sprintf("presented certificate chain %d bytes exceeds the %d-byte mirrored handshake budget of the %s profile",
		size, profileChainLimit(profile), profile)
}

// classifyChainLimitIncompatibility reports a measurable target whose chain
// exceeds the profile's mirrored-handshake budget. The negotiation completed,
// so this is a conclusive protocol incompatibility, not incomplete evidence.
func classifyChainLimitIncompatibility(profile string, measurements []AddressMeasurement) (measurementClassification, bool) {
	for _, measurement := range measurements {
		if measurement.Status != "ok" || !exceedsProfileChainLimit(profile, measurement.CertChainBytes) {
			continue
		}
		return measurementClassification{
			status:            "tls_failed",
			reason:            chainLimitReason(profile, measurement.CertChainBytes),
			representative:    measurement,
			hasRepresentative: true,
		}, true
	}
	return measurementClassification{}, false
}

// deriveCompatibility maps one candidate's validated observations to the
// single compatibility vocabulary. It is the only place the class is decided:
// the deployment-host measurements and the tunneled probe result are both
// normalized into AddressMeasurement first, so the class, the summary counts
// and the selection gate cannot disagree about a candidate.
//
// Precedence: a completed negotiation that proved a profile requirement
// missing, or an affirmative certificate rejection, is conclusive; a handshake
// that could not be exchanged is a transport failure; evidence that attributed
// nothing is unknown capability. A positive sample is compatible only when the
// whole destination was validated, every address carries the profile's
// required evidence and stays within the profile's handshake budget.
func deriveCompatibility(profile, status string, measurements []AddressMeasurement) Compatibility {
	switch status {
	case "ok":
		return positiveCompatibility(profile, measurements)
	case "tls_failed", "connect_failed":
		return compatibilityFromMeasurements(profile, measurements)
	case "partial_evidence", "family_unsupported", "measurement_unavailable", "canceled":
		return CompatibilityUnknownCapability
	case "dns_failed", "rejected_destination":
		// Destination and resolution outcomes are owned outside the
		// compatibility vocabulary; they are not folded into this enum.
		return ""
	default:
		return CompatibilityUnknownCapability
	}
}

// compatibilityFromMeasurements keeps the strongest observed class across a
// candidate's addresses: a conclusive rejection outranks a transport failure,
// which outranks evidence that attributed nothing.
func compatibilityFromMeasurements(profile string, measurements []AddressMeasurement) Compatibility {
	strongest := CompatibilityUnknownCapability
	for _, measurement := range measurements {
		class := measurementCompatibility(profile, measurement)
		if compatibilityRank(class) > compatibilityRank(strongest) {
			strongest = class
		}
	}
	return strongest
}

func compatibilityRank(class Compatibility) int {
	switch class {
	case CompatibilityProtocolIncompatible, CompatibilityCertificateFailure:
		return 3
	case CompatibilityTransportFailure:
		return 2
	case CompatibilityUnknownCapability:
		return 1
	default:
		return 0
	}
}

func measurementCompatibility(profile string, measurement AddressMeasurement) Compatibility {
	switch measurement.Status {
	case "ok":
		return okMeasurementCompatibility(profile, measurement)
	case "connect_failed":
		return CompatibilityTransportFailure
	case "tls_failed":
		return tlsFailedCompatibility(measurement)
	default:
		return CompatibilityUnknownCapability
	}
}

// probeMeasurement converts one tunneled probe observation into the same
// per-address evidence shape a deployment-host measurement produces, so both
// origins reach deriveCompatibility through one representation.
func probeMeasurement(domain string, probe ProbeResult) AddressMeasurement {
	status := "tls_failed"
	switch {
	case probe.Failure == "" && probe.Negotiated:
		status = "ok"
	case probe.Failure == "connect_timeout" || probe.Failure == "connect_failed":
		status = "connect_failed"
	}
	return AddressMeasurement{
		Address:             domain,
		Status:              status,
		Failure:             probe.Failure,
		TLS13:               probe.TLS13,
		Curve:               probe.Curve,
		X25519:              probe.X25519,
		ALPN:                probe.ALPN,
		ALPNH2:              probe.ALPN == "h2",
		NegotiationMeasured: probe.Negotiated,
		CertValid:           probe.CertValid,
		CertFailureKind:     probe.CertFailureKind,
		CertChainBytes:      probe.CertChainBytes,
		PQCapable:           probe.PQCapable,
		CurveInconclusive:   probe.CurveInconclusive,
		Attempts:            probe.Attempts,
	}
}
