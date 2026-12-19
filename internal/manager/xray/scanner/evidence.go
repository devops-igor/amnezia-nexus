package scanner

import (
	"context"
	"errors"
	"sort"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/geodb"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// ScanDeadlineExceededReason is the scan report reason when the whole-scan
// budget stopped native measurement instead of the candidate or a helper.
const ScanDeadlineExceededReason = "scan_deadline_exceeded"

// Bounded observation series for the deployment-host scan path. A scan
// measures each admitted address this fixed number of times, sequentially
// under the existing per-candidate deadline and concurrency semantics; there
// is no background repetition or unbounded retry.
const (
	observationSamples    = 3
	maxObservationSamples = 5
	// EvidenceTTL bounds how long persisted scan evidence stays fresh. It is
	// the one value shared with the database cache and revalidation.
	EvidenceTTL = models.SNIEvidenceTTL
)

// observationSummary is the evidence summary one candidate (or address
// series) carries for ranking and presentation. SuccessRate is
// SuccessCount/ObservationCount when at least one observation completed.
// Durations are the deployment-host connect+TLS totals in milliseconds over
// the positively validated observations; absent when none completed.
type observationSummary struct {
	ObservationCount int
	SuccessCount     int
	Partial          bool
	MedianMS         *int64
	MinMS            *int64
	MaxMS            *int64
	MeasuredAt       time.Time
}

// observationSuccessful reports whether one observation positively validated
// the profile: a completed negotiation carrying every required criterion and
// staying within the profile's chain budget.
func observationSuccessful(profile string, measurement AddressMeasurement) bool {
	if measurement.Status != "ok" || missingRequiredEvidence(profile, measurement) != "" {
		return false
	}
	return !exceedsProfileChainLimit(profile, measurement.CertChainBytes)
}

// summarizeObservationSeries aggregates bounded observations of one candidate.
// It counts observations and positive results, keeps the latest observation
// time and computes median/min/max over positive observation durations.
func summarizeObservationSeries(profile string, observations []AddressMeasurement, incomplete bool) observationSummary {
	summary := observationSummary{Partial: incomplete}
	durations := make([]int64, 0, len(observations))
	for _, measurement := range observations {
		if measurement.UnissuedInterruption {
			// A marker appended before another Measure call is not an
			// observed sample: it stays diagnostic only.
			continue
		}
		summary.ObservationCount++
		if !measurement.MeasuredAt.IsZero() && measurement.MeasuredAt.After(summary.MeasuredAt) {
			summary.MeasuredAt = measurement.MeasuredAt.UTC()
		}
		if !observationSuccessful(profile, measurement) {
			continue
		}
		summary.SuccessCount++
		if total, ok := totalDuration(measurement); ok {
			durations = append(durations, total)
		}
	}
	summary.MedianMS, summary.MinMS, summary.MaxMS = durationStatistics(durations)
	return summary
}

// summarizeSeries combines per-address observation series into one candidate
// summary. Any series cut short marks the candidate evidence partial.
func summarizeSeries(profile string, series []addressObservationSeries) observationSummary {
	var combined observationSummary
	observations := make([]AddressMeasurement, 0, len(series)*observationSamples)
	for _, entry := range series {
		observations = append(observations, entry.observations...)
		if entry.incomplete {
			combined.Partial = true
		}
	}
	summary := summarizeObservationSeries(profile, observations, combined.Partial)
	return summary
}

// tunneledEvidenceSummary derives the single-observation evidence summary of
// the tunneled revalidation path. That path performs one bounded fresh probe
// per address and is never a recommendation scan; its record still carries the
// same additive summary fields as the deployment-host path.
func tunneledEvidenceSummary(profile string, probe ProbeResult, status string) observationSummary {
	measurement := probeMeasurement("", probe)
	summary := summarizeObservationSeries(profile, []AddressMeasurement{measurement}, status == "partial_evidence")
	if summary.MeasuredAt.IsZero() {
		summary.MeasuredAt = time.Now().UTC()
	}
	if summary.SuccessCount > 0 {
		if duration := probeDuration(probe); duration != nil {
			median := *duration
			minimum := median
			maximum := median
			summary.MedianMS, summary.MinMS, summary.MaxMS = &median, &minimum, &maximum
		}
	}
	return summary
}

// durationStatistics returns the median, minimum and maximum of the observed
// durations. An even count uses the mean of the two middle values.
func durationStatistics(durations []int64) (median, minMS, maxMS *int64) {
	if len(durations) == 0 {
		return nil, nil, nil
	}
	sorted := append([]int64(nil), durations...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	mid := sorted[len(sorted)/2]
	if len(sorted)%2 == 0 {
		mid = (sorted[len(sorted)/2-1] + sorted[len(sorted)/2]) / 2
	}
	lo, hi := sorted[0], sorted[len(sorted)-1]
	return &mid, &lo, &hi
}

func applyObservationSummary(result *ScanResult, summary observationSummary) {
	result.ObservationCount = summary.ObservationCount
	result.SuccessCount = summary.SuccessCount
	if summary.ObservationCount > 0 {
		result.SuccessRate = float64(summary.SuccessCount) / float64(summary.ObservationCount)
	}
	result.MedianMS = summary.MedianMS
	result.MinMS = summary.MinMS
	result.MaxMS = summary.MaxMS
	if !summary.MeasuredAt.IsZero() {
		result.MeasuredAt = summary.MeasuredAt
	}
	if summary.Partial {
		result.Partial = true
	}
}

// addressObservationSeries is one admitted address's bounded observation
// series and the single aggregated observation row the classification code
// evaluates. incomplete marks a series the deadline or cancellation cut short.
type addressObservationSeries struct {
	measurement  AddressMeasurement
	observations []AddressMeasurement
	incomplete   bool
	// deadlineStop marks a series stopped by the whole-scan deadline.
	deadlineStop bool
}

// wholeScanDeadlineStopped reports whether native measurement for this row was
// stopped by the whole-scan deadline. Only the non-wire marker carries it, so
// a helper timeout, candidate timer or partial flag alone never qualifies.
func wholeScanDeadlineStopped(result ScanResult) bool {
	return errors.Is(result.cause, context.DeadlineExceeded)
}

// seriesDeadlineStopped reports whether any address series of one candidate
// was cut short by the whole-scan deadline.
func seriesDeadlineStopped(series []addressObservationSeries) bool {
	for _, entry := range series {
		if entry.deadlineStop {
			return true
		}
	}
	return false
}

// scanResultCountsAsPartialEvidence reports whether one result contributes
// partial evidence to the aggregate scan outcome. A canceled row keeps its
// failed-report classification unless the whole-scan deadline marker stopped
// it after at least one settled positive observation.
func scanResultCountsAsPartialEvidence(result ScanResult) bool {
	if result.Status == "partial_evidence" || (result.Partial && result.Status != "canceled") {
		return true
	}
	return wholeScanDeadlineStopped(result) && result.SuccessCount > 0
}

// scanResultRetainsEvidence reports whether one result settled a positive
// observation or a conclusive compatibility verdict. An individually partial
// or unknown row establishes neither.
func scanResultRetainsEvidence(result ScanResult) bool {
	if result.SuccessCount > 0 {
		return true
	}
	if result.Compatibility == CompatibilityCompatible || result.Compatibility.Rejected() {
		return true
	}
	return result.Status == "rejected_destination"
}

// wholeBudgetOutcome derives the aggregate outcome for a report where at
// least one row carries the whole-scan deadline marker. The cutoff is partial
// when any retained row settled a positive observation or conclusive verdict,
// regardless of row-level partial flags or partial-evidence counters, and
// failed when no retained row did. Reports without the marker are not handled
// here and keep their existing classification.
func wholeBudgetOutcome(results []ScanResult) (Outcome, bool) {
	stopped, retainsEvidence := false, false
	for _, result := range results {
		if wholeScanDeadlineStopped(result) {
			stopped = true
		}
		if scanResultRetainsEvidence(result) {
			retainsEvidence = true
		}
	}
	if !stopped {
		return "", false
	}
	if retainsEvidence {
		return OutcomePartial, true
	}
	return OutcomeFailed, true
}

// scanReportReason names the reason a non-measured report was produced: the
// whole-scan deadline when the marker stopped native work, otherwise empty so
// existing report reasons stay untouched.
func scanReportReason(outcome Outcome, results []ScanResult) string {
	if outcome == OutcomeMeasured {
		return ""
	}
	for _, result := range results {
		if wholeScanDeadlineStopped(result) {
			return ScanDeadlineExceededReason
		}
	}
	return ""
}

// aggregateObservationSeries folds one address's bounded observations into a
// single AddressMeasurement carrying the strongest evidence precedence used by
// the candidate classifier: conclusive chain-budget or TLS incompatibility,
// then a completed handshake missing a required criterion, then the fastest
// positively validated handshake, then the strongest failure class.
func aggregateObservationSeries(profile string, observations []AddressMeasurement) AddressMeasurement {
	if len(observations) == 0 {
		return AddressMeasurement{}
	}
	representative := selectSeriesRepresentative(profile, observations)
	aggregated := representative
	attempts := 0
	for _, measurement := range observations {
		if measurement.UnissuedInterruption {
			continue
		}
		attempts += measurement.Attempts
		if !measurement.MeasuredAt.IsZero() && measurement.MeasuredAt.After(aggregated.MeasuredAt) {
			aggregated.MeasuredAt = measurement.MeasuredAt.UTC()
		}
	}
	aggregated.Attempts = attempts
	return aggregated
}

func selectSeriesRepresentative(profile string, observations []AddressMeasurement) AddressMeasurement {
	checks := []func(AddressMeasurement) bool{
		func(measurement AddressMeasurement) bool {
			return measurement.Status == "ok" && exceedsProfileChainLimit(profile, measurement.CertChainBytes)
		},
		conclusiveTLSFailure,
		func(measurement AddressMeasurement) bool {
			return measurement.Status == "ok" && missingRequiredEvidence(profile, measurement) != ""
		},
		// Unproven evidence stays representative even beside a positive
		// sample: a terminal helper refusal, an interrupted observation or
		// an inconclusive attribution must not be dropped into compatibility.
		func(measurement AddressMeasurement) bool {
			return unprovenObservation(profile, measurement)
		},
	}
	for _, check := range checks {
		if representative, ok := firstMatchingObservation(observations, check); ok {
			return representative
		}
	}
	if representative, ok := fastestSuccessfulObservation(profile, observations); ok {
		return representative
	}
	for _, statuses := range [][]string{{"tls_failed", "connect_failed"}, {"unavailable"}, {"canceled"}, {"family_unsupported"}} {
		if representative, ok := firstObservationWithStatus(observations, statuses); ok {
			return representative
		}
	}
	return observations[0]
}

// unprovenObservation reports an observation that established no capability
// verdict (unknown capability): a terminal helper limitation, an interrupted or
// unattributed exchange, or a completed handshake with a required criterion
// unmeasured. It is preserved over positive samples rather than dropped.
func unprovenObservation(profile string, measurement AddressMeasurement) bool {
	return measurementCompatibility(profile, measurement) == CompatibilityUnknownCapability
}

func firstMatchingObservation(observations []AddressMeasurement, matches func(AddressMeasurement) bool) (AddressMeasurement, bool) {
	for _, measurement := range observations {
		if matches(measurement) {
			return measurement, true
		}
	}
	return AddressMeasurement{}, false
}

func fastestSuccessfulObservation(profile string, observations []AddressMeasurement) (AddressMeasurement, bool) {
	var fastest AddressMeasurement
	hasFastest := false
	for _, measurement := range observations {
		if !observationSuccessful(profile, measurement) {
			continue
		}
		if !hasFastest || totalIsFaster(measurement, fastest) {
			fastest, hasFastest = measurement, true
		}
	}
	return fastest, hasFastest
}

func firstObservationWithStatus(observations []AddressMeasurement, statuses []string) (AddressMeasurement, bool) {
	for _, status := range statuses {
		for _, measurement := range observations {
			if measurement.Status == status {
				return measurement, true
			}
		}
	}
	return AddressMeasurement{}, false
}

// EvidenceEligible reports whether a scan result may be recommended, ranked
// and persisted as usable positive evidence. A compatible, fully observed
// candidate with a positive sample and a measured duration is eligible; an
// incompatible, unknown-capability, partial, stale or sample-less result is
// never presented as a recommendation.
func EvidenceEligible(result ScanResult) bool {
	if result.Status != "ok" || result.Compatibility != CompatibilityCompatible {
		return false
	}
	if result.Partial || result.Stale {
		return false
	}
	if result.ObservationCount <= 0 || result.SuccessCount <= 0 || result.SuccessCount > result.ObservationCount {
		return false
	}
	return true
}

// calculateProximityScore records descriptive geography metadata only. It is
// never an ordering gate or a compatibility condition.
func calculateProximityScore(serverCountry string, serverASN uint32, candCountry string, candASN uint32) int {
	isCDN := geodb.IsMultiRegionCDNASN(candASN)
	sameASN := serverASN > 0 && candASN > 0 && serverASN == candASN
	sameCountry := serverCountry != "" && candCountry != "" && serverCountry == candCountry

	switch {
	case sameASN && sameCountry:
		return 100 // Same-ASN and same-country: optimal proximity
	case sameASN:
		return 90 // Same-ASN
	case sameCountry && !isCDN:
		return 80 // Same country local domain (non-CDN)
	case sameCountry && isCDN:
		return 60 // Same country CDN edge
	case isCDN:
		return 40 // Multi-region Anycast CDN fallback
	default:
		return 20 // Other allowed fallback
	}
}

// RankScanResults orders results by observed evidence and marks the best
// eligible candidate as recommended. Eligible compatible candidates with a
// positive sample and a measured duration come first, ordered by observed
// success rate descending, then median connection duration ascending (a
// missing duration sorts after an observed one), then by domain for a stable
// deterministic tie-break. Country/ASN and ProximityScore are descriptive
// metadata only and never participate. Ineligible status-ok results follow
// alphabetically, then all other outcomes alphabetically.
func RankScanResults(results []ScanResult) {
	sort.SliceStable(results, func(i, j int) bool {
		return scanResultLess(results[i], results[j])
	})
	for i := range results {
		results[i].Recommended = false
	}
	for i := range results {
		if EvidenceEligible(results[i]) {
			results[i].Recommended = true
			break
		}
	}
}

func resultBucket(result ScanResult) int {
	switch {
	case EvidenceEligible(result):
		return 0
	case result.Status == "ok":
		return 1
	default:
		return 2
	}
}

func scanResultLess(left, right ScanResult) bool {
	leftBucket, rightBucket := resultBucket(left), resultBucket(right)
	if leftBucket != rightBucket {
		return leftBucket < rightBucket
	}
	if leftBucket == 0 {
		leftRate := int64(left.SuccessCount) * int64(right.ObservationCount)
		rightRate := int64(right.SuccessCount) * int64(left.ObservationCount)
		if leftRate != rightRate {
			return leftRate > rightRate
		}
		switch {
		case left.MedianMS != nil && right.MedianMS != nil:
			if *left.MedianMS != *right.MedianMS {
				return *left.MedianMS < *right.MedianMS
			}
		case left.MedianMS != nil:
			return true
		case right.MedianMS != nil:
			return false
		}
	}
	return left.Domain < right.Domain
}
