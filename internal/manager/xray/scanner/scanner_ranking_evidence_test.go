package scanner

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func successfulObservation(address netip.Addr, connectMS, tlsMS int64, measuredAt time.Time) AddressMeasurement {
	measurement := deploymentOK(address, connectMS, tlsMS)
	measurement.MeasuredAt = measuredAt
	return measurement
}

func failingObservation(address netip.Addr, measuredAt time.Time) AddressMeasurement {
	measurement := deploymentConnectFailed(address, "tcp dial timed out")
	measurement.MeasuredAt = measuredAt
	return measurement
}

func TestScanSNIRepeatedObservationsSummary(t *testing.T) {
	at := func(minutes int) time.Time {
		return time.Date(2026, 12, 19, 10, minutes, 0, 0, time.UTC)
	}
	address := scanFixtureAddress

	tests := []struct {
		name            string
		observations    func() []AddressMeasurement
		wantStatus      string
		wantCompat      Compatibility
		wantSuccess     int
		wantRate        float64
		wantMedian      *int64
		wantMin         *int64
		wantMax         *int64
		wantPartial     bool
		wantRecommended bool
	}{
		{
			name: "three positive observations summarize median and spread",
			observations: func() []AddressMeasurement {
				return []AddressMeasurement{
					successfulObservation(address, 10, 10, at(1)),
					successfulObservation(address, 20, 20, at(2)),
					successfulObservation(address, 30, 30, at(3)),
				}
			},
			wantStatus: "ok", wantCompat: CompatibilityCompatible,
			wantSuccess: 3, wantRate: 1, wantMedian: int64Ptr(40), wantMin: int64Ptr(20), wantMax: int64Ptr(60),
			wantRecommended: true,
		},
		{
			name: "mixed transport failures lower the success rate without rejecting",
			observations: func() []AddressMeasurement {
				return []AddressMeasurement{
					successfulObservation(address, 4, 6, at(1)),
					failingObservation(address, at(2)),
					successfulObservation(address, 14, 16, at(3)),
				}
			},
			wantStatus: "ok", wantCompat: CompatibilityCompatible,
			wantSuccess: 2, wantRate: 2.0 / 3.0, wantMedian: int64Ptr(20), wantMin: int64Ptr(10), wantMax: int64Ptr(30),
			wantRecommended: true,
		},
		{
			name: "conclusive rejection outranks positive samples",
			observations: func() []AddressMeasurement {
				rejected := deploymentTLSFailed(address, "negotiated P-256 without X25519 support", 1, true, false, false)
				rejected.Failure = "curve_incompatible"
				rejected.Curve = "P-256"
				rejected.MeasuredAt = at(2)
				return []AddressMeasurement{
					successfulObservation(address, 4, 6, at(1)),
					rejected,
					successfulObservation(address, 8, 6, at(3)),
				}
			},
			wantStatus: "tls_failed", wantCompat: CompatibilityProtocolIncompatible,
			wantSuccess: 2, wantRate: 2.0 / 3.0, wantMedian: int64Ptr(12), wantMin: int64Ptr(10), wantMax: int64Ptr(14),
		},
		{
			name: "a completed handshake missing required evidence stays incomplete",
			observations: func() []AddressMeasurement {
				missingChain := successfulObservation(address, 4, 6, at(1))
				missingChain.CertChainBytes = nil
				return []AddressMeasurement{
					missingChain,
					successfulObservation(address, 8, 6, at(2)),
					successfulObservation(address, 10, 6, at(3)),
				}
			},
			wantStatus: "measurement_unavailable", wantCompat: CompatibilityUnknownCapability,
			wantSuccess: 2, wantRate: 2.0 / 3.0, wantMedian: int64Ptr(15), wantMin: int64Ptr(14), wantMax: int64Ptr(16),
		},
		{
			name: "all observations failing keeps zero success and no duration",
			observations: func() []AddressMeasurement {
				return []AddressMeasurement{
					failingObservation(address, at(1)),
					failingObservation(address, at(2)),
					failingObservation(address, at(3)),
				}
			},
			wantStatus: "tls_failed", wantCompat: CompatibilityTransportFailure,
			wantSuccess: 0, wantRate: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			provided := tc.observations()
			deployment := &stubDeployment{
				measure: func(context.Context, string, netip.Addr, time.Duration) (AddressMeasurement, error) {
					if calls >= len(provided) {
						t.Fatalf("observation call %d exceeded fixture count %d", calls+1, len(provided))
					}
					measurement := provided[calls]
					calls++
					return measurement, nil
				},
			}
			options := stubScanOptions(t, deployment, scanFixtureDomain)
			options.ObservationSamples = 0
			report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), options)
			if err != nil || report == nil || len(report.Results) != 1 {
				t.Fatalf("ScanSNI report=%+v err=%v", report, err)
			}
			row := report.Results[0]
			if calls != observationSamples {
				t.Fatalf("measurement calls = %d, want bounded default %d", calls, observationSamples)
			}
			if row.Status != tc.wantStatus || row.Compatibility != tc.wantCompat {
				t.Fatalf("status/compat = %q/%q, want %q/%q", row.Status, row.Compatibility, tc.wantStatus, tc.wantCompat)
			}
			if row.ObservationCount != observationSamples || row.SuccessCount != tc.wantSuccess {
				t.Fatalf("observation_count/success_count = %d/%d, want %d/%d", row.ObservationCount, row.SuccessCount, observationSamples, tc.wantSuccess)
			}
			if row.SuccessRate != tc.wantRate {
				t.Fatalf("success_rate = %v, want %v", row.SuccessRate, tc.wantRate)
			}
			if row.Partial != tc.wantPartial {
				t.Fatalf("partial = %t, want %t", row.Partial, tc.wantPartial)
			}
			if row.Recommended != tc.wantRecommended {
				t.Fatalf("recommended = %t, want %t", row.Recommended, tc.wantRecommended)
			}
			if !equalInt64Ptr(row.MedianMS, tc.wantMedian) || !equalInt64Ptr(row.MinMS, tc.wantMin) || !equalInt64Ptr(row.MaxMS, tc.wantMax) {
				t.Fatalf("median/min/max = %v/%v/%v, want %v/%v/%v", row.MedianMS, row.MinMS, row.MaxMS, tc.wantMedian, tc.wantMin, tc.wantMax)
			}
			if !row.MeasuredAt.Equal(at(len(provided))) {
				t.Fatalf("measured_at = %v, want latest observation time %v", row.MeasuredAt, at(len(provided)))
			}
		})
	}
}

func equalInt64Ptr(got, want *int64) bool {
	if got == nil || want == nil {
		return got == nil && want == nil
	}
	return *got == *want
}

func TestScanSNIHigherSuccessRateBeatsFasterFailingTarget(t *testing.T) {
	stable := "stable.example.test"
	flaky := "flaky-fast.example.test"
	calls := map[string]int{}
	deployment := &stubDeployment{
		resolve: func(_ context.Context, domain string) (ResolveObservation, error) {
			return answerObservation([]netip.Addr{scanFixtureAddress}), nil
		},
		measure: func(_ context.Context, domain string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			calls[domain]++
			at := observationTime()
			if domain == stable {
				return successfulObservation(address, 20, 20, at), nil
			}
			if calls[domain] == 1 {
				return successfulObservation(address, 1, 2, at), nil
			}
			return failingObservation(address, at), nil
		},
	}
	options := stubScanOptions(t, deployment, stable, flaky)
	options.ObservationSamples = observationSamples
	options.GeoDB = scanFixtureGeoDB()
	report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil {
		t.Fatalf("ScanSNI report=%+v err=%v", report, err)
	}
	if len(report.Results) != 2 {
		t.Fatalf("results = %d, want 2", len(report.Results))
	}
	if report.Results[0].Domain != stable || !report.Results[0].Recommended {
		t.Fatalf("first result = %q recommended=%t, want stable candidate recommended", report.Results[0].Domain, report.Results[0].Recommended)
	}
	fast := report.Results[1]
	if fast.Domain != flaky || fast.Recommended {
		t.Fatalf("second result = %q recommended=%t, want flaky candidate not recommended", fast.Domain, fast.Recommended)
	}
	if fast.SuccessCount != 1 || fast.ObservationCount != observationSamples || fast.SuccessRate != 1.0/float64(observationSamples) {
		t.Fatalf("flaky evidence = %d/%d rate %v, want 1/%d", fast.SuccessCount, fast.ObservationCount, fast.SuccessRate, observationSamples)
	}
	if fast.MedianMS == nil || *fast.MedianMS != 3 {
		t.Fatalf("flaky median = %v, want fastest positive observation 3 ms", fast.MedianMS)
	}
}

func TestScanSNIRepeatedObservationsCutShortArePartial(t *testing.T) {
	deployment := &stubDeployment{
		measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			return AddressMeasurement{}, context.DeadlineExceeded
		},
	}
	options := stubScanOptions(t, deployment, scanFixtureDomain)
	options.ObservationSamples = observationSamples
	report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("ScanSNI report=%+v err=%v", report, err)
	}
	row := report.Results[0]
	if !row.Partial || row.Recommended {
		t.Fatalf("row partial=%t recommended=%t, want partial and never recommended", row.Partial, row.Recommended)
	}
	if row.ObservationCount != 1 || row.SuccessCount != 0 || row.SuccessRate != 0 {
		t.Fatalf("cut-short evidence = %d/%d rate %v, want one incomplete observation", row.ObservationCount, row.SuccessCount, row.SuccessRate)
	}
	if row.MedianMS != nil || row.MinMS != nil || row.MaxMS != nil {
		t.Fatalf("cut-short durations = %v/%v/%v, want absent", row.MedianMS, row.MinMS, row.MaxMS)
	}
}

func TestScanSNIRepeatedObservationsCancelStopsAndSettles(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	deployment := &stubDeployment{
		resolve: func(context.Context, string) (ResolveObservation, error) {
			return answerObservation([]netip.Addr{scanFixtureAddress}), nil
		},
		measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			calls++
			cancel()
			return successfulObservation(address, 5, 5, observationTime()), nil
		},
	}
	options := stubScanOptions(t, deployment, scanFixtureDomain)
	options.ObservationSamples = observationSamples
	report, err := ScanSNI(ctx, netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("ScanSNI report=%+v err=%v", report, err)
	}
	row := report.Results[0]
	if calls != 1 {
		t.Fatalf("measurement calls after cancellation = %d, want the settled single observation", calls)
	}
	if row.Status != "canceled" || row.Compatibility != CompatibilityUnknownCapability {
		t.Fatalf("status/compat = %q/%q, want canceled/unknown_capability", row.Status, row.Compatibility)
	}
	if !row.Partial || row.Recommended {
		t.Fatalf("canceled row partial=%t recommended=%t, want partial and never recommended", row.Partial, row.Recommended)
	}
	if row.SuccessCount != 1 || row.ObservationCount != 1 || row.SampleCount != 1 || row.SuccessRate != 1 ||
		row.MedianMS == nil || *row.MedianMS != 10 {
		t.Fatalf("canceled evidence count=%d success=%d sample=%d rate=%v median=%v, want the one issued observation only",
			row.ObservationCount, row.SuccessCount, row.SampleCount, row.SuccessRate, row.MedianMS)
	}
	if report.Outcome != OutcomeFailed {
		t.Fatalf("canceled series outcome = %s, want the existing failed classification", report.Outcome)
	}
}

func TestScanSNIRepeatedObservationsTerminalUnprovenEndsSeries(t *testing.T) {
	unknown, err := parseMeasureReply(
		[]byte(`{"status":"tls_failed","family":"ipv4","failure":"tls_unavailable","attempts":1,"connect_ms":4,"measured_at":"2026-12-19T15:00:00Z"}`),
		scanFixtureAddress,
	)
	if err != nil {
		t.Fatalf("parse terminal helper reply: %v", err)
	}
	if measurementCompatibility(EngineProfileLegacy, unknown) != CompatibilityUnknownCapability {
		t.Fatalf("terminal observation class = %q, want unknown capability", measurementCompatibility(EngineProfileLegacy, unknown))
	}
	cases := []struct {
		name        string
		terminalAt  int
		wantCalls   int
		wantPartial bool
		wantOutcome Outcome
	}{
		{name: "terminal first stops further measurement", terminalAt: 0, wantCalls: 1, wantPartial: true, wantOutcome: OutcomePartial},
		{name: "terminal after a positive sample preserves unknown", terminalAt: 1, wantCalls: 2, wantPartial: true, wantOutcome: OutcomePartial},
		{name: "terminal on the last planned sample stays unknown", terminalAt: 2, wantCalls: 3, wantPartial: false, wantOutcome: OutcomeFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			deployment := &stubDeployment{
				measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
					calls++
					if calls == tc.terminalAt+1 {
						return unknown, nil
					}
					return successfulObservation(address, 4, 6, observationTime()), nil
				},
			}
			options := stubScanOptions(t, deployment, scanFixtureDomain)
			options.ObservationSamples = 0
			report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), options)
			if err != nil || report == nil || len(report.Results) != 1 {
				t.Fatalf("ScanSNI report=%+v err=%v", report, err)
			}
			row := report.Results[0]
			if calls != tc.wantCalls {
				t.Fatalf("measurement calls = %d, want %d (no measurement after the terminal observation)", calls, tc.wantCalls)
			}
			if row.Status == "ok" || row.Compatibility != CompatibilityUnknownCapability || row.Compatibility.Rejected() ||
				row.Recommended || EvidenceEligible(row) {
				t.Fatalf("row = %+v, want preserved terminal unknown evidence that is never eligible", row)
			}
			if row.Partial != tc.wantPartial {
				t.Fatalf("row.Partial = %t, want %t", row.Partial, tc.wantPartial)
			}
			if report.Outcome != tc.wantOutcome {
				t.Fatalf("report outcome = %s, want %s", report.Outcome, tc.wantOutcome)
			}
			if len(row.Addresses) != 1 || row.Addresses[0].Status != "tls_failed" ||
				row.Addresses[0].Failure != "tls_unavailable" {
				t.Fatalf("row addresses = %+v, want the terminal tls_unavailable evidence retained", row.Addresses)
			}
		})
	}

	t.Run("healthy three-sample control still recommends", func(t *testing.T) {
		calls := 0
		deployment := &stubDeployment{
			measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
				calls++
				return successfulObservation(address, 4, 6, observationTime()), nil
			},
		}
		options := stubScanOptions(t, deployment, scanFixtureDomain)
		options.ObservationSamples = 0
		report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil || len(report.Results) != 1 {
			t.Fatalf("ScanSNI report=%+v err=%v", report, err)
		}
		row := report.Results[0]
		if calls != observationSamples || report.Outcome != OutcomeMeasured || row.Status != "ok" ||
			row.Compatibility != CompatibilityCompatible || !row.Recommended || row.Partial ||
			row.ObservationCount != observationSamples || row.SuccessCount != observationSamples {
			t.Fatalf("healthy control calls=%d report=%+v row=%+v", calls, report, row)
		}
	})
}

func TestScanSNIRepeatedObservationsCutShortAfterPositiveIsPartial(t *testing.T) {
	tests := []struct {
		name     string
		cutShort bool
	}{
		{name: "complete series positive control", cutShort: false},
		{name: "deadline after one positive observation is partial and inconclusive", cutShort: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			deployment := &stubDeployment{
				measure: func(_ context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
					calls++
					if tc.cutShort && calls == 2 {
						return AddressMeasurement{}, context.DeadlineExceeded
					}
					return successfulObservation(address, 4, 6, observationTime()), nil
				},
			}
			options := stubScanOptions(t, deployment, scanFixtureDomain)
			options.ObservationSamples = 0
			report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), options)
			if err != nil || report == nil || len(report.Results) != 1 {
				t.Fatalf("ScanSNI report=%+v err=%v", report, err)
			}
			row := report.Results[0]
			if !tc.cutShort {
				if calls != observationSamples || report.Outcome != OutcomeMeasured || row.Status != "ok" ||
					row.Compatibility != CompatibilityCompatible || !row.Recommended || row.Partial ||
					row.ObservationCount != observationSamples || row.SuccessCount != observationSamples {
					t.Fatalf("complete control calls=%d report=%+v row=%+v", calls, report, row)
				}
				return
			}
			if calls != 2 {
				t.Fatalf("measurement calls = %d, want 2 (positive then interrupted)", calls)
			}
			if report.Outcome != OutcomePartial {
				t.Fatalf("cut-short report outcome = %s, want partial", report.Outcome)
			}
			if row.Status == "ok" || row.Compatibility == CompatibilityCompatible || row.Compatibility.Rejected() ||
				!row.Partial || row.Recommended || EvidenceEligible(row) {
				t.Fatalf("cut-short row = %+v, want partial inconclusive evidence never recommended", row)
			}
			if row.ObservationCount != 2 || row.SuccessCount != 1 || row.SuccessRate != 0.5 || row.SampleCount != 2 {
				t.Fatalf("cut-short counts obs=%d success=%d rate=%v sample=%d, want two attempted observations with one positive",
					row.ObservationCount, row.SuccessCount, row.SuccessRate, row.SampleCount)
			}
		})
	}
}

func TestEvidenceEligibleTable(t *testing.T) {
	median := int64(15)
	base := func() ScanResult {
		return ScanResult{
			Domain:              "candidate.example.test",
			Status:              "ok",
			Compatibility:       CompatibilityCompatible,
			ObservationCount:    3,
			SuccessCount:        3,
			SuccessRate:         1,
			MedianMS:            &median,
			NegotiationMeasured: true,
			TLS13:               true,
			X25519:              true,
			ALPNH2:              true,
		}
	}
	tests := []struct {
		name   string
		mutate func(*ScanResult)
		want   bool
	}{
		{name: "fresh compatible fully observed", mutate: func(*ScanResult) {}, want: true},
		{name: "incompatible class", mutate: func(r *ScanResult) { r.Compatibility = CompatibilityProtocolIncompatible }, want: false},
		{name: "unknown capability", mutate: func(r *ScanResult) { r.Compatibility = CompatibilityUnknownCapability }, want: false},
		{name: "partial observation series", mutate: func(r *ScanResult) { r.Partial = true }, want: false},
		{name: "stale cached evidence", mutate: func(r *ScanResult) { r.Stale = true }, want: false},
		{name: "missing samples", mutate: func(r *ScanResult) { r.ObservationCount = 0; r.SuccessCount = 0 }, want: false},
		{name: "zero positive samples", mutate: func(r *ScanResult) { r.SuccessCount = 0; r.SuccessRate = 0 }, want: false},
		{name: "non-ok status", mutate: func(r *ScanResult) { r.Status = "tls_failed" }, want: false},
		{name: "missing duration still orderable", mutate: func(r *ScanResult) { r.MedianMS = nil }, want: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			row := base()
			tc.mutate(&row)
			if got := EvidenceEligible(row); got != tc.want {
				t.Fatalf("EvidenceEligible = %t, want %t", got, tc.want)
			}
		})
	}
}

func TestScanSNIPartialDestinationEvidenceIsNotRecommended(t *testing.T) {
	unsupported := FamilyStatusUnsupported
	deployment := &stubDeployment{
		resolve: func(context.Context, string) (ResolveObservation, error) {
			observation := answerObservation([]netip.Addr{scanFixtureAddress})
			observation.IPv6Status = unsupported
			return observation, nil
		},
	}
	options := stubScanOptions(t, deployment, scanFixtureDomain)
	options.ObservationSamples = observationSamples
	report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), options)
	if err != nil || report == nil || len(report.Results) != 1 {
		t.Fatalf("ScanSNI report=%+v err=%v", report, err)
	}
	row := report.Results[0]
	if row.Status != "partial_evidence" || row.Compatibility != CompatibilityUnknownCapability || !row.Partial {
		t.Fatalf("partial row status=%q compat=%q partial=%t, want truthful partial evidence", row.Status, row.Compatibility, row.Partial)
	}
	if row.Recommended {
		t.Fatal("partial evidence must never be recommended")
	}
	if row.ObservationCount != observationSamples || row.SuccessCount != observationSamples {
		t.Fatalf("partial observation evidence = %d/%d, want the completed bounded series recorded", row.SuccessCount, row.ObservationCount)
	}
}

func TestScanSNISeriesInterruptionKeepsErrorSemantics(t *testing.T) {
	deployment := &stubDeployment{
		measure: func(context.Context, string, netip.Addr, time.Duration) (AddressMeasurement, error) {
			return AddressMeasurement{}, errors.New("unexpected error")
		},
	}
	options := stubScanOptions(t, deployment, scanFixtureDomain)
	options.ObservationSamples = observationSamples
	report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), options)
	if !errors.Is(err, ErrDeploymentProbeUnavailable) || report != nil {
		t.Fatalf("report=%+v err=%v, want ErrDeploymentProbeUnavailable and no report", report, err)
	}
}
