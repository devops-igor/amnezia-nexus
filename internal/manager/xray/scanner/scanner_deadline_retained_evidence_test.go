package scanner

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

// TestScanOutcomeWholeBudgetRetainedEvidenceClassification pins the single
// whole-budget decision rule across both directions: a whole-scan deadline
// cutoff is partial when any retained row settled a positive observation or a
// conclusive verdict (even when no row set the row-level Partial flag or
// incremented the partial-evidence counter), and failed when none did. Reports
// without the whole-budget marker keep their existing classification.
func TestScanOutcomeWholeBudgetRetainedEvidenceClassification(t *testing.T) {
	cutoff := ScanResult{
		Domain: "cutoff.example.test", Status: "canceled",
		Compatibility: CompatibilityUnknownCapability, Partial: true,
		cause: context.DeadlineExceeded,
	}
	positiveCutoff := cutoff
	positiveCutoff.SuccessCount = 1
	earlierTerminalPositive := ScanResult{
		Domain: "earlier.example.test", Status: "tls_failed",
		Compatibility: CompatibilityUnknownCapability, SuccessCount: 2,
		ObservationCount: 3, SampleCount: 3,
	}
	earlierPartial := ScanResult{
		Domain: "earlier.example.test", Status: "measurement_unavailable",
		Compatibility: CompatibilityUnknownCapability, Partial: true,
		ObservationCount: 1, SampleCount: 1,
	}
	conclusiveRejection := ScanResult{
		Domain: "rejected.example.test", Status: "tls_failed",
		Compatibility: CompatibilityProtocolIncompatible,
	}
	conclusiveCertificate := ScanResult{
		Domain: "certificate.example.test", Status: "tls_failed",
		Compatibility: CompatibilityCertificateFailure,
	}
	compatible := ScanResult{
		Domain: "ok.example.test", Status: "ok",
		Compatibility: CompatibilityCompatible, SuccessCount: 1, ObservationCount: 1,
	}
	rejectedDestination := ScanResult{Domain: "destination.example.test", Status: "rejected_destination"}

	cases := []struct {
		name    string
		results []ScanResult
		want    Outcome
	}{
		{"earlier retained positive terminal row plus marked zero-positive cutoff", []ScanResult{earlierTerminalPositive, cutoff}, OutcomePartial},
		{"same retained positive terminal row without whole-budget marker", []ScanResult{earlierTerminalPositive}, OutcomeFailed},
		{"earlier candidate-timeout partial zero evidence plus marked cutoff", []ScanResult{earlierPartial, cutoff}, OutcomeFailed},
		{"marked zero-evidence cutoff alone", []ScanResult{cutoff}, OutcomeFailed},
		{"no rows", nil, OutcomeFailed},
		{"healthy compatible row plus marked later cutoff", []ScanResult{compatible, cutoff}, OutcomePartial},
		{"conclusive rejection row plus marked later cutoff", []ScanResult{conclusiveRejection, cutoff}, OutcomePartial},
		{"conclusive certificate row plus marked later cutoff", []ScanResult{conclusiveCertificate, cutoff}, OutcomePartial},
		{"rejected destination row plus marked later cutoff", []ScanResult{rejectedDestination, cutoff}, OutcomePartial},
		{"marked cutoff row retaining its own positive", []ScanResult{positiveCutoff}, OutcomePartial},
		{"completed compatible row without marker", []ScanResult{compatible}, OutcomeMeasured},
		{"conclusive incompatible rows without marker", []ScanResult{conclusiveRejection, {Domain: "other.example.test", Status: "tls_failed", Compatibility: CompatibilityProtocolIncompatible}}, OutcomeNoCompatibleTarget},
		{"mixed compatible and inconclusive rows without marker", []ScanResult{compatible, earlierPartial}, OutcomePartial},
		{"candidate-only partial row without marker", []ScanResult{earlierPartial}, OutcomePartial},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := scanOutcome(tc.results); got != tc.want {
				t.Fatalf("scanOutcome = %s, want %s", got, tc.want)
			}
		})
	}
}

// TestScanSNIWholeBudgetRetainedPositiveBeforeZeroPositiveCutoff reproduces
// the retained-evidence inverse deterministically: an earlier authorized
// target settles two positive observations and ends on the third planned slot
// with the terminal tls_unavailable refusal, so its row stays non-partial and
// inconclusive; a later candidate's first issued measurement is then stopped by
// the whole-scan deadline. The report keeps both diagnostic rows and the
// deadline reason, and reports partial because the positive observations are
// retained. The same earlier row without a whole-budget marker keeps its
// existing failed outcome.
func TestScanSNIWholeBudgetRetainedPositiveBeforeZeroPositiveCutoff(t *testing.T) {
	// The fixture's terminal reply is a validated helper response, not a
	// synthetic sample count: two positive observations plus one terminal
	// unknown observation at the final planned slot.
	terminalUnknown, err := parseMeasureReply([]byte(`{"status":"tls_failed","family":"ipv4","failure":"tls_unavailable","attempts":1,"connect_ms":4,"measured_at":"2026-12-19T15:00:00Z"}`), scanFixtureAddress)
	if err != nil {
		t.Fatal(err)
	}

	run := func(t *testing.T, withCutoff bool) *ScanReport {
		t.Helper()
		synctest.Test(t, func(t *testing.T) {
			const earlier, later = "earlier.example.test", "later.example.test"
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			calls := map[string]int{}
			probe := &stubDeployment{
				resolve: func(context.Context, string) (ResolveObservation, error) {
					return answerObservation([]netip.Addr{scanFixtureAddress}), nil
				},
				measure: func(ctx context.Context, domain string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
					calls[domain]++
					if domain == later {
						<-ctx.Done()
						return AddressMeasurement{}, ctx.Err()
					}
					if calls[domain] == 3 {
						return terminalUnknown, nil
					}
					return successfulObservation(address, 4, 6, observationTime()), nil
				},
			}
			domains := []string{earlier}
			if withCutoff {
				domains = append(domains, later)
			}
			opts := stubScanOptions(t, probe, domains...)
			opts.ObservationSamples = 3
			report, scanErr := ScanSNI(ctx, netip.MustParseAddr("127.0.0.1"), opts)
			if scanErr != nil || report == nil || len(report.Results) != len(domains) {
				t.Fatalf("setup did not produce all rows: report=%+v err=%v", report, scanErr)
			}
			rows := map[string]ScanResult{}
			for _, row := range report.Results {
				rows[row.Domain] = row
			}
			earlierRow := rows[earlier]
			if earlierRow.Partial || earlierRow.Status != "tls_failed" || earlierRow.Compatibility != CompatibilityUnknownCapability ||
				earlierRow.Recommended || EvidenceEligible(earlierRow) || earlierRow.SuccessCount != 2 ||
				earlierRow.SampleCount != 3 || earlierRow.ObservationCount != 3 || wholeScanDeadlineStopped(earlierRow) ||
				len(earlierRow.Addresses) != 1 || earlierRow.Addresses[0].Failure != "tls_unavailable" || calls[earlier] != 3 {
				t.Fatalf("earlier terminal row precondition: %+v calls=%v", earlierRow, calls)
			}
			wantOutcome, wantReason := OutcomeFailed, ""
			if withCutoff {
				cut := rows[later]
				if !wholeScanDeadlineStopped(cut) || cut.Status != "canceled" || !cut.Partial ||
					cut.Compatibility != CompatibilityUnknownCapability || cut.SuccessCount != 0 ||
					cut.ObservationCount != 1 || cut.SampleCount != 1 || cut.MedianMS != nil ||
					cut.Recommended || EvidenceEligible(cut) || calls[later] != 1 || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
					t.Fatalf("later cutoff row precondition: %+v calls=%v parent=%v", cut, calls, ctx.Err())
				}
				wantOutcome, wantReason = OutcomePartial, ScanDeadlineExceededReason
			}
			t.Logf("cutoff=%t calls=%v earlier=%s/%s success=%d sample=%d partial=%t; outcome=%s reason=%s",
				withCutoff, calls, earlierRow.Status, earlierRow.Compatibility, earlierRow.SuccessCount, earlierRow.SampleCount, earlierRow.Partial, report.Outcome, report.Reason)
			if report.Outcome != wantOutcome || report.Reason != wantReason {
				t.Fatalf("outcome=%q reason=%q, want %q/%q", report.Outcome, report.Reason, wantOutcome, wantReason)
			}
		})
		return nil
	}

	t.Run("retained positive terminal row with later whole-budget cutoff reports partial", func(t *testing.T) {
		run(t, true)
	})
	t.Run("same terminal row without whole-budget marker keeps existing failed outcome", func(t *testing.T) {
		run(t, false)
	})
}
