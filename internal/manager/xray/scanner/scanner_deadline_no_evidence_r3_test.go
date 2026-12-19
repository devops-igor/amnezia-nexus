package scanner

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"testing/synctest"
	"time"
)

// TestAuditPR1131R3WholeBudgetNoPositiveWithEarlierCandidateTimeout pins the
// whole-budget aggregate outcome when no row retains a positive or conclusive
// result but an earlier row was individually partial. The panel-owned cutoff
// keeps every diagnostic row and the deadline reason, and reports failed
// instead of partial evidence. The candidate-only inverse keeps its existing
// partial classification without a whole-budget marker.
func TestAuditPR1131R3WholeBudgetNoPositiveWithEarlierCandidateTimeout(t *testing.T) {
	t.Run("whole budget stops second row, both have zero positives", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			const first, second = "first.example.test", "second.example.test"
			started := time.Now()
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			calls := map[string]int{}
			stoppedAt := map[string]time.Duration{}
			probe := &stubDeployment{
				resolve: func(context.Context, string) (ResolveObservation, error) {
					return answerObservation([]netip.Addr{scanFixtureAddress}), nil
				},
				measure: func(ctx context.Context, domain string, _ netip.Addr, _ time.Duration) (AddressMeasurement, error) {
					calls[domain]++
					<-ctx.Done()
					stoppedAt[domain] = time.Since(started)
					return AddressMeasurement{}, ctx.Err()
				},
			}
			opts := stubScanOptions(t, probe, first, second)
			opts.ObservationSamples = 3
			report, err := ScanSNI(ctx, netip.MustParseAddr("127.0.0.1"), opts)
			if err != nil || report == nil || len(report.Results) != 2 || !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				t.Fatalf("expected whole budget expiry with two rows: report=%+v err=%v parent=%v", report, err, ctx.Err())
			}
			if calls[first] != 1 || calls[second] != 1 || stoppedAt[first] != 2*time.Second || stoppedAt[second] != 3*time.Second {
				t.Fatalf("did not exercise distinct deadlines: calls=%v stopped_at=%v", calls, stoppedAt)
			}
			rows := map[string]ScanResult{}
			for _, row := range report.Results {
				if row.SuccessCount != 0 || row.Recommended || row.Compatibility != CompatibilityUnknownCapability || row.ObservationCount != 1 || row.SampleCount != 1 || !row.Partial || row.MedianMS != nil {
					t.Fatalf("expected nonconclusive diagnostic-only row with one issued attempt: %+v", row)
				}
				rows[row.Domain] = row
			}
			if rows[first].Status != "measurement_unavailable" || wholeScanDeadlineStopped(rows[first]) || rows[second].Status != "canceled" || !wholeScanDeadlineStopped(rows[second]) {
				t.Fatalf("deadline row provenance changed: first=%+v second=%+v", rows[first], rows[second])
			}
			t.Logf("stops=%v, calls=%v, statuses=%s/%s, positives=0/0; whole-budget marker only on second", stoppedAt, calls, rows[first].Status, rows[second].Status)
			if report.Outcome != OutcomeFailed || report.Reason != ScanDeadlineExceededReason {
				t.Fatalf("no positive or conclusive result: outcome=%q reason=%q; want failed/%s", report.Outcome, report.Reason, ScanDeadlineExceededReason)
			}
		})
	})

	t.Run("candidate-only deadline preserves previous report behavior", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			probe := &stubDeployment{measure: func(ctx context.Context, _ string, _ netip.Addr, _ time.Duration) (AddressMeasurement, error) {
				<-ctx.Done()
				return AddressMeasurement{}, ctx.Err()
			}}
			opts := stubScanOptions(t, probe, scanFixtureDomain)
			opts.ObservationSamples = 3
			report, err := ScanSNI(t.Context(), netip.MustParseAddr("127.0.0.1"), opts)
			if err != nil || report == nil || len(report.Results) != 1 || report.Outcome != OutcomePartial || report.Reason != "" || wholeScanDeadlineStopped(report.Results[0]) {
				t.Fatalf("candidate-only deadline behavior changed: report=%+v err=%v", report, err)
			}
		})
	})
}

// TestScanOutcomeWholeBudgetZeroEvidenceClassification pins the single rule
// applied at whole-budget report assembly: a whole-scan deadline cutoff is
// partial only when some row retains positive or conclusive evidence,
// otherwise it stays failed. A candidate-only partial row without the
// whole-scan marker keeps its previous classification.
func TestScanOutcomeWholeBudgetZeroEvidenceClassification(t *testing.T) {
	stopped := ScanResult{
		Domain: "cutoff.example.test", Status: "canceled",
		Compatibility: CompatibilityUnknownCapability, Partial: true,
		cause: context.DeadlineExceeded,
	}
	earlierPartial := ScanResult{
		Domain: "earlier.example.test", Status: "measurement_unavailable",
		Compatibility: CompatibilityUnknownCapability, Partial: true,
	}
	positiveCutoff := stopped
	positiveCutoff.SuccessCount = 1
	cases := []struct {
		name    string
		results []ScanResult
		want    Outcome
	}{
		{"whole-budget marker with earlier partial and zero evidence", []ScanResult{earlierPartial, stopped}, OutcomeFailed},
		{"whole-budget marker with retained positive observation", []ScanResult{earlierPartial, positiveCutoff}, OutcomePartial},
		{
			"whole-budget marker with conclusive rejection",
			[]ScanResult{{Domain: "rejected.example.test", Status: "tls_failed", Compatibility: CompatibilityProtocolIncompatible}, stopped},
			OutcomePartial,
		},
		{
			"whole-budget marker with compatible row",
			[]ScanResult{{Domain: "ok.example.test", Status: "ok", Compatibility: CompatibilityCompatible}, stopped},
			OutcomePartial,
		},
		{
			"whole-budget marker with rejected destination",
			[]ScanResult{{Domain: "destination.example.test", Status: "rejected_destination"}, stopped},
			OutcomePartial,
		},
		{"candidate-only partial without whole-budget marker", []ScanResult{earlierPartial}, OutcomePartial},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := scanOutcome(tc.results); got != tc.want {
				t.Fatalf("scanOutcome = %s, want %s", got, tc.want)
			}
		})
	}
}
