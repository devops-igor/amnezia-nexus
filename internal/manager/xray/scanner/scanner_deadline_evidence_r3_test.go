package scanner

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"
)

// unobservedExpiredDeadlineContext reports an expired deadline while its
// cancellation has not been observed (Err and Done still look live), matching
// the window after a parent deadline passes but before its timer fires.
type unobservedExpiredDeadlineContext struct {
	context.Context
	deadline time.Time
}

func (c unobservedExpiredDeadlineContext) Deadline() (time.Time, bool) { return c.deadline, true }
func (c unobservedExpiredDeadlineContext) Err() error                  { return nil }
func (c unobservedExpiredDeadlineContext) Done() <-chan struct{}       { return nil }

func TestNormalizedAuthorizedTargetsCanonicalSet(t *testing.T) {
	got, err := NormalizedAuthorizedTargets([]string{"B.Example.Test.", "a.example.test", "b.example.test"})
	if err != nil || !slices.Equal(got, []string{"a.example.test", "b.example.test"}) {
		t.Fatalf("NormalizedAuthorizedTargets = %v,%v, want sorted canonical set", got, err)
	}
	if empty, err := NormalizedAuthorizedTargets(nil); err != nil || len(empty) != 0 {
		t.Fatalf("NormalizedAuthorizedTargets(nil) = %v,%v, want empty canonical set", empty, err)
	}
	if _, err := NormalizedAuthorizedTargets([]string{"not a hostname"}); err == nil {
		t.Fatal("malformed configured target was accepted")
	}
}

func TestMeasureAddressObservationsWholeScanDeadlineBetweenCalls(t *testing.T) {
	calls := 0
	deployment := &stubDeployment{measure: func(context.Context, string, netip.Addr, time.Duration) (AddressMeasurement, error) {
		calls++
		t.Fatal("measure was issued after the whole-scan deadline expired")
		return AddressMeasurement{}, nil
	}}
	options := stubScanOptions(t, deployment, scanFixtureDomain)
	options.ObservationSamples = observationSamples
	parent := unobservedExpiredDeadlineContext{
		Context:  context.Background(),
		deadline: time.Now().Add(-time.Millisecond),
	}
	result := measureAddressObservations(context.Background(), parent, scanFixtureDomain, scanFixtureAddress,
		time.Now().Add(time.Second), true, observationSamples, options)
	if calls != 0 {
		t.Fatalf("measurement calls = %d, want 0", calls)
	}
	if !result.canceled || !result.stop || !result.incomplete || !result.deadlineStop {
		t.Fatalf("between-calls deadline result = %+v, want canceled/stopped/incomplete/deadlineStop", result)
	}
	if len(result.observations) != 1 || !result.observations[0].UnissuedInterruption ||
		result.observations[0].Status != "canceled" || result.observations[0].Attempts != 0 {
		t.Fatalf("between-calls observations = %+v, want one unissued canceled marker", result.observations)
	}
}

func TestScanSNIWholeScanDeadlineClassification(t *testing.T) {
	t.Run("positive then deadline is a partial report with issued-interruption accounting", func(t *testing.T) {
		calls := 0
		deployment := &stubDeployment{measure: func(ctx context.Context, _ string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			calls++
			if calls == 1 {
				at := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)
				return successfulObservation(address, 4, 6, at), nil
			}
			<-ctx.Done()
			return AddressMeasurement{}, ctx.Err()
		}}
		options := stubScanOptions(t, deployment, scanFixtureDomain)
		options.ObservationSamples = 0
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		report, err := ScanSNI(ctx, netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil || len(report.Results) != 1 {
			t.Fatalf("ScanSNI report=%+v err=%v", report, err)
		}
		if calls != 2 {
			t.Fatalf("measurement calls = %d, want 2 (settled positive plus interrupted)", calls)
		}
		if report.Outcome != OutcomePartial || report.Reason != ScanDeadlineExceededReason || report.ScannedAt.IsZero() {
			t.Fatalf("deadline report outcome=%s reason=%s", report.Outcome, report.Reason)
		}
		row := report.Results[0]
		if row.Status != "canceled" || row.Compatibility != CompatibilityUnknownCapability ||
			!row.Partial || row.Recommended || EvidenceEligible(row) || !wholeScanDeadlineStopped(row) {
			t.Fatalf("deadline row = %+v, want marked canceled unknown partial row", row)
		}
		if row.ObservationCount != 2 || row.SampleCount != 2 || row.SuccessCount != 1 || row.SuccessRate != 0.5 {
			t.Fatalf("accounting obs=%d sample=%d success=%d rate=%v, want 2/2/1/0.5",
				row.ObservationCount, row.SampleCount, row.SuccessCount, row.SuccessRate)
		}
		if row.MedianMS == nil || *row.MedianMS != 10 || row.MinMS == nil || *row.MinMS != 10 ||
			row.MaxMS == nil || *row.MaxMS != 10 {
			t.Fatalf("durations median=%v min=%v max=%v, want positive-only 10", row.MedianMS, row.MinMS, row.MaxMS)
		}
	})

	t.Run("deadline with no settled positive stays failed with deadline reason", func(t *testing.T) {
		calls := 0
		deployment := &stubDeployment{measure: func(ctx context.Context, _ string, _ netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			calls++
			<-ctx.Done()
			return AddressMeasurement{}, ctx.Err()
		}}
		options := stubScanOptions(t, deployment, scanFixtureDomain)
		options.ObservationSamples = 0
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
		defer cancel()
		report, err := ScanSNI(ctx, netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil || len(report.Results) != 1 || calls != 1 {
			t.Fatalf("ScanSNI report=%+v err=%v calls=%d", report, err, calls)
		}
		if report.Outcome != OutcomeFailed || report.Reason != ScanDeadlineExceededReason {
			t.Fatalf("no-positive deadline outcome=%s reason=%s, want failed/%s", report.Outcome, report.Reason, ScanDeadlineExceededReason)
		}
		row := report.Results[0]
		if row.Status != "canceled" || row.SuccessCount != 0 || row.ObservationCount != 1 || row.SampleCount != 1 ||
			row.MedianMS != nil || row.Recommended || !wholeScanDeadlineStopped(row) {
			t.Fatalf("no-positive deadline row = %+v", row)
		}
	})

	t.Run("mixed partial keeps the fully validated row recommended", func(t *testing.T) {
		const good = "good.example.test"
		const cut = "cut.example.test"
		cutCalls := 0
		deployment := &stubDeployment{
			resolve: func(context.Context, string) (ResolveObservation, error) {
				return answerObservation([]netip.Addr{scanFixtureAddress}), nil
			},
			measure: func(ctx context.Context, domain string, address netip.Addr, _ time.Duration) (AddressMeasurement, error) {
				if domain == good {
					return successfulObservation(address, 4, 6, observationTime()), nil
				}
				cutCalls++
				if cutCalls == 1 {
					return successfulObservation(address, 8, 6, observationTime()), nil
				}
				<-ctx.Done()
				return AddressMeasurement{}, ctx.Err()
			},
		}
		options := stubScanOptions(t, deployment, good, cut)
		options.ObservationSamples = 0
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		report, err := ScanSNI(ctx, netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil || len(report.Results) != 2 {
			t.Fatalf("ScanSNI report=%+v err=%v", report, err)
		}
		if report.Outcome != OutcomePartial || report.Reason != ScanDeadlineExceededReason {
			t.Fatalf("mixed report outcome=%s reason=%s, want partial/%s", report.Outcome, report.Reason, ScanDeadlineExceededReason)
		}
		rows := map[string]ScanResult{}
		for _, row := range report.Results {
			rows[row.Domain] = row
		}
		goodRow, cutRow := rows[good], rows[cut]
		if !goodRow.Recommended || !EvidenceEligible(goodRow) || goodRow.Status != "ok" ||
			goodRow.Compatibility != CompatibilityCompatible || goodRow.Partial {
			t.Fatalf("completed good row = %+v, want recommended compatible evidence", goodRow)
		}
		if cutRow.Recommended || EvidenceEligible(cutRow) || cutRow.Status != "canceled" ||
			cutRow.Compatibility != CompatibilityUnknownCapability || !cutRow.Partial ||
			!wholeScanDeadlineStopped(cutRow) || cutRow.SuccessCount != 1 {
			t.Fatalf("cut-short row = %+v, want marked inconclusive non-recommended evidence", cutRow)
		}
	})

	t.Run("candidate-only timer is not promoted to a whole-scan deadline result", func(t *testing.T) {
		calls := 0
		deployment := &stubDeployment{measure: func(ctx context.Context, _ string, _ netip.Addr, _ time.Duration) (AddressMeasurement, error) {
			calls++
			<-ctx.Done()
			return AddressMeasurement{}, ctx.Err()
		}}
		options := stubScanOptions(t, deployment, scanFixtureDomain)
		options.ObservationSamples = 0
		options.Timeout = 50 * time.Millisecond
		report, err := ScanSNI(context.Background(), netip.MustParseAddr("127.0.0.1"), options)
		if err != nil || report == nil || len(report.Results) != 1 || calls != 1 {
			t.Fatalf("ScanSNI report=%+v err=%v calls=%d", report, err, calls)
		}
		if report.Reason == ScanDeadlineExceededReason {
			t.Fatalf("candidate timer report reason = %s, want no whole-scan deadline reason", report.Reason)
		}
		row := report.Results[0]
		if wholeScanDeadlineStopped(row) {
			t.Fatalf("candidate timer row carries whole-scan deadline marker: %+v", row)
		}
		if row.Status != "measurement_unavailable" || !row.Partial || row.Recommended {
			t.Fatalf("candidate timer row = %+v, want existing unavailable partial row", row)
		}
	})
}
