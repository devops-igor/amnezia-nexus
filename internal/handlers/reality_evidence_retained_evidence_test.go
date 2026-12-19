package handlers

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
)

// TestScanRealitySNIWholeBudgetRetainedPositiveBeforeZeroPositiveCutoffHTTP
// drives the real handler runner, scanner and SQLite through a controlled
// loopback SSH fixture. The earlier target settles two positive observations
// and ends on the third planned slot with the terminal tls_unavailable
// refusal; a later candidate's first issued measurement is stopped by the
// whole-scan budget while the HTTP caller stays live. The report must keep
// both diagnostic rows, report partial with the deadline reason because the
// earlier positives are retained, and write no cache evidence.
func TestScanRealitySNIWholeBudgetRetainedPositiveBeforeZeroPositiveCutoffHTTP(t *testing.T) {
	const first, second = "first.example.test", "second.example.test"
	const address = "2600::9"
	h, db, cfg := setupTestHandlers(t)
	cfg.RealityScanDomains = first + ", " + second
	entered := make(chan struct{})
	deadlineReady := make(chan context.Context, 1)
	var firstCalls, secondCalls atomic.Int32
	_, addr, signer := startScanSSHExecFixture(t, nil, func(cmd, _ string) scanExecReply {
		switch scanExecMode(cmd) {
		case "resolve":
			return scanExecReply{stdout: scanResolveJSON(t, address)}
		case "measure":
			switch scanExecArg(cmd, 3) {
			case first:
				firstCalls.Add(1)
				if firstCalls.Load() == 3 {
					return scanExecReply{stdout: scanMeasureJSON(t, address, map[string]any{
						"status": "tls_failed", "failure": "tls_unavailable", "attempts": 1, "connect_ms": 4,
					})}
				}
				return scanExecReply{stdout: scanMeasureJSON(t, address, scanOKFields(5, 7, 1))}
			case second:
				secondCalls.Add(1)
				scanCtx := <-deadlineReady
				close(entered)
				<-scanCtx.Done()
				return scanExecReply{stdout: scanMeasureJSON(t, address, scanOKFields(5, 7, 1))}
			}
		}
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	server := registerScanSSHServer(t, db, addr, signer)
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	deadlineReady <- ctx
	r, w, done := launchRealityScan(t, h, ctx, server)
	waitBarrier(t, entered, "first measurement of second candidate after first candidate's last-sample terminal unknown")
	waitScanDone(t, done)
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) || r.Context().Err() != nil || firstCalls.Load() != 3 || secondCalls.Load() != 1 {
		t.Fatalf("wrong trigger: scan=%v caller=%v calls=%d/%d", ctx.Err(), r.Context().Err(), firstCalls.Load(), secondCalls.Load())
	}
	report := decodeR3ScanReport(t, w)
	if len(report.Results) != 2 || report.ScannedAt.IsZero() {
		t.Fatalf("want timestamp and both diagnostic rows: %+v", report)
	}
	rows := map[string]scanner.ScanResult{}
	for _, row := range report.Results {
		rows[row.Domain] = row
	}
	earlier, later := rows[first], rows[second]
	if earlier.Status != "tls_failed" || earlier.Compatibility != scanner.CompatibilityUnknownCapability || earlier.Partial ||
		earlier.SampleCount != 3 || earlier.SuccessCount != 2 || earlier.ObservationCount != 3 || earlier.MedianMS == nil ||
		earlier.Recommended || scanner.EvidenceEligible(earlier) || len(earlier.Addresses) != 1 ||
		earlier.Addresses[0].Failure != "tls_unavailable" {
		t.Fatalf("earlier terminal row precondition: %+v", earlier)
	}
	if later.Status != "canceled" || later.Compatibility != scanner.CompatibilityUnknownCapability || !later.Partial ||
		later.SampleCount != 1 || later.SuccessCount != 0 || later.ObservationCount != 1 || later.MedianMS != nil ||
		later.Recommended || scanner.EvidenceEligible(later) {
		t.Fatalf("later cutoff row precondition: %+v", later)
	}
	if records := evidenceRowsForScope(t, db, mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)); len(records) != 0 {
		t.Fatalf("cutoff report wrote cache evidence: %+v", records)
	}
	t.Logf("live caller, HTTP=%d, earlier %s/%s positive=%d/%d partial=%t; later %s positive=%d/%d; cache empty",
		w.Code, earlier.Status, earlier.Compatibility, earlier.SuccessCount, earlier.SampleCount, earlier.Partial,
		later.Status, later.SuccessCount, later.SampleCount)
	if report.Outcome != scanner.OutcomePartial || report.Reason != scanner.ScanDeadlineExceededReason {
		t.Fatalf("outcome=%q reason=%q, want partial/%s", report.Outcome, report.Reason, scanner.ScanDeadlineExceededReason)
	}
}
