package handlers

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
)

// TestAuditPR1131R3WholeBudgetNoPositiveWithEarlierTerminalUnknownHTTP drives
// the real handler runner, scanner and SQLite through a controlled loopback
// SSH fixture. An earlier terminal tls_unavailable row and a later row stopped
// by the panel's whole-scan budget both retain zero positives; the aggregate
// report must stay failed with the deadline reason while the HTTP caller is
// live, and no cache write is admitted for the cut-short evidence.
func TestAuditPR1131R3WholeBudgetNoPositiveWithEarlierTerminalUnknownHTTP(t *testing.T) {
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
				return scanExecReply{stdout: scanMeasureJSON(t, address, map[string]any{
					"status": "tls_failed", "failure": "tls_unavailable", "attempts": 1, "connect_ms": 4,
				})}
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
	waitBarrier(t, entered, "first measurement of second candidate")
	waitScanDone(t, done)
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) || r.Context().Err() != nil || firstCalls.Load() != 1 || secondCalls.Load() != 1 {
		t.Fatalf("wrong trigger: scan=%v caller=%v measures=%d/%d", ctx.Err(), r.Context().Err(), firstCalls.Load(), secondCalls.Load())
	}
	report := decodeR3ScanReport(t, w)
	if len(report.Results) != 2 || report.ScannedAt.IsZero() {
		t.Fatalf("want timestamp and both diagnostic rows: %+v", report)
	}
	rows := map[string]scanner.ScanResult{}
	for _, row := range report.Results {
		if row.Compatibility != scanner.CompatibilityUnknownCapability || row.SuccessCount != 0 || !row.Partial || row.Recommended || scanner.EvidenceEligible(row) || row.ObservationCount != 1 || row.SampleCount != 1 || row.MedianMS != nil {
			t.Fatalf("not a zero-positive diagnostic-only row: %+v", row)
		}
		rows[row.Domain] = row
	}
	if rows[first].Status != "tls_failed" || rows[second].Status != "canceled" {
		t.Fatalf("unexpected row statuses: first=%s second=%s", rows[first].Status, rows[second].Status)
	}
	if records := evidenceRowsForScope(t, db, mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)); len(records) != 0 {
		t.Fatalf("unproven scan wrote cache: %+v", records)
	}
	t.Logf("live caller, HTTP=%d, statuses=%s/%s, positives=0/0, attempts=1/1, cache empty", w.Code, rows[first].Status, rows[second].Status)
	if report.Outcome != scanner.OutcomeFailed || report.Reason != scanner.ScanDeadlineExceededReason {
		t.Fatalf("no positive or conclusive result: outcome=%q reason=%q; want failed/%s", report.Outcome, report.Reason, scanner.ScanDeadlineExceededReason)
	}
}
