package handlers

import (
	"context"
	"fmt"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
)

// TestScanRealitySNIWholeScanDeadlineMixedPartialKeepsWarmCache proves a
// whole-scan budget cutoff that cuts one series after another row already
// finished completely still reports partial and never replaces, clears, prunes
// or stamps the existing cache entry for that scope.
func TestScanRealitySNIWholeScanDeadlineMixedPartialKeepsWarmCache(t *testing.T) {
	const candidateIP = "2600::9"
	const fixtureDomain = "audit.example.test"
	const warmDomain = "warm.example.test"
	h, db, cfg := setupTestHandlers(t)
	cfg.RealityScanDomains = warmDomain + ", " + fixtureDomain

	deadlineCtxReady := make(chan context.Context, 1)
	entered := make(chan struct{})
	var measures atomic.Int32
	_, addr, signer := startScanSSHExecFixture(t, nil, func(cmd, _ string) scanExecReply {
		switch scanExecMode(cmd) {
		case "resolve":
			return scanExecReply{stdout: scanResolveJSON(t, candidateIP)}
		case "measure":
			call := measures.Add(1)
			if call == 8 {
				scanCtx := <-deadlineCtxReady
				close(entered)
				<-scanCtx.Done()
			}
			return scanExecReply{stdout: scanMeasureJSON(t, candidateIP, scanOKFields(5, 7, 1))}
		default:
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		}
	})
	server := registerScanSSHServer(t, db, addr, signer)
	id := fmt.Sprint(server.ID)

	// Warm only the first authorized candidate through a narrowed request.
	warm := decodeR3ScanReport(t, realityScanRequest(t, h, id, `{"domains":["`+warmDomain+`"]}`, false))
	if warm.Outcome != scanner.OutcomeMeasured || len(warm.Results) != 1 ||
		warm.Results[0].Domain != warmDomain || !warm.Results[0].Recommended || measures.Load() != 3 {
		t.Fatalf("warm narrowed scan precondition = %+v measures=%d", warm, measures.Load())
	}
	scope := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
	beforeRows := evidenceRowsForScope(t, db, scope)
	if len(beforeRows) != 1 || beforeRows[0].Domain != warmDomain {
		t.Fatalf("warm cache rows = %+v", beforeRows)
	}

	scanCtx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	deadlineCtxReady <- scanCtx
	r, w, done := launchRealityScan(t, h, scanCtx, server)
	waitBarrier(t, entered, "cut-short second candidate measurement")
	waitScanDone(t, done)

	if r.Context().Err() != nil || !equalScanDeadline(scanCtx) || measures.Load() != 8 {
		t.Fatalf("mixed deadline precondition request=%v scan=%v measures=%d", r.Context().Err(), scanCtx.Err(), measures.Load())
	}
	report := decodeR3ScanReport(t, w)
	if report.Outcome != scanner.OutcomePartial || report.Reason != scanner.ScanDeadlineExceededReason ||
		len(report.Results) != 2 {
		t.Fatalf("mixed partial report = %+v, want two rows and partial/deadline reason", report)
	}
	rows := map[string]scanner.ScanResult{}
	for _, row := range report.Results {
		rows[row.Domain] = row
	}
	warmRow, cutRow := rows[warmDomain], rows[fixtureDomain]
	if !warmRow.Recommended || !scanner.EvidenceEligible(warmRow) || warmRow.Status != "ok" ||
		warmRow.Compatibility != scanner.CompatibilityCompatible || warmRow.Partial {
		t.Fatalf("completed row in mixed report = %+v, want recommended compatible evidence", warmRow)
	}
	if cutRow.Recommended || scanner.EvidenceEligible(cutRow) || cutRow.Status != "canceled" ||
		cutRow.Compatibility != scanner.CompatibilityUnknownCapability || !cutRow.Partial ||
		cutRow.SuccessCount != 1 || cutRow.ObservationCount != 2 || cutRow.SuccessRate != 0.5 {
		t.Fatalf("cut-short row in mixed report = %+v, want inconclusive partial evidence", cutRow)
	}

	afterRows := evidenceRowsForScope(t, db, scope)
	if len(afterRows) != 1 || !reflect.DeepEqual(beforeRows[0], afterRows[0]) {
		t.Fatalf("whole-budget cutoff replaced/cleared/stamped the warm cache: before=%+v after=%+v", beforeRows, afterRows)
	}
	cached := decodeR3ScanReport(t, realityEvidenceRequest(t, h, id))
	if cached.Outcome != scanner.OutcomeMeasured || len(cached.Results) != 1 ||
		cached.Results[0].Domain != warmDomain || !cached.Results[0].Recommended ||
		!cached.Results[0].ExpiresAt.Equal(beforeRows[0].ExpiresAt) {
		t.Fatalf("GET after mixed partial = %+v, want only the unchanged warm row", cached)
	}
}

func equalScanDeadline(ctx context.Context) bool {
	return ctx.Err() != nil && ctx.Err().Error() == context.DeadlineExceeded.Error()
}
