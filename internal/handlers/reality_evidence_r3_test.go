package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/manager/xray/scanner"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	gossh "golang.org/x/crypto/ssh"
)

func decodeR3ScanReport(t *testing.T, w *httptest.ResponseRecorder) scanner.ScanReport {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("HTTP=%d body=%s", w.Code, w.Body.String())
	}
	var report scanner.ScanReport
	if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode scan report: %v (body=%s)", err, w.Body.String())
	}
	return report
}

func evidenceRowsForScope(t *testing.T, db *database.DB, scope models.SNIEvidenceScope) []models.SNIEvidenceRecord {
	t.Helper()
	records, err := db.GetSNIEvidence(t.Context(), scope, time.Now().UTC())
	if err != nil {
		t.Fatalf("read evidence scope %+v: %v", scope, err)
	}
	return records
}

func launchRealityScan(t *testing.T, h *Handlers, ctx context.Context, server *models.Server) (*http.Request, *httptest.ResponseRecorder, <-chan struct{}) {
	t.Helper()
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost,
		fmt.Sprintf("/api/servers/%d/reality/scan-sni", server.ID), strings.NewReader("{}"))
	w := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.runRealityScan(ctx, w, r, server)
	}()
	return r, w, done
}

func waitScanDone(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("scan did not finish within the bounded wait")
	}
}

func waitBarrier(t *testing.T, entered <-chan struct{}, label string) {
	t.Helper()
	select {
	case <-entered:
	case <-time.After(3 * time.Second):
		t.Fatalf("fixture never reached barrier: %s", label)
	}
}

func TestScanRealitySNIWholeScanDeadlineReportsPartialEvidence(t *testing.T) {
	const candidateIP = "2600::9"
	const fixtureDomain = "audit.example.test"
	hostMeasuredAt := time.Date(2026, 12, 19, 15, 0, 0, 0, time.UTC)

	t.Run("deadline after settled positive reports partial and preserves warm cache", func(t *testing.T) {
		h, db, cfg := setupTestHandlers(t)
		cfg.RealityScanDomains = fixtureDomain
		deadlineCtxReady := make(chan context.Context, 1)
		entered := make(chan struct{})
		var measures atomic.Int32
		fixture, addr, signer := startScanSSHExecFixture(t, nil, func(cmd, _ string) scanExecReply {
			switch scanExecMode(cmd) {
			case "resolve":
				return scanExecReply{stdout: scanResolveJSON(t, candidateIP)}
			case "measure":
				if measures.Add(1) == 5 {
					scanCtx := <-deadlineCtxReady
					close(entered)
					<-scanCtx.Done()
				}
				fields := scanOKFields(5, 7, 1)
				fields["measured_at"] = hostMeasuredAt.Format(time.RFC3339Nano)
				return scanExecReply{stdout: scanMeasureJSON(t, candidateIP, fields)}
			default:
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			}
		})
		server := registerScanSSHServer(t, db, addr, signer)
		id := fmt.Sprint(server.ID)

		warm := decodeR3ScanReport(t, realityScanRequest(t, h, id, `{}`, false))
		if warm.Outcome != scanner.OutcomeMeasured || len(warm.Results) != 1 ||
			warm.Results[0].SuccessCount != 3 || !warm.Results[0].Recommended {
			t.Fatalf("warm scan precondition = %+v", warm)
		}
		scope := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
		if !strings.HasPrefix(scope.NetworkContext, "sni-evidence-v3:") {
			t.Fatalf("warm cache scope is not v3: %+v", scope)
		}
		beforeRows := evidenceRowsForScope(t, db, scope)
		if len(beforeRows) != 1 || beforeRows[0].Domain != fixtureDomain {
			t.Fatalf("warm cache rows = %+v, want one %s", beforeRows, fixtureDomain)
		}

		scanCtx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		deadlineCtxReady <- scanCtx
		r, w, done := launchRealityScan(t, h, scanCtx, server)
		waitBarrier(t, entered, "second measurement of the deadline scan")
		waitScanDone(t, done)

		if !errors.Is(scanCtx.Err(), context.DeadlineExceeded) || r.Context().Err() != nil {
			t.Fatalf("scan ctx=%v request ctx=%v, want deadline scan with live HTTP caller", scanCtx.Err(), r.Context().Err())
		}
		if measures.Load() != 5 {
			t.Fatalf("measure invocations = %d, want warm 3 plus deadline scan 2", measures.Load())
		}
		report := decodeR3ScanReport(t, w)
		if report.Outcome != scanner.OutcomePartial || report.Reason != scanner.ScanDeadlineExceededReason {
			t.Fatalf("deadline report outcome=%s reason=%s, want partial/%s", report.Outcome, report.Reason, scanner.ScanDeadlineExceededReason)
		}
		if report.ScannedAt.IsZero() || len(report.Results) != 1 {
			t.Fatalf("deadline report shape = %+v", report)
		}
		row := report.Results[0]
		if row.Status != "canceled" || row.Compatibility != scanner.CompatibilityUnknownCapability ||
			!row.Partial || row.Recommended || scanner.EvidenceEligible(row) {
			t.Fatalf("interrupted row = %+v, want canceled/unknown/partial/not recommended", row)
		}
		if row.ObservationCount != 2 || row.SampleCount != 2 || row.SuccessCount != 1 || row.SuccessRate != 0.5 {
			t.Fatalf("issued-interruption accounting = obs %d sample %d success %d rate %v, want 2/2/1/0.5",
				row.ObservationCount, row.SampleCount, row.SuccessCount, row.SuccessRate)
		}
		if row.MedianMS == nil || *row.MedianMS != 12 || row.MinMS == nil || *row.MinMS != 12 ||
			row.MaxMS == nil || *row.MaxMS != 12 {
			t.Fatalf("positive-only durations = %v/%v/%v, want 12 from the settled positive", row.MedianMS, row.MinMS, row.MaxMS)
		}
		if !row.MeasuredAt.Equal(hostMeasuredAt) || !slices.Equal(row.ResolvedIPs, []string{candidateIP}) {
			t.Fatalf("retained host timestamp/resolved_ips = %s/%v", row.MeasuredAt, row.ResolvedIPs)
		}
		if len(row.Addresses) != 1 || row.Addresses[0].Status != "canceled" || row.Addresses[0].Attempts != 2 {
			t.Fatalf("diagnostic address series = %+v, want retained canceled observation with two issued attempts", row.Addresses)
		}

		afterRows := evidenceRowsForScope(t, db, scope)
		if len(afterRows) != 1 || !reflect.DeepEqual(beforeRows[0], afterRows[0]) {
			t.Fatalf("whole-budget cutoff changed the warm cache: before=%+v after=%+v", beforeRows, afterRows)
		}
		commandsBefore := len(fixture.commandsSnapshot())
		connectionsBefore := fixture.connectionCount()
		cached := decodeR3ScanReport(t, realityEvidenceRequest(t, h, id))
		if cached.Outcome != scanner.OutcomeMeasured || len(cached.Results) != 1 || !cached.Results[0].Recommended ||
			!cached.Results[0].ExpiresAt.Equal(beforeRows[0].ExpiresAt) {
			t.Fatalf("cached GET after deadline cutoff = %+v, want unchanged recommended row", cached)
		}
		if len(fixture.commandsSnapshot()) != commandsBefore || fixture.connectionCount() != connectionsBefore {
			t.Fatal("cached GET after deadline probe deployment host")
		}
	})

	t.Run("deadline with no settled observation stays failed with deadline reason", func(t *testing.T) {
		h, db, cfg := setupTestHandlers(t)
		cfg.RealityScanDomains = fixtureDomain
		deadlineCtxReady := make(chan context.Context, 1)
		entered := make(chan struct{})
		var measures atomic.Int32
		_, addr, signer := startScanSSHExecFixture(t, nil, func(cmd, _ string) scanExecReply {
			switch scanExecMode(cmd) {
			case "resolve":
				return scanExecReply{stdout: scanResolveJSON(t, candidateIP)}
			case "measure":
				if measures.Add(1) == 4 {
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
		warm := decodeR3ScanReport(t, realityScanRequest(t, h, id, `{}`, false))
		if warm.Outcome != scanner.OutcomeMeasured || len(warm.Results) != 1 || warm.Results[0].SuccessCount != 3 {
			t.Fatalf("warm precondition = %+v", warm)
		}
		scope := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
		beforeRows := evidenceRowsForScope(t, db, scope)
		if len(beforeRows) != 1 {
			t.Fatalf("warm rows = %+v, want one", beforeRows)
		}

		scanCtx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		deadlineCtxReady <- scanCtx
		_, w, done := launchRealityScan(t, h, scanCtx, server)
		waitBarrier(t, entered, "first measurement of the no-positive deadline scan")
		waitScanDone(t, done)

		if measures.Load() != 4 {
			t.Fatalf("measure invocations = %d, want warm 3 plus one interrupted", measures.Load())
		}
		report := decodeR3ScanReport(t, w)
		if report.Outcome != scanner.OutcomeFailed || report.Reason != scanner.ScanDeadlineExceededReason {
			t.Fatalf("no-positive deadline report outcome=%s reason=%s, want failed/%s", report.Outcome, report.Reason, scanner.ScanDeadlineExceededReason)
		}
		if len(report.Results) != 1 {
			t.Fatalf("results = %+v, want the diagnostic row", report.Results)
		}
		row := report.Results[0]
		if row.Status != "canceled" || row.SuccessCount != 0 || row.ObservationCount != 1 || row.SampleCount != 1 ||
			row.SuccessRate != 0 || row.MedianMS != nil || row.MinMS != nil || row.MaxMS != nil ||
			row.Recommended || scanner.EvidenceEligible(row) {
			t.Fatalf("no-positive deadline row = %+v, want failed zero-success diagnostic row", row)
		}
		afterRows := evidenceRowsForScope(t, db, scope)
		if len(afterRows) != 1 || !reflect.DeepEqual(beforeRows[0], afterRows[0]) {
			t.Fatalf("no-positive deadline scan changed cache: before=%+v after=%+v", beforeRows, afterRows)
		}
	})

	t.Run("true early caller cancellation stays failed with zero issued measures", func(t *testing.T) {
		h, db, cfg := setupTestHandlers(t)
		cfg.RealityScanDomains = fixtureDomain
		cancelReady := make(chan context.CancelFunc, 1)
		var measures atomic.Int32
		_, addr, signer := startScanSSHExecFixture(t, nil, func(cmd, _ string) scanExecReply {
			switch scanExecMode(cmd) {
			case "resolve":
				cancel := <-cancelReady
				cancel()
				return scanExecReply{stdout: scanResolveJSON(t, candidateIP)}
			case "measure":
				measures.Add(1)
				return scanExecReply{stdout: scanMeasureJSON(t, candidateIP, scanOKFields(5, 7, 1))}
			default:
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			}
		})
		server := registerScanSSHServer(t, db, addr, signer)
		scope := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)

		scanCtx, cancel := context.WithCancel(t.Context())
		cancelReady <- cancel
		_, w, done := launchRealityScan(t, h, scanCtx, server)
		waitScanDone(t, done)

		if !errors.Is(scanCtx.Err(), context.Canceled) {
			t.Fatalf("scan ctx error = %v, want caller cancellation", scanCtx.Err())
		}
		if measures.Load() != 0 {
			t.Fatalf("measure invocations after early cancellation = %d, want 0", measures.Load())
		}
		report := decodeR3ScanReport(t, w)
		if report.Outcome != scanner.OutcomeFailed || report.Reason == scanner.ScanDeadlineExceededReason {
			t.Fatalf("early-cancel report outcome=%s reason=%s, want failed without deadline promotion", report.Outcome, report.Reason)
		}
		for _, row := range report.Results {
			if row.Recommended || scanner.EvidenceEligible(row) || row.SuccessCount != 0 ||
				row.ObservationCount != 0 || row.SampleCount != 0 || row.SuccessRate != 0 {
				t.Fatalf("early-cancel row = %+v, want no synthetic sample or attempt", row)
			}
		}
		if rows := evidenceRowsForScope(t, db, scope); len(rows) != 0 {
			t.Fatalf("early-cancel cache rows = %+v, want none", rows)
		}
	})

	t.Run("healthy three-sample series still completes and recommends", func(t *testing.T) {
		h, db, cfg := setupTestHandlers(t)
		cfg.RealityScanDomains = fixtureDomain
		var measures atomic.Int32
		_, addr, signer := startScanSSHExecFixture(t, nil, func(cmd, _ string) scanExecReply {
			switch scanExecMode(cmd) {
			case "resolve":
				return scanExecReply{stdout: scanResolveJSON(t, candidateIP)}
			case "measure":
				measures.Add(1)
				return scanExecReply{stdout: scanMeasureJSON(t, candidateIP, scanOKFields(5, 7, 1))}
			default:
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			}
		})
		server := registerScanSSHServer(t, db, addr, signer)
		report := decodeR3ScanReport(t, realityScanRequest(t, h, fmt.Sprint(server.ID), `{}`, false))
		if report.Outcome != scanner.OutcomeMeasured || report.Reason != "" || measures.Load() != 3 {
			t.Fatalf("healthy report outcome=%s reason=%s calls=%d", report.Outcome, report.Reason, measures.Load())
		}
		if len(report.Results) != 1 {
			t.Fatalf("healthy results = %+v", report.Results)
		}
		row := report.Results[0]
		if row.Status != "ok" || row.Compatibility != scanner.CompatibilityCompatible || row.Partial ||
			!row.Recommended || row.ObservationCount != 3 || row.SuccessCount != 3 || row.SuccessRate != 1 {
			t.Fatalf("healthy row = %+v, want complete compatible recommended evidence", row)
		}
	})
}

func TestScanEvidenceCacheBindsCapturedAdmissionAcrossInFlightEnrollment(t *testing.T) {
	const candidateIP = "2600::9"
	const fixtureDomain = "audit.example.test"

	t.Run("enrollment during in-flight refresh withholds both scopes and preserves old row", func(t *testing.T) {
		h, db, cfg := setupTestHandlers(t)
		cfg.RealityScanDomains = fixtureDomain
		entered := make(chan struct{})
		release := make(chan struct{})
		var measures atomic.Int32
		fixture, addr, signer := startScanSSHExecFixture(t, nil, func(cmd, _ string) scanExecReply {
			switch scanExecMode(cmd) {
			case "resolve":
				return scanExecReply{stdout: scanResolveJSON(t, candidateIP)}
			case "measure":
				if measures.Add(1) == 6 {
					close(entered)
					<-release
				}
				return scanExecReply{stdout: scanMeasureJSON(t, candidateIP, scanOKFields(5, 7, 1))}
			default:
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			}
		})
		server := registerScanSSHServer(t, db, addr, signer)
		id := fmt.Sprint(server.ID)

		warm := decodeR3ScanReport(t, realityScanRequest(t, h, id, `{}`, false))
		if warm.Outcome != scanner.OutcomeMeasured || len(warm.Results) != 1 || warm.Results[0].SuccessCount != 3 ||
			!warm.Results[0].Recommended || measures.Load() != 3 {
			t.Fatalf("warm scan precondition: measures=%d report=%+v", measures.Load(), warm)
		}
		scopeA := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
		rowsA := evidenceRowsForScope(t, db, scopeA)
		if len(rowsA) != 1 || rowsA[0].Domain != fixtureDomain {
			t.Fatalf("scope A rows = %+v, want warm row", rowsA)
		}
		beforeRow := rowsA[0]
		beforeCommands := len(fixture.commandsSnapshot())
		beforeConnections := fixture.connectionCount()
		cachedA := decodeR3ScanReport(t, realityEvidenceRequest(t, h, id))
		if cachedA.Outcome != scanner.OutcomeMeasured || len(cachedA.Results) != 1 || !cachedA.Results[0].Recommended {
			t.Fatalf("warm probe-free GET = %+v, want recommended row", cachedA)
		}
		if len(fixture.commandsSnapshot()) != beforeCommands || fixture.connectionCount() != beforeConnections {
			t.Fatal("warm GET issued SSH/helper work")
		}

		r, w, done := launchRealityScan(t, h, t.Context(), server)
		waitBarrier(t, entered, "third measurement of the in-flight scan")
		if _, err := db.CreateServer(t.Context(), &models.Server{Name: "managed later", Host: candidateIP, SSHPort: 22}); err != nil {
			t.Fatalf("enroll candidate address: %v", err)
		}
		hosts, err := db.ReadScanInfrastructure(t.Context(), maxManagedScanHosts+1)
		if err != nil || !slices.Contains(hosts, candidateIP) {
			t.Fatalf("enrolled endpoint not visible in inventory B: hosts=%v err=%v", hosts, err)
		}
		scopeB := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
		if scopeB == scopeA {
			t.Fatalf("enrolled endpoint did not change the current scope: %+v", scopeB)
		}
		close(release)
		waitScanDone(t, done)

		if r.Context().Err() != nil || measures.Load() != 6 {
			t.Fatalf("in-flight scan request=%v measures=%d", r.Context().Err(), measures.Load())
		}
		report := decodeR3ScanReport(t, w)
		if report.Outcome != scanner.OutcomeMeasured || len(report.Results) != 1 ||
			report.Results[0].Status != "ok" || report.Results[0].SuccessCount != 3 {
			t.Fatalf("in-flight POST report = %+v, want all three observations reported", report)
		}
		afterA := evidenceRowsForScope(t, db, scopeA)
		if len(afterA) != 1 || !reflect.DeepEqual(beforeRow, afterA[0]) {
			t.Fatalf("refresh replaced/cleared scope A: before=%+v after=%+v", beforeRow, afterA)
		}
		if newRows := evidenceRowsForScope(t, db, scopeB); len(newRows) != 0 {
			t.Fatalf("refresh published observations under scope B: %+v", newRows)
		}

		commandsBeforeGet := len(fixture.commandsSnapshot())
		connectionsBeforeGet := fixture.connectionCount()
		cachedB := decodeR3ScanReport(t, realityEvidenceRequest(t, h, id))
		if cachedB.Outcome != scanner.OutcomeUnavailable || cachedB.Reason != "no_cached_evidence" ||
			len(cachedB.Results) != 0 {
			t.Fatalf("GET under scope B before second POST = %+v, want unavailable/no_cached_evidence", cachedB)
		}
		for _, row := range cachedB.Results {
			if row.Recommended || scanner.EvidenceEligible(row) {
				t.Fatalf("scope B GET published recommendation-eligible row %+v", row)
			}
		}
		if len(fixture.commandsSnapshot()) != commandsBeforeGet || fixture.connectionCount() != connectionsBeforeGet {
			t.Fatal("scope B GET issued SSH/helper work")
		}

		measuresBeforeFresh := measures.Load()
		fresh := decodeR3ScanReport(t, realityScanRequest(t, h, id, `{}`, false))
		if measures.Load() != measuresBeforeFresh {
			t.Fatalf("fresh POST measured the enrolled address: measures %d -> %d", measuresBeforeFresh, measures.Load())
		}
		if fresh.Outcome != scanner.OutcomeNoCompatibleTarget || len(fresh.Results) != 1 ||
			fresh.Results[0].Status != "rejected_destination" {
			t.Fatalf("fresh POST after enrollment = %+v, want rejected_destination before measure", fresh)
		}
		afterFreshA := evidenceRowsForScope(t, db, scopeA)
		if len(afterFreshA) != 1 || !reflect.DeepEqual(beforeRow, afterFreshA[0]) {
			t.Fatalf("fresh POST under scope B changed scope A: before=%+v after=%+v", beforeRow, afterFreshA)
		}
		if rowsB := evidenceRowsForScope(t, db, scopeB); len(rowsB) != 0 {
			t.Fatalf("scope B rows after fresh POST = %+v, want none", rowsB)
		}
	})

	t.Run("unchanged enrollment control warms and serves probe-free recommendation", func(t *testing.T) {
		h, db, cfg := setupTestHandlers(t)
		cfg.RealityScanDomains = fixtureDomain
		var measures atomic.Int32
		fixture, addr, signer := startScanSSHExecFixture(t, nil, func(cmd, _ string) scanExecReply {
			switch scanExecMode(cmd) {
			case "resolve":
				return scanExecReply{stdout: scanResolveJSON(t, candidateIP)}
			case "measure":
				measures.Add(1)
				return scanExecReply{stdout: scanMeasureJSON(t, candidateIP, scanOKFields(5, 7, 1))}
			default:
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			}
		})
		server := registerScanSSHServer(t, db, addr, signer)
		id := fmt.Sprint(server.ID)
		report := decodeR3ScanReport(t, realityScanRequest(t, h, id, `{}`, false))
		if report.Outcome != scanner.OutcomeMeasured || len(report.Results) != 1 || !report.Results[0].Recommended ||
			measures.Load() != 3 {
			t.Fatalf("control POST = %+v measures=%d", report, measures.Load())
		}
		scope := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
		rows := evidenceRowsForScope(t, db, scope)
		if len(rows) != 1 || rows[0].Domain != fixtureDomain {
			t.Fatalf("control scope rows = %+v", rows)
		}
		commandsBefore := len(fixture.commandsSnapshot())
		connectionsBefore := fixture.connectionCount()
		cached := decodeR3ScanReport(t, realityEvidenceRequest(t, h, id))
		if cached.Outcome != scanner.OutcomeMeasured || len(cached.Results) != 1 || !cached.Results[0].Recommended {
			t.Fatalf("control GET = %+v, want recommended cached row", cached)
		}
		if len(fixture.commandsSnapshot()) != commandsBefore || fixture.connectionCount() != connectionsBefore {
			t.Fatal("control GET probed the deployment host")
		}
	})
}

func TestScanEvidenceCacheBindsAuthenticatedDeploymentIdentity(t *testing.T) {
	const candidateIP = "2600::9"
	const fixtureDomain = "audit.example.test"

	t.Run("changed binding at same literal endpoint withholds read and fresh peer", func(t *testing.T) {
		h, db, cfg := setupTestHandlers(t)
		cfg.RealityScanDomains = fixtureDomain
		fixture, addr, signer := startScanSSHExecFixture(t, nil, func(cmd, _ string) scanExecReply {
			switch scanExecMode(cmd) {
			case "resolve":
				return scanExecReply{stdout: scanResolveJSON(t, candidateIP)}
			case "measure":
				return scanExecReply{stdout: scanMeasureJSON(t, candidateIP, scanOKFields(5, 7, 1))}
			default:
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			}
		})
		server := registerScanSSHServer(t, db, addr, signer)
		id := fmt.Sprint(server.ID)
		warm := decodeR3ScanReport(t, realityScanRequest(t, h, id, `{}`, false))
		if warm.Outcome != scanner.OutcomeMeasured || len(warm.Results) != 1 || !warm.Results[0].Recommended {
			t.Fatalf("warm POST = %+v", warm)
		}
		scopeOld := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
		rowsOld := evidenceRowsForScope(t, db, scopeOld)
		if len(rowsOld) != 1 {
			t.Fatalf("old scope rows = %+v", rowsOld)
		}
		beforeRow := rowsOld[0]

		// An unrelated display-label edit leaves the panel-visible deployment
		// identity unchanged and keeps the exact-context hit intact.
		if err := db.UpdateServer(t.Context(), server.ID, map[string]any{"name": "renamed panel label"}); err != nil {
			t.Fatalf("rename server label: %v", err)
		}
		commandsBefore := len(fixture.commandsSnapshot())
		connectionsBefore := fixture.connectionCount()
		same := decodeR3ScanReport(t, realityEvidenceRequest(t, h, id))
		if same.Outcome != scanner.OutcomeMeasured || len(same.Results) != 1 || !same.Results[0].Recommended ||
			!same.Results[0].ExpiresAt.Equal(beforeRow.ExpiresAt) {
			t.Fatalf("unchanged binding GET = %+v, want intact hit", same)
		}
		if len(fixture.commandsSnapshot()) != commandsBefore || fixture.connectionCount() != connectionsBefore {
			t.Fatal("unchanged binding GET issued SSH/helper work")
		}
		hostsBefore, err := db.ReadScanInfrastructure(t.Context(), maxManagedScanHosts+1)
		if err != nil {
			t.Fatal(err)
		}
		originalFP, err := db.GetKnownHostFingerprint(t.Context(), server.ID)
		if err != nil || originalFP == "" {
			t.Fatalf("original known host fingerprint unavailable: %q err=%v", originalFP, err)
		}
		another := newHandshakeSigner(t)
		changedFP := gossh.FingerprintSHA256(another.PublicKey())
		if changedFP == originalFP {
			t.Fatal("fixture requires two different trusted identities")
		}
		h.restoreBackupKnownHosts(t.Context(), []map[string]any{{"server_id": float64(server.ID), "fingerprint": changedFP}})
		if stored, err := db.GetKnownHostFingerprint(t.Context(), server.ID); err != nil || stored != changedFP {
			t.Fatalf("restore did not persist changed binding: stored=%q err=%v", stored, err)
		}
		reloaded, err := db.GetServer(t.Context(), server.ID)
		if err != nil || reloaded == nil || reloaded.Host != addr.Addr().String() ||
			reloaded.SSHPort != int(addr.Port()) || reloaded.SSHUser != "fixture" {
			t.Fatalf("endpoint identity changed unexpectedly: server=%+v err=%v", reloaded, err)
		}
		hostsAfter, err := db.ReadScanInfrastructure(t.Context(), maxManagedScanHosts+1)
		if err != nil || !reflect.DeepEqual(hostsBefore, hostsAfter) {
			t.Fatalf("inventory changed with binding restore: before=%v after=%v err=%v", hostsBefore, hostsAfter, err)
		}
		profile, supported := scanEngineProfile(reloaded)
		if !supported || profile != scanner.EngineProfileLegacy {
			t.Fatalf("profile changed with binding restore: %q supported=%t", profile, supported)
		}
		scopeNew := mustEvidenceScope(t, h, reloaded, profile)
		if scopeNew == scopeOld {
			t.Fatalf("changed trusted binding did not change the v3 scope: %+v", scopeNew)
		}

		commandsBefore = len(fixture.commandsSnapshot())
		connectionsBefore = fixture.connectionCount()
		cached := decodeR3ScanReport(t, realityEvidenceRequest(t, h, id))
		if cached.Outcome != scanner.OutcomeUnavailable || cached.Reason != "no_cached_evidence" ||
			len(cached.Results) != 0 {
			t.Fatalf("GET after binding change = %+v, want unavailable/no_cached_evidence", cached)
		}
		for _, row := range cached.Results {
			if row.Recommended || scanner.EvidenceEligible(row) {
				t.Fatalf("GET after binding change recommended old identity row %+v", row)
			}
		}
		if len(fixture.commandsSnapshot()) != commandsBefore || fixture.connectionCount() != connectionsBefore {
			t.Fatal("GET after binding change issued SSH/helper work")
		}
		if stored, err := db.GetKnownHostFingerprint(t.Context(), server.ID); err != nil || stored != changedFP {
			t.Fatalf("read-only GET mutated known host: stored=%q err=%v", stored, err)
		}
		if rows := evidenceRowsForScope(t, db, scopeOld); len(rows) != 1 || !reflect.DeepEqual(beforeRow, rows[0]) {
			t.Fatalf("GET after binding change mutated old scope rows: before=%+v after=%+v", beforeRow, rows)
		}
		if rows := evidenceRowsForScope(t, db, scopeNew); len(rows) != 0 {
			t.Fatalf("new identity scope rows = %+v, want none", rows)
		}

		// Fixture still presents F1 while the stored binding is F2: the fresh
		// scan refuses before any helper command.
		commandsBeforeFresh := len(fixture.commandsSnapshot())
		fresh := decodeR3ScanReport(t, realityScanRequest(t, h, id, `{}`, false))
		if fresh.Outcome != scanner.OutcomeUnavailable || fresh.Reason != "ssh_unavailable" {
			t.Fatalf("fresh POST inverse = %+v, want unavailable/ssh_unavailable", fresh)
		}
		if len(fixture.commandsSnapshot()) != commandsBeforeFresh {
			t.Fatal("fresh POST with changed binding ran helper commands before refusal")
		}
		if stored, err := db.GetKnownHostFingerprint(t.Context(), server.ID); err != nil || stored != changedFP {
			t.Fatalf("fresh POST mutated known host: stored=%q err=%v", stored, err)
		}
		if rows := evidenceRowsForScope(t, db, scopeOld); len(rows) != 1 || !reflect.DeepEqual(beforeRow, rows[0]) {
			t.Fatalf("fresh POST changed old scope rows: before=%+v after=%+v", beforeRow, rows)
		}
		if rows := evidenceRowsForScope(t, db, scopeNew); len(rows) != 0 {
			t.Fatalf("fresh POST wrote under new identity scope: %+v", rows)
		}
	})

	t.Run("restored trust during publication withholds write under both provenances", func(t *testing.T) {
		h, db, cfg := setupTestHandlers(t)
		cfg.RealityScanDomains = fixtureDomain
		entered := make(chan struct{})
		release := make(chan struct{})
		var measures atomic.Int32
		fixture, addr, signer := startScanSSHExecFixture(t, nil, func(cmd, _ string) scanExecReply {
			switch scanExecMode(cmd) {
			case "resolve":
				return scanExecReply{stdout: scanResolveJSON(t, candidateIP)}
			case "measure":
				if measures.Add(1) == 6 {
					close(entered)
					<-release
				}
				return scanExecReply{stdout: scanMeasureJSON(t, candidateIP, scanOKFields(5, 7, 1))}
			default:
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			}
		})
		server := registerScanSSHServer(t, db, addr, signer)
		id := fmt.Sprint(server.ID)
		warm := decodeR3ScanReport(t, realityScanRequest(t, h, id, `{}`, false))
		if warm.Outcome != scanner.OutcomeMeasured || len(warm.Results) != 1 || warm.Results[0].SuccessCount != 3 {
			t.Fatalf("warm F1 scan = %+v", warm)
		}
		scopeF1 := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
		rowsF1 := evidenceRowsForScope(t, db, scopeF1)
		if len(rowsF1) != 1 {
			t.Fatalf("F1 rows = %+v", rowsF1)
		}
		beforeRow := rowsF1[0]

		r, w, done := launchRealityScan(t, h, t.Context(), server)
		waitBarrier(t, entered, "third measurement held before trust restore")
		another := newHandshakeSigner(t)
		changedFP := gossh.FingerprintSHA256(another.PublicKey())
		h.restoreBackupKnownHosts(t.Context(), []map[string]any{{"server_id": float64(server.ID), "fingerprint": changedFP}})
		close(release)
		waitScanDone(t, done)

		if r.Context().Err() != nil || measures.Load() != 6 {
			t.Fatalf("publication scan request=%v measures=%d", r.Context().Err(), measures.Load())
		}
		report := decodeR3ScanReport(t, w)
		if report.Outcome != scanner.OutcomeMeasured || len(report.Results) != 1 ||
			report.Results[0].SuccessCount != 3 {
			t.Fatalf("publication report = %+v, want measured observations", report)
		}
		afterF1 := evidenceRowsForScope(t, db, scopeF1)
		if len(afterF1) != 1 || !reflect.DeepEqual(beforeRow, afterF1[0]) {
			t.Fatalf("refresh replaced/cleared F1 provenance: before=%+v after=%+v", beforeRow, afterF1)
		}
		scopeF2 := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
		if scopeF2 == scopeF1 {
			t.Fatalf("restored binding did not change scope: %+v", scopeF2)
		}
		if rows := evidenceRowsForScope(t, db, scopeF2); len(rows) != 0 {
			t.Fatalf("publication wrote under F2 provenance though admission used F1: %+v", rows)
		}
		commandsBefore := len(fixture.commandsSnapshot())
		connectionsBefore := fixture.connectionCount()
		cached := decodeR3ScanReport(t, realityEvidenceRequest(t, h, id))
		if cached.Outcome != scanner.OutcomeUnavailable || cached.Reason != "no_cached_evidence" ||
			len(cached.Results) != 0 {
			t.Fatalf("GET under restored trust = %+v, want unavailable/no_cached_evidence", cached)
		}
		if len(fixture.commandsSnapshot()) != commandsBefore || fixture.connectionCount() != connectionsBefore {
			t.Fatal("GET under restored trust issued SSH/helper work")
		}
	})
}

// heldRepublishFixture warms one real v3 cache row under F1 and then starts a
// second scan that is held at its third measurement reply, so a test can mutate
// panel-visible state after admission but before the last observation settles.
type heldRepublishFixture struct {
	h        *Handlers
	db       *database.DB
	server   *models.Server
	fixture  *scanSSHExecFixture
	original string
	scopeOld models.SNIEvidenceScope
	before   models.SNIEvidenceRecord
	done     <-chan struct{}
	w        *httptest.ResponseRecorder
	r        *http.Request
	release  chan struct{}
}

func startHeldRepublishFixture(t *testing.T) *heldRepublishFixture {
	t.Helper()
	const candidateIP = "2600::9"
	const fixtureDomain = "audit.example.test"
	h, db, cfg := setupTestHandlers(t)
	cfg.RealityScanDomains = fixtureDomain
	entered := make(chan struct{})
	release := make(chan struct{})
	var measures atomic.Int32
	fixture, addr, signer := startScanSSHExecFixture(t, nil, func(cmd, _ string) scanExecReply {
		switch scanExecMode(cmd) {
		case "resolve":
			return scanExecReply{stdout: scanResolveJSON(t, candidateIP)}
		case "measure":
			if measures.Add(1) == 6 {
				close(entered)
				<-release
			}
			return scanExecReply{stdout: scanMeasureJSON(t, candidateIP, scanOKFields(5, 7, 1))}
		default:
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		}
	})
	server := registerScanSSHServer(t, db, addr, signer)
	warm := decodeR3ScanReport(t, realityScanRequest(t, h, fmt.Sprint(server.ID), `{}`, false))
	if warm.Outcome != scanner.OutcomeMeasured || len(warm.Results) != 1 || warm.Results[0].SuccessCount != 3 {
		t.Fatalf("warm precondition = %+v", warm)
	}
	scopeOld := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
	rows := evidenceRowsForScope(t, db, scopeOld)
	if len(rows) != 1 {
		t.Fatalf("warm rows = %+v", rows)
	}
	original, err := db.GetKnownHostFingerprint(t.Context(), server.ID)
	if err != nil || original == "" {
		t.Fatalf("original binding unavailable: %q err=%v", original, err)
	}
	r, w, done := launchRealityScan(t, h, t.Context(), server)
	waitBarrier(t, entered, "third reply of held publication scan")
	return &heldRepublishFixture{
		h: h, db: db, server: server, fixture: fixture, original: original,
		scopeOld: scopeOld, before: rows[0], done: done, w: w, r: r, release: release,
	}
}

func (f *heldRepublishFixture) finish(t *testing.T) {
	t.Helper()
	close(f.release)
	waitScanDone(t, f.done)
	report := decodeR3ScanReport(t, f.w)
	if report.Outcome != scanner.OutcomeMeasured || len(report.Results) != 1 ||
		report.Results[0].SuccessCount != 3 {
		t.Fatalf("held scan report = %+v, want all observations delivered", report)
	}
	rows := evidenceRowsForScope(t, f.db, f.scopeOld)
	if len(rows) != 1 || !reflect.DeepEqual(f.before, rows[0]) {
		t.Fatalf("old scope row changed: before=%+v after=%+v", f.before, rows)
	}
}

func TestScanEvidenceCacheFailClosedContextControls(t *testing.T) {
	const candidateIP = "2600::9"
	const fixtureDomain = "audit.example.test"

	assertUnverifiedReadWithholds := func(t *testing.T, h *Handlers, db *database.DB, fixture *scanSSHExecFixture, id string) {
		t.Helper()
		commandsBefore := len(fixture.commandsSnapshot())
		connectionsBefore := fixture.connectionCount()
		report := decodeR3ScanReport(t, realityEvidenceRequest(t, h, id))
		if report.Outcome != scanner.OutcomeUnavailable || report.Reason != "cached_evidence_context_unverified" ||
			len(report.Results) != 0 {
			t.Fatalf("unverified GET = %+v, want cached_evidence_context_unverified with no rows", report)
		}
		if len(fixture.commandsSnapshot()) != commandsBefore || fixture.connectionCount() != connectionsBefore {
			t.Fatal("unverified GET issued SSH/helper work")
		}
		_ = db
	}

	t.Run("missing binding withholds write and read", func(t *testing.T) {
		f := startHeldRepublishFixture(t)
		removed, err := f.db.DeleteKnownHost(t.Context(), f.server.ID)
		if err != nil || !removed {
			t.Fatalf("delete known host binding: removed=%t err=%v", removed, err)
		}
		f.finish(t)
		scopeNow, verified, err := f.h.sniEvidenceScope(t.Context(), f.server, scanner.EngineProfileLegacy)
		if err != nil || verified {
			t.Fatalf("scope without binding verified=%t err=%v", verified, err)
		}
		if rows := evidenceRowsForScope(t, f.db, scopeNow); len(rows) != 0 {
			t.Fatalf("held scan wrote under unverified scope: %+v", rows)
		}
		assertUnverifiedReadWithholds(t, f.h, f.db, f.fixture, fmt.Sprint(f.server.ID))
	})

	t.Run("malformed legacy binding withholds then restored canonical hit returns", func(t *testing.T) {
		f := startHeldRepublishFixture(t)
		if err := f.db.SaveKnownHostFingerprint(t.Context(), f.server.ID, "aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99"); err != nil {
			t.Fatalf("save legacy binding: %v", err)
		}
		f.finish(t)
		_, verified, err := f.h.sniEvidenceScope(t.Context(), f.server, scanner.EngineProfileLegacy)
		if err != nil || verified {
			t.Fatalf("scope with legacy binding verified=%t err=%v", verified, err)
		}
		assertUnverifiedReadWithholds(t, f.h, f.db, f.fixture, fmt.Sprint(f.server.ID))
		if err := f.db.SaveKnownHostFingerprint(t.Context(), f.server.ID, f.original); err != nil {
			t.Fatalf("restore canonical fixture fingerprint: %v", err)
		}
		commandsBefore := len(f.fixture.commandsSnapshot())
		restored := decodeR3ScanReport(t, realityEvidenceRequest(t, f.h, fmt.Sprint(f.server.ID)))
		if restored.Outcome != scanner.OutcomeMeasured || len(restored.Results) != 1 ||
			!restored.Results[0].Recommended || !restored.Results[0].ExpiresAt.Equal(f.before.ExpiresAt) {
			t.Fatalf("restored canonical binding GET = %+v, want original intact hit", restored)
		}
		if len(f.fixture.commandsSnapshot()) != commandsBefore {
			t.Fatal("restored binding GET probed the deployment host")
		}
	})

	t.Run("hostname admission context withholds write and read", func(t *testing.T) {
		f := startHeldRepublishFixture(t)
		t.Setenv("PUBLIC_ENDPOINT", "panel.example.test")
		f.finish(t)
		_, verified, err := f.h.sniEvidenceScope(t.Context(), f.server, scanner.EngineProfileLegacy)
		if err != nil || verified {
			t.Fatalf("scope with hostname admission host verified=%t err=%v", verified, err)
		}
		assertUnverifiedReadWithholds(t, f.h, f.db, f.fixture, fmt.Sprint(f.server.ID))
	})

	t.Run("v1 and v2 rows are ignored and only expired rows prune on later write", func(t *testing.T) {
		h, db, cfg := setupTestHandlers(t)
		cfg.RealityScanDomains = fixtureDomain
		fixture, addr, signer := startScanSSHExecFixture(t, nil, func(cmd, _ string) scanExecReply {
			switch scanExecMode(cmd) {
			case "resolve":
				return scanExecReply{stdout: scanResolveJSON(t, candidateIP)}
			case "measure":
				return scanExecReply{stdout: scanMeasureJSON(t, candidateIP, scanOKFields(5, 7, 1))}
			default:
				return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
			}
		})
		server := registerScanSSHServer(t, db, addr, signer)
		id := fmt.Sprint(server.ID)
		current := mustEvidenceScope(t, h, server, scanner.EngineProfileLegacy)
		freshOldScope := current
		freshOldScope.NetworkContext = strings.Repeat("a", 64)
		expiredOldScope := current
		expiredOldScope.NetworkContext = strings.Repeat("b", 64)
		now := time.Now().UTC()
		seedFresh := evidenceRecordFromResult(eligibleEvidenceResult("legacy-fresh.example.test"), now.Add(-time.Minute), now.Add(9*time.Minute))
		seedExpired := evidenceRecordFromResult(eligibleEvidenceResult("legacy-expired.example.test"), now.Add(-time.Minute), now.Add(9*time.Minute))
		if err := db.ReplaceSNIEvidence(t.Context(), freshOldScope, []models.SNIEvidenceRecord{seedFresh}, now); err != nil {
			t.Fatalf("seed v2-style scope: %v", err)
		}
		if err := db.ReplaceSNIEvidence(t.Context(), expiredOldScope, []models.SNIEvidenceRecord{seedExpired}, now); err != nil {
			t.Fatalf("seed v1-style scope: %v", err)
		}
		pastObserved := now.Add(-20 * time.Minute)
		pastExpires := now.Add(-10 * time.Minute)
		if _, err := db.SQLDB().ExecContext(t.Context(),
			`UPDATE sni_evidence_cache SET observed_at = ?, expires_at = ? WHERE network_context = ?`,
			pastObserved.Format(time.RFC3339Nano), pastExpires.Format(time.RFC3339Nano), expiredOldScope.NetworkContext); err != nil {
			t.Fatalf("age old scope rows: %v", err)
		}
		beforeFresh := evidenceRowsForScope(t, db, freshOldScope)
		if len(beforeFresh) != 1 {
			t.Fatalf("seeded fresh old rows = %+v", beforeFresh)
		}
		commandsBefore := len(fixture.commandsSnapshot())
		miss := decodeR3ScanReport(t, realityEvidenceRequest(t, h, id))
		if miss.Outcome != scanner.OutcomeUnavailable || miss.Reason != "no_cached_evidence" ||
			len(miss.Results) != 0 {
			t.Fatalf("GET with only v1/v2 rows = %+v, want unavailable/no_cached_evidence", miss)
		}
		if len(fixture.commandsSnapshot()) != commandsBefore {
			t.Fatal("GET with v1/v2 rows probed the deployment host")
		}
		if rows := evidenceRowsForScope(t, db, freshOldScope); len(rows) != 1 || !reflect.DeepEqual(beforeFresh[0], rows[0]) {
			t.Fatalf("read mutated fresh old row: before=%+v after=%+v", beforeFresh, rows)
		}

		post := decodeR3ScanReport(t, realityScanRequest(t, h, id, `{}`, false))
		if post.Outcome != scanner.OutcomeMeasured || len(post.Results) != 1 || !post.Results[0].Recommended {
			t.Fatalf("fresh POST after old rows = %+v", post)
		}
		if rows := evidenceRowsForScope(t, db, freshOldScope); len(rows) != 1 || !reflect.DeepEqual(beforeFresh[0], rows[0]) {
			t.Fatalf("qualified write cleared fresh old row: before=%+v after=%+v", beforeFresh, rows)
		}
		if rows := evidenceRowsForScope(t, db, expiredOldScope); len(rows) != 0 {
			t.Fatalf("qualified write did not prune expired old row: %+v", rows)
		}
		hit := decodeR3ScanReport(t, realityEvidenceRequest(t, h, id))
		if hit.Outcome != scanner.OutcomeMeasured || len(hit.Results) != 1 ||
			hit.Results[0].Domain != fixtureDomain || !hit.Results[0].Recommended {
			t.Fatalf("GET after qualified write = %+v, want only current v3 evidence", hit)
		}
	})

	t.Run("known-host read error fails closed without write or clear", func(t *testing.T) {
		f := startHeldRepublishFixture(t)
		if _, err := f.db.SQLDB().ExecContext(t.Context(), `DROP TABLE known_hosts`); err != nil {
			t.Fatalf("drop known_hosts: %v", err)
		}
		f.finish(t)
		commandsBefore := len(f.fixture.commandsSnapshot())
		w := realityEvidenceRequest(t, f.h, fmt.Sprint(f.server.ID))
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "scan_evidence_unavailable") {
			t.Fatalf("known-host read error GET HTTP=%d body=%s", w.Code, w.Body.String())
		}
		if len(f.fixture.commandsSnapshot()) != commandsBefore {
			t.Fatal("known-host read error GET probed the deployment host")
		}
	})

	t.Run("admission read error fails closed without write or clear", func(t *testing.T) {
		f := startHeldRepublishFixture(t)
		if _, err := f.db.SQLDB().ExecContext(t.Context(), `DROP TABLE gigahost_orders`); err != nil {
			t.Fatalf("drop gigahost_orders: %v", err)
		}
		f.finish(t)
		commandsBefore := len(f.fixture.commandsSnapshot())
		w := realityEvidenceRequest(t, f.h, fmt.Sprint(f.server.ID))
		if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), "scan_evidence_unavailable") {
			t.Fatalf("admission read error GET HTTP=%d body=%s", w.Code, w.Body.String())
		}
		if len(f.fixture.commandsSnapshot()) != commandsBefore {
			t.Fatal("admission read error GET probed the deployment host")
		}
	})
}
