package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// A continuation must name a server-issued run owned by the same server.
// Missing, forged and wrong-server identifiers are refused before any catalog
// acquisition or probe, and the valid run's stored budget is unchanged.
func TestSNIAutoScanRunIdentifiersRejectedSafely(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	h.sniGeoDB = sniAutoTestGeoDB()
	seedSNIAutoCatalog(t, db, "site01.example", "site02.example")

	fixtureA, sshAddrA, signerA := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		return scanExecReply{stdout: `{"status":"dns_failed"}`}
	})
	serverA := registerScanSSHServer(t, db, sshAddrA, signerA)
	fixtureB, sshAddrB, signerB := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		return scanExecReply{stdout: `{"status":"dns_failed"}`}
	})
	serverB := registerScanSSHServer(t, db, sshAddrB, signerB)

	first := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, serverA.ID, sniAutoNewRunBody, models.RoleAdmin))
	if first.RunID == "" || len(first.Attempted) != 2 || !first.Exhausted {
		t.Fatalf("first server run = %+v, want two checked candidates and issued run id", first)
	}
	resolveA, measureA := fixtureA.countMode("resolve"), fixtureA.countMode("measure")

	for name, tc := range map[string]struct {
		serverID int64
		body     string
		code     int
		contains string
	}{
		"missing run id": {serverA.ID, `{}`, http.StatusBadRequest, "run_id is required"},
		"forged run id":  {serverA.ID, `{"run_id":"ffffffffffffffffffffffffffffffff"}`, http.StatusNotFound, "sni_auto_run_not_found"},
		"wrong server":   {serverB.ID, sniAutoContinueBody(t, first.RunID), http.StatusNotFound, "sni_auto_run_not_found"},
	} {
		t.Run(name, func(t *testing.T) {
			w := callSNIAutoScan(t, h, tc.serverID, tc.body, models.RoleAdmin)
			if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.contains) {
				t.Fatalf("status = %d body = %s, want %d containing %q", w.Code, w.Body.String(), tc.code, tc.contains)
			}
		})
	}
	if fixtureA.countMode("resolve") != resolveA || fixtureA.countMode("measure") != measureA {
		t.Fatalf("rejected identifiers ran server A probes: %v", fixtureA.commandsSnapshot())
	}
	if fixtureB.countMode("resolve") != 0 || fixtureB.countMode("measure") != 0 {
		t.Fatalf("wrong-server continuation ran server B probes: %v", fixtureB.commandsSnapshot())
	}
	storedA, err := db.GetSNIAutoScanRun(t.Context(), serverA.ID, first.RunID, time.Now().UTC())
	if err != nil || len(storedA.Attempted) != 2 || storedA.Batches != 1 {
		t.Fatalf("server A run after rejected identifiers = %+v err=%v, want unchanged", storedA, err)
	}

	// Control: the same server still accepts a fresh run after the refusals.
	control := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, serverB.ID, sniAutoNewRunBody, models.RoleAdmin))
	if control.RunID == "" || control.RunID == first.RunID || len(control.Attempted) != 2 || control.Blocked {
		t.Fatalf("server B fresh run control = %+v", control)
	}
}

// An unused run expires server-side; its continuation is refused without
// probing, and starting a new run issues a fresh id with reset budget.
func TestSNIAutoScanRunExpiresAndNewRunResets(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	h.sniGeoDB = sniAutoTestGeoDB()
	seedSNIAutoCatalog(t, db, "site01.example", "site02.example")
	now := time.Date(2026, 12, 22, 15, 0, 0, 0, time.UTC)
	h.sniCatalogNow = func() time.Time { return now }

	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		return scanExecReply{stdout: `{"status":"dns_failed"}`}
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)

	first := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
	if first.RunID == "" || len(first.Attempted) != 2 || !first.Exhausted {
		t.Fatalf("initial run = %+v", first)
	}
	resolveBefore := fixture.countMode("resolve")
	now = now.Add(models.SNIAutoRunTTL + time.Second)
	w := callSNIAutoScan(t, h, server.ID, sniAutoContinueBody(t, first.RunID), models.RoleAdmin)
	if w.Code != http.StatusGone || !strings.Contains(w.Body.String(), "sni_auto_run_expired") {
		t.Fatalf("expired continuation status = %d body = %s, want 410 sni_auto_run_expired", w.Code, w.Body.String())
	}
	if fixture.countMode("resolve") != resolveBefore {
		t.Fatalf("expired continuation probed: %v", fixture.commandsSnapshot())
	}
	fresh := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
	if fresh.RunID == "" || fresh.RunID == first.RunID || len(fresh.Attempted) != 2 || fresh.Blocked {
		t.Fatalf("fresh run after expiry = %+v, want new id and reset budget", fresh)
	}
	stale := callSNIAutoScan(t, h, server.ID, sniAutoContinueBody(t, first.RunID), models.RoleAdmin)
	if stale.Code != http.StatusNotFound || !strings.Contains(stale.Body.String(), "sni_auto_run_not_found") {
		t.Fatalf("expired run after cleanup status = %d body = %s, want 404 not found", stale.Code, stale.Body.String())
	}
	if fixture.countMode("resolve") != 4 {
		t.Fatalf("resolve commands = %d, want the two failed-run checks plus two fresh-run checks", fixture.countMode("resolve"))
	}
}

// Two concurrent continuations sharing one run must not both reserve a batch.
// The second is told the run is busy with nothing consumed; after the first
// commits, further continuation draws distinct candidates and the run stays at
// one committed batch.
func TestSNIAutoScanConcurrentContinuationNoDoubleSpend(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	h.sniGeoDB = sniAutoTestGeoDB()
	hosts := make([]string, 0, 25)
	for i := 0; i < 25; i++ {
		hosts = append(hosts, fmt.Sprintf("conc%02d.example", i))
	}
	seedSNIAutoCatalog(t, db, hosts...)
	var firstResolve sync.Once
	started := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	releaseFn := func() { releaseOnce.Do(func() { close(release) }) }
	defer releaseFn()
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		if scanExecMode(command) == "resolve" {
			firstResolve.Do(func() { close(started) })
			<-release
			return scanExecReply{stdout: `{"status":"dns_failed"}`}
		}
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)

	now := time.Now().UTC()
	run, err := db.CreateSNIAutoScanRun(t.Context(), server.ID, "ru", now)
	if err != nil {
		t.Fatalf("create run: %v", err)
	}
	body := sniAutoContinueBody(t, run.RunID)
	firstW := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		firstW <- callSNIAutoScan(t, h, server.ID, body, models.RoleAdmin)
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("first continuation never reached the scan fixture")
	}

	second := callSNIAutoScan(t, h, server.ID, body, models.RoleAdmin)
	busy := decodeSNIAutoResponse(t, second)
	if !busy.Blocked || busy.BlockedReason != sniAutoBlockedRunBusy || len(busy.Batch) != 0 || len(busy.Attempted) != 0 {
		t.Fatalf("busy continuation = %+v, want run_busy with no consumed budget", busy)
	}

	releaseFn()
	var first *httptest.ResponseRecorder
	select {
	case first = <-firstW:
	case <-time.After(10 * time.Second):
		t.Fatal("first continuation did not finish after release")
	}
	firstBody := decodeSNIAutoResponse(t, first)
	if firstBody.Blocked || len(firstBody.Batch) != sniAutoBatchSize || len(firstBody.Attempted) != sniAutoBatchSize {
		t.Fatalf("first continuation = %+v, want one committed batch", firstBody)
	}
	stored, err := db.GetSNIAutoScanRun(t.Context(), server.ID, run.RunID, time.Now().UTC())
	if err != nil || len(stored.Attempted) != sniAutoBatchSize || stored.Batches != 1 {
		t.Fatalf("stored run after concurrent attempts = %+v err=%v, want one batch", stored, err)
	}

	next := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, body, models.RoleAdmin))
	if next.Blocked || len(next.Batch) != sniAutoBatchSize || len(next.Attempted) != 2*sniAutoBatchSize {
		t.Fatalf("next continuation = %+v, want second distinct batch", next)
	}
	firstSeen := make(map[string]bool, len(firstBody.Batch))
	for _, host := range firstBody.Batch {
		firstSeen[host] = true
	}
	for _, host := range next.Batch {
		if firstSeen[host] {
			t.Fatalf("concurrent continuation repeated committed candidate %q", host)
		}
	}
	if fixture.countMode("resolve") != 2*sniAutoBatchSize {
		t.Fatalf("resolve commands = %d, want exactly two batches checked", fixture.countMode("resolve"))
	}
}

// The server refuses a run beyond ten checked batches / 100 distinct
// candidates without checking a 101st, and a fresh run starts its own budget.
func TestSNIAutoScanExhaustsServerSideAtTenBatchesAndResets(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	h.sniGeoDB = sniAutoTestGeoDB()
	hosts := make([]string, 0, sniAutoMaxAttempted+5)
	hostSet := map[string]bool{}
	for i := 0; i < sniAutoMaxAttempted+5; i++ {
		host := fmt.Sprintf("exhaust%03d.example", i)
		hosts = append(hosts, host)
		hostSet[host] = true
	}
	seedSNIAutoCatalog(t, db, hosts...)
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		if scanExecMode(command) == "resolve" {
			return scanExecReply{stdout: `{"status":"dns_failed"}`}
		}
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)
	capture := captureAudit(t)

	runID := ""
	checked := map[string]bool{}
	for batchNo := 1; batchNo <= sniAutoMaxBatches; batchNo++ {
		body := sniAutoNewRunBody
		if runID != "" {
			body = sniAutoContinueBody(t, runID)
		}
		resp := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, body, models.RoleAdmin))
		if runID == "" {
			runID = resp.RunID
			if runID == "" {
				t.Fatal("automatic run did not issue a run_id")
			}
		}
		if resp.RunID != runID || resp.Blocked || len(resp.Batch) != sniAutoBatchSize ||
			len(resp.Attempted) != batchNo*sniAutoBatchSize || len(resp.Failures) != sniAutoBatchSize {
			t.Fatalf("batch %d response = %+v", batchNo, resp)
		}
		for _, host := range resp.Batch {
			if !hostSet[host] {
				t.Fatalf("batch %d drew unknown candidate %q", batchNo, host)
			}
			if checked[host] {
				t.Fatalf("batch %d repeated candidate %q", batchNo, host)
			}
			checked[host] = true
		}
		if batchNo < sniAutoMaxBatches && resp.Exhausted {
			t.Fatalf("batch %d exhausted early: %+v", batchNo, resp)
		}
		if batchNo == sniAutoMaxBatches && (!resp.Exhausted || resp.Remaining != 0) {
			t.Fatalf("final batch = %+v, want exhausted with no remaining budget", resp)
		}
	}
	if len(checked) != sniAutoMaxAttempted || fixture.countMode("resolve") != sniAutoMaxAttempted {
		t.Fatalf("checked=%d resolves=%d, want %d each", len(checked), fixture.countMode("resolve"), sniAutoMaxAttempted)
	}
	extra := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoContinueBody(t, runID), models.RoleAdmin))
	if !extra.Exhausted || extra.Blocked || len(extra.Batch) != 0 || len(extra.Attempted) != sniAutoMaxAttempted || extra.Remaining != 0 {
		t.Fatalf("eleventh batch response = %+v, want exhausted without drawing", extra)
	}
	if fixture.countMode("resolve") != sniAutoMaxAttempted || fixture.countMode("measure") != 0 {
		t.Fatalf("eleventh request scanned beyond budget: %v", fixture.commandsSnapshot())
	}
	events := autoScanAuditEvents(capture)
	if len(events) != sniAutoMaxBatches+1 {
		t.Fatalf("audit events = %d, want %d", len(events), sniAutoMaxBatches+1)
	}
	last := events[len(events)-1]
	if last["checked"] != int64(0) || last["attempted"] != int64(sniAutoMaxAttempted) ||
		last["exhausted"] != true || last["blocked"] != false {
		t.Fatalf("final exhausted audit = %+v, want request-local checked 0 and authoritative attempted 100", last)
	}

	fresh := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
	if fresh.RunID == "" || fresh.RunID == runID || fresh.Exhausted || fresh.Blocked ||
		len(fresh.Attempted) != sniAutoBatchSize || len(fresh.Batch) != sniAutoBatchSize {
		t.Fatalf("fresh run after exhaustion = %+v, want a new run with its own first batch", fresh)
	}
	if fixture.countMode("resolve") != sniAutoMaxAttempted+sniAutoBatchSize {
		t.Fatalf("resolve commands after fresh run = %d, want %d", fixture.countMode("resolve"), sniAutoMaxAttempted+sniAutoBatchSize)
	}
}

// A checked batch must never return to the run budget after its accounting
// commit fails. The durable reservation made when the batch was claimed is
// sealed as spent once the lease expires, so the same run cannot re-admit the
// checked names or perform more than its 100-candidate budget.
func TestSNIAutoScanPostWorkAccountingFailureKeepsBatchSpent(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	h.sniGeoDB = sniAutoTestGeoDB()
	now := time.Date(2026, 12, 22, 16, 0, 0, 0, time.UTC)
	h.sniCatalogNow = func() time.Time { return now }

	hosts := make([]string, 0, sniAutoMaxAttempted+10)
	for i := 0; i < sniAutoMaxAttempted+10; i++ {
		hosts = append(hosts, fmt.Sprintf("spent%03d.example", i))
	}
	seedSNIAutoCatalog(t, db, hosts...)
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		if scanExecMode(command) == "resolve" {
			return scanExecReply{stdout: `{"status":"dns_failed"}`}
		}
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)

	resolvedHosts := func() []string {
		var names []string
		for _, command := range fixture.commandsSnapshot() {
			if scanExecMode(command) == "resolve" {
				names = append(names, scanExecArg(command, 3))
			}
		}
		return names
	}

	first := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
	if first.RunID == "" || first.Blocked || first.Exhausted || len(first.Attempted) != sniAutoBatchSize {
		t.Fatalf("first batch = %+v, want a fresh run with one checked batch", first)
	}
	runID := first.RunID
	body := sniAutoContinueBody(t, runID)
	for batchNo := 2; batchNo <= sniAutoMaxBatches-1; batchNo++ {
		resp := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, body, models.RoleAdmin))
		if resp.RunID != runID || resp.Blocked || resp.Exhausted ||
			len(resp.Batch) != sniAutoBatchSize || len(resp.Attempted) != batchNo*sniAutoBatchSize {
			t.Fatalf("batch %d = %+v, want %d checked names", batchNo, resp, batchNo*sniAutoBatchSize)
		}
	}
	if got := fixture.countMode("resolve"); got != 90 {
		t.Fatalf("resolve commands after nine batches = %d, want 90", got)
	}

	// Fail only the tenth batch's accounting commit, after its ten candidates
	// have already been scanned.
	capture := captureAudit(t)
	if _, err := db.ExecContext(t.Context(),
		`CREATE TEMP TRIGGER sni_auto_test_accounting_failure BEFORE UPDATE OF batches ON sni_auto_scan_runs BEGIN SELECT RAISE(ABORT, 'fixture bookkeeping write unavailable'); END`); err != nil {
		t.Fatalf("create accounting failure trigger: %v", err)
	}
	failed := callSNIAutoScan(t, h, server.ID, body, models.RoleAdmin)
	if _, err := db.ExecContext(t.Context(), `DROP TRIGGER sni_auto_test_accounting_failure`); err != nil {
		t.Fatalf("drop accounting failure trigger: %v", err)
	}
	if failed.Code != http.StatusInternalServerError ||
		!strings.Contains(failed.Body.String(), "Failed to record the checked automatic batch") {
		t.Fatalf("post-work accounting failure status = %d body = %s, want honest 500", failed.Code, failed.Body.String())
	}
	failureEvents := autoScanAuditEvents(capture)
	if len(failureEvents) != 1 {
		t.Fatalf("post-work accounting failure audit events = %d, want one structured failure event", len(failureEvents))
	}
	failureEvent := failureEvents[0]
	if failureEvent["failed"] != true || failureEvent["failure_code"] != "database_error" ||
		failureEvent["checked"] != int64(sniAutoBatchSize) || failureEvent["checked_known"] != true ||
		failureEvent["attempted"] != int64(sniAutoMaxAttempted) ||
		failureEvent["reserved"] != int64(sniAutoBatchSize) || failureEvent["batch"] != int64(0) {
		t.Fatalf("post-work accounting failure audit = %+v, want known checked count and reserved spent batch", failureEvent)
	}
	checked := resolvedHosts()
	if len(checked) != sniAutoMaxAttempted {
		t.Fatalf("resolve commands after tenth batch = %d, want %d", len(checked), sniAutoMaxAttempted)
	}
	checkedSet := make(map[string]bool, len(checked))
	for _, host := range checked {
		if checkedSet[host] {
			t.Fatalf("candidate %q was checked twice in one run", host)
		}
		checkedSet[host] = true
	}
	failedBatch := checked[90:]

	// Before the lease expires the run is busy and admits no new work.
	busy := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, body, models.RoleAdmin))
	if !busy.Blocked || busy.BlockedReason != sniAutoBlockedRunBusy ||
		len(busy.Batch) != 0 || len(busy.Attempted) != 90 {
		t.Fatalf("continuation before lease expiry = %+v, want run_busy with no refunded work", busy)
	}
	if got := fixture.countMode("resolve"); got != sniAutoMaxAttempted {
		t.Fatalf("busy continuation probed: resolve commands = %d, want %d", got, sniAutoMaxAttempted)
	}

	// After the lease expires the abandoned batch is sealed as spent instead
	// of refunded, leaving the run exhausted at 100 checked names.
	now = now.Add(models.SNIAutoRunLease + time.Second)
	resumed := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, body, models.RoleAdmin))
	if !resumed.Exhausted || resumed.Blocked || len(resumed.Batch) != 0 ||
		resumed.Remaining != 0 || len(resumed.Attempted) != sniAutoMaxAttempted {
		t.Fatalf("continuation after lease expiry = %+v, want exhausted at %d spent names", resumed, sniAutoMaxAttempted)
	}
	for _, host := range failedBatch {
		if !containsString(resumed.Attempted, host) {
			t.Fatalf("checked name %q was refunded after failed accounting; attempted=%v", host, resumed.Attempted)
		}
	}
	if got := fixture.countMode("resolve"); got != sniAutoMaxAttempted {
		t.Fatalf("continuation after lease expiry re-admitted work: resolve commands = %d, want %d", got, sniAutoMaxAttempted)
	}
	stored, err := db.GetSNIAutoScanRun(t.Context(), server.ID, runID, now)
	if err != nil || len(stored.Attempted) != sniAutoMaxAttempted || stored.Batches != sniAutoMaxBatches {
		t.Fatalf("stored run after lease expiry = %+v err=%v, want 100 spent names in 10 batches", stored, err)
	}

	// A fresh run still gets its own budget after the failed run is exhausted.
	fresh := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
	if fresh.RunID == "" || fresh.RunID == runID || fresh.Blocked || fresh.Exhausted ||
		len(fresh.Batch) != sniAutoBatchSize || len(fresh.Attempted) != sniAutoBatchSize {
		t.Fatalf("fresh run after accounting failure = %+v, want a new run with its own first batch", fresh)
	}
	if got := fixture.countMode("resolve"); got != sniAutoMaxAttempted+sniAutoBatchSize {
		t.Fatalf("resolve commands after fresh run = %d, want %d", got, sniAutoMaxAttempted+sniAutoBatchSize)
	}

	// A known pre-check refusal still releases its reservation and consumes 0.
	precheckID, err := db.CreateServer(t.Context(), &models.Server{Name: "precheck", Host: "127.0.0.1", SSHPort: 1})
	if err != nil {
		t.Fatalf("create pre-check server: %v", err)
	}
	refused := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, precheckID, sniAutoNewRunBody, models.RoleAdmin))
	if !refused.Blocked || refused.BlockedReason != sniAutoBlockedSSHUnavailable ||
		refused.RunID == "" || len(refused.Attempted) != 0 {
		t.Fatalf("pre-check refusal = %+v, want ssh_unavailable with no consumed names", refused)
	}
	refusedState, err := db.GetSNIAutoScanRun(t.Context(), precheckID, refused.RunID, now)
	if err != nil || len(refusedState.Attempted) != 0 || refusedState.Batches != 0 {
		t.Fatalf("pre-check run state = %+v err=%v, want empty refunded reservation", refusedState, err)
	}
}

// A scan error after candidate probing started is not proof that no candidate
// was measured; the reservation must stay spent instead of being refunded.
func TestSNIAutoScanAbortedMidScanKeepsReservationSpent(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	h.sniGeoDB = sniAutoTestGeoDB()
	now := time.Date(2026, 12, 22, 17, 0, 0, 0, time.UTC)
	h.sniCatalogNow = func() time.Time { return now }

	hosts := make([]string, 0, sniAutoBatchSize)
	for i := 0; i < sniAutoBatchSize; i++ {
		hosts = append(hosts, fmt.Sprintf("abort%02d.example", i))
	}
	seedSNIAutoCatalog(t, db, hosts...)
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		if scanExecMode(command) == "resolve" {
			return scanExecReply{stdout: `{"status":"unexpected"}`}
		}
		return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)

	w := callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin)
	if w.Code != http.StatusInternalServerError || !strings.Contains(w.Body.String(), `"scan_failed"`) {
		t.Fatalf("mid-scan abort status = %d body = %s, want 500 scan_failed", w.Code, w.Body.String())
	}
	var runID string
	if err := db.QueryRowContext(t.Context(), `SELECT run_id FROM sni_auto_scan_runs WHERE server_id = ?`, server.ID).Scan(&runID); err != nil {
		t.Fatalf("read reserved run id: %v", err)
	}
	if fixture.countMode("resolve") == 0 {
		t.Fatal("fixture never reached candidate probing")
	}

	// Before the lease expires the run cannot be resumed or re-admitted.
	body := sniAutoContinueBody(t, runID)
	busy := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, body, models.RoleAdmin))
	if !busy.Blocked || busy.BlockedReason != sniAutoBlockedRunBusy || len(busy.Batch) != 0 {
		t.Fatalf("continuation after mid-scan abort = %+v, want run_busy", busy)
	}
	resolves := fixture.countMode("resolve")

	now = now.Add(models.SNIAutoRunLease + time.Second)
	resumed := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, body, models.RoleAdmin))
	if !resumed.Exhausted || resumed.Blocked || len(resumed.Batch) != 0 ||
		len(resumed.Attempted) != sniAutoBatchSize || resumed.Remaining != 0 {
		t.Fatalf("continuation after lease expiry = %+v, want the reserved batch sealed as spent", resumed)
	}
	if fixture.countMode("resolve") != resolves {
		t.Fatalf("sealed continuation re-admitted work: resolves=%d want %d", fixture.countMode("resolve"), resolves)
	}
}
