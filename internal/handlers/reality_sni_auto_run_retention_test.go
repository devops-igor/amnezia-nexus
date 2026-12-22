package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func jsonBodyHasCode(t *testing.T, w *httptest.ResponseRecorder, code string) bool {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error response %q: %v", w.Body.String(), err)
	}
	return body.Error == code
}

func sniAutoRunServerCounts(t *testing.T, db *database.DB, serverID int64, now time.Time) (total, active int) {
	t.Helper()
	if err := db.QueryRowContext(t.Context(),
		`SELECT COUNT(*), COUNT(CASE WHEN lease_id != '' AND lease_until > ? THEN 1 END)
		 FROM sni_auto_scan_runs WHERE server_id = ?`,
		now.UTC().Format(time.RFC3339), serverID).Scan(&total, &active); err != nil {
		t.Fatalf("count automatic runs: %v", err)
	}
	return total, active
}

func sniAutoRunServerIDs(t *testing.T, db *database.DB, serverID int64) []string {
	t.Helper()
	rows, err := db.QueryContext(t.Context(),
		`SELECT run_id FROM sni_auto_scan_runs WHERE server_id = ? ORDER BY created_at, run_id`, serverID)
	if err != nil {
		t.Fatalf("list automatic run ids: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("scan automatic run id: %v", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate automatic run ids: %v", err)
	}
	return ids
}

func assertSNIAutoAttemptedHosts(t *testing.T, got []string, want map[string]bool) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("attempted names = %d (%v), want %d", len(got), got, len(want))
	}
	for _, host := range got {
		if !want[host] {
			t.Fatalf("attempted name %q is not a seeded candidate", host)
		}
	}
}

// Repeated post-start failures on the same server must stay within the
// five-run retention cap: the fifth failed start leaves five rows with
// unexpired leases and the sixth new run is refused with a typed limit
// response instead of inserting a sixth row. After lease expiry each retained
// run seals as spent, a new run is admitted by pruning one inactive row, and
// a pre-check refusal still consumes zero budget.
func TestSNIAutoScanFailedRetriesRespectRetainedRunLimit(t *testing.T) {
	h, db, _ := setupTestHandlers(t)
	h.sniGeoDB = sniAutoTestGeoDB()
	base := time.Date(2026, 12, 22, 18, 0, 0, 0, time.UTC)
	now := base
	h.sniCatalogNow = func() time.Time { return now }

	hosts := make([]string, 0, sniAutoBatchSize)
	hostSet := make(map[string]bool, sniAutoBatchSize)
	for i := 0; i < sniAutoBatchSize; i++ {
		host := fmt.Sprintf("retain%02d.example", i)
		hosts = append(hosts, host)
		hostSet[host] = true
	}
	seedSNIAutoCatalog(t, db, hosts...)

	var fail atomic.Bool
	fail.Store(true)
	fixture, sshAddr, signer := startScanSSHExecFixture(t, nil, func(command, _ string) scanExecReply {
		if scanExecMode(command) != "resolve" {
			return scanExecReply{stdout: `{"status":"invalid_request"}`, exitCode: 2}
		}
		if fail.Load() {
			return scanExecReply{stdout: `{"status":"unexpected"}`}
		}
		return scanExecReply{stdout: `{"status":"dns_failed"}`}
	})
	server := registerScanSSHServer(t, db, sshAddr, signer)
	capture := captureAudit(t)

	for i := 0; i < models.SNIAutoMaxActiveRunsPerServer; i++ {
		now = base.Add(time.Duration(i) * time.Second)
		before := fixture.countMode("resolve")
		w := callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin)
		if w.Code != http.StatusInternalServerError || !jsonBodyHasCode(t, w, "scan_failed") {
			t.Fatalf("failed start %d status = %d body = %s, want 500 scan_failed", i+1, w.Code, w.Body.String())
		}
		if fixture.countMode("resolve") <= before {
			t.Fatalf("failed start %d never reached candidate probing", i+1)
		}
		total, active := sniAutoRunServerCounts(t, db, server.ID, now)
		if total != i+1 || active != i+1 {
			t.Fatalf("after failed start %d rows = %d active leases = %d, want %d/%d", i+1, total, active, i+1, i+1)
		}
	}

	ids := sniAutoRunServerIDs(t, db, server.ID)
	if len(ids) != models.SNIAutoMaxActiveRunsPerServer {
		t.Fatalf("retained run ids = %v, want %d", ids, models.SNIAutoMaxActiveRunsPerServer)
	}

	// The sixth fresh start is refused without inserting another row or
	// probing any candidate; the five protected leases and their rows remain.
	now = base.Add(5 * time.Second)
	before := fixture.countMode("resolve")
	refused := callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin)
	if refused.Code != http.StatusTooManyRequests || !jsonBodyHasCode(t, refused, "sni_auto_run_limit") {
		t.Fatalf("sixth start status = %d body = %s, want 429 sni_auto_run_limit", refused.Code, refused.Body.String())
	}
	if fixture.countMode("resolve") != before {
		t.Fatalf("refused sixth start probed candidates: resolves=%d want %d", fixture.countMode("resolve"), before)
	}
	total, active := sniAutoRunServerCounts(t, db, server.ID, now)
	if total != 5 || active != 5 {
		t.Fatalf("after refused sixth rows = %d active leases = %d, want 5/5", total, active)
	}
	if got := sniAutoRunServerIDs(t, db, server.ID); len(got) != 5 {
		t.Fatalf("run ids after refused sixth = %v, want unchanged five", got)
	}

	events := autoScanAuditEvents(capture)
	if len(events) != models.SNIAutoMaxActiveRunsPerServer {
		t.Fatalf("failure audit events = %d, want %d failed starts and no event for the refused sixth", len(events), models.SNIAutoMaxActiveRunsPerServer)
	}
	for i, event := range events {
		if event["server_id"] != server.ID || event["country"] != "ru" ||
			event["failed"] != true || event["failure_code"] != "scan_failed" ||
			event["blocked"] != false || event["batch"] != int64(0) ||
			event["checked"] != int64(0) || event["checked_known"] != false ||
			event["attempted"] != int64(sniAutoBatchSize) ||
			event["reserved"] != int64(sniAutoBatchSize) {
			t.Fatalf("failure audit event %d = %+v, want unknown checked count and reserved batch counted", i, event)
		}
	}

	// Past the four-minute lease, every failed run still holds only its own
	// reserved names. Continuing each seals that spent batch and reports
	// exhaustion without refunding or re-admitting the names.
	now = base.Add(models.SNIAutoRunLease + 5*time.Second)
	if total, active := sniAutoRunServerCounts(t, db, server.ID, now); total != 5 || active != 0 {
		t.Fatalf("after lease expiry rows = %d active leases = %d, want 5/0", total, active)
	}
	resolvesBeforeResume := fixture.countMode("resolve")
	for _, id := range ids {
		resp := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoContinueBody(t, id), models.RoleAdmin))
		if resp.RunID != id || resp.Blocked || !resp.Exhausted ||
			len(resp.Batch) != 0 || resp.Remaining != 0 || len(resp.Attempted) != sniAutoBatchSize {
			t.Fatalf("continuation of %s after lease expiry = %+v, want exhausted spent run", id, resp)
		}
		assertSNIAutoAttemptedHosts(t, resp.Attempted, hostSet)
		stored, err := db.GetSNIAutoScanRun(t.Context(), server.ID, id, now)
		if err != nil || len(stored.Attempted) != sniAutoBatchSize || stored.Batches != 1 {
			t.Fatalf("stored run %s after lease seal = %+v err=%v, want 10 spent names in 1 batch", id, stored, err)
		}
	}
	if fixture.countMode("resolve") != resolvesBeforeResume {
		t.Fatalf("sealed continuations re-admitted candidate work: resolves=%d want %d", fixture.countMode("resolve"), resolvesBeforeResume)
	}
	if total, active := sniAutoRunServerCounts(t, db, server.ID, now); total != 5 || active != 0 {
		t.Fatalf("after resuming sealed runs rows = %d active leases = %d, want 5/0", total, active)
	}

	// A healthy new run now prunes one inactive row and is admitted within
	// the cap; the fourth retained run and the fresh run keep their budgets.
	fail.Store(false)
	resolvesBeforeFresh := fixture.countMode("resolve")
	fresh := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, server.ID, sniAutoNewRunBody, models.RoleAdmin))
	if fresh.RunID == "" || fresh.Blocked || !fresh.Exhausted ||
		len(fresh.Batch) != sniAutoBatchSize || len(fresh.Attempted) != sniAutoBatchSize ||
		len(fresh.Failures) != sniAutoBatchSize {
		t.Fatalf("fresh run after expiry/prune = %+v, want one checked batch within the cap", fresh)
	}
	for _, oldID := range ids {
		if fresh.RunID == oldID {
			t.Fatalf("fresh run reused old run id %s", oldID)
		}
	}
	assertSNIAutoAttemptedHosts(t, fresh.Attempted, hostSet)
	if fixture.countMode("resolve") != resolvesBeforeFresh+sniAutoBatchSize {
		t.Fatalf("fresh run resolves = %d, want %d", fixture.countMode("resolve"), resolvesBeforeFresh+sniAutoBatchSize)
	}
	if total, active := sniAutoRunServerCounts(t, db, server.ID, now); total != 5 || active != 0 {
		t.Fatalf("after fresh run rows = %d active leases = %d, want 5/0", total, active)
	}
	if got := sniAutoRunServerIDs(t, db, server.ID); len(got) != 5 {
		t.Fatalf("run ids after fresh admission = %v, want five", got)
	}
	if _, err := db.GetSNIAutoScanRun(t.Context(), server.ID, ids[0], now); err == nil {
		t.Fatalf("oldest inactive run %s survived pruning", ids[0])
	}
	for _, id := range ids[1:] {
		stored, err := db.GetSNIAutoScanRun(t.Context(), server.ID, id, now)
		if err != nil || len(stored.Attempted) != sniAutoBatchSize || stored.Batches != 1 {
			t.Fatalf("retained run %s after pruning = %+v err=%v, want spent names preserved", id, stored, err)
		}
	}
	freshStored, err := db.GetSNIAutoScanRun(t.Context(), server.ID, fresh.RunID, now)
	if err != nil || len(freshStored.Attempted) != sniAutoBatchSize || freshStored.Batches != 1 {
		t.Fatalf("fresh stored run = %+v err=%v, want one committed batch", freshStored, err)
	}

	// A pre-check refusal still consumes zero budget on its own server.
	precheckID, err := db.CreateServer(t.Context(), &models.Server{Name: "precheck", Host: "127.0.0.1", SSHPort: 1})
	if err != nil {
		t.Fatalf("create pre-check server: %v", err)
	}
	beforePrecheck := fixture.countMode("resolve")
	refusedPrecheck := decodeSNIAutoResponse(t, callSNIAutoScan(t, h, precheckID, sniAutoNewRunBody, models.RoleAdmin))
	if !refusedPrecheck.Blocked || refusedPrecheck.BlockedReason != sniAutoBlockedSSHUnavailable ||
		refusedPrecheck.RunID == "" || len(refusedPrecheck.Attempted) != 0 || len(refusedPrecheck.Batch) != 0 {
		t.Fatalf("pre-check refusal = %+v, want ssh_unavailable with zero consumed names", refusedPrecheck)
	}
	if fixture.countMode("resolve") != beforePrecheck {
		t.Fatalf("pre-check refusal probed candidates: resolves=%d want %d", fixture.countMode("resolve"), beforePrecheck)
	}
	refusedState, err := db.GetSNIAutoScanRun(t.Context(), precheckID, refusedPrecheck.RunID, now)
	if err != nil || len(refusedState.Attempted) != 0 || refusedState.Batches != 0 {
		t.Fatalf("pre-check run state = %+v err=%v, want zero attempted and zero batches", refusedState, err)
	}
	if total, active := sniAutoRunServerCounts(t, db, precheckID, now); total != 1 || active != 0 {
		t.Fatalf("pre-check server rows = %d active leases = %d, want 1/0", total, active)
	}
}
