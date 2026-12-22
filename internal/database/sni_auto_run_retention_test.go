package database

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func sniAutoRunTestServerState(t *testing.T, db *DB, serverID int64, now time.Time) (total, active int) {
	t.Helper()
	if err := db.QueryRowContext(context.Background(),
		`SELECT COUNT(*), COUNT(CASE WHEN lease_id != '' AND lease_until > ? THEN 1 END)
		 FROM sni_auto_scan_runs WHERE server_id = ?`,
		formatSNIAutoRunTime(now), serverID).Scan(&total, &active); err != nil {
		t.Fatalf("read retained run counts: %v", err)
	}
	return total, active
}

func sniAutoRunTestIDs(t *testing.T, db *DB, serverID int64) []string {
	t.Helper()
	rows, err := db.QueryContext(context.Background(),
		`SELECT run_id FROM sni_auto_scan_runs WHERE server_id = ? ORDER BY run_id`, serverID)
	if err != nil {
		t.Fatalf("list retained run ids: %v", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatalf("scan retained run id: %v", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate retained run ids: %v", err)
	}
	return ids
}

func sniAutoRunTestAttempted(t *testing.T, db *DB, runID string) ([]string, int) {
	t.Helper()
	var raw string
	var batches int
	if err := db.QueryRowContext(context.Background(),
		`SELECT attempted, batches FROM sni_auto_scan_runs WHERE run_id = ?`, runID).Scan(&raw, &batches); err != nil {
		t.Fatalf("read retained run %s: %v", runID, err)
	}
	attempted, err := decodeSNIRunList(raw)
	if err != nil {
		t.Fatalf("decode retained attempted set: %v", err)
	}
	return attempted, batches
}

func assertSNIAutoRunHosts(t *testing.T, got []string, want map[string]bool) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("attempted names = %d (%v), want %d", len(got), got, len(want))
	}
	for _, name := range got {
		if !want[name] {
			t.Fatalf("attempted name %q is not a seeded candidate", name)
		}
	}
}

// Failed starts that leave an unexpired lease count against the per-server
// five-run retention cap. A sixth new run is refused instead of inserting past
// the limit, and after lease expiry a continuation seals the spent batch
// without refunding its names; pruning then makes room for a fresh run.
func TestSNIAutoScanRunRefusesNewRunAtRetainedLimit(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	hosts := seedSNIAutoRunCatalog(t, db, models.SNIAutoBatchSize)
	wantHosts := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		wantHosts[host] = true
	}
	base := time.Date(2026, 12, 22, 19, 0, 0, 0, time.UTC)
	const serverID = 31

	ids := make([]string, 0, models.SNIAutoMaxActiveRunsPerServer)
	for i := 0; i < models.SNIAutoMaxActiveRunsPerServer; i++ {
		now := base.Add(time.Duration(i) * time.Second)
		run, err := db.CreateSNIAutoScanRun(ctx, serverID, "ru", now)
		if err != nil {
			t.Fatalf("create retained run %d: %v", i, err)
		}
		claim, err := db.ClaimSNIAutoScanBatch(ctx, serverID, run.RunID, now)
		if err != nil || claim.Status != SNIAutoClaimAcquired {
			t.Fatalf("claim retained run %d = %+v err=%v", i, claim, err)
		}
		ids = append(ids, run.RunID)
	}
	if total, active := sniAutoRunTestServerState(t, db, serverID, base.Add(5*time.Second)); total != 5 || active != 5 {
		t.Fatalf("retained runs after five failed starts = total %d active %d, want 5/5", total, active)
	}
	for _, id := range ids {
		attempted, batches := sniAutoRunTestAttempted(t, db, id)
		assertSNIAutoRunHosts(t, attempted, wantHosts)
		if batches != 0 {
			t.Fatalf("failed-start run %s batches = %d, want 0 before sealing", id, batches)
		}
	}

	attempt := base.Add(5 * time.Second)
	if _, err := db.CreateSNIAutoScanRun(ctx, serverID, "ru", attempt); !errors.Is(err, ErrSNIAutoRunLimit) {
		t.Fatalf("sixth new run err = %v, want ErrSNIAutoRunLimit", err)
	}
	total, active := sniAutoRunTestServerState(t, db, serverID, attempt)
	if total != 5 || active != 5 {
		t.Fatalf("retained runs after refused sixth = total %d active %d, want 5/5", total, active)
	}
	if got := sniAutoRunTestIDs(t, db, serverID); len(got) != 5 {
		t.Fatalf("run ids after refused sixth = %v, want the five retained ids", got)
	}

	// While the lease is active the run is busy and keeps every reserved name.
	busy, err := db.ClaimSNIAutoScanBatch(ctx, serverID, ids[0], attempt)
	if err != nil || busy.Status != SNIAutoClaimBusy || len(busy.Batch) != 0 || len(busy.Attempted) != 0 {
		t.Fatalf("busy continuation during retained limit = %+v err=%v, want run_busy with no refund", busy, err)
	}

	expiry := base.Add(models.SNIAutoRunLease + 5*time.Second)
	sealed, err := db.ClaimSNIAutoScanBatch(ctx, serverID, ids[0], expiry)
	if err != nil || sealed.Status != SNIAutoClaimExhausted || !sealed.Exhausted ||
		len(sealed.Batch) != 0 || sealed.Remaining != 0 || sealed.Batches != 1 {
		t.Fatalf("continuation after lease expiry = %+v err=%v, want exhausted spent batch", sealed, err)
	}
	assertSNIAutoRunHosts(t, sealed.Attempted, wantHosts)
	if total, active := sniAutoRunTestServerState(t, db, serverID, expiry); total != 5 || active != 0 {
		t.Fatalf("retained runs after lease expiry seal = total %d active %d, want 5/0", total, active)
	}

	// A new run now prunes one inactive row (the oldest unsealed lease) and is
	// admitted within the five-run cap.
	fresh, err := db.CreateSNIAutoScanRun(ctx, serverID, "ru", expiry.Add(time.Second))
	if err != nil || fresh.RunID == "" {
		t.Fatalf("new run after lease expiry = %+v err=%v, want admitted within cap", fresh, err)
	}
	if total, active := sniAutoRunTestServerState(t, db, serverID, expiry.Add(time.Second)); total != 5 || active != 0 {
		t.Fatalf("retained runs after fresh admission = total %d active %d, want 5/0", total, active)
	}
	if _, err := db.GetSNIAutoScanRun(ctx, serverID, ids[1], expiry.Add(time.Second)); !errors.Is(err, ErrSNIAutoRunNotFound) {
		t.Fatalf("oldest inactive run %s err = %v, want pruned not found", ids[1], err)
	}
	for _, id := range []string{ids[0], ids[2], ids[3], ids[4]} {
		attempted, _ := sniAutoRunTestAttempted(t, db, id)
		assertSNIAutoRunHosts(t, attempted, wantHosts)
	}

	claim, err := db.ClaimSNIAutoScanBatch(ctx, serverID, fresh.RunID, expiry.Add(time.Second))
	if err != nil || claim.Status != SNIAutoClaimAcquired || len(claim.Batch) != models.SNIAutoBatchSize {
		t.Fatalf("fresh run claim = %+v err=%v, want a new ten-name batch", claim, err)
	}
	state, err := db.CommitSNIAutoScanBatch(ctx, fresh.RunID, claim.LeaseID, expiry.Add(time.Second))
	if err != nil || len(state.Attempted) != models.SNIAutoBatchSize || state.Batches != 1 {
		t.Fatalf("fresh run commit = %+v err=%v, want one checked batch", state, err)
	}
}

// Safe pruning may remove an idle row to admit a new run, but it must never
// delete an unexpired lease; when all five rows remain leased the next new run
// is refused.
func TestSNIAutoScanRunPruneMakesRoomWithoutDeletingProtectedLeases(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	seedSNIAutoRunCatalog(t, db, 25)
	base := time.Date(2026, 12, 22, 20, 0, 0, 0, time.UTC)
	const serverID = 33

	var leased []string
	for i := 0; i < models.SNIAutoMaxActiveRunsPerServer-1; i++ {
		now := base.Add(time.Duration(i) * time.Second)
		run, err := db.CreateSNIAutoScanRun(ctx, serverID, "ru", now)
		if err != nil {
			t.Fatalf("create leased run %d: %v", i, err)
		}
		claim, err := db.ClaimSNIAutoScanBatch(ctx, serverID, run.RunID, now)
		if err != nil || claim.Status != SNIAutoClaimAcquired {
			t.Fatalf("claim leased run %d = %+v err=%v", i, claim, err)
		}
		leased = append(leased, run.RunID)
	}
	idle, err := db.CreateSNIAutoScanRun(ctx, serverID, "ru", base.Add(10*time.Second))
	if err != nil {
		t.Fatalf("create idle fifth run: %v", err)
	}
	if total, active := sniAutoRunTestServerState(t, db, serverID, base.Add(10*time.Second)); total != 5 || active != 4 {
		t.Fatalf("population before prune = total %d active %d, want 5/4", total, active)
	}

	admitted, err := db.CreateSNIAutoScanRun(ctx, serverID, "ru", base.Add(11*time.Second))
	if err != nil || admitted.RunID == "" {
		t.Fatalf("new run pruning one idle row = %+v err=%v, want admitted", admitted, err)
	}
	if _, err := db.GetSNIAutoScanRun(ctx, serverID, idle.RunID, base.Add(11*time.Second)); !errors.Is(err, ErrSNIAutoRunNotFound) {
		t.Fatalf("idle run %s err = %v, want pruned", idle.RunID, err)
	}
	total, active := sniAutoRunTestServerState(t, db, serverID, base.Add(11*time.Second))
	if total != 5 || active != 4 {
		t.Fatalf("population after safe prune = total %d active %d, want 5/4", total, active)
	}
	for _, id := range leased {
		attempted, _ := sniAutoRunTestAttempted(t, db, id)
		if len(attempted) != models.SNIAutoBatchSize {
			t.Fatalf("protected leased run %s attempted = %d, want %d", id, len(attempted), models.SNIAutoBatchSize)
		}
	}

	claim, err := db.ClaimSNIAutoScanBatch(ctx, serverID, admitted.RunID, base.Add(11*time.Second))
	if err != nil || claim.Status != SNIAutoClaimAcquired {
		t.Fatalf("claim admitted run = %+v err=%v", claim, err)
	}
	if _, err := db.CreateSNIAutoScanRun(ctx, serverID, "ru", base.Add(12*time.Second)); !errors.Is(err, ErrSNIAutoRunLimit) {
		t.Fatalf("new run with five leased rows err = %v, want ErrSNIAutoRunLimit", err)
	}
	if total, active := sniAutoRunTestServerState(t, db, serverID, base.Add(12*time.Second)); total != 5 || active != 5 {
		t.Fatalf("population after protected refusal = total %d active %d, want 5/5", total, active)
	}

	// Concurrent admissions at the limit are serialized and all refused.
	start := make(chan struct{})
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		go func() {
			<-start
			_, err := db.CreateSNIAutoScanRun(ctx, serverID, "ru", base.Add(12*time.Second))
			errs <- err
		}()
	}
	close(start)
	for i := 0; i < 4; i++ {
		if err := <-errs; !errors.Is(err, ErrSNIAutoRunLimit) {
			t.Fatalf("concurrent admission err = %v, want ErrSNIAutoRunLimit", err)
		}
	}
	if total, active := sniAutoRunTestServerState(t, db, serverID, base.Add(12*time.Second)); total != 5 || active != 5 {
		t.Fatalf("population after concurrent refusals = total %d active %d, want 5/5", total, active)
	}
	ids := sniAutoRunTestIDs(t, db, serverID)
	sort.Strings(ids)
	if len(ids) != 5 {
		t.Fatalf("retained run ids after concurrent refusals = %v, want 5", ids)
	}
}
