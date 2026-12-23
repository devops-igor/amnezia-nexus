package database

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func seedSNIAutoRunCatalog(t *testing.T, db *DB, count int) []string {
	t.Helper()
	hosts := make([]string, 0, count)
	entries := make([]models.SNICatalogEntry, 0, count)
	for i := 0; i < count; i++ {
		host := fmt.Sprintf("run%03d.example", i)
		hosts = append(hosts, host)
		entries = append(entries, sniCatalogEntry("ru", host, 1000))
	}
	snapshot := sniCatalogSnapshot("ru", "202611", time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC), len(entries))
	if err := db.ReplaceSNICatalogSnapshot(context.Background(), snapshot, entries); err != nil {
		t.Fatalf("seed run catalog: %v", err)
	}
	return hosts
}

func TestSNIAutoScanRunTableCreatedOnExistingDatabase(t *testing.T) {
	db, secretKey := setupTestDB(t)
	ctx := context.Background()
	path := db.dbPath

	if _, err := db.ExecContext(ctx, "DROP TABLE sni_auto_scan_runs"); err != nil {
		t.Fatalf("drop run table: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close test db: %v", err)
	}
	reopened, err := Open(path, secretKey)
	if err != nil {
		t.Fatalf("reopen database: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	run, err := reopened.CreateSNIAutoScanRun(ctx, 77, "ru", now)
	if err != nil {
		t.Fatalf("create run after migration: %v", err)
	}
	if len(run.RunID) != 32 {
		t.Fatalf("run_id length = %d, want 32", len(run.RunID))
	}
	if _, err := hex.DecodeString(run.RunID); err != nil {
		t.Fatalf("run_id %q is not opaque hex: %v", run.RunID, err)
	}
}

func TestSNIAutoScanRunEnforcesWholeRunBudget(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	hosts := seedSNIAutoRunCatalog(t, db, models.SNIAutoMaxCandidates+5)
	hostSet := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		hostSet[host] = true
	}
	now := time.Date(2026, 12, 22, 11, 0, 0, 0, time.UTC)
	run, err := db.CreateSNIAutoScanRun(ctx, 9, "ru", now)
	if err != nil {
		t.Fatalf("create run: %v", err)
	}
	if len(run.Attempted) != 0 || run.Batches != 0 || !run.CreatedAt.Equal(now) || !run.LastUsedAt.Equal(now) {
		t.Fatalf("new run = %+v, want empty attempted and timestamps at now", run)
	}
	seen := map[string]bool{}
	for batchNo := 1; batchNo <= models.SNIAutoMaxBatches; batchNo++ {
		claim, err := db.ClaimSNIAutoScanBatch(ctx, 9, run.RunID, now)
		if err != nil || claim.Status != SNIAutoClaimAcquired {
			t.Fatalf("batch %d claim = %+v err=%v", batchNo, claim, err)
		}
		if len(claim.Batch) != models.SNIAutoBatchSize {
			t.Fatalf("batch %d size = %d, want %d", batchNo, len(claim.Batch), models.SNIAutoBatchSize)
		}
		for _, host := range claim.Batch {
			if !hostSet[host] {
				t.Fatalf("batch %d drew unknown candidate %q", batchNo, host)
			}
			if seen[host] {
				t.Fatalf("batch %d repeated candidate %q", batchNo, host)
			}
			seen[host] = true
		}
		state, err := db.CommitSNIAutoScanBatch(ctx, run.RunID, claim.LeaseID, now)
		if err != nil {
			t.Fatalf("batch %d commit: %v", batchNo, err)
		}
		if state.Batches != batchNo || len(state.Attempted) != batchNo*models.SNIAutoBatchSize {
			t.Fatalf("batch %d committed state = %+v", batchNo, state)
		}
		if batchNo == models.SNIAutoMaxBatches && (!state.Exhausted || state.Remaining != 0) {
			t.Fatalf("final batch state = %+v, want exhausted with zero remaining", state)
		}
	}
	if len(seen) != models.SNIAutoMaxCandidates {
		t.Fatalf("distinct checked candidates = %d, want %d", len(seen), models.SNIAutoMaxCandidates)
	}
	extra, err := db.ClaimSNIAutoScanBatch(ctx, 9, run.RunID, now)
	if err != nil {
		t.Fatalf("extra claim: %v", err)
	}
	if extra.Status != SNIAutoClaimExhausted || len(extra.Batch) != 0 || len(extra.Attempted) != models.SNIAutoMaxCandidates ||
		extra.Remaining != 0 || !extra.Exhausted || extra.Batches != models.SNIAutoMaxBatches {
		t.Fatalf("extra claim = %+v, want exhausted at 100 candidates / 10 batches", extra)
	}
	if len(seen) != models.SNIAutoMaxCandidates {
		t.Fatalf("exhausted claim consumed more candidates: %d", len(seen))
	}
	stored, err := db.GetSNIAutoScanRun(ctx, 9, run.RunID, now)
	if err != nil || len(stored.Attempted) != models.SNIAutoMaxCandidates || stored.Batches != models.SNIAutoMaxBatches {
		t.Fatalf("stored exhausted run = %+v err=%v", stored, err)
	}
	fresh, err := db.CreateSNIAutoScanRun(ctx, 9, "ru", now.Add(time.Second))
	if err != nil || fresh.RunID == run.RunID || len(fresh.Attempted) != 0 || fresh.Batches != 0 {
		t.Fatalf("fresh run = %+v err=%v, want new id and reset state", fresh, err)
	}
}

func TestSNIAutoScanRunConcurrentClaimNoDoubleSpend(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	seedSNIAutoRunCatalog(t, db, 25)
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	run, err := db.CreateSNIAutoScanRun(ctx, 11, "ru", now)
	if err != nil {
		t.Fatalf("create run: %v", err)
	}

	type result struct {
		claim SNIAutoBatchClaim
		err   error
	}
	results := make(chan result, 2)
	var start sync.WaitGroup
	start.Add(1)
	for i := 0; i < 2; i++ {
		go func() {
			start.Wait()
			claim, err := db.ClaimSNIAutoScanBatch(ctx, 11, run.RunID, now)
			results <- result{claim: claim, err: err}
		}()
	}
	start.Done()
	var acquired, busy int
	var acquiredClaim SNIAutoBatchClaim
	for i := 0; i < 2; i++ {
		res := <-results
		if res.err != nil {
			t.Fatalf("concurrent claim error: %v", res.err)
		}
		switch res.claim.Status {
		case SNIAutoClaimAcquired:
			acquired++
			acquiredClaim = res.claim
			if len(res.claim.Batch) != models.SNIAutoBatchSize {
				t.Fatalf("acquired batch = %+v", res.claim)
			}
		case SNIAutoClaimBusy:
			busy++
			if len(res.claim.Batch) != 0 || len(res.claim.Attempted) != 0 {
				t.Fatalf("busy claim consumed state: %+v", res.claim)
			}
		default:
			t.Fatalf("unexpected concurrent claim status: %+v", res.claim)
		}
	}
	if acquired != 1 || busy != 1 {
		t.Fatalf("concurrent claims acquired=%d busy=%d, want one each", acquired, busy)
	}
	state, err := db.CommitSNIAutoScanBatch(ctx, run.RunID, acquiredClaim.LeaseID, now)
	if err != nil || len(state.Attempted) != models.SNIAutoBatchSize || state.Batches != 1 {
		t.Fatalf("commit acquired batch = %+v err=%v", state, err)
	}
	next, err := db.ClaimSNIAutoScanBatch(ctx, 11, run.RunID, now)
	if err != nil || next.Status != SNIAutoClaimAcquired || len(next.Batch) != models.SNIAutoBatchSize {
		t.Fatalf("next claim = %+v err=%v", next, err)
	}
	first := make(map[string]bool, len(acquiredClaim.Batch))
	for _, host := range acquiredClaim.Batch {
		first[host] = true
	}
	for _, host := range next.Batch {
		if first[host] {
			t.Fatalf("next batch repeated committed candidate %q", host)
		}
	}
}

func TestSNIAutoScanRunReleaseAndLeaseRecovery(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	seedSNIAutoRunCatalog(t, db, 25)
	now := time.Date(2026, 12, 22, 13, 0, 0, 0, time.UTC)
	run, err := db.CreateSNIAutoScanRun(ctx, 13, "ru", now)
	if err != nil {
		t.Fatalf("create run: %v", err)
	}
	claim, err := db.ClaimSNIAutoScanBatch(ctx, 13, run.RunID, now)
	if err != nil || claim.Status != SNIAutoClaimAcquired {
		t.Fatalf("claim = %+v err=%v", claim, err)
	}
	if err := db.ReleaseSNIAutoScanBatch(ctx, run.RunID, claim.LeaseID); err != nil {
		t.Fatalf("release: %v", err)
	}
	released, err := db.GetSNIAutoScanRun(ctx, 13, run.RunID, now)
	if err != nil || len(released.Attempted) != 0 || released.Batches != 0 {
		t.Fatalf("run after release = %+v err=%v, want empty budget", released, err)
	}

	lease1, err := db.ClaimSNIAutoScanBatch(ctx, 13, run.RunID, now)
	if err != nil || lease1.Status != SNIAutoClaimAcquired {
		t.Fatalf("lease1 claim = %+v err=%v", lease1, err)
	}
	later := now.Add(models.SNIAutoRunLease + time.Second)
	lease2, err := db.ClaimSNIAutoScanBatch(ctx, 13, run.RunID, later)
	if err != nil || lease2.Status != SNIAutoClaimAcquired || lease2.LeaseID == lease1.LeaseID {
		t.Fatalf("expired-lease recovery = %+v err=%v", lease2, err)
	}
	if errors.Is(err, ErrSNIAutoRunLeaseLost) {
		t.Fatal("unexpected lease-lost error on recovery")
	}
	if len(lease2.Batch) != models.SNIAutoBatchSize {
		t.Fatalf("recovered lease batch = %+v, want %d new names", lease2, models.SNIAutoBatchSize)
	}
	for _, host := range lease2.Batch {
		for _, sealed := range lease1.Batch {
			if host == sealed {
				t.Fatalf("expired-lease recovery re-admitted already reserved candidate %q", host)
			}
		}
	}
	// The abandoned lease is sealed as a spent batch: its reserved names stay
	// counted and its batch count advances, so the recovered lease already
	// reports one spent batch and only the first lease's names.
	recovered, err := db.GetSNIAutoScanRun(ctx, 13, run.RunID, later)
	if err != nil || recovered.Batches != 1 || len(recovered.Attempted) != models.SNIAutoBatchSize {
		t.Fatalf("run after expired-lease seal = %+v err=%v, want one sealed batch", recovered, err)
	}
	sealedOnly := make(map[string]bool, len(lease1.Batch))
	for _, host := range lease1.Batch {
		sealedOnly[host] = true
	}
	if len(recovered.Attempted) != len(sealedOnly) {
		t.Fatalf("sealed attempted = %v, want lease1 batch %v", recovered.Attempted, lease1.Batch)
	}
	for _, host := range recovered.Attempted {
		if !sealedOnly[host] {
			t.Fatalf("sealed attempted = %v, want lease1 batch %v", recovered.Attempted, lease1.Batch)
		}
	}
	if _, err := db.CommitSNIAutoScanBatch(ctx, run.RunID, lease1.LeaseID, later); !errors.Is(err, ErrSNIAutoRunLeaseLost) {
		t.Fatalf("commit with superseded lease err = %v, want lease lost", err)
	}
	if err := db.ReleaseSNIAutoScanBatch(ctx, run.RunID, lease1.LeaseID); err != nil {
		t.Fatalf("stale release should be a no-op, got %v", err)
	}
	state, err := db.CommitSNIAutoScanBatch(ctx, run.RunID, lease2.LeaseID, later)
	if err != nil || len(state.Attempted) != 2*models.SNIAutoBatchSize || state.Batches != 2 {
		t.Fatalf("commit recovered lease = %+v err=%v, want two spent batches", state, err)
	}
	sealedSet := make(map[string]bool, len(lease1.Batch))
	for _, host := range lease1.Batch {
		sealedSet[host] = true
	}
	for _, host := range lease2.Batch {
		sealedSet[host] = true
	}
	if len(sealedSet) != 2*models.SNIAutoBatchSize {
		t.Fatalf("sealed and recovered candidates overlapped: %v", state.Attempted)
	}
	for _, host := range state.Attempted {
		if !sealedSet[host] {
			t.Fatalf("committed attempted contains unaccounted candidate %q", host)
		}
	}
}

func TestSNIAutoScanRunExpiryAndBoundedRetention(t *testing.T) {
	db, _ := setupTestDB(t)
	ctx := context.Background()
	base := time.Date(2026, 12, 22, 14, 0, 0, 0, time.UTC)
	run, err := db.CreateSNIAutoScanRun(ctx, 21, "ru", base)
	if err != nil {
		t.Fatalf("create run: %v", err)
	}
	if _, err := db.GetSNIAutoScanRun(ctx, 99, run.RunID, base); !errors.Is(err, ErrSNIAutoRunNotFound) {
		t.Fatalf("wrong-server read err = %v, want not found", err)
	}
	if _, err := db.GetSNIAutoScanRun(ctx, 21, run.RunID, base.Add(models.SNIAutoRunTTL+time.Second)); !errors.Is(err, ErrSNIAutoRunExpired) {
		t.Fatalf("expired read err = %v, want expired", err)
	}
	if _, err := db.ClaimSNIAutoScanBatch(ctx, 21, run.RunID, base.Add(models.SNIAutoRunTTL+time.Second)); !errors.Is(err, ErrSNIAutoRunExpired) {
		t.Fatalf("expired claim err = %v, want expired", err)
	}
	replacement, err := db.CreateSNIAutoScanRun(ctx, 21, "ru", base.Add(models.SNIAutoRunTTL+time.Second))
	if err != nil {
		t.Fatalf("create replacement after expiry: %v", err)
	}
	if _, err := db.GetSNIAutoScanRun(ctx, 21, run.RunID, base); !errors.Is(err, ErrSNIAutoRunNotFound) {
		t.Fatalf("expired run after cleanup err = %v, want not found", err)
	}

	var retained []string
	for i := 0; i < models.SNIAutoMaxActiveRunsPerServer+2; i++ {
		created, err := db.CreateSNIAutoScanRun(ctx, 22, "ru", base.Add(time.Duration(i)*time.Minute))
		if err != nil {
			t.Fatalf("bounded create %d: %v", i, err)
		}
		retained = append(retained, created.RunID)
	}
	finalNow := base.Add(time.Duration(models.SNIAutoMaxActiveRunsPerServer+1) * time.Minute)
	var tableCount int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sni_auto_scan_runs WHERE server_id = ?`, 22).Scan(&tableCount); err != nil {
		t.Fatalf("count bounded runs: %v", err)
	}
	if tableCount != models.SNIAutoMaxActiveRunsPerServer {
		t.Fatalf("retained runs = %d, want %d", tableCount, models.SNIAutoMaxActiveRunsPerServer)
	}
	pruned := retained[:2]
	kept := retained[2:]
	for _, id := range pruned {
		if _, err := db.GetSNIAutoScanRun(ctx, 22, id, finalNow); !errors.Is(err, ErrSNIAutoRunNotFound) {
			t.Fatalf("pruned run %s still readable: %v", id, err)
		}
	}
	for _, id := range kept {
		if _, err := db.GetSNIAutoScanRun(ctx, 22, id, finalNow); err != nil {
			t.Fatalf("kept run %s unreadable: %v", id, err)
		}
	}
	if replacement.RunID == "" {
		t.Fatal("replacement run missing id")
	}
}
