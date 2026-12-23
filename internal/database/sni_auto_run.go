package database

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// Automatic Find Best SNIs run-state errors. A missing run id and a run that
// belongs to another server are both reported as not found so the response
// does not distinguish a forged identifier from a mismatched server.
var (
	ErrSNIAutoRunNotFound  = errors.New("sni auto run: not found")
	ErrSNIAutoRunExpired   = errors.New("sni auto run: expired")
	ErrSNIAutoRunLeaseLost = errors.New("sni auto run: lease lost")
	// ErrSNIAutoRunLimit reports that this server already retains the
	// maximum number of run records whose leases or unused state cannot be
	// pruned safely, so a new run is refused instead of retained past it.
	ErrSNIAutoRunLimit = errors.New("sni auto run: retained run limit reached")
)

// SNIAutoClaimStatus reports how one continuation attempt was answered.
type SNIAutoClaimStatus string

const (
	// SNIAutoClaimAcquired reserves one random batch and its lease.
	SNIAutoClaimAcquired SNIAutoClaimStatus = "claimed"
	// SNIAutoClaimExhausted reports the run reached a budget or candidate limit.
	SNIAutoClaimExhausted SNIAutoClaimStatus = "exhausted"
	// SNIAutoClaimBusy reports another continuation currently holds the lease.
	SNIAutoClaimBusy SNIAutoClaimStatus = "busy"
)

// SNIAutoBatchClaim is the authoritative outcome of reserving one batch. For
// an acquired claim Attempted is the committed attempted set before the
// reservation and ReservedAttempted includes the reserved batch; for busy and
// exhausted claims Attempted is the committed set and no reservation exists.
type SNIAutoBatchClaim struct {
	Status            SNIAutoClaimStatus
	RunID             string
	LeaseID           string
	Batch             []string
	Attempted         []string
	ReservedAttempted []string
	Batches           int
	PreviousRemaining int
	Remaining         int
	Exhausted         bool
}

// SNIAutoBatchState is the committed run state after a successful batch.
type SNIAutoBatchState struct {
	Attempted []string
	Batches   int
	Remaining int
	Exhausted bool
}

type sniAutoRunRow struct {
	runID      string
	serverID   int64
	country    string
	attempted  []string
	batches    int
	leaseID    string
	leaseBatch []string
	leaseUntil time.Time
	createdAt  time.Time
	lastUsedAt time.Time
}

func (r *sniAutoRunRow) clearLease() {
	r.leaseID = ""
	r.leaseBatch = []string{}
	r.leaseUntil = time.Time{}
}

type sniAutoRunQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// CreateSNIAutoScanRun issues one new opaque run identifier and persists its
// empty server-owned state. Unused rows past SNIAutoRunTTL are pruned together
// with the oldest safely prunable rows of this server; admission is refused
// with ErrSNIAutoRunLimit when five retained rows still have unexpired leases
// (or otherwise cannot be pruned safely), so failed starts and retries cannot
// retain more than five run records for one server.
func (d *DB) CreateSNIAutoScanRun(ctx context.Context, serverID int64, country string, now time.Time) (*models.SNIAutoScanRun, error) {
	if err := sniAutoValidateRunCreation(serverID, country); err != nil {
		return nil, err
	}
	now = sniAutoRunTime(now)

	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	tx, err := d.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("sni auto run: begin create transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := sniAutoPruneBeforeCreate(ctx, tx, serverID, now); err != nil {
		return nil, err
	}
	if err := sniAutoAdmitRunCapacity(ctx, tx, serverID); err != nil {
		return nil, err
	}
	runID, err := sniAutoAllocateRunID(ctx, tx)
	if err != nil {
		return nil, err
	}
	if err := sniAutoInsertRun(ctx, tx, runID, serverID, country, now); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("sni auto run: commit create: %w", err)
	}
	return &models.SNIAutoScanRun{
		RunID: runID, ServerID: serverID, Country: country,
		Attempted: []string{}, Batches: 0, CreatedAt: now, LastUsedAt: now,
	}, nil
}

func sniAutoValidateRunCreation(serverID int64, country string) error {
	if serverID <= 0 {
		return errors.New("sni auto run: valid server id is required")
	}
	if strings.TrimSpace(country) == "" {
		return errors.New("sni auto run: country is required")
	}
	return nil
}

func sniAutoPruneBeforeCreate(ctx context.Context, tx *sql.Tx, serverID int64, now time.Time) error {
	if err := sniAutoCleanupExpiredRuns(ctx, tx, now); err != nil {
		return err
	}
	return sniAutoPruneServerRuns(ctx, tx, serverID, models.SNIAutoMaxActiveRunsPerServer-1, now)
}

// sniAutoAdmitRunCapacity enforces the retained-run bound inside the create
// transaction after safe pruning. Only rows without an unexpired lease were
// eligible for pruning, so a full set of protected leases refuses the new run
// instead of retaining a sixth row; rolling back leaves every spent
// reservation intact.
func sniAutoAdmitRunCapacity(ctx context.Context, tx *sql.Tx, serverID int64) error {
	total, err := sniAutoCountServerRuns(ctx, tx, serverID)
	if err != nil {
		return err
	}
	if total >= models.SNIAutoMaxActiveRunsPerServer {
		return ErrSNIAutoRunLimit
	}
	return nil
}

func sniAutoAllocateRunID(ctx context.Context, tx *sql.Tx) (string, error) {
	for attempt := 0; attempt < 3; attempt++ {
		candidate, err := sniAutoRandomHex(16)
		if err != nil {
			return "", fmt.Errorf("sni auto run: generate run id: %w", err)
		}
		available, err := sniAutoRunIDAvailable(ctx, tx, candidate)
		if err != nil {
			return "", err
		}
		if available {
			return candidate, nil
		}
	}
	return "", errors.New("sni auto run: could not allocate a unique run id")
}

func sniAutoRunIDAvailable(ctx context.Context, tx *sql.Tx, runID string) (bool, error) {
	var exists int
	err := tx.QueryRowContext(ctx, `SELECT 1 FROM sni_auto_scan_runs WHERE run_id = ?`, runID).Scan(&exists)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("sni auto run: check generated run id: %w", err)
	}
	return false, nil
}

func sniAutoInsertRun(ctx context.Context, tx *sql.Tx, runID string, serverID int64, country string, now time.Time) error {
	attemptedJSON, err := encodeSNIRunList([]string{})
	if err != nil {
		return err
	}
	leaseBatchJSON, err := encodeSNIRunList([]string{})
	if err != nil {
		return err
	}
	timestamp := formatSNIAutoRunTime(now)
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO sni_auto_scan_runs
		 (run_id, server_id, country, attempted, batches, lease_id, lease_batch, lease_until, created_at, last_used_at)
		 VALUES (?, ?, ?, ?, 0, '', ?, '', ?, ?)`,
		runID, serverID, country, attemptedJSON, leaseBatchJSON, timestamp, timestamp); err != nil {
		return fmt.Errorf("sni auto run: insert run: %w", err)
	}
	return nil
}

// GetSNIAutoScanRun reads the committed view of one run after validating that
// it exists for serverID and is still within its unused-run lifetime. It
// performs no writes; callers use it to reject a forged, wrong-server or
// expired identifier before any catalog fetch or probe starts.
func (d *DB) GetSNIAutoScanRun(ctx context.Context, serverID int64, runID string, now time.Time) (*models.SNIAutoScanRun, error) {
	now = sniAutoRunTime(now)
	d.mu.RLock()
	defer d.mu.RUnlock()

	row, err := loadSNIAutoRunRow(ctx, d.sqlDB, runID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSNIAutoRunNotFound
	}
	if err != nil {
		return nil, err
	}
	if row.serverID != serverID {
		return nil, ErrSNIAutoRunNotFound
	}
	if sniAutoRunExpired(row.lastUsedAt, now) {
		return nil, ErrSNIAutoRunExpired
	}
	attempted := row.attempted
	if sniAutoLeaseActive(row, now) {
		attempted = sniAutoDifference(row.attempted, row.leaseBatch)
	}
	return &models.SNIAutoScanRun{
		RunID: row.runID, ServerID: row.serverID, Country: row.country,
		Attempted: attempted, Batches: row.batches,
		CreatedAt: row.createdAt, LastUsedAt: row.lastUsedAt,
	}, nil
}

// ClaimSNIAutoScanBatch atomically reserves the next random batch for one
// continuation. Under one write transaction it validates the run and its
// server, rejects an expired run or an active lease, seals an expired lease's
// reservation as a spent batch (never refunding it, since the batch may have
// been checked before the lease was abandoned), refuses a run that already
// reached the batch or candidate budget, draws a distinct batch from the
// retained catalog, and records that batch as reserved under a fresh lease.
// Only a batch known to have done no work is released (ReleaseSNIAutoScanBatch);
// a successfully scanned batch is committed (CommitSNIAutoScanBatch), so
// concurrent continuations, abandoned leases and blocked requests cannot
// double-spend the budget or re-admit checked candidates.
func (d *DB) ClaimSNIAutoScanBatch(ctx context.Context, serverID int64, runID string, now time.Time) (SNIAutoBatchClaim, error) {
	now = sniAutoRunTime(now)
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	tx, err := d.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return SNIAutoBatchClaim{}, fmt.Errorf("sni auto run: begin claim transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	return sniAutoClaimInTx(ctx, tx, serverID, runID, now)
}

func sniAutoClaimInTx(ctx context.Context, tx *sql.Tx, serverID int64, runID string, now time.Time) (SNIAutoBatchClaim, error) {
	row, err := sniAutoLoadClaimRow(ctx, tx, serverID, runID, now)
	if err != nil {
		return SNIAutoBatchClaim{}, err
	}
	if err := sniAutoCleanupExpiredRuns(ctx, tx, now); err != nil {
		return SNIAutoBatchClaim{}, err
	}
	if err := sniAutoCheckStoredBudget(row); err != nil {
		return SNIAutoBatchClaim{}, err
	}
	busy, err := sniAutoApplyLeaseState(ctx, tx, &row, now)
	if err != nil {
		return SNIAutoBatchClaim{}, err
	}
	if busy != nil {
		return sniAutoCommitClaim(tx, *busy)
	}
	stateBefore, err := sniAutoStateForAttempted(ctx, tx, row.country, row.attempted, row.batches)
	if err != nil {
		return SNIAutoBatchClaim{}, err
	}
	if stateBefore.Exhausted {
		return sniAutoCommitExhausted(ctx, tx, row.runID, row.attempted, stateBefore)
	}
	return sniAutoReserveBatch(ctx, tx, row, stateBefore, now)
}

func sniAutoLoadClaimRow(ctx context.Context, q sniAutoRunQuerier, serverID int64, runID string, now time.Time) (sniAutoRunRow, error) {
	row, err := loadSNIAutoRunRow(ctx, q, runID)
	if errors.Is(err, sql.ErrNoRows) {
		return sniAutoRunRow{}, ErrSNIAutoRunNotFound
	}
	if err != nil {
		return sniAutoRunRow{}, err
	}
	if row.serverID != serverID {
		return sniAutoRunRow{}, ErrSNIAutoRunNotFound
	}
	if sniAutoRunExpired(row.lastUsedAt, now) {
		return sniAutoRunRow{}, ErrSNIAutoRunExpired
	}
	return row, nil
}

func sniAutoCheckStoredBudget(row sniAutoRunRow) error {
	if len(row.attempted) > models.SNIAutoMaxCandidates {
		return errors.New("sni auto run: stored attempted set exceeds the run budget")
	}
	return nil
}

func sniAutoApplyLeaseState(ctx context.Context, tx *sql.Tx, row *sniAutoRunRow, now time.Time) (*SNIAutoBatchClaim, error) {
	if row.leaseID == "" {
		return nil, nil
	}
	if sniAutoLeaseActive(*row, now) {
		committed := sniAutoDifference(row.attempted, row.leaseBatch)
		state, err := sniAutoStateForAttempted(ctx, tx, row.country, committed, row.batches)
		if err != nil {
			return nil, err
		}
		claim := SNIAutoBatchClaim{
			Status: SNIAutoClaimBusy, RunID: row.runID, Attempted: state.Attempted,
			Batches: state.Batches, Remaining: state.Remaining, Exhausted: state.Exhausted,
		}
		return &claim, nil
	}
	if err := sniAutoSealAbandonedBatch(ctx, tx, row, now); err != nil {
		return nil, err
	}
	return nil, nil
}

// sniAutoSealAbandonedBatch settles an expired lease as a spent batch rather
// than refunding its reservation. When a request held the lease long enough
// to expire, the batch may already have been checked and only its accounting
// write failed or was lost; keeping the reserved names in the attempted set
// and counting the batch is the only accounting that cannot re-admit work
// already performed.
func sniAutoSealAbandonedBatch(ctx context.Context, tx *sql.Tx, row *sniAutoRunRow, now time.Time) error {
	attempted := sniAutoUnion(row.attempted, row.leaseBatch)
	attemptedJSON, err := encodeSNIRunList(attempted)
	if err != nil {
		return err
	}
	emptyBatchJSON, err := encodeSNIRunList([]string{})
	if err != nil {
		return err
	}
	batches := row.batches + 1
	result, err := tx.ExecContext(ctx,
		`UPDATE sni_auto_scan_runs
		 SET attempted = ?, batches = ?, lease_id = '', lease_batch = ?, lease_until = '', last_used_at = ?
		 WHERE run_id = ? AND lease_id = ?`,
		attemptedJSON, batches, emptyBatchJSON, formatSNIAutoRunTime(now), row.runID, row.leaseID)
	if err != nil {
		return fmt.Errorf("sni auto run: seal abandoned batch: %w", err)
	}
	if err := sniAutoRequireOneRow(result); err != nil {
		return err
	}
	row.attempted = attempted
	row.batches = batches
	row.clearLease()
	row.lastUsedAt = now
	return nil
}

func sniAutoStateForAttempted(ctx context.Context, tx *sql.Tx, country string, attempted []string, batches int) (SNIAutoBatchState, error) {
	available, err := sniAutoCountCandidates(ctx, tx, country, attempted)
	if err != nil {
		return SNIAutoBatchState{}, err
	}
	return sniAutoComposeState(attempted, batches, available), nil
}

func sniAutoCommitClaim(tx *sql.Tx, claim SNIAutoBatchClaim) (SNIAutoBatchClaim, error) {
	if err := tx.Commit(); err != nil {
		return SNIAutoBatchClaim{}, fmt.Errorf("sni auto run: commit claim state: %w", err)
	}
	return claim, nil
}

func sniAutoCommitExhausted(ctx context.Context, tx *sql.Tx, runID string, attempted []string, state SNIAutoBatchState) (SNIAutoBatchClaim, error) {
	if err := sniAutoWriteRunLease(ctx, tx, runID, attempted, "", nil, time.Time{}); err != nil {
		return SNIAutoBatchClaim{}, err
	}
	if err := tx.Commit(); err != nil {
		return SNIAutoBatchClaim{}, fmt.Errorf("sni auto run: commit exhausted state: %w", err)
	}
	return SNIAutoBatchClaim{
		Status: SNIAutoClaimExhausted, RunID: runID, Attempted: state.Attempted,
		Batches: state.Batches, Remaining: state.Remaining, Exhausted: true,
	}, nil
}

func sniAutoReserveBatch(ctx context.Context, tx *sql.Tx, row sniAutoRunRow, stateBefore SNIAutoBatchState, now time.Time) (SNIAutoBatchClaim, error) {
	limit := sniAutoBatchLimit(len(row.attempted))
	batch, err := sniAutoSampleCandidates(ctx, tx, row.country, row.attempted, limit)
	if err != nil {
		return SNIAutoBatchClaim{}, err
	}
	if len(batch) == 0 {
		return sniAutoCommitExhausted(ctx, tx, row.runID, row.attempted, stateBefore)
	}
	leaseID, err := sniAutoRandomHex(16)
	if err != nil {
		return SNIAutoBatchClaim{}, fmt.Errorf("sni auto run: generate lease id: %w", err)
	}
	reservedAttempted := sniAutoUnion(row.attempted, batch)
	stateAfter, err := sniAutoStateForAttempted(ctx, tx, row.country, reservedAttempted, row.batches+1)
	if err != nil {
		return SNIAutoBatchClaim{}, err
	}
	if err := sniAutoWriteRunLease(ctx, tx, row.runID, reservedAttempted, leaseID, batch, now.Add(models.SNIAutoRunLease)); err != nil {
		return SNIAutoBatchClaim{}, err
	}
	if err := tx.Commit(); err != nil {
		return SNIAutoBatchClaim{}, fmt.Errorf("sni auto run: commit claim: %w", err)
	}
	return SNIAutoBatchClaim{
		Status: SNIAutoClaimAcquired, RunID: row.runID, LeaseID: leaseID,
		Batch: batch, Attempted: stateBefore.Attempted, ReservedAttempted: stateAfter.Attempted,
		Batches: row.batches, PreviousRemaining: stateBefore.Remaining,
		Remaining: stateAfter.Remaining, Exhausted: stateAfter.Exhausted,
	}, nil
}

func sniAutoBatchLimit(attemptedCount int) int {
	budgetLeft := models.SNIAutoMaxCandidates - attemptedCount
	if budgetLeft <= 0 {
		return 0
	}
	if budgetLeft < models.SNIAutoBatchSize {
		return budgetLeft
	}
	return models.SNIAutoBatchSize
}

// CommitSNIAutoScanBatch accepts one scanned batch: only a matching lease may
// commit, the batch count advances, the lease clears, last_used_at moves to
// now and the response state is computed from the stored attempted set.
func (d *DB) CommitSNIAutoScanBatch(ctx context.Context, runID, leaseID string, now time.Time) (SNIAutoBatchState, error) {
	now = sniAutoRunTime(now)
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	tx, err := d.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return SNIAutoBatchState{}, fmt.Errorf("sni auto run: begin commit transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	row, err := sniAutoLoadCommitRow(ctx, tx, runID, leaseID)
	if err != nil {
		return SNIAutoBatchState{}, err
	}
	return sniAutoCommitRunBatch(ctx, tx, row, leaseID, now)
}

func sniAutoLoadCommitRow(ctx context.Context, tx *sql.Tx, runID, leaseID string) (sniAutoRunRow, error) {
	row, err := loadSNIAutoRunRow(ctx, tx, runID)
	if errors.Is(err, sql.ErrNoRows) {
		return sniAutoRunRow{}, ErrSNIAutoRunLeaseLost
	}
	if err != nil {
		return sniAutoRunRow{}, err
	}
	if leaseID == "" || row.leaseID != leaseID {
		return sniAutoRunRow{}, ErrSNIAutoRunLeaseLost
	}
	if row.batches >= models.SNIAutoMaxBatches {
		return sniAutoRunRow{}, errors.New("sni auto run: stored batch count already reached the run limit")
	}
	if err := sniAutoCheckStoredBudget(row); err != nil {
		return sniAutoRunRow{}, err
	}
	return row, nil
}

func sniAutoCommitRunBatch(ctx context.Context, tx *sql.Tx, row sniAutoRunRow, leaseID string, now time.Time) (SNIAutoBatchState, error) {
	batches := row.batches + 1
	state, err := sniAutoStateForAttempted(ctx, tx, row.country, row.attempted, batches)
	if err != nil {
		return SNIAutoBatchState{}, err
	}
	if err := sniAutoUpdateCommittedRun(ctx, tx, row.runID, leaseID, state.Attempted, batches, now); err != nil {
		return SNIAutoBatchState{}, err
	}
	if err := tx.Commit(); err != nil {
		return SNIAutoBatchState{}, fmt.Errorf("sni auto run: commit transaction: %w", err)
	}
	return state, nil
}

func sniAutoUpdateCommittedRun(ctx context.Context, tx *sql.Tx, runID, leaseID string, attempted []string, batches int, now time.Time) error {
	attemptedJSON, err := encodeSNIRunList(attempted)
	if err != nil {
		return err
	}
	emptyBatchJSON, err := encodeSNIRunList([]string{})
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx,
		`UPDATE sni_auto_scan_runs
		 SET attempted = ?, batches = ?, lease_id = '', lease_batch = ?, lease_until = '', last_used_at = ?
		 WHERE run_id = ? AND lease_id = ?`,
		attemptedJSON, batches, emptyBatchJSON, formatSNIAutoRunTime(now), runID, leaseID)
	if err != nil {
		return fmt.Errorf("sni auto run: commit batch: %w", err)
	}
	return sniAutoRequireOneRow(result)
}

func sniAutoRequireOneRow(result sql.Result) error {
	affected, err := result.RowsAffected()
	if err != nil {
		return fmt.Errorf("sni auto run: read commit row count: %w", err)
	}
	if affected != 1 {
		return ErrSNIAutoRunLeaseLost
	}
	return nil
}

// ReleaseSNIAutoScanBatch rolls back an uncommitted reservation. It only acts
// for the matching lease and is a no-op for a missing row or a lease that was
// already committed, released or superseded, so a late release can never
// remove another request's reserved or committed candidates.
func (d *DB) ReleaseSNIAutoScanBatch(ctx context.Context, runID, leaseID string) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	tx, err := d.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sni auto run: begin release transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	row, err := loadSNIAutoRunRow(ctx, tx, runID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if leaseID == "" || row.leaseID != leaseID {
		return nil
	}
	return sniAutoReleaseReservedBatch(ctx, tx, row, leaseID)
}

func sniAutoReleaseReservedBatch(ctx context.Context, tx *sql.Tx, row sniAutoRunRow, leaseID string) error {
	attempted := sniAutoDifference(row.attempted, row.leaseBatch)
	attemptedJSON, err := encodeSNIRunList(attempted)
	if err != nil {
		return err
	}
	emptyBatchJSON, err := encodeSNIRunList([]string{})
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE sni_auto_scan_runs
		 SET attempted = ?, lease_id = '', lease_batch = ?, lease_until = ''
		 WHERE run_id = ? AND lease_id = ?`,
		attemptedJSON, emptyBatchJSON, row.runID, leaseID); err != nil {
		return fmt.Errorf("sni auto run: release batch: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sni auto run: commit release: %w", err)
	}
	return nil
}

func sniAutoWriteRunLease(ctx context.Context, tx *sql.Tx, runID string, attempted []string, leaseID string, leaseBatch []string, leaseUntil time.Time) error {
	attemptedJSON, err := encodeSNIRunList(attempted)
	if err != nil {
		return err
	}
	leaseBatchJSON, err := encodeSNIRunList(leaseBatch)
	if err != nil {
		return err
	}
	leaseUntilText := ""
	if !leaseUntil.IsZero() {
		leaseUntilText = formatSNIAutoRunTime(leaseUntil)
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE sni_auto_scan_runs
		 SET attempted = ?, lease_id = ?, lease_batch = ?, lease_until = ?
		 WHERE run_id = ?`,
		attemptedJSON, leaseID, leaseBatchJSON, leaseUntilText, runID); err != nil {
		return fmt.Errorf("sni auto run: update run lease: %w", err)
	}
	return nil
}

func sniAutoCleanupExpiredRuns(ctx context.Context, tx *sql.Tx, now time.Time) error {
	cutoff := formatSNIAutoRunTime(now.Add(-models.SNIAutoRunTTL))
	nowText := formatSNIAutoRunTime(now)
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM sni_auto_scan_runs
		 WHERE last_used_at < ? AND (lease_id = '' OR lease_until <= ?)`,
		cutoff, nowText); err != nil {
		return fmt.Errorf("sni auto run: prune expired runs: %w", err)
	}
	return nil
}

func sniAutoPruneServerRuns(ctx context.Context, tx *sql.Tx, serverID int64, keep int, now time.Time) error {
	total, err := sniAutoCountServerRuns(ctx, tx, serverID)
	if err != nil {
		return err
	}
	if total <= keep {
		return nil
	}
	ids, err := sniAutoPrunableRunIDs(ctx, tx, serverID, now)
	if err != nil {
		return err
	}
	return sniAutoDeleteRunIDs(ctx, tx, ids, total-keep)
}

func sniAutoCountServerRuns(ctx context.Context, tx *sql.Tx, serverID int64) (int, error) {
	var total int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sni_auto_scan_runs WHERE server_id = ?`, serverID).Scan(&total); err != nil {
		return 0, fmt.Errorf("sni auto run: count server runs: %w", err)
	}
	return total, nil
}

func sniAutoPrunableRunIDs(ctx context.Context, tx *sql.Tx, serverID int64, now time.Time) ([]string, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT run_id FROM sni_auto_scan_runs
		 WHERE server_id = ? AND (lease_id = '' OR lease_until <= ?)
		 ORDER BY last_used_at ASC, created_at ASC, run_id ASC`,
		serverID, formatSNIAutoRunTime(now))
	if err != nil {
		return nil, fmt.Errorf("sni auto run: list prunable server runs: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("sni auto run: scan prunable run id: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sni auto run: iterate prunable server runs: %w", err)
	}
	return ids, nil
}

func sniAutoDeleteRunIDs(ctx context.Context, tx *sql.Tx, ids []string, excess int) error {
	for i := 0; i < len(ids) && i < excess; i++ {
		if _, err := tx.ExecContext(ctx, `DELETE FROM sni_auto_scan_runs WHERE run_id = ?`, ids[i]); err != nil {
			return fmt.Errorf("sni auto run: prune server run: %w", err)
		}
	}
	return nil
}

func loadSNIAutoRunRow(ctx context.Context, q sniAutoRunQuerier, runID string) (sniAutoRunRow, error) {
	var row sniAutoRunRow
	var attemptedRaw, leaseBatchRaw, leaseUntilRaw, createdRaw, lastUsedRaw string
	err := q.QueryRowContext(ctx,
		`SELECT run_id, server_id, country, attempted, batches, lease_id, lease_batch, lease_until, created_at, last_used_at
		 FROM sni_auto_scan_runs WHERE run_id = ?`, runID).
		Scan(&row.runID, &row.serverID, &row.country, &attemptedRaw, &row.batches,
			&row.leaseID, &leaseBatchRaw, &leaseUntilRaw, &createdRaw, &lastUsedRaw)
	if err != nil {
		return sniAutoRunRow{}, err
	}
	row.attempted, err = decodeSNIRunList(attemptedRaw)
	if err != nil {
		return sniAutoRunRow{}, err
	}
	row.leaseBatch, err = decodeSNIRunList(leaseBatchRaw)
	if err != nil {
		return sniAutoRunRow{}, err
	}
	if leaseUntilRaw != "" {
		row.leaseUntil, err = parseSNIAutoRunTime(leaseUntilRaw)
		if err != nil {
			return sniAutoRunRow{}, err
		}
	}
	row.createdAt, err = parseSNIAutoRunTime(createdRaw)
	if err != nil {
		return sniAutoRunRow{}, err
	}
	row.lastUsedAt, err = parseSNIAutoRunTime(lastUsedRaw)
	if err != nil {
		return sniAutoRunRow{}, err
	}
	return row, nil
}

func sniAutoCountCandidates(ctx context.Context, tx *sql.Tx, country string, exclude []string) (int, error) {
	excludedJSON, err := encodeSNIRunList(exclude)
	if err != nil {
		return 0, err
	}
	var available int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sni_catalog_entries
		 WHERE country = ? AND hostname NOT IN (SELECT value FROM json_each(?))`,
		country, excludedJSON).Scan(&available); err != nil {
		return 0, fmt.Errorf("sni auto run: count catalog candidates: %w", err)
	}
	return available, nil
}

func sniAutoSampleCandidates(ctx context.Context, tx *sql.Tx, country string, exclude []string, limit int) ([]string, error) {
	if limit <= 0 {
		return []string{}, nil
	}
	excludedJSON, err := encodeSNIRunList(exclude)
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx,
		`SELECT hostname FROM sni_catalog_entries
		 WHERE country = ? AND hostname NOT IN (SELECT value FROM json_each(?))
		 ORDER BY RANDOM() LIMIT ?`, country, excludedJSON, limit)
	if err != nil {
		return nil, fmt.Errorf("sni auto run: sample catalog candidates: %w", err)
	}
	defer func() { _ = rows.Close() }()
	hostnames := make([]string, 0, limit)
	for rows.Next() {
		var hostname string
		if err := rows.Scan(&hostname); err != nil {
			return nil, fmt.Errorf("sni auto run: scan sampled candidate: %w", err)
		}
		hostnames = append(hostnames, hostname)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sni auto run: read sampled candidates: %w", err)
	}
	return hostnames, nil
}

func sniAutoComposeState(attempted []string, batches, available int) SNIAutoBatchState {
	attempted = sniAutoNormalizeList(attempted)
	remaining := available
	budgetLeft := models.SNIAutoMaxCandidates - len(attempted)
	if budgetLeft < 0 {
		budgetLeft = 0
	}
	if remaining > budgetLeft {
		remaining = budgetLeft
	}
	if remaining < 0 {
		remaining = 0
	}
	if batches >= models.SNIAutoMaxBatches || len(attempted) >= models.SNIAutoMaxCandidates {
		remaining = 0
	}
	return SNIAutoBatchState{
		Attempted: attempted, Batches: batches, Remaining: remaining,
		Exhausted: remaining == 0 || len(attempted) >= models.SNIAutoMaxCandidates || batches >= models.SNIAutoMaxBatches,
	}
}

func sniAutoRunExpired(lastUsedAt, now time.Time) bool {
	return lastUsedAt.IsZero() || now.Sub(lastUsedAt) > models.SNIAutoRunTTL
}

func sniAutoLeaseActive(row sniAutoRunRow, now time.Time) bool {
	return row.leaseID != "" && !row.leaseUntil.IsZero() && row.leaseUntil.After(now)
}

func sniAutoRunTime(now time.Time) time.Time {
	if now.IsZero() {
		return now
	}
	return now.UTC().Truncate(time.Second)
}

func formatSNIAutoRunTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

func parseSNIAutoRunTime(raw string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("sni auto run: parse timestamp %q: %w", raw, err)
	}
	return t.UTC(), nil
}

func encodeSNIRunList(list []string) (string, error) {
	normalized := sniAutoNormalizeList(list)
	encoded, err := json.Marshal(normalized)
	if err != nil {
		return "", fmt.Errorf("sni auto run: encode hostname list: %w", err)
	}
	return string(encoded), nil
}

func decodeSNIRunList(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return []string{}, nil
	}
	var list []string
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, fmt.Errorf("sni auto run: decode hostname list: %w", err)
	}
	return sniAutoNormalizeList(list), nil
}

func sniAutoNormalizeList(list []string) []string {
	if len(list) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(list))
	out := make([]string, 0, len(list))
	for _, entry := range list {
		if entry == "" {
			continue
		}
		if _, ok := seen[entry]; ok {
			continue
		}
		seen[entry] = struct{}{}
		out = append(out, entry)
	}
	sort.Strings(out)
	return out
}

func sniAutoUnion(base, add []string) []string {
	combined := make([]string, 0, len(base)+len(add))
	combined = append(combined, base...)
	combined = append(combined, add...)
	return sniAutoNormalizeList(combined)
}

func sniAutoDifference(base, remove []string) []string {
	if len(remove) == 0 {
		return sniAutoNormalizeList(base)
	}
	removed := make(map[string]struct{}, len(remove))
	for _, entry := range remove {
		removed[entry] = struct{}{}
	}
	out := make([]string, 0, len(base))
	for _, entry := range base {
		if _, drop := removed[entry]; drop {
			continue
		}
		out = append(out, entry)
	}
	return sniAutoNormalizeList(out)
}

func sniAutoRandomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
