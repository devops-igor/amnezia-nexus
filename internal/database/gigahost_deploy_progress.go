package database

// Progress reporting for one deployment, and the rules that keep it from replacing a record
// it did not write.
//
// A deployment reports its progress as it moves through verification, registration,
// installation, enablement and readiness. That report is uninteresting while the order is
// live: it is the panel narrating its own work, and the last line wins.
//
// It is not uninteresting once the order's life has ended. An order ends through two
// durable facts the panel records for itself - an existence observation from the provider's
// inventory, or a status the provider recorded as an ending (a cancellation, a deletion, a
// termination) - and both are written by a reconciliation that runs concurrently with any
// setup work already in flight. A progress report written afterwards would replace that
// status with the step the deployment had reached, and the fresh retirement reads that
// follow it would then truthfully observe the wrong answer: the writer would have destroyed
// the very authority it was about to consult. A canceled order would come back to life,
// register a server, install a protocol and answer success.
//
// The decision therefore belongs here, at the commit, and not at each caller. Every
// progress report goes through RecordGigahostDeployProgress, the read and the write happen
// in one critical section under the mutex every retirement writer takes, and a report that
// would replace a recorded ending is refused with ErrOrderEnded and changes nothing. A
// caller cannot forget the question, and no sequence of reports can wear the ending down.
//
// What is deliberately NOT a recorded ending here is models.GigahostOrder.Retired's third
// clause: a failure with no onboarding journal behind it. That is a derived reading - "the
// provider ended this order before any panel work began" - computed from the absence of the
// journal, and the progress writer is the thing that supplies the journal. Refusing the
// first honest failure report because the row currently reads as derived-final would make
// every install failure unwritable. The two recorded facts are the authority this file
// protects.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// GigahostDeployProgress is one deployment's progress report: the state it has reached and
// the identity it has established so far. Empty identity fields leave the recorded values
// alone, which is what lets an early step report without claiming a server it does not have.
type GigahostDeployProgress struct {
	OrderID string
	Status  string
	Step    string
	// LastError is the diagnosis of a failure, empty for ordinary progress.
	LastError string
	// ProviderServerID is the provider's own numeric id for the server, when known.
	ProviderServerID int64
	// NexusServerID is the panel server this deployment registered, once it has one.
	NexusServerID int64
	AssignedIP    string
}

// RecordGigahostDeployProgress writes one deployment progress report, unless the order it
// reports on has already ended or the attempt that is reporting no longer owns its setup.
//
// It returns ErrOrderEnded - and writes nothing at all - when the row holds an existence
// observation or a recorded ending status and this report would replace that status. The
// refusal is not an error in the deployment's own execution: the deployment reached the
// step it reports, and the order ended independently of it. It is a refusal to let the
// report outrank a fact the panel recorded about the order's life.
//
// A report that repeats the status already recorded is admitted, so provenance can still be
// journalled beside an ending (a step, a server identity, a diagnosis) without the ending
// itself being rewritten. A row the ledger does not hold is inserted as before: absence of a
// record is not an observation, and a first-time deployment may legitimately have none.
//
// The commit then asks the same ownership question every order-scoped backend write asks
// (setupAttemptAdmitsJournalWriteLocked): an attempt whose order another attempt has taken,
// or whose onboarding another attempt has completed, writes nothing - no new entry, no
// replacement of the winner's entry and no step advance. Without that question the journal
// was the one sink of the deployment that a superseded attempt could still rewrite, and the
// row it overwrote was the winner's completed record. A context that carries no attempt
// identity (the provider status refresh, the retirement reconciliation) is not acting for
// an order's setup and keeps its behavior.
func (d *DB) RecordGigahostDeployProgress(ctx context.Context, progress GigahostDeployProgress) error {
	if d == nil || d.sqlDB == nil {
		return nil
	}
	orderID := strings.TrimSpace(progress.OrderID)
	if orderID == "" {
		return nil
	}

	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	recorded, found, err := d.gigahostOrderLocked(ctx, orderID)
	if err != nil {
		return err
	}
	if !gigahostProgressPreservesEnding(recorded, progress.Status) {
		return fmt.Errorf("%w: order %s", ErrOrderEnded, orderID)
	}
	// The write itself asks the ownership question, in this same critical section, so the
	// answer and the statement it guards are one decision. It runs before the insert as
	// well: a first entry for an order another attempt holds is exactly the same loss.
	if err := d.setupAttemptAdmitsJournalWriteLocked(ctx, d.sqlDB); err != nil {
		return err
	}
	if found {
		return d.updateGigahostDeployProgressLocked(ctx, orderID, progress)
	}
	return d.insertGigahostDeployProgressLocked(ctx, orderID, progress)
}

// updateGigahostDeployProgressLocked writes the progress report for a row this caller has
// already read and admitted. The caller holds the write mutex and owns that read.
//
// A statement that matched no row is an error rather than a silent success: the row was read
// in this same critical section, so "no match" is a statement about the statement.
func (d *DB) updateGigahostDeployProgressLocked(ctx context.Context, orderID string, progress GigahostDeployProgress) error {
	res, err := d.sqlDB.ExecContext(ctx, gigahostDeployProgressUpdate,
		progress.Status,
		progress.Step,
		progress.LastError,
		progress.ProviderServerID, progress.ProviderServerID,
		progress.NexusServerID, progress.NexusServerID,
		progress.AssignedIP, progress.AssignedIP,
		time.Now().UTC().Format(time.RFC3339),
		orderID,
	)
	if err != nil {
		return err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if affected == 0 {
		return fmt.Errorf("failed to record the progress of order %q: no row updated", orderID)
	}
	return nil
}

// insertGigahostDeployProgressLocked creates the ledger row for a deployment that has none.
// Absence of a record is not an observation about an order, so there is nothing to refuse.
func (d *DB) insertGigahostDeployProgressLocked(ctx context.Context, orderID string, progress GigahostDeployProgress) error {
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := d.sqlDB.ExecContext(ctx, gigahostDeployProgressInsert,
		orderID,
		progress.ProviderServerID,
		progress.Status,
		progress.AssignedIP,
		now,
		now,
		progress.NexusServerID,
		progress.LastError,
		progress.Step,
	)
	return err
}

// gigahostDeployProgressUpdate is the progress statement. Identity is written only when the
// report supplies one, so a step that has not resolved a server cannot clear one.
const gigahostDeployProgressUpdate = `UPDATE gigahost_orders
      SET status = ?,
          step = ?,
          last_error = ?,
          server_id = CASE WHEN ? > 0 THEN ? ELSE server_id END,
          nexus_server_id = CASE WHEN ? > 0 THEN ? ELSE nexus_server_id END,
          assigned_ip = CASE WHEN ? != '' THEN ? ELSE assigned_ip END,
          updated_at = ?
      WHERE order_id = ?`

// gigahostDeployProgressInsert records a deployment the ledger does not hold yet. The price
// columns are left at their zero defaults: this writer reports setup progress and has never
// seen a price, and inventing one here would be a purchase claim it cannot make.
const gigahostDeployProgressInsert = `INSERT INTO gigahost_orders (
			order_id, server_id, status, plan_id, region_id, hourly_price_nok, assigned_ip, created_at, updated_at, nexus_server_id, last_error, step
		) VALUES (?, ?, ?, 0, 0, 0.0, ?, ?, ?, ?, ?, ?)`

// gigahostProgressPreservesEnding decides whether a progress report may be written over the
// row that was just read. The caller holds the write mutex and owns that read, so the answer
// and the write it guards are one decision.
//
// A row with no recorded ending is admitted, which is every ordinary deployment. A row that
// does hold one is admitted only by a report that repeats the status already recorded: the
// ending keeps its value, and only the provenance around it moves. Anything else is the
// replacement this guard exists to stop.
func gigahostProgressPreservesEnding(recorded *models.GigahostOrder, status string) bool {
	if recorded == nil || !gigahostOrderEndingRecorded(recorded) {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(recorded.Status), strings.TrimSpace(status))
}

// gigahostOrderEndingRecorded reports whether this row holds an ending the panel recorded
// for itself: its own existence observation, or a status the provider recorded as an ending.
//
// Both are authoritative because both were written from a provider answer about this order.
// The derived provider-final failure reading is deliberately excluded here; see the note at
// the top of this file.
func gigahostOrderEndingRecorded(o *models.GigahostOrder) bool {
	if o == nil {
		return false
	}
	return o.ProviderAbsent() || models.IsGigahostOrderEndedStatus(o.Status)
}

// GigahostOrderAdmitsEffect reports whether this order still admits an effect: nil when it
// does, ErrOrderEnded when the panel has recorded its end, and the read failure when the
// question could not be answered.
//
// It is the admission question for work that is about to change something - a remote
// command, a durable commit - and it is asked under the same mutex every retirement writer
// takes. That matters for the answer's meaning: a retirement committed before this call is
// visible to it, and one that commits afterwards is a later fact this decision cannot know
// about, which is why the callers re-ask at each boundary rather than once at entry.
//
// A read failure is returned rather than treated as permission. "Could not ask whether this
// order exists" must never authorize work on a deployment whose fate was not established.
func (d *DB) GigahostOrderAdmitsEffect(ctx context.Context, orderID string) error {
	if d == nil || d.sqlDB == nil || strings.TrimSpace(orderID) == "" {
		return nil
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	ended, err := d.gigahostOrderEndedLocked(ctx, orderID)
	if err != nil {
		return err
	}
	if ended {
		return fmt.Errorf("%w: order %s", ErrOrderEnded, orderID)
	}
	return nil
}

// gigahostOrderLocked reads one ledger row inside the write mutex, so a caller's decision
// about it and the write it guards are one critical section.
//
// It reads the canonical column list, so this reader cannot drift from the list read or the
// single-order read. A missing row and an un-migrated database both answer found=false: the
// ledger holds no order, which is a different fact from an order whose life has ended.
func (d *DB) gigahostOrderLocked(ctx context.Context, orderID string) (*models.GigahostOrder, bool, error) {
	row := d.sqlDB.QueryRowContext(ctx,
		`SELECT `+gigahostOrderSelectColumns+`
		   FROM gigahost_orders WHERE order_id = ? ORDER BY id DESC LIMIT 1`, orderID)
	order, err := scanGigahostOrder(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) || containsFold(err.Error(), "no such table") {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("failed to read order %q: %w", orderID, err)
	}
	return order, true, nil
}
