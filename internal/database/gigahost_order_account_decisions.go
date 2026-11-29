package database

// The durable record of the account decisions taken about an order.
//
// The ledger's own columns hold the CURRENT attribution and its lifecycle, which is the wrong
// shape for history: a correction replaces the owner, and a provider answer supersedes a
// statement, so one set of columns can only ever describe the latest decision. Every later
// write would therefore erase the record of the decision it followed, and a routine inventory
// refresh reduced an administrative decision that can retire a deployment to nothing.
//
// A row in the journal below is one decision. It is appended in the same commit as the column
// it describes and never updated - an amended decision is another row - so a reader can answer
// "who stated which account, when, and who took it back" for every decision ever taken about
// the order, whatever the current owner has become.

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

var gigahostOrderAccountDecisionsSchema = `CREATE TABLE IF NOT EXISTS gigahost_order_account_decisions (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	order_id TEXT NOT NULL,
	action TEXT NOT NULL,
	account_id TEXT NOT NULL DEFAULT '',
	actor TEXT NOT NULL DEFAULT '',
	recorded_at TEXT NOT NULL
)`

var gigahostOrderAccountDecisionIndexes = []string{
	`CREATE INDEX IF NOT EXISTS idx_gigahost_order_account_decisions_order ON gigahost_order_account_decisions(order_id, id)`,
}

// The actions a decision row can record. They are named once here because the writer and
// the reader both use them, and two spellings of one act is how a history view silently
// stops showing a population.
const (
	// GigahostAccountDecisionStated is an administrator naming the owning account.
	GigahostAccountDecisionStated = "stated"
	// GigahostAccountDecisionWithdrawn is an administrator taking that statement back. The
	// account it named is in the row, because the withdrawal clears it from the ledger.
	GigahostAccountDecisionWithdrawn = "withdrawn"
	// GigahostAccountDecisionObserved is a provider answer establishing the owner.
	GigahostAccountDecisionObserved = "observed"
)

// gigahostAccountDecisionRunner is what a decision is written through. Both the database
// handle and a transaction satisfy it, so a writer can journal its decision in the same
// commit as the column.
type gigahostAccountDecisionRunner interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// appendGigahostAccountDecision records one decision. It is the single statement every
// account writer journals through, so the columns and the action spelling cannot drift.
func appendGigahostAccountDecision(
	ctx context.Context, ex gigahostAccountDecisionRunner,
	orderID, action, accountID, actor string, recordedAt time.Time,
) error {
	if _, err := ex.ExecContext(ctx, `
		INSERT INTO gigahost_order_account_decisions (order_id, action, account_id, actor, recorded_at)
		VALUES (?, ?, ?, ?, ?)`,
		strings.TrimSpace(orderID), action, strings.TrimSpace(accountID),
		strings.TrimSpace(actor), recordedAt.UTC().Format(time.RFC3339),
	); err != nil {
		return fmt.Errorf("failed to record the account decision for order %q: %w", orderID, err)
	}
	return nil
}

// recordGigahostAccountDecisionWrite commits one column write together with the decision it
// records, and reports whether it wrote anything.
//
// The two are one statement in the sense that matters: a row cannot record an owner somebody
// stated without a durable record of who stated it, and a decision cannot outlive a write
// that never landed. The caller holds the write mutex, so this is a commit rather than a
// second critical section.
func (d *DB) recordGigahostAccountDecisionWrite(
	ctx context.Context,
	update string, updateArgs []any,
	orderID, action, accountID, actor string, recordedAt time.Time,
) (bool, error) {
	tx, err := d.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("failed to begin the account decision write for order %q: %w", orderID, err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, update, updateArgs...)
	if err != nil {
		return false, err
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("failed to read the account write result for order %q: %w", orderID, err)
	}
	if affected == 0 {
		return false, nil
	}
	if err := appendGigahostAccountDecision(ctx, tx, orderID, action, accountID, actor, recordedAt); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("failed to commit the account decision for order %q: %w", orderID, err)
	}
	return true, nil
}

// ListGigahostOrderAccountDecisions returns the account decisions taken about one order,
// oldest first.
//
// It is the durable history beside the current attribution: the ledger row says who owns the
// order now, and this says who decided that and when. The table is created with the ledger,
// so a read of an order the panel never stated anything about answers no decisions.
func (d *DB) ListGigahostOrderAccountDecisions(
	ctx context.Context, orderID string,
) ([]models.GigahostOrderAccountDecision, error) {
	orderID = strings.TrimSpace(orderID)
	if d == nil || d.sqlDB == nil || orderID == "" {
		return nil, nil
	}
	if err := d.EnsureGigahostOrdersSchema(ctx); err != nil {
		return nil, err
	}
	rows, err := d.sqlDB.QueryContext(ctx, `
		SELECT id, order_id, action, account_id, actor, recorded_at
		  FROM gigahost_order_account_decisions
		 WHERE order_id = ?
		 ORDER BY id`, orderID)
	if err != nil {
		return nil, fmt.Errorf("failed to read the account decisions for order %q: %w", orderID, err)
	}
	defer func() { _ = rows.Close() }()

	decisions := []models.GigahostOrderAccountDecision{}
	for rows.Next() {
		decision, err := scanGigahostAccountDecision(rows)
		if err != nil {
			return nil, fmt.Errorf("failed to scan an account decision for order %q: %w", orderID, err)
		}
		decisions = append(decisions, decision)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed reading the account decisions for order %q: %w", orderID, err)
	}
	return decisions, nil
}

// scanGigahostAccountDecision decodes one journal row, so the column order lives beside the
// statement that selects it rather than in the loop that consumes it.
func scanGigahostAccountDecision(row gigahostOrderRowScanner) (models.GigahostOrderAccountDecision, error) {
	var decision models.GigahostOrderAccountDecision
	var recordedAt string
	if err := row.Scan(&decision.ID, &decision.OrderID, &decision.Action,
		&decision.AccountID, &decision.Actor, &recordedAt); err != nil {
		return models.GigahostOrderAccountDecision{}, err
	}
	decision.RecordedAt = parseTime(recordedAt)
	return decision, nil
}
