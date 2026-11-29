package database

// Recording which provider account owns a Gigahost order.
//
// The purchase writer stamps the account on the ledger row when the order is placed
// (see InsertGigahostOrder), so an order this build bought never needs an association
// written afterwards. This file covers the two cases that remain:
//
//   - a row recorded before the column existed, whose account nobody can recover from
//     the row itself;
//   - a purchase whose provider account the panel could not identify when it was
//     placed.
//
// Both are "unknown", and unknown is never resolved by inference: an inventory read
// that omits an order proves only that the account it enumerated does not list it,
// which says nothing about who owns it. The one thing that may state the association is
// a deliberate, administrator-confirmed act that names the account and the rows it
// applies to, which is what the two writers below record.
//
// The association is write-once by construction rather than by a read followed by a
// write: the emptiness predicate is part of the statement, so a row that already
// records an account is left exactly as it was, whichever account it names, and no
// concurrent writer can be overwritten between a check and a write.

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// BindGigahostOrderProviderAccount records which provider account owns an order, and
// only for a row that records none.
//
// It reports whether this call is the one that wrote the association, so a repeated run
// can report "nothing further associated" instead of counting the same row twice. An
// empty account is refused: that is the absence of an association, and "binding" a row
// to nothing must not be a way to clear one.
//
// It is the unconditional form, for a call whose authority has already been established
// from live state. The association action uses the fenced form below instead.
func (d *DB) BindGigahostOrderProviderAccount(ctx context.Context, orderID, accountID string) (bool, error) {
	orderID = strings.TrimSpace(orderID)
	accountID = strings.TrimSpace(accountID)
	if accountID == "" {
		return false, errors.New("refusing to associate an order with an empty provider account")
	}
	if orderID == "" {
		return false, nil
	}
	if err := d.EnsureGigahostOrdersSchema(ctx); err != nil {
		return false, err
	}

	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	res, err := d.sqlDB.ExecContext(ctx, `
		UPDATE gigahost_orders
		   SET provider_account_id = ?, updated_at = ?
		 WHERE order_id = ?
		   AND (provider_account_id IS NULL OR TRIM(provider_account_id) = '')`,
		accountID, time.Now().UTC().Format(time.RFC3339), orderID)
	if err != nil {
		return false, fmt.Errorf("failed to associate order %q with a provider account: %w", orderID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("failed to read the association result for order %q: %w", orderID, err)
	}
	return affected > 0, nil
}

// BindGigahostOrderProviderAccountUnderAuthority is the form the association action
// uses: it records the association only while the authority it was previewed under is
// still current.
//
// The emptiness predicate that makes the write once, the row's identity and the
// authority's currency are one statement, so a newer preview, a provider-key save or a
// row another writer bound first cannot leave a stale authority authorizing a write.
//
// statedBy is the administrator whose statement this is, or empty when the account came
// from a provider answer that named the order. A statement records who made it and when,
// in the same statement that records the account: the decision has to be readable after
// it is applied, and it is what makes the value withdrawable at all - an account the
// provider named is a fact about a deployment, not a decision somebody can retract.
//
// liveGeneration is the provider client generation in force at this call, read from the
// process that owns the client. Comparing it to the generation the preview recorded is
// what turns "the client was replaced" into a refused write.
func (d *DB) BindGigahostOrderProviderAccountUnderAuthority(
	ctx context.Context, orderID, accountID, statedBy string, authority GigahostAssociationAuthority,
	liveGeneration uint64, now time.Time,
) (bool, error) {
	orderID = strings.TrimSpace(orderID)
	account := strings.TrimSpace(accountID)
	if account == "" {
		return false, errors.New("refusing to associate an order with an empty provider account")
	}
	if orderID == "" {
		return false, nil
	}
	live, err := generationToStored(liveGeneration)
	if err != nil {
		return false, err
	}
	if err := d.EnsureGigahostOrdersSchema(ctx); err != nil {
		return false, err
	}

	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	res, err := d.sqlDB.ExecContext(ctx, `
		UPDATE gigahost_orders
		   SET provider_account_id = ?, updated_at = ?,
		       provider_account_stated_by = ?, provider_account_stated_at = ?,
		       provider_account_withdrawn_at = ''
		WHERE order_id = ?
		  AND (provider_account_id IS NULL OR TRIM(provider_account_id) = '')
		  AND EXISTS (
			SELECT 1 FROM gigahost_association_authority a
			JOIN gigahost_config_epoch e ON e.id = 1
			WHERE a.admin = ? AND a.token = ? AND a.version = ?
			  AND a.config_epoch = e.epoch
			  AND a.config_generation = ?
			  AND a.expires_at > ?
		  )`,
		account, now.UTC().Format(time.RFC3339),
		strings.TrimSpace(statedBy), statementInstant(strings.TrimSpace(statedBy), now),
		orderID,
		authority.Admin, authority.Token, authority.Version,
		live, now.Unix())
	if err != nil {
		return false, fmt.Errorf("failed to associate order %q with a provider account: %w", orderID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("failed to read the association result for order %q: %w", orderID, err)
	}
	return affected > 0, nil
}

// statementInstant is the instant recorded with a statement, or empty when the write is not
// a statement. Keeping the two columns empty together is what lets one predicate
// (models.GigahostOrder.ProviderAccountStated) answer "may this owner be withdrawn?" from
// the row alone.
func statementInstant(statedBy string, now time.Time) string {
	if statedBy == "" {
		return ""
	}
	return now.UTC().Format(time.RFC3339)
}

// WithdrawGigahostOrderProviderAccount reverses one administrator's statement, and only
// that.
//
// The order has to record the account the caller names, and it has to be a value somebody
// stated: a row whose owner the provider named is a fact about a deployment, and
// withdrawing it would return the panel to not knowing something it had established. The
// predicate is on the account's identity rather than on its presence, so a statement made
// after this one - naming a different account - is never withdrawn by a stale request.
//
// The statement's own columns are kept and the withdrawal is recorded beside them, so the
// row still says that an owner was stated and corrected rather than never known. The
// account stays in the caller's hands to audit: it is returned to the caller through the
// row it already read, and the audit event names it.
//
// It writes no existence record. An order already retired by a recorded provider absence
// stays retired: what the withdrawal stops is the next omission counting, not a deletion
// that was observed while the statement was in force.
func (d *DB) WithdrawGigahostOrderProviderAccount(
	ctx context.Context, orderID, accountID, withdrawnBy string, now time.Time,
) (bool, error) {
	orderID = strings.TrimSpace(orderID)
	account := strings.TrimSpace(accountID)
	if orderID == "" || account == "" {
		return false, nil
	}
	if err := d.EnsureGigahostOrdersSchema(ctx); err != nil {
		return false, err
	}

	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	res, err := d.sqlDB.ExecContext(ctx, `
		UPDATE gigahost_orders
		   SET provider_account_id = '', updated_at = ?,
		       provider_account_withdrawn_by = ?, provider_account_withdrawn_at = ?
		WHERE order_id = ?
		  AND provider_account_id = ?
		  AND TRIM(provider_account_stated_by) != ''`,
		now.UTC().Format(time.RFC3339),
		strings.TrimSpace(withdrawnBy), now.UTC().Format(time.RFC3339),
		orderID, account)
	if err != nil {
		return false, fmt.Errorf("failed to withdraw the stated provider account of order %q: %w", orderID, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("failed to read the withdrawal result for order %q: %w", orderID, err)
	}
	return affected > 0, nil
}

// GigahostOrdersWithoutProviderAccount counts the ledger rows whose owning provider
// account is unknown, so the association preview can report that population before
// anything is written.
//
// It reads one column and decides nothing: the rows it counts are exactly the rows no
// inventory read may judge.
func (d *DB) GigahostOrdersWithoutProviderAccount(ctx context.Context) (int, error) {
	if d == nil || d.sqlDB == nil {
		return 0, nil
	}
	if err := d.EnsureGigahostOrdersSchema(ctx); err != nil {
		return 0, err
	}
	var count int
	err := d.sqlDB.QueryRowContext(ctx, `
		SELECT COUNT(*) FROM gigahost_orders
		 WHERE provider_account_id IS NULL OR TRIM(provider_account_id) = ''`).Scan(&count)
	if err != nil {
		return 0, fmt.Errorf("failed to count orders without a provider account: %w", err)
	}
	return count, nil
}

// ListGigahostOrderIDsWithoutProviderAccount returns the order ids whose owning
// provider account is unknown, newest first.
//
// It is the preview's own listing, so the rows the administrator is shown and the rows
// the association then writes are the same set read from the same column.
func (d *DB) ListGigahostOrderIDsWithoutProviderAccount(ctx context.Context) ([]string, error) {
	if d == nil || d.sqlDB == nil {
		return nil, nil
	}
	if err := d.EnsureGigahostOrdersSchema(ctx); err != nil {
		return nil, err
	}
	rows, err := d.sqlDB.QueryContext(ctx, `
		SELECT order_id FROM gigahost_orders
		 WHERE provider_account_id IS NULL OR TRIM(provider_account_id) = ''
		 ORDER BY id DESC`)
	if err != nil {
		return nil, fmt.Errorf("failed to list orders without a provider account: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, fmt.Errorf("failed to read an order id without a provider account: %w", err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed reading order ids without a provider account: %w", err)
	}
	return ids, nil
}
