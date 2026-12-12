package database

// Durable credential principal history (issue #408 F408-06).
//
// A portal peer's authorization is decided from durable state that can be
// REPLACED or DELETED: a reassignment rewrites the connection row's user,
// a disable or a deleted client removes the row, and a teardown removes the
// upstream peer and the session row. The only evidence that a given
// credential (the client's public key) was issued to a particular principal
// therefore has to be recorded somewhere none of those operations touch.
//
// This table is that record. It is keyed by the CREDENTIAL, not by the
// connection, the session, the peer or the pass, so nothing that tears one of
// those down can remove it. It is written once and never replaced: an existing
// binding is preserved verbatim, so a later assignment of the same credential
// to a different principal cannot launder the history it depends on. There is
// no expiry: an inactive period long enough to expire the row is precisely the
// window the record exists to close.
//
// The row records the principal the credential was FIRST authorized for in
// this installation. It says nothing about whether that authorization is still
// live — that is the resolver's and the reconciler's business — and it is
// never consulted for a writer-barrier decision, because "who was issued this
// credential" and "is the previous writer gone" are different facts.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// GetPeerCredentialPrincipals returns every recorded credential binding keyed
// by peer public key.
func (d *DB) GetPeerCredentialPrincipals(ctx context.Context) (map[string]string, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.sqlDB.QueryContext(ctx,
		`SELECT peer_public_key, user_id FROM peer_credential_principals`)
	if err != nil {
		return nil, fmt.Errorf("failed to read credential principals: %w", err)
	}
	defer func() { _ = rows.Close() }()

	bindings := make(map[string]string)
	for rows.Next() {
		var key, userID string
		if err := rows.Scan(&key, &userID); err != nil {
			return nil, err
		}
		if key != "" && userID != "" {
			bindings[key] = userID
		}
	}
	return bindings, rows.Err()
}

// GetPeerCredentialPrincipal returns the principal one credential was first
// authorized for, and whether a record exists at all.
//
// A single-key read exists because the ordinary config-issuance boundary asks
// this question about ONE credential it is about to hand out (issue #408).
// It answers exactly what the full-map read answers: an absent
// record means "this credential has no recorded principal in this
// installation", never "it belongs to nobody", because credentials issued
// before the record existed cannot be reconstructed.
func (d *DB) GetPeerCredentialPrincipal(ctx context.Context, peerPublicKey string) (string, bool, error) {
	if peerPublicKey == "" {
		return "", false, nil
	}
	d.mu.RLock()
	defer d.mu.RUnlock()

	var userID string
	err := d.sqlDB.QueryRowContext(ctx,
		`SELECT user_id FROM peer_credential_principals WHERE peer_public_key = ?`,
		peerPublicKey).Scan(&userID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("failed to read credential principal: %w", err)
	}
	if userID == "" {
		return "", false, nil
	}
	return userID, true, nil
}

// RecordPeerCredentialPrincipals records the principal each credential was
// first authorized for. Existing bindings are never replaced, so the call is
// idempotent and cannot be used to transfer a credential.
func (d *DB) RecordPeerCredentialPrincipals(ctx context.Context, bindings map[string]string) error {
	if len(bindings) == 0 {
		return nil
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	tx, err := d.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to open credential principal transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := insertCredentialBindings(ctx, tx, bindings); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit credential principals: %w", err)
	}
	return nil
}

// insertCredentialBindings writes every binding a credential has not been
// recorded for yet, in one transaction, and records nothing for a credential
// that already has one.
func insertCredentialBindings(ctx context.Context, tx *sql.Tx, bindings map[string]string) error {
	authorizedAt := formatTime(time.Now().UTC())
	for key, userID := range bindings {
		if key == "" || userID == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO peer_credential_principals (peer_public_key, user_id, authorized_at)
			 VALUES (?, ?, ?) ON CONFLICT(peer_public_key) DO NOTHING`,
			key, userID, authorizedAt); err != nil {
			return fmt.Errorf("failed to record credential principal: %w", err)
		}
	}
	return nil
}
