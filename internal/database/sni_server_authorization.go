package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// ErrSNIServerAuthorizationInvalid reports an authorization write with an
// unusable identity, domain or provenance. The store refuses it rather than
// persisting a row that could never be audited back to its source snapshot.
var ErrSNIServerAuthorizationInvalid = errors.New("sni server authorization is invalid")

// sniServerAuthorizationInput is one normalized authorization write request.
type sniServerAuthorizationInput struct {
	serverID     int64
	domain       string
	country      string
	snapshot     string
	authorizedAt time.Time
}

func normalizeSNIServerAuthorizationInput(serverID int64, domain, country, snapshot string, authorizedAt time.Time) (sniServerAuthorizationInput, error) {
	input := sniServerAuthorizationInput{
		serverID:     serverID,
		domain:       strings.ToLower(strings.TrimSpace(domain)),
		country:      strings.TrimSpace(country),
		snapshot:     strings.TrimSpace(snapshot),
		authorizedAt: authorizedAt.UTC(),
	}
	if input.serverID <= 0 {
		return sniServerAuthorizationInput{}, fmt.Errorf("%w: server id must be positive", ErrSNIServerAuthorizationInvalid)
	}
	if input.domain == "" || input.country == "" || input.snapshot == "" {
		return sniServerAuthorizationInput{}, fmt.Errorf("%w: domain, country and snapshot are required", ErrSNIServerAuthorizationInvalid)
	}
	if input.authorizedAt.IsZero() {
		input.authorizedAt = time.Now().UTC()
	}
	return input, nil
}

// AuthorizeSNIServerDomain persists an explicit per-server authorization for
// one catalog hostname with its source country/snapshot provenance. The write
// is idempotent for (server, domain): authorizing an already authorized domain
// keeps the stored record and its original authorized_at, and reports
// created=false. An unknown server is refused by the foreign key.
func (d *DB) AuthorizeSNIServerDomain(ctx context.Context, serverID int64, domain, country, snapshot string, authorizedAt time.Time) (models.SNIServerAuthorization, bool, error) {
	input, err := normalizeSNIServerAuthorizationInput(serverID, domain, country, snapshot, authorizedAt)
	if err != nil {
		return models.SNIServerAuthorization{}, false, err
	}

	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	tx, err := d.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return models.SNIServerAuthorization{}, false, fmt.Errorf("sni server authorization: begin transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	result, err := tx.ExecContext(ctx,
		`INSERT INTO sni_server_authorizations (server_id, domain, country, snapshot, authorized_at)
		 VALUES (?, ?, ?, ?, ?)
		 ON CONFLICT(server_id, domain) DO NOTHING`,
		input.serverID, input.domain, input.country, input.snapshot, formatTime(input.authorizedAt))
	if err != nil {
		return models.SNIServerAuthorization{}, false, fmt.Errorf("sni server authorization: insert %q: %w", input.domain, err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return models.SNIServerAuthorization{}, false, fmt.Errorf("sni server authorization: insert rows for %q: %w", input.domain, err)
	}

	record, err := readSNIServerAuthorization(ctx, tx, input.serverID, input.domain)
	if err != nil {
		return models.SNIServerAuthorization{}, false, err
	}
	if err := tx.Commit(); err != nil {
		return models.SNIServerAuthorization{}, false, fmt.Errorf("sni server authorization: commit %q: %w", input.domain, err)
	}
	return record, affected > 0, nil
}

func readSNIServerAuthorization(ctx context.Context, tx *sql.Tx, serverID int64, domain string) (models.SNIServerAuthorization, error) {
	var record models.SNIServerAuthorization
	var authorizedAt string
	err := tx.QueryRowContext(ctx,
		`SELECT server_id, domain, country, snapshot, authorized_at
		 FROM sni_server_authorizations WHERE server_id = ? AND domain = ?`,
		serverID, domain).Scan(&record.ServerID, &record.Domain, &record.Country, &record.Snapshot, &authorizedAt)
	if err != nil {
		return models.SNIServerAuthorization{}, fmt.Errorf("sni server authorization: read %q: %w", domain, err)
	}
	record.AuthorizedAt = parseTime(authorizedAt)
	return record, nil
}

// ListSNIServerAuthorizations returns every explicit authorization of one
// server, ordered by domain for a deterministic response. A non-positive
// server id has no records.
func (d *DB) ListSNIServerAuthorizations(ctx context.Context, serverID int64) ([]models.SNIServerAuthorization, error) {
	if serverID <= 0 {
		return []models.SNIServerAuthorization{}, nil
	}

	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.sqlDB.QueryContext(ctx,
		`SELECT server_id, domain, country, snapshot, authorized_at
		 FROM sni_server_authorizations WHERE server_id = ? ORDER BY domain ASC`, serverID)
	if err != nil {
		return nil, fmt.Errorf("sni server authorization: list for server %d: %w", serverID, err)
	}
	defer func() { _ = rows.Close() }()

	records := make([]models.SNIServerAuthorization, 0)
	for rows.Next() {
		var record models.SNIServerAuthorization
		var authorizedAt string
		if err := rows.Scan(&record.ServerID, &record.Domain, &record.Country, &record.Snapshot, &authorizedAt); err != nil {
			return nil, fmt.Errorf("sni server authorization: scan row: %w", err)
		}
		record.AuthorizedAt = parseTime(authorizedAt)
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sni server authorization: read rows: %w", err)
	}
	return records, nil
}

// RevokeSNIServerDomain removes one server's explicit authorization for one
// domain. Revocation is idempotent for that server: a domain that is not
// authorized for it reports removed=false and no error. Other servers'
// authorizations are untouched.
func (d *DB) RevokeSNIServerDomain(ctx context.Context, serverID int64, domain string) (bool, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	if serverID <= 0 || domain == "" {
		return false, fmt.Errorf("%w: server id and domain are required", ErrSNIServerAuthorizationInvalid)
	}

	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	result, err := d.sqlDB.ExecContext(ctx,
		`DELETE FROM sni_server_authorizations WHERE server_id = ? AND domain = ?`, serverID, domain)
	if err != nil {
		return false, fmt.Errorf("sni server authorization: revoke %q: %w", domain, err)
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("sni server authorization: revoke rows for %q: %w", domain, err)
	}
	return affected > 0, nil
}
