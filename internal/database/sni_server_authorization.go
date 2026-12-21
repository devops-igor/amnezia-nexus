package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/snicatalog"
)

var (
	ErrSNIServerAuthorizationInvalid = errors.New("sni server authorization is invalid")
	ErrSNIServerCandidateChanged     = errors.New("server address or retained candidate changed")
	ErrSNIServerAuthorizationLimit   = errors.New("authorized scan inventory is full")
)

// SNIServerAuthorizationRequest binds a grant to the observed server host and
// retained catalog row. GlobalDomains is the normalized global inventory.
type SNIServerAuthorizationRequest struct {
	ServerID      int64
	ServerHost    string
	Domain        string
	Country       string
	Snapshot      string
	GlobalDomains []string
	MaxTargets    int
	AuthorizedAt  time.Time
}

// AuthorizeSNIServerDomain checks candidate membership, capacity and server
// identity in the transaction that commits one named grant. A repeated grant
// preserves the original provenance and does not advance the generation.
func (d *DB) AuthorizeSNIServerDomain(ctx context.Context, req SNIServerAuthorizationRequest) (models.SNIServerAuthorization, bool, error) {
	domain, err := snicatalog.NormalizeHostname(req.Domain)
	if err != nil || !req.valid() {
		return models.SNIServerAuthorization{}, false, ErrSNIServerAuthorizationInvalid
	}
	req.Domain = domain
	var record models.SNIServerAuthorization
	var created bool
	err = d.WithTransaction(ctx, func(tx *sql.Tx) error {
		var writeErr error
		record, created, writeErr = authorizeSNIServerDomain(ctx, tx, req)
		return writeErr
	})
	return record, created && err == nil, err
}

func (r SNIServerAuthorizationRequest) valid() bool {
	return r.ServerID > 0 && r.ServerHost != "" && r.MaxTargets > 0 &&
		!r.AuthorizedAt.IsZero() && snicatalog.ValidCountry(r.Country) && snicatalog.ValidSnapshot(r.Snapshot)
}

func authorizeSNIServerDomain(ctx context.Context, tx *sql.Tx, req SNIServerAuthorizationRequest) (models.SNIServerAuthorization, bool, error) {
	var retained int
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM servers v, sni_catalog_entries e JOIN sni_catalog_snapshots s ON s.country = e.country
		WHERE v.id = ? AND v.host = ? AND e.country = ? AND e.hostname = ? AND s.snapshot = ?
	)`, req.ServerID, req.ServerHost, req.Country, req.Domain, req.Snapshot).Scan(&retained); err != nil {
		return models.SNIServerAuthorization{}, false, fmt.Errorf("check retained SNI candidate: %w", err)
	}
	if retained == 0 {
		return models.SNIServerAuthorization{}, false, ErrSNIServerCandidateChanged
	}
	record, err := readSNIServerAuthorization(ctx, tx, req.ServerID, req.Domain)
	if !errors.Is(err, sql.ErrNoRows) {
		return record, false, err
	}
	if err := checkSNIServerAuthorizationCapacity(ctx, tx, req); err != nil {
		return models.SNIServerAuthorization{}, false, err
	}
	return insertSNIServerAuthorization(ctx, tx, req)
}

func checkSNIServerAuthorizationCapacity(ctx context.Context, tx *sql.Tx, req SNIServerAuthorizationRequest) error {
	if slices.Contains(req.GlobalDomains, req.Domain) {
		return nil // This grant does not add a target to the effective set.
	}
	rows, err := tx.QueryContext(ctx, `SELECT domain FROM sni_server_authorizations WHERE server_id = ?`, req.ServerID)
	if err != nil {
		return fmt.Errorf("read SNI authorization inventory: %w", err)
	}
	defer func() { _ = rows.Close() }()
	count := len(req.GlobalDomains)
	for rows.Next() {
		var domain string
		if err := rows.Scan(&domain); err != nil {
			return fmt.Errorf("read SNI authorization domain: %w", err)
		}
		if !slices.Contains(req.GlobalDomains, domain) {
			count++
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate SNI authorizations for capacity: %w", err)
	}
	if count >= req.MaxTargets {
		return ErrSNIServerAuthorizationLimit
	}
	return nil
}

func insertSNIServerAuthorization(ctx context.Context, tx *sql.Tx, req SNIServerAuthorizationRequest) (models.SNIServerAuthorization, bool, error) {
	if _, err := tx.ExecContext(ctx, `INSERT INTO sni_server_authorizations (server_id, domain, country, snapshot, authorized_at)
		VALUES (?, ?, ?, ?, ?)`, req.ServerID, req.Domain, req.Country, req.Snapshot, formatTime(req.AuthorizedAt)); err != nil {
		return models.SNIServerAuthorization{}, false, fmt.Errorf("insert SNI authorization: %w", err)
	}
	if err := advanceSNIServerAuthorizationGeneration(ctx, tx, req.ServerID); err != nil {
		return models.SNIServerAuthorization{}, false, err
	}
	record, err := readSNIServerAuthorization(ctx, tx, req.ServerID, req.Domain)
	return record, err == nil, err
}

func readSNIServerAuthorization(ctx context.Context, tx *sql.Tx, serverID int64, domain string) (models.SNIServerAuthorization, error) {
	record := models.SNIServerAuthorization{ServerID: serverID, Domain: domain}
	var at string
	if err := tx.QueryRowContext(ctx, `SELECT country, snapshot, authorized_at FROM sni_server_authorizations
		WHERE server_id = ? AND domain = ?`, serverID, domain).Scan(&record.Country, &record.Snapshot, &at); err != nil {
		return models.SNIServerAuthorization{}, fmt.Errorf("read SNI authorization: %w", err)
	}
	record.AuthorizedAt = parseTime(at)
	return record, nil
}

func advanceSNIServerAuthorizationGeneration(ctx context.Context, tx *sql.Tx, serverID int64) error {
	_, err := tx.ExecContext(ctx, `INSERT INTO sni_server_authorization_generations (server_id, generation) VALUES (?, 1)
		ON CONFLICT(server_id) DO UPDATE SET generation = generation + 1`, serverID)
	if err != nil {
		return fmt.Errorf("advance SNI authorization generation: %w", err)
	}
	return nil
}

// SNIServerAuthorizations reads one generation and its sorted grants in a
// single SQLite statement. The generation remains available after the last
// grant is revoked; a server never edited has generation zero.
func (d *DB) SNIServerAuthorizations(ctx context.Context, serverID int64) ([]models.SNIServerAuthorization, int64, error) {
	rows, err := d.sqlDB.QueryContext(ctx, `SELECT COALESCE(g.generation, 0), a.domain, a.country, a.snapshot, a.authorized_at
		FROM servers s LEFT JOIN sni_server_authorization_generations g ON g.server_id = s.id
		LEFT JOIN sni_server_authorizations a ON a.server_id = s.id WHERE s.id = ? ORDER BY a.domain`, serverID)
	if err != nil {
		return nil, 0, fmt.Errorf("read SNI server authorizations: %w", err)
	}
	defer func() { _ = rows.Close() }()
	return scanSNIServerAuthorizations(rows, serverID)
}

func scanSNIServerAuthorizations(rows *sql.Rows, serverID int64) ([]models.SNIServerAuthorization, int64, error) {
	var generation int64
	records := []models.SNIServerAuthorization{}
	for rows.Next() {
		var domain, country, snapshot, at sql.NullString
		if err := rows.Scan(&generation, &domain, &country, &snapshot, &at); err != nil {
			return nil, 0, fmt.Errorf("scan SNI authorization: %w", err)
		}
		if domain.Valid {
			records = append(records, models.SNIServerAuthorization{ServerID: serverID, Domain: domain.String,
				Country: country.String, Snapshot: snapshot.String, AuthorizedAt: parseTime(at.String)})
		}
	}
	return records, generation, rows.Err()
}

// ListSNIServerAuthorizations returns the active grants in domain order.
func (d *DB) ListSNIServerAuthorizations(ctx context.Context, serverID int64) ([]models.SNIServerAuthorization, error) {
	records, _, err := d.SNIServerAuthorizations(ctx, serverID)
	return records, err
}

// RevokeSNIServerDomain deletes only the server's named grant. A repeated
// revoke is a no-op, and global configuration is unaffected.
func (d *DB) RevokeSNIServerDomain(ctx context.Context, serverID int64, rawDomain string) (bool, error) {
	domain, err := snicatalog.NormalizeHostname(rawDomain)
	if err != nil || serverID <= 0 {
		return false, ErrSNIServerAuthorizationInvalid
	}
	var removed bool
	err = d.WithTransaction(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `DELETE FROM sni_server_authorizations WHERE server_id = ? AND domain = ?`, serverID, domain)
		if err != nil {
			return fmt.Errorf("revoke SNI authorization: %w", err)
		}
		affected, err := result.RowsAffected()
		if err != nil || affected == 0 {
			return err
		}
		removed = true
		return advanceSNIServerAuthorizationGeneration(ctx, tx, serverID)
	})
	return removed && err == nil, err
}
