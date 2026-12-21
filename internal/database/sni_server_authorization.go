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

// SNIServerAuthorizationRequest binds a grant to the observed server host,
// verified SSH host fingerprint and retained catalog row, and records the
// operator's permission attestation. GlobalDomains is the normalized global
// inventory.
type SNIServerAuthorizationRequest struct {
	ServerID            int64
	ServerHost          string
	HostFingerprint     string
	Domain              string
	Country             string
	Snapshot            string
	GlobalDomains       []string
	MaxTargets          int
	AuthorizedAt        time.Time
	PermissionConfirmed bool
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
		!r.AuthorizedAt.IsZero() && snicatalog.ValidCountry(r.Country) && snicatalog.ValidSnapshot(r.Snapshot) &&
		r.PermissionConfirmed
}

func authorizeSNIServerDomain(ctx context.Context, tx *sql.Tx, req SNIServerAuthorizationRequest) (models.SNIServerAuthorization, bool, error) {
	if err := verifySNIServerIdentity(ctx, tx, req); err != nil {
		return models.SNIServerAuthorization{}, false, err
	}
	retained, err := retainedSNICatalogCandidate(ctx, tx, req)
	if err != nil {
		return models.SNIServerAuthorization{}, false, err
	}
	if !retained {
		return models.SNIServerAuthorization{}, false, ErrSNIServerCandidateChanged
	}
	return authorizeOrReplaceSNIServerDomain(ctx, tx, req)
}

// retainedSNICatalogCandidate checks that the named domain is still an entry
// of the server's retained country snapshot.
func retainedSNICatalogCandidate(ctx context.Context, tx *sql.Tx, req SNIServerAuthorizationRequest) (bool, error) {
	var retained int
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (
		SELECT 1 FROM sni_catalog_entries e JOIN sni_catalog_snapshots s ON s.country = e.country
		WHERE e.country = ? AND e.hostname = ? AND s.snapshot = ?
	)`, req.Country, req.Domain, req.Snapshot).Scan(&retained); err != nil {
		return false, fmt.Errorf("check retained SNI candidate: %w", err)
	}
	return retained != 0, nil
}

// authorizeOrReplaceSNIServerDomain keeps an active grant idempotent and
// replaces a stale one (legacy unattested row or previous host/fingerprint)
// after the shared capacity check.
func authorizeOrReplaceSNIServerDomain(ctx context.Context, tx *sql.Tx, req SNIServerAuthorizationRequest) (models.SNIServerAuthorization, bool, error) {
	record, err := readSNIServerAuthorization(ctx, tx, req.ServerID, req.Domain)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return models.SNIServerAuthorization{}, false, err
	}
	if err == nil && authorizationMatchesServerIdentity(record, req) {
		return record, false, nil
	}
	if err := checkSNIServerAuthorizationCapacity(ctx, tx, req); err != nil {
		return models.SNIServerAuthorization{}, false, err
	}
	if errors.Is(err, sql.ErrNoRows) {
		return insertSNIServerAuthorization(ctx, tx, req)
	}
	return replaceSNIServerAuthorization(ctx, tx, req)
}

// verifySNIServerIdentity rechecks, inside the committing transaction, that the
// server still has the host and verified SSH host fingerprint the handler
// observed. A replacement between the handler read and this write is refused
// instead of binding the grant to an identity that is no longer current.
func verifySNIServerIdentity(ctx context.Context, tx *sql.Tx, req SNIServerAuthorizationRequest) error {
	var host, fingerprint string
	err := tx.QueryRowContext(ctx, `SELECT s.host, COALESCE((SELECT fingerprint FROM known_hosts WHERE server_id = s.id), '')
		FROM servers s WHERE s.id = ?`, req.ServerID).Scan(&host, &fingerprint)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrSNIServerCandidateChanged
	}
	if err != nil {
		return fmt.Errorf("read server identity: %w", err)
	}
	if host != req.ServerHost || fingerprint != req.HostFingerprint {
		return ErrSNIServerCandidateChanged
	}
	return nil
}

func checkSNIServerAuthorizationCapacity(ctx context.Context, tx *sql.Tx, req SNIServerAuthorizationRequest) error {
	if slices.Contains(req.GlobalDomains, req.Domain) {
		return nil // This grant does not add a target to the effective set.
	}
	active, err := activeSNIAuthorizationDomains(ctx, tx, req)
	if err != nil {
		return err
	}
	count := len(req.GlobalDomains)
	for _, domain := range active {
		if !slices.Contains(req.GlobalDomains, domain) {
			count++
		}
	}
	if count >= req.MaxTargets {
		return ErrSNIServerAuthorizationLimit
	}
	return nil
}

// activeSNIAuthorizationDomains returns the domains of active grants bound to
// the request's current server host and verified fingerprint.
func activeSNIAuthorizationDomains(ctx context.Context, tx *sql.Tx, req SNIServerAuthorizationRequest) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `SELECT domain FROM sni_server_authorizations
		WHERE server_id = ? AND permission_confirmed = 1 AND server_host = ? AND host_fingerprint = ?`,
		req.ServerID, req.ServerHost, req.HostFingerprint)
	if err != nil {
		return nil, fmt.Errorf("read SNI authorization inventory: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var domains []string
	for rows.Next() {
		var domain string
		if err := rows.Scan(&domain); err != nil {
			return nil, fmt.Errorf("read SNI authorization domain: %w", err)
		}
		domains = append(domains, domain)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate SNI authorizations for capacity: %w", err)
	}
	return domains, nil
}

func insertSNIServerAuthorization(ctx context.Context, tx *sql.Tx, req SNIServerAuthorizationRequest) (models.SNIServerAuthorization, bool, error) {
	if _, err := tx.ExecContext(ctx, `INSERT INTO sni_server_authorizations
		(server_id, domain, country, snapshot, server_host, host_fingerprint, permission_confirmed, authorized_at)
		VALUES (?, ?, ?, ?, ?, ?, 1, ?)`, req.ServerID, req.Domain, req.Country, req.Snapshot,
		req.ServerHost, req.HostFingerprint, formatTime(req.AuthorizedAt)); err != nil {
		return models.SNIServerAuthorization{}, false, fmt.Errorf("insert SNI authorization: %w", err)
	}
	if err := advanceSNIServerAuthorizationGeneration(ctx, tx, req.ServerID); err != nil {
		return models.SNIServerAuthorization{}, false, err
	}
	record, err := readSNIServerAuthorization(ctx, tx, req.ServerID, req.Domain)
	return record, err == nil, err
}

// replaceSNIServerAuthorization rewrites a stale grant (an unattested legacy
// row or one bound to a previous host/fingerprint) with the current observed
// identity and attestation. Replacing a stale grant advances the generation so
// cache scope still retires previous evidence.
func replaceSNIServerAuthorization(ctx context.Context, tx *sql.Tx, req SNIServerAuthorizationRequest) (models.SNIServerAuthorization, bool, error) {
	if _, err := tx.ExecContext(ctx, `UPDATE sni_server_authorizations
		SET country = ?, snapshot = ?, server_host = ?, host_fingerprint = ?, permission_confirmed = 1, authorized_at = ?
		WHERE server_id = ? AND domain = ?`, req.Country, req.Snapshot, req.ServerHost,
		req.HostFingerprint, formatTime(req.AuthorizedAt), req.ServerID, req.Domain); err != nil {
		return models.SNIServerAuthorization{}, false, fmt.Errorf("replace SNI authorization: %w", err)
	}
	if err := advanceSNIServerAuthorizationGeneration(ctx, tx, req.ServerID); err != nil {
		return models.SNIServerAuthorization{}, false, err
	}
	record, err := readSNIServerAuthorization(ctx, tx, req.ServerID, req.Domain)
	return record, err == nil, err
}

func authorizationMatchesServerIdentity(a models.SNIServerAuthorization, req SNIServerAuthorizationRequest) bool {
	return a.PermissionConfirmed && a.ServerHost == req.ServerHost && a.HostFingerprint == req.HostFingerprint
}

func readSNIServerAuthorization(ctx context.Context, tx *sql.Tx, serverID int64, domain string) (models.SNIServerAuthorization, error) {
	record := models.SNIServerAuthorization{ServerID: serverID, Domain: domain}
	var at string
	var confirmed int
	if err := tx.QueryRowContext(ctx, `SELECT country, snapshot, server_host, host_fingerprint, permission_confirmed, authorized_at
		FROM sni_server_authorizations WHERE server_id = ? AND domain = ?`, serverID, domain).
		Scan(&record.Country, &record.Snapshot, &record.ServerHost, &record.HostFingerprint, &confirmed, &at); err != nil {
		return models.SNIServerAuthorization{}, fmt.Errorf("read SNI authorization: %w", err)
	}
	record.PermissionConfirmed = confirmed != 0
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

// SNIServerAuthorizations reads one generation and its active grants in a
// single SQLite statement. A grant is active only while its stored host and
// verified SSH host fingerprint match the server row and known_hosts row now,
// and only when the stored permission attestation is present; stale rows stay
// in durable state but are not returned until explicit re-authorization
// replaces them. The generation remains available after the last grant is
// revoked or becomes stale; a server never edited has generation zero.
func (d *DB) SNIServerAuthorizations(ctx context.Context, serverID int64) ([]models.SNIServerAuthorization, int64, error) {
	rows, err := d.sqlDB.QueryContext(ctx, `SELECT COALESCE(g.generation, 0), a.domain, a.country, a.snapshot, a.authorized_at,
		a.server_host, a.host_fingerprint, a.permission_confirmed
		FROM servers s LEFT JOIN sni_server_authorization_generations g ON g.server_id = s.id
		LEFT JOIN known_hosts k ON k.server_id = s.id
		LEFT JOIN sni_server_authorizations a ON a.server_id = s.id
			AND a.permission_confirmed = 1 AND a.server_host = s.host
			AND a.host_fingerprint = COALESCE(k.fingerprint, '')
		WHERE s.id = ? ORDER BY a.domain`, serverID)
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
		var domain, country, snapshot, at, host, fingerprint sql.NullString
		var confirmed sql.NullInt64
		if err := rows.Scan(&generation, &domain, &country, &snapshot, &at, &host, &fingerprint, &confirmed); err != nil {
			return nil, 0, fmt.Errorf("scan SNI authorization: %w", err)
		}
		if domain.Valid {
			records = append(records, models.SNIServerAuthorization{ServerID: serverID, Domain: domain.String,
				Country: country.String, Snapshot: snapshot.String, ServerHost: host.String,
				HostFingerprint: fingerprint.String, PermissionConfirmed: confirmed.Int64 != 0,
				AuthorizedAt: parseTime(at.String)})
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
