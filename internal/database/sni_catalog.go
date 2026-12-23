package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// ErrSNICatalogSnapshotRegression reports a refresh whose snapshot is older
// than the one already stored for the same country. The stored snapshot and its
// entries are kept untouched.
var ErrSNICatalogSnapshotRegression = errors.New("sni catalog: offered snapshot is older than the stored snapshot")

// ReplaceSNICatalogSnapshot atomically replaces one country's imported CrUX
// catalog. A failed write leaves the previous snapshot and entries intact, and
// an older snapshot can never replace a newer one. An empty entry set is
// refused so a refresh can never empty a country's catalog.
func (d *DB) ReplaceSNICatalogSnapshot(ctx context.Context, snapshot models.SNICatalogSnapshot, entries []models.SNICatalogEntry) error {
	if len(entries) == 0 {
		return errors.New("sni catalog: refusing to replace a snapshot with no entries")
	}

	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	tx, err := d.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sni catalog: begin replace transaction: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if err := sniCatalogCheckRegression(ctx, tx, snapshot.Country, snapshot.Snapshot); err != nil {
		return err
	}
	if err := sniCatalogWriteSnapshot(ctx, tx, snapshot, entries); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("sni catalog: commit replace for %s: %w", snapshot.Country, err)
	}
	return nil
}

// sniCatalogCheckRegression refuses an offered snapshot older than the stored
// one for the same country, inside the transaction that would replace it.
func sniCatalogCheckRegression(ctx context.Context, tx *sql.Tx, country, snapshot string) error {
	var stored string
	err := tx.QueryRowContext(ctx,
		`SELECT snapshot FROM sni_catalog_snapshots WHERE country = ?`, country).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("sni catalog: read stored snapshot for %s: %w", country, err)
	}
	if snapshot < stored {
		return fmt.Errorf("%w: stored %s, offered %s", ErrSNICatalogSnapshotRegression, stored, snapshot)
	}
	return nil
}

func sniCatalogWriteSnapshot(ctx context.Context, tx *sql.Tx, snapshot models.SNICatalogSnapshot, entries []models.SNICatalogEntry) error {
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM sni_catalog_entries WHERE country = ?`, snapshot.Country); err != nil {
		return fmt.Errorf("sni catalog: clear entries for %s: %w", snapshot.Country, err)
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM sni_catalog_snapshots WHERE country = ?`, snapshot.Country); err != nil {
		return fmt.Errorf("sni catalog: clear snapshot for %s: %w", snapshot.Country, err)
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO sni_catalog_snapshots (country, snapshot, source_url, imported_at, entry_count)
		 VALUES (?, ?, ?, ?, ?)`,
		snapshot.Country, snapshot.Snapshot, snapshot.SourceURL, formatTime(snapshot.ImportedAt), len(entries),
	); err != nil {
		return fmt.Errorf("sni catalog: insert snapshot for %s: %w", snapshot.Country, err)
	}

	stmt, err := tx.PrepareContext(ctx,
		`INSERT INTO sni_catalog_entries (country, hostname, popularity_bucket) VALUES (?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("sni catalog: prepare entry insert: %w", err)
	}
	defer func() { _ = stmt.Close() }()

	for _, entry := range entries {
		if _, err := stmt.ExecContext(ctx, snapshot.Country, entry.Hostname, entry.PopularityBucket); err != nil {
			return fmt.Errorf("sni catalog: insert entry %q: %w", entry.Hostname, err)
		}
	}
	return nil
}

// GetSNICatalogSnapshots returns the provenance row of every country whose
// catalog has been imported, ordered by country code.
func (d *DB) GetSNICatalogSnapshots(ctx context.Context) ([]models.SNICatalogSnapshot, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	rows, err := d.sqlDB.QueryContext(ctx,
		`SELECT country, snapshot, source_url, imported_at, entry_count
		 FROM sni_catalog_snapshots ORDER BY country ASC`)
	if err != nil {
		return nil, fmt.Errorf("sni catalog: list snapshots: %w", err)
	}
	defer func() { _ = rows.Close() }()

	snapshots := make([]models.SNICatalogSnapshot, 0)
	for rows.Next() {
		var s models.SNICatalogSnapshot
		var importedAt string
		if err := rows.Scan(&s.Country, &s.Snapshot, &s.SourceURL, &importedAt, &s.EntryCount); err != nil {
			return nil, fmt.Errorf("sni catalog: scan snapshot: %w", err)
		}
		s.ImportedAt = parseTime(importedAt)
		snapshots = append(snapshots, s)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sni catalog: read snapshots: %w", err)
	}
	return snapshots, nil
}

// LookupSNICatalogEntry returns one exact imported catalog hostname with its
// snapshot provenance, or found=false when the country snapshot holds no such
// hostname. It is a read-only reference lookup used to validate an explicit
// per-server authorization against the retained country snapshot.
func (d *DB) LookupSNICatalogEntry(ctx context.Context, country, hostname string) (models.SNICatalogEntry, bool, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	var entry models.SNICatalogEntry
	var importedAt string
	err := d.sqlDB.QueryRowContext(ctx,
		`SELECT e.country, e.hostname, e.popularity_bucket, s.snapshot, s.source_url, s.imported_at
		 FROM sni_catalog_entries e
		 JOIN sni_catalog_snapshots s ON s.country = e.country
		 WHERE e.country = ? AND e.hostname = ?`, country, hostname).
		Scan(&entry.Country, &entry.Hostname, &entry.PopularityBucket, &entry.Snapshot, &entry.SourceURL, &importedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return models.SNICatalogEntry{}, false, nil
	}
	if err != nil {
		return models.SNICatalogEntry{}, false, fmt.Errorf("sni catalog: lookup entry %q in %q: %w", hostname, country, err)
	}
	entry.Origin = models.SNICatalogOriginForHostname(entry.Hostname)
	entry.ImportedAt = parseTime(importedAt)
	return entry, true, nil
}

// ReadSNICountryCatalog keeps snapshot metadata, count and ordered candidates
// on one SQLite read view, including during concurrent catalog replacement.
func (d *DB) ReadSNICountryCatalog(ctx context.Context, country string, limit int) (*models.SNICatalogSnapshot, []models.SNICatalogEntry, int, error) {
	tx, err := d.sqlDB.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, nil, 0, fmt.Errorf("begin SNI catalog read: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	snapshot := models.SNICatalogSnapshot{Country: country}
	var importedAt string
	err = tx.QueryRowContext(ctx, `SELECT snapshot, source_url, imported_at, entry_count
		FROM sni_catalog_snapshots WHERE country = ?`, country).
		Scan(&snapshot.Snapshot, &snapshot.SourceURL, &importedAt, &snapshot.EntryCount)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil, 0, nil
	}
	if err != nil {
		return nil, nil, 0, fmt.Errorf("read SNI country snapshot: %w", err)
	}
	snapshot.ImportedAt = parseTime(importedAt)
	entries, total, err := searchSNICatalog(ctx, tx, "", country, limit)
	return &snapshot, entries, total, err
}

// SampleSNICountryCatalogCandidates returns up to limit distinct hostnames
// chosen at random from one country's retained catalog, skipping every
// hostname named in exclude. available is the number of catalog hostnames of
// that country not named in exclude before this sample, so a caller can report
// how many candidates remain after the returned batch. It is a reference-only
// read: nothing here probes an origin or authorizes a target.
func (d *DB) SampleSNICountryCatalogCandidates(ctx context.Context, country string, exclude []string, limit int) ([]string, int, error) {
	if limit < 0 {
		limit = 0
	}
	d.mu.RLock()
	defer d.mu.RUnlock()

	if exclude == nil {
		// An empty JSON array keeps the NOT IN subquery empty; a JSON null
		// would contribute a NULL value whose comparison filters every row.
		exclude = []string{}
	}
	excludedJSON, err := json.Marshal(exclude)
	if err != nil {
		return nil, 0, fmt.Errorf("sni catalog: encode sample exclusions: %w", err)
	}
	var available int
	if err := d.sqlDB.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sni_catalog_entries
		 WHERE country = ? AND hostname NOT IN (SELECT value FROM json_each(?))`,
		country, string(excludedJSON)).Scan(&available); err != nil {
		return nil, 0, fmt.Errorf("sni catalog: count sample candidates for %s: %w", country, err)
	}
	// limit 0 is a count-only read: LIMIT 0 draws no hostname.
	rows, err := d.sqlDB.QueryContext(ctx,
		`SELECT hostname FROM sni_catalog_entries
		 WHERE country = ? AND hostname NOT IN (SELECT value FROM json_each(?))
		 ORDER BY RANDOM() LIMIT ?`,
		country, string(excludedJSON), limit)
	if err != nil {
		return nil, 0, fmt.Errorf("sni catalog: sample candidates for %s: %w", country, err)
	}
	defer func() { _ = rows.Close() }()

	hostnames, err := scanSNICandidateHostnames(rows, min(limit, available))
	if err != nil {
		return nil, 0, fmt.Errorf("sni catalog: read sampled candidates for %s: %w", country, err)
	}
	return hostnames, available, nil
}

func scanSNICandidateHostnames(rows *sql.Rows, capacity int) ([]string, error) {
	hostnames := make([]string, 0, capacity)
	for rows.Next() {
		var hostname string
		if err := rows.Scan(&hostname); err != nil {
			return nil, err
		}
		hostnames = append(hostnames, hostname)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return hostnames, nil
}

// SearchSNICatalog returns imported origins matching a hostname substring and
// optional country filter, ordered by country, popularity bucket and hostname.
// It is a read-only reference lookup: callers must not treat a result as an
// authorized deployment target.
func (d *DB) SearchSNICatalog(ctx context.Context, query, country string, limit int) ([]models.SNICatalogEntry, int, error) {
	if limit <= 0 {
		limit = 50
	}

	d.mu.RLock()
	defer d.mu.RUnlock()

	return searchSNICatalog(ctx, d.sqlDB, query, country, limit)
}

type sniCatalogQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

func searchSNICatalog(ctx context.Context, db sniCatalogQuerier, query, country string, limit int) ([]models.SNICatalogEntry, int, error) {
	var total int
	if err := db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM sni_catalog_entries e
		 WHERE (? = '' OR e.country = ?)
		   AND (? = '' OR instr(e.hostname, ?) > 0)`,
		country, country, query, query).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("sni catalog: count entries: %w", err)
	}

	rows, err := db.QueryContext(ctx,
		`SELECT e.country, e.hostname, e.popularity_bucket, s.snapshot, s.source_url, s.imported_at
		 FROM sni_catalog_entries e
		 JOIN sni_catalog_snapshots s ON s.country = e.country
		 WHERE (? = '' OR e.country = ?)
		   AND (? = '' OR instr(e.hostname, ?) > 0)
		 ORDER BY e.country ASC, e.popularity_bucket ASC, e.hostname ASC
		 LIMIT ?`, country, country, query, query, limit)
	if err != nil {
		return nil, 0, fmt.Errorf("sni catalog: search entries: %w", err)
	}
	defer func() { _ = rows.Close() }()

	entries := make([]models.SNICatalogEntry, 0)
	for rows.Next() {
		var e models.SNICatalogEntry
		var importedAt string
		if err := rows.Scan(&e.Country, &e.Hostname, &e.PopularityBucket, &e.Snapshot, &e.SourceURL, &importedAt); err != nil {
			return nil, 0, fmt.Errorf("sni catalog: scan entry: %w", err)
		}
		e.Origin = models.SNICatalogOriginForHostname(e.Hostname)
		e.ImportedAt = parseTime(importedAt)
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("sni catalog: read entries: %w", err)
	}
	return entries, total, nil
}
