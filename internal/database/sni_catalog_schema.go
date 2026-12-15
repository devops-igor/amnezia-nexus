package database

import (
	"context"
	"fmt"
)

// migrateSNICatalog creates the imported CrUX catalog tables on databases that
// predate them. schema.sql declares the same idempotent DDL for new databases.
// No rows are seeded: an empty catalog means nothing has been imported yet.
func (d *DB) migrateSNICatalog(ctx context.Context) error {
	queries := []string{
		`CREATE TABLE IF NOT EXISTS sni_catalog_snapshots (
			country TEXT PRIMARY KEY,
			snapshot TEXT NOT NULL,
			source_url TEXT NOT NULL,
			imported_at TEXT NOT NULL,
			entry_count INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS sni_catalog_entries (
			country TEXT NOT NULL,
			hostname TEXT NOT NULL,
			popularity_bucket INTEGER NOT NULL,
			PRIMARY KEY (country, hostname),
			FOREIGN KEY (country) REFERENCES sni_catalog_snapshots(country) ON DELETE CASCADE
		)`,
		`CREATE INDEX IF NOT EXISTS idx_sni_catalog_entries_hostname ON sni_catalog_entries(hostname)`,
	}
	for _, query := range queries {
		if _, err := d.sqlDB.ExecContext(ctx, query); err != nil {
			return fmt.Errorf("failed to migrate sni catalog tables: %w", err)
		}
	}
	return nil
}
