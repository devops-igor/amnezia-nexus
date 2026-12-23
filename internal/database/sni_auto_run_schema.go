package database

import (
	"context"
	"fmt"
)

// migrateSNIAutoScanRuns creates the persisted automatic Find Best SNIs run
// table on databases that predate it. schema.sql declares the same idempotent
// DDL for new databases. No rows are seeded: a new server run is created only
// when an administrator starts one.
func (d *DB) migrateSNIAutoScanRuns(ctx context.Context) error {
	queries := []string{
		`CREATE TABLE IF NOT EXISTS sni_auto_scan_runs (
			run_id TEXT PRIMARY KEY,
			server_id INTEGER NOT NULL,
			country TEXT NOT NULL,
			attempted TEXT NOT NULL,
			batches INTEGER NOT NULL DEFAULT 0,
			lease_id TEXT NOT NULL DEFAULT '',
			lease_batch TEXT NOT NULL DEFAULT '[]',
			lease_until TEXT NOT NULL DEFAULT '',
			created_at TEXT NOT NULL,
			last_used_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_sni_auto_scan_runs_server ON sni_auto_scan_runs(server_id, last_used_at)`,
	}
	for _, query := range queries {
		if _, err := d.sqlDB.ExecContext(ctx, query); err != nil {
			return fmt.Errorf("failed to migrate sni automatic scan run tables: %w", err)
		}
	}
	return nil
}
