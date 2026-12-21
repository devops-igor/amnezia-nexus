package database

import (
	"context"
	"fmt"
)

// migrateSNIServerAuthorizations creates the per-server explicit scan
// authorization table on databases that predate it. schema.sql declares the
// same idempotent DDL for new databases. No rows are seeded: a server has no
// authorized scan targets until an administrator explicitly authorizes one.
func (d *DB) migrateSNIServerAuthorizations(ctx context.Context) error {
	queries := []string{
		`CREATE TABLE IF NOT EXISTS sni_server_authorizations (
			server_id INTEGER NOT NULL,
			domain TEXT NOT NULL,
			country TEXT NOT NULL,
			snapshot TEXT NOT NULL,
			authorized_at TEXT NOT NULL,
			PRIMARY KEY (server_id, domain),
			FOREIGN KEY (server_id) REFERENCES servers(id) ON DELETE CASCADE
		)`,
		`CREATE TABLE IF NOT EXISTS sni_server_authorization_generations (
			server_id INTEGER PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
			generation INTEGER NOT NULL
		)`,
	}
	for _, query := range queries {
		if _, err := d.sqlDB.ExecContext(ctx, query); err != nil {
			return fmt.Errorf("failed to migrate sni server authorization table: %w", err)
		}
	}
	return nil
}
