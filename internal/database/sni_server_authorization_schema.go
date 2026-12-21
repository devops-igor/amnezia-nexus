package database

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
)

// migrateSNIServerAuthorizations creates the per-server explicit scan
// authorization table on databases that predate it and adds the host-binding
// and permission-attestation columns to an older table. schema.sql declares
// the same idempotent DDL for new databases. No rows are seeded: a server has
// no authorized scan targets until an administrator explicitly authorizes one.
// Existing rows keep their provenance and gain an empty host/fingerprint and a
// false attestation marker, so they are inactive until explicitly re-confirmed.
func (d *DB) migrateSNIServerAuthorizations(ctx context.Context) error {
	queries := []string{
		`CREATE TABLE IF NOT EXISTS sni_server_authorizations (
			server_id INTEGER NOT NULL,
			domain TEXT NOT NULL,
			country TEXT NOT NULL,
			snapshot TEXT NOT NULL,
			server_host TEXT NOT NULL DEFAULT '',
			host_fingerprint TEXT NOT NULL DEFAULT '',
			permission_confirmed INTEGER NOT NULL DEFAULT 0,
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
	columns, err := d.sniServerAuthorizationColumns(ctx)
	if err != nil {
		return err
	}
	for _, column := range []struct {
		name string
		ddl  string
	}{
		{"server_host", `ALTER TABLE sni_server_authorizations ADD COLUMN server_host TEXT NOT NULL DEFAULT ''`},
		{"host_fingerprint", `ALTER TABLE sni_server_authorizations ADD COLUMN host_fingerprint TEXT NOT NULL DEFAULT ''`},
		{"permission_confirmed", `ALTER TABLE sni_server_authorizations ADD COLUMN permission_confirmed INTEGER NOT NULL DEFAULT 0`},
	} {
		if columns[column.name] {
			continue
		}
		if _, err := d.sqlDB.ExecContext(ctx, column.ddl); err != nil {
			return fmt.Errorf("failed to add sni server authorization column %s: %w", column.name, err)
		}
	}
	return nil
}

func (d *DB) sniServerAuthorizationColumns(ctx context.Context) (map[string]bool, error) {
	rows, err := d.sqlDB.QueryContext(ctx, "PRAGMA table_info(sni_server_authorizations)")
	if err != nil {
		return nil, fmt.Errorf("failed to inspect sni server authorization schema: %w", err)
	}
	defer func() { _ = rows.Close() }()
	columns := map[string]bool{}
	for rows.Next() {
		var cid, notNull, pk int
		var name, columnType string
		var defaultValue sql.NullString
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &pk); err != nil {
			return nil, fmt.Errorf("failed to read sni server authorization column: %w", err)
		}
		columns[strings.ToLower(name)] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("failed to iterate sni server authorization columns: %w", err)
	}
	return columns, nil
}
