package database

import (
	"context"
	"fmt"
)

// migrateSNIEvidenceCache creates the bounded scoped scan-evidence cache
// tables on databases that predate them. schema.sql declares the same
// idempotent DDL for new databases. No rows are seeded.
func (d *DB) migrateSNIEvidenceCache(ctx context.Context) error {
	queries := []string{
		`CREATE TABLE IF NOT EXISTS sni_evidence_cache (
			server_id INTEGER NOT NULL,
			engine_profile TEXT NOT NULL,
			deployment_host TEXT NOT NULL,
			network_context TEXT NOT NULL,
			domain TEXT NOT NULL,
			status TEXT NOT NULL,
			compatibility TEXT NOT NULL,
			resolved_ips TEXT NOT NULL,
			tls13 INTEGER NOT NULL,
			curve TEXT NOT NULL,
			x25519 INTEGER NOT NULL,
			alpn TEXT NOT NULL,
			alpn_h2 INTEGER NOT NULL,
			negotiation_measured INTEGER NOT NULL,
			cert_chain_bytes INTEGER,
			pq_capable INTEGER,
			group_unobserved INTEGER NOT NULL,
			observation_count INTEGER NOT NULL,
			success_count INTEGER NOT NULL,
			success_rate REAL NOT NULL,
			median_ms INTEGER,
			min_ms INTEGER,
			max_ms INTEGER,
			measured_at TEXT NOT NULL,
			observed_at TEXT NOT NULL,
			expires_at TEXT NOT NULL,
			PRIMARY KEY (server_id, engine_profile, deployment_host, network_context, domain)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_sni_evidence_cache_expires_at ON sni_evidence_cache(expires_at)`,
	}
	for _, query := range queries {
		if _, err := d.sqlDB.ExecContext(ctx, query); err != nil {
			return fmt.Errorf("failed to migrate sni evidence cache tables: %w", err)
		}
	}
	return nil
}
