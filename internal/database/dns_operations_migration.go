package database

import (
	"context"
	"database/sql"
	"fmt"
)

// The old table-wide UNIQUE also spent the serial of every failed draft.
// SQLite cannot drop an inline constraint; rebuild atomically and retain both
// the receipts and the independent one-unsettled-operation fence.
func (d *DB) migrateDNSOperationSerial(ctx context.Context) error {
	return d.runMigrationTx(ctx, "dns operation serial", func(tx *sql.Tx) error {
		var legacy bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
			SELECT 1 FROM pragma_index_list('dns_operations') WHERE origin = 'u')`).Scan(&legacy); err != nil {
			return fmt.Errorf("inspect dns operation serial constraint: %w", err)
		}
		if !legacy {
			return nil
		}
		if _, err := tx.ExecContext(ctx, dnsOperationSerialMigration); err != nil {
			return fmt.Errorf("replace dns operation serial constraint: %w", err)
		}
		return nil
	})
}

const dnsOperationSerialMigration = `
ALTER TABLE dns_operations RENAME TO dns_operations_old;
CREATE TABLE dns_operations (
    operation_id TEXT PRIMARY KEY, server_id INTEGER NOT NULL, base_token TEXT NOT NULL,
    incarnation TEXT NOT NULL, state TEXT NOT NULL, expected_ipv4 TEXT NOT NULL,
    serial INTEGER NOT NULL, candidate_sha256 TEXT NOT NULL, candidate BLOB NOT NULL,
    reason TEXT NOT NULL DEFAULT '', observed_at TEXT DEFAULT NULL
);
INSERT INTO dns_operations (rowid, operation_id, server_id, base_token, incarnation, state,
    expected_ipv4, serial, candidate_sha256, candidate, reason, observed_at)
SELECT rowid, operation_id, server_id, base_token, incarnation, state,
    expected_ipv4, serial, candidate_sha256, candidate, reason, observed_at FROM dns_operations_old;
DROP TABLE dns_operations_old;
CREATE UNIQUE INDEX uq_dns_operations_verified_serial
    ON dns_operations(server_id, serial) WHERE state = 'verified';
CREATE UNIQUE INDEX uq_dns_operations_unsettled
    ON dns_operations(server_id) WHERE state IN ('pending', 'unknown');
`
