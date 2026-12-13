package database

import (
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestDNSOperationSerialMigrationPreservesReceipts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	_, err = raw.ExecContext(t.Context(), `CREATE TABLE dns_operations (
		operation_id TEXT PRIMARY KEY, server_id INTEGER NOT NULL, base_token TEXT NOT NULL,
		incarnation TEXT NOT NULL, state TEXT NOT NULL, expected_ipv4 TEXT NOT NULL,
		serial INTEGER NOT NULL, candidate_sha256 TEXT NOT NULL, candidate BLOB NOT NULL,
		reason TEXT NOT NULL DEFAULT '', observed_at TEXT DEFAULT NULL, UNIQUE(server_id, serial));
		CREATE UNIQUE INDEX uq_dns_operations_unsettled ON dns_operations(server_id) WHERE state IN ('pending', 'unknown');
		INSERT INTO dns_operations VALUES
		('checked', 1, 'base', 'incarnation', 'refused_validation', '192.0.2.1', 2, 'fixture-digest', X'3132', 'validation', '2026-01-02T03:04:05Z'),
		('outstanding', 2, 'base', 'incarnation', 'unknown', '192.0.2.4', 4, 'hash', X'34', '', NULL)`)
	closeErr := raw.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("legacy setup: exec=%v close=%v", err, closeErr)
	}

	db, err := Open(path, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.InitSchema(t.Context()); err != nil {
		t.Fatalf("migration is not restart safe: %v", err)
	}
	op, err := db.GetDNSOperation(t.Context(), 1, "checked")
	if err != nil || op == nil || op.BaseToken != "base" || op.Incarnation != "incarnation" ||
		op.ExpectedIPv4 != "192.0.2.1" || op.Serial != 2 || op.CandidateSHA256 != "fixture-digest" || string(op.Candidate) != "12" ||
		op.State != DNSStateRefusedValidation || op.Reason != "validation" || op.ObservedAt.Format(time.RFC3339) != "2026-01-02T03:04:05Z" {
		t.Fatalf("legacy receipt changed: %+v, err=%v", op, err)
	}
	_, err = db.ExecContext(t.Context(), `INSERT INTO dns_operations VALUES
		('different-id', 1, 'base', 'incarnation', 'pending', '192.0.2.5', 2, 'new hash', X'35', '', NULL)`)
	if err != nil {
		t.Fatalf("a refused operation must not burn a zone serial: %v", err)
	}
	_, err = db.ExecContext(t.Context(), `INSERT INTO dns_operations VALUES
		('second-outstanding', 2, 'base', 'incarnation', 'pending', '192.0.2.5', 5, 'new hash', X'35', '', NULL)`)
	if err == nil {
		t.Fatal("migration lost the outstanding-operation fence")
	}
}
