package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	DNSStatePending              = "pending"
	DNSStateVerified             = "verified"
	DNSStateRefusedValidation    = "refused_validation"
	DNSStateRefusedSerial        = "refused_serial"
	DNSStateUnresolved           = "unresolved"
	DNSStateUnknown              = "unknown"
	DNSReasonSerialNotIncreasing = "serial_not_increasing"
	dnsInitialBaseSerial         = 1 // Initial API base token, not a zone observation.
)

var (
	ErrDNSOperationUnsettled  = errors.New("dns: another operation holds or took the publication slot")
	ErrDNSOperationIDConflict = errors.New("dns: operation id reused with different intent")
	ErrDNSOperationStale      = errors.New("dns: base token differs from the current verified revision")
)

// DNSOperation is the panel's durable intent and receipt for one zone change.
type DNSOperation struct {
	OperationID     string
	ServerID        int64
	BaseToken       string
	Incarnation     string
	State           string
	ExpectedIPv4    string
	Serial          int64
	CandidateSHA256 string
	Candidate       []byte
	Reason          string
	ObservedAt      time.Time
}

// MatchesIntent compares the fields a request must echo to use a retained ID.
func (op *DNSOperation) MatchesIntent(intent *DNSOperation) bool {
	return op.ServerID == intent.ServerID && op.OperationID == intent.OperationID &&
		op.BaseToken == intent.BaseToken && op.Incarnation == intent.Incarnation && op.ExpectedIPv4 == intent.ExpectedIPv4
}

// CheckDNSOperation returns a retained receipt or the current journal position
// before host I/O. Reservation rejects a read that crossed another reservation.
func (d *DB) CheckDNSOperation(ctx context.Context, intent *DNSOperation) (*DNSOperation, int64, error) {
	stored, err := replayDNSOperation(ctx, d.sqlDB, intent)
	if err != nil || stored != nil {
		return stored, 0, err
	}
	_, lastRow, err := checkDNSOperationAdmission(ctx, d.sqlDB, intent)
	return nil, lastRow, err
}

// ReserveDNSOperation rechecks replay and reserves before dispatch in one write
// transaction. The caller provides the host-derived candidate or terminal refusal.
func (d *DB) ReserveDNSOperation(ctx context.Context, op *DNSOperation, beforeRead int64) (bool, error) {
	replay := false
	err := d.WithTransaction(ctx, func(tx *sql.Tx) error {
		stored, err := replayDNSOperation(ctx, tx, op)
		if err != nil {
			return err
		}
		if stored != nil {
			*op, replay = *stored, true
			return nil
		}
		return insertDNSOperation(ctx, tx, op, beforeRead)
	})
	return replay, err
}

func checkDNSOperationAdmission(ctx context.Context, q dnsOperationQuerier, op *DNSOperation) (verified, lastRow int64, err error) {
	var busy bool
	err = q.QueryRowContext(ctx, `SELECT
		(SELECT COALESCE(MAX(serial), 0) FROM dns_operations WHERE server_id = ? AND state = 'verified'),
		(SELECT COALESCE(MAX(rowid), 0) FROM dns_operations WHERE server_id = ?),
		EXISTS(SELECT 1 FROM dns_operations WHERE server_id = ? AND state IN (?, ?))`,
		op.ServerID, op.ServerID, op.ServerID, DNSStatePending, DNSStateUnknown).Scan(&verified, &lastRow, &busy)
	if err != nil {
		return 0, 0, fmt.Errorf("dns operation admission: %w", err)
	}
	if busy {
		return 0, 0, ErrDNSOperationUnsettled
	}
	if op.BaseToken != fmt.Sprintf("%032x", max(dnsInitialBaseSerial, verified)) {
		return 0, 0, ErrDNSOperationStale
	}
	return verified, lastRow, nil
}

func insertDNSOperation(ctx context.Context, tx *sql.Tx, op *DNSOperation, beforeRead int64) error {
	verifiedSerial, lastRow, err := checkDNSOperationAdmission(ctx, tx, op)
	if err != nil {
		return err
	}
	// A completed but unverified apply may have changed the served serial
	// without changing the verified base. A read from before it is stale too.
	if beforeRead != lastRow {
		return ErrDNSOperationUnsettled
	}
	// A restored host must not reuse a verified revision token. Never bump
	// the host-derived candidate to get around this check.
	if op.State == DNSStatePending && verifiedSerial > 0 && op.Serial <= verifiedSerial {
		op.State, op.Reason = DNSStateRefusedSerial, DNSReasonSerialNotIncreasing
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO dns_operations
		(operation_id, server_id, base_token, incarnation, state, expected_ipv4, serial, candidate_sha256, candidate, reason)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, COALESCE(?, X''), ?)`, op.OperationID, op.ServerID, op.BaseToken, op.Incarnation,
		op.State, op.ExpectedIPv4, op.Serial, op.CandidateSHA256, op.Candidate, op.Reason)
	if err != nil {
		return fmt.Errorf("dns operation insert: %w", err)
	}
	return nil
}

type dnsOperationQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func replayDNSOperation(ctx context.Context, q dnsOperationQuerier, intent *DNSOperation) (*DNSOperation, error) {
	stored, err := lookupDNSOperation(ctx, q, intent.OperationID)
	if err == nil && stored != nil && !stored.MatchesIntent(intent) {
		return nil, ErrDNSOperationIDConflict
	}
	return stored, err
}

// GetDNSOperation returns the retained operation for one server, or nil.
func (d *DB) GetDNSOperation(ctx context.Context, serverID int64, operationID string) (*DNSOperation, error) {
	op, err := lookupDNSOperation(ctx, d.sqlDB, operationID)
	if op != nil && op.ServerID != serverID {
		return nil, nil
	}
	return op, err
}

func lookupDNSOperation(ctx context.Context, q dnsOperationQuerier, operationID string) (*DNSOperation, error) {
	op := DNSOperation{OperationID: operationID}
	var observed sql.NullString
	err := q.QueryRowContext(ctx, `SELECT server_id, base_token, incarnation, state, expected_ipv4, serial,
		candidate_sha256, candidate, reason, observed_at FROM dns_operations WHERE operation_id = ?`, operationID).
		Scan(&op.ServerID, &op.BaseToken, &op.Incarnation, &op.State, &op.ExpectedIPv4, &op.Serial,
			&op.CandidateSHA256, &op.Candidate, &op.Reason, &observed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("dns operation lookup: %w", err)
	}
	if observed.Valid {
		op.ObservedAt, err = time.Parse(time.RFC3339, observed.String)
		if err != nil {
			return nil, fmt.Errorf("dns operation observation time: %w", err)
		}
	}
	return &op, nil
}

// SettleDNSOperation never overwrites a terminal receipt. Only verification can
// clear an unknown outcome. The single SQLite connection serializes this CAS
// with reservations and lets cancellation bound the wait for that connection.
func (d *DB) SettleDNSOperation(ctx context.Context, op *DNSOperation, state, reason string, observedAt time.Time) (bool, error) {
	var observed any
	if !observedAt.IsZero() {
		observed = observedAt.UTC().Format(time.RFC3339)
	}
	from := DNSStatePending
	if state == DNSStateVerified {
		from = DNSStateUnknown
	}
	res, err := d.sqlDB.ExecContext(ctx, `UPDATE dns_operations SET state = ?, reason = ?, observed_at = ?
		WHERE operation_id = ? AND server_id = ? AND state IN (?, ?)`,
		state, reason, observed, op.OperationID, op.ServerID, DNSStatePending, from)
	if err != nil {
		return false, fmt.Errorf("dns operation settle: %w", err)
	}
	rows, err := res.RowsAffected()
	return rows == 1, err
}
