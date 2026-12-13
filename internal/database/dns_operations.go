package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

const (
	DNSStatePending           = "pending"
	DNSStateVerified          = "verified"
	DNSStateRefusedValidation = "refused_validation"
	DNSStateUnresolved        = "unresolved"
	DNSStateUnknown           = "unknown"
	dnsBaselineSerial         = 1
)

var (
	ErrDNSOperationUnsettled  = errors.New("dns: another operation is unsettled")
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

// ReplayDNSOperation looks for retained intent without reserving or dispatching.
func (d *DB) ReplayDNSOperation(ctx context.Context, intent *DNSOperation) (*DNSOperation, error) {
	return replayDNSOperation(ctx, d.sqlDB, intent)
}

// ReserveDNSOperation rechecks replay and reserves before dispatch in one write
// transaction. render must be pure; its serial belongs to the committed row.
func (d *DB) ReserveDNSOperation(ctx context.Context, op *DNSOperation, render func(int64) ([]byte, string)) (bool, error) {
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
		return insertDNSOperation(ctx, tx, op, render)
	})
	return replay, err
}

func insertDNSOperation(ctx context.Context, tx *sql.Tx, op *DNSOperation, render func(int64) ([]byte, string)) error {
	var busy bool
	var verifiedSerial int64
	err := tx.QueryRowContext(ctx, `SELECT
		(SELECT COALESCE(MAX(serial), ?) + 1 FROM dns_operations WHERE server_id = ?),
		(SELECT COALESCE(MAX(serial), ?) FROM dns_operations WHERE server_id = ? AND state = ?),
		EXISTS(SELECT 1 FROM dns_operations WHERE server_id = ? AND state IN (?, ?))`,
		dnsBaselineSerial, op.ServerID, dnsBaselineSerial, op.ServerID, DNSStateVerified,
		op.ServerID, DNSStatePending, DNSStateUnknown).Scan(&op.Serial, &verifiedSerial, &busy)
	if err != nil {
		return fmt.Errorf("dns operation reservation: %w", err)
	}
	if busy {
		return ErrDNSOperationUnsettled
	}
	// The by-ID receipt already exposes the verified serial. Refusals may
	// consume a reserved serial, but only verification advances the base.
	if op.BaseToken != fmt.Sprintf("%032x", verifiedSerial) {
		return ErrDNSOperationStale
	}
	op.Candidate, op.CandidateSHA256 = render(op.Serial)
	op.State = DNSStatePending
	_, err = tx.ExecContext(ctx, `INSERT INTO dns_operations
		(operation_id, server_id, base_token, incarnation, state, expected_ipv4, serial, candidate_sha256, candidate)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`, op.OperationID, op.ServerID, op.BaseToken, op.Incarnation,
		op.State, op.ExpectedIPv4, op.Serial, op.CandidateSHA256, op.Candidate)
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
