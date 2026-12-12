package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// DNS operation states. One trusted operator, one panel writer, one outstanding
// operation: pending and unknown block a new operation, while the three observed
// outcomes are terminal receipts that stay readable by ID.
const (
	DNSStatePending           = "pending"
	DNSStateVerified          = "verified"
	DNSStateRefusedValidation = "refused_validation"
	DNSStateUnresolved        = "unresolved"
	DNSStateUnknown           = "unknown"
)

var (
	// ErrDNSOperationUnsettled refuses a second operation until the outstanding
	// one is verified, observed failed, or settled by a matching by-ID read.
	ErrDNSOperationUnsettled = errors.New("dns: another operation is unsettled")
	// ErrDNSOperationIDConflict reports the same operation ID with different
	// intent. A replay returns the retained operation; changed intent conflicts.
	ErrDNSOperationIDConflict = errors.New("dns: operation id reused with different intent")
)

// DNSOperation is the panel's durable record of one zone change. Candidate bytes
// and the commands that will carry them are committed together with the reserved
// serial before anything is dispatched, so a crash leaves a recoverable record
// rather than an unreported change.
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
	Commands        []string
	Reason          string
	ObservedAt      time.Time
	CreatedAt       time.Time
}

// ReserveDNSOperation commits one operation before anything is dispatched.
//
// The serial is reserved and the bytes carrying it are rendered inside the same
// write transaction: render runs under the write lock and must be a pure
// function (no I/O), because the serial it receives is only meaningful if the
// row that reserved it commits. A replay of the same operation ID and intent
// returns the retained record and dispatch=false; different intent conflicts,
// and a second operation is refused while one is unsettled.
func (d *DB) ReserveDNSOperation(ctx context.Context, op *DNSOperation, render func(serial int64) ([]byte, string, error)) (bool, error) {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	tx, err := d.sqlDB.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("dns operation: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	replay, err := reserveDNSOperationLocked(ctx, tx, op, render)
	if err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("dns operation: %w", err)
	}
	return replay, nil
}

func reserveDNSOperationLocked(ctx context.Context, tx *sql.Tx, op *DNSOperation, render func(int64) ([]byte, string, error)) (bool, error) {
	retained, found, err := retainedDNSOperation(ctx, tx, op)
	if err != nil {
		return false, err
	}
	if found {
		*op = retained // Retained operation: nothing is rendered or dispatched again.
		return true, nil
	}
	if err := refuseUnsettledDNSOperation(ctx, tx, op.ServerID); err != nil {
		return false, err
	}
	serial, err := nextDNSSerial(ctx, tx, op.ServerID)
	if err != nil {
		return false, err
	}
	return false, insertDNSOperation(ctx, tx, op, serial, render)
}

// retainedDNSOperation reports the operation already recorded under this ID and
// whether it may be replayed. Same intent returns it; changed intent conflicts.
func retainedDNSOperation(ctx context.Context, tx *sql.Tx, op *DNSOperation) (DNSOperation, bool, error) {
	var stored DNSOperation
	err := tx.QueryRowContext(ctx,
		`SELECT server_id, base_token, incarnation, expected_ipv4, serial, candidate_sha256, state
		 FROM dns_operations WHERE operation_id = ?`, op.OperationID).
		Scan(&stored.ServerID, &stored.BaseToken, &stored.Incarnation, &stored.ExpectedIPv4,
			&stored.Serial, &stored.CandidateSHA256, &stored.State)
	if errors.Is(err, sql.ErrNoRows) {
		return stored, false, nil
	}
	if err != nil {
		return stored, false, fmt.Errorf("dns operation lookup: %w", err)
	}
	if !dnsOperationIntentMatches(&stored, op) {
		return stored, false, ErrDNSOperationIDConflict
	}
	return stored, true, nil
}

func dnsOperationIntentMatches(stored, op *DNSOperation) bool {
	return stored.ServerID == op.ServerID && stored.BaseToken == op.BaseToken &&
		stored.Incarnation == op.Incarnation && stored.ExpectedIPv4 == op.ExpectedIPv4
}

// refuseUnsettledDNSOperation lets one operation be outstanding at a time.
func refuseUnsettledDNSOperation(ctx context.Context, tx *sql.Tx, serverID int64) error {
	var unsettled int
	if err := tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM dns_operations WHERE server_id = ? AND state IN (?, ?)`,
		serverID, DNSStatePending, DNSStateUnknown).Scan(&unsettled); err != nil {
		return fmt.Errorf("dns operation unsettled check: %w", err)
	}
	if unsettled != 0 {
		return ErrDNSOperationUnsettled
	}
	return nil
}

// nextDNSSerial reserves the next serial for this server. The contract's initial
// zone is serial 1, so the first change the panel reserves is 2 and every later
// one is one past the highest it has reserved. A deployment whose zone was
// changed outside the panel before enrollment can be ahead of that; BIND reloads
// the replaced file rather than transferring it, so a lower serial is still
// served (see DNS_PANEL_DOCKER.md).
func nextDNSSerial(ctx context.Context, tx *sql.Tx, serverID int64) (int64, error) {
	var serial int64
	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(serial), 1) + 1 FROM dns_operations WHERE server_id = ?`,
		serverID).Scan(&serial); err != nil {
		return 0, fmt.Errorf("dns operation serial: %w", err)
	}
	return serial, nil
}

// insertDNSOperation renders the bytes that carry the reserved serial and
// commits them with the operation in the caller's transaction.
func insertDNSOperation(ctx context.Context, tx *sql.Tx, op *DNSOperation, serial int64, render func(int64) ([]byte, string, error)) error {
	candidate, digest, err := render(serial)
	if err != nil {
		return err
	}
	commands, err := json.Marshal(op.Commands)
	if err != nil {
		return fmt.Errorf("dns operation commands: %w", err)
	}
	now := time.Now().UTC()
	_, err = tx.ExecContext(ctx,
		`INSERT INTO dns_operations
		 (operation_id, server_id, base_token, incarnation, state, expected_ipv4, serial,
		  candidate_sha256, candidate, commands, reason, observed_at, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', NULL, ?)`,
		op.OperationID, op.ServerID, op.BaseToken, op.Incarnation, DNSStatePending, op.ExpectedIPv4,
		serial, digest, candidate, string(commands), now.Format(time.RFC3339))
	if err != nil {
		return fmt.Errorf("dns operation insert: %w", err)
	}
	op.Serial, op.CandidateSHA256, op.Candidate, op.State, op.CreatedAt = serial, digest, candidate, DNSStatePending, now
	return nil
}

// GetDNSOperation returns the retained operation for one server, or nil.
func (d *DB) GetDNSOperation(ctx context.Context, serverID int64, operationID string) (*DNSOperation, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()

	var op DNSOperation
	var commands string
	var observed sql.NullString
	var created string
	err := d.sqlDB.QueryRowContext(ctx,
		`SELECT operation_id, server_id, base_token, incarnation, state, expected_ipv4, serial,
		        candidate_sha256, candidate, commands, reason, observed_at, created_at
		 FROM dns_operations WHERE operation_id = ? AND server_id = ?`, operationID, serverID).
		Scan(&op.OperationID, &op.ServerID, &op.BaseToken, &op.Incarnation, &op.State, &op.ExpectedIPv4,
			&op.Serial, &op.CandidateSHA256, &op.Candidate, &commands, &op.Reason, &observed, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("dns operation %s: %w", operationID, err)
	}
	if err := json.Unmarshal([]byte(commands), &op.Commands); err != nil {
		return nil, fmt.Errorf("dns operation %s commands: %w", operationID, err)
	}
	if observed.Valid {
		op.ObservedAt, _ = time.Parse(time.RFC3339, observed.String)
	}
	op.CreatedAt, _ = time.Parse(time.RFC3339, created)
	return &op, nil
}

// SettleDNSOperation moves one operation to a terminal or unknown state, but
// only from the one or two states the caller may replace (pending, and
// pending-or-unknown for a matching read). A concurrent settle that already
// answered wins: reporting changed=false is not an error.
func (d *DB) SettleDNSOperation(ctx context.Context, serverID int64, operationID string, from []string, to, reason string, observedAt time.Time) (bool, error) {
	if len(from) == 0 || len(from) > 2 {
		return false, fmt.Errorf("dns operation: settle needs one or two replaceable states, got %d", len(from))
	}
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	observed := any(nil)
	if !observedAt.IsZero() {
		observed = observedAt.UTC().Format(time.RFC3339)
	}
	// Two placeholder slots cover both supported sets without formatting the
	// state values into the statement.
	second := from[0]
	if len(from) == 2 {
		second = from[1]
	}
	res, err := d.sqlDB.ExecContext(ctx,
		`UPDATE dns_operations SET state = ?, reason = ?, observed_at = ?
		 WHERE operation_id = ? AND server_id = ? AND state IN (?, ?)`,
		to, reason, observed, operationID, serverID, from[0], second)
	if err != nil {
		return false, fmt.Errorf("dns operation settle: %w", err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return rows == 1, nil
}
