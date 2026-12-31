package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"
)

// ErrSessionStale reports that a connected-row move or its compensation did not
// match the expected session identity and source. It is a terminal refusal: the
// caller must not retry through an insert or an alternate lookup.
var ErrSessionStale = errors.New("vpn session no longer matches the migration source")

// ErrMigrationCommitUncertain reports that the conditional connected migration
// UPDATE returned an error and the bounded settlement could not establish its
// durable outcome: the read-back or the conditional restoration failed, or the
// pinned row was neither the expected connected source nor the expected
// connected target. It is neither a clean refusal nor a success: callers must
// not record a moved receipt or clean moved/stranded accounting from it.
var ErrMigrationCommitUncertain = errors.New("vpn session migration commit outcome is uncertain")

// ErrMigrationCommitRestored reports that the ambiguous connected migration
// UPDATE had already committed onto the target and the bounded settlement
// conditionally moved the connected row back to its source before returning the
// original error as a clean refusal. Nothing was published: the live session,
// route, affinity and gauges never moved. Because this path changes durable
// placement without advancing the session lifecycle version, it is reported
// separately so a snapshot consumer (the gauge reconciler) can reject a read
// that may have observed the transient target.
var ErrMigrationCommitRestored = errors.New("vpn session migration commit was restored to its source after an ambiguous outcome")

// migrationCommitSettleTimeout bounds the independent read-back and the
// conditional restoration that settle an ambiguous connected-migration UPDATE
// result. The settlement context is derived with context.WithoutCancel, so the
// expired or canceled request budget that made the UPDATE result ambiguous
// cannot also prevent settling it.
const migrationCommitSettleTimeout = 2 * time.Second

// migrationSettleFailureHook carries test-only failures for the bounded
// settlement read-back and conditional restoration. Production leaves both nil.
var migrationSettleFailureHook struct {
	sync.RWMutex
	readErr    error
	restoreErr error
}

// SetMigrationSettleFailureForTest makes the bounded settlement read-back or
// conditional restoration of an ambiguous connected migration return the given
// error, so tests can exercise the uncertain-outcome path deterministically.
// Passing nil for both clears the hook.
func SetMigrationSettleFailureForTest(readErr, restoreErr error) {
	migrationSettleFailureHook.Lock()
	migrationSettleFailureHook.readErr = readErr
	migrationSettleFailureHook.restoreErr = restoreErr
	migrationSettleFailureHook.Unlock()
}

func migrationSettleFailure(restore bool) error {
	migrationSettleFailureHook.RLock()
	defer migrationSettleFailureHook.RUnlock()
	if restore {
		return migrationSettleFailureHook.restoreErr
	}
	return migrationSettleFailureHook.readErr
}

// CommitVPNSessionMigration keeps inventory commits outside the connected-row
// update and its fallible memory publication. The caller pins session and pool
// identity before entry. The durable write updates only backend_tunnel_id, and
// only for the expected connected row still on the expected source tunnel;
// zero affected rows is a stale refusal, never an insert or a retry.
//
// publish must not acquire either owner lock or perform database, logging or
// network I/O. A failure restores the matching connected row only while it is
// still on the just-written target, without applying a forward-destination
// guard to compensation. This is the explicit migration policy: it refuses a
// provider-absent destination and nothing else.
func (d *DB) CommitVPNSessionMigration(ctx context.Context, sessionID string, sourceID, targetID int64, publish func() error) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	absent, err := d.backendTunnelServerAbsent(ctx, targetID)
	if err != nil {
		return fmt.Errorf("read migration destination %d: %w", targetID, err)
	}
	if absent {
		return fmt.Errorf("%w: backend tunnel %d", ErrDestinationProviderAbsent, targetID)
	}
	return d.commitConnectedMigrationLocked(ctx, sessionID, sourceID, targetID, publish)
}

// CommitVPNSessionMigrationObserved is the administrative connected-session
// commit. It holds the database writer lock across the joined destination
// policy read, the source-conditional connected-row UPDATE (which sets only
// backend_tunnel_id) and the fallible memory publication. A missing, changed,
// disabled or non-active durable destination is a typed refusal; a provider
// absence mark stays ErrDestinationProviderAbsent. Zero affected rows is a
// terminal stale source. A publish failure restores only the still-matching
// connected row on the just-written target with a bounded, non-cancelable
// cleanup context. No insert, upsert, alternate lookup or retry exists here.
//
// publish must not acquire either owner lock or perform database, logging or
// network I/O.
func (d *DB) CommitVPNSessionMigrationObserved(ctx context.Context, sessionID string, sourceID int64, dest MigrationDestination, publish func() error) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	if err := d.destinationEligibleLocked(ctx, dest); err != nil {
		return err
	}
	return d.commitConnectedMigrationLocked(ctx, sessionID, sourceID, dest.TunnelID, publish)
}

// commitConnectedMigrationLocked moves one connected row and publishes the
// accepted placement. The caller holds writeMu. A publication failure is joined
// with the bounded compensation attempt.
//
// An UPDATE error is not evidence that the source row is untouched: the caller's
// deadline or cancellation can expire while SQLite is already finalizing the
// native commit, and the driver can then report the context error even though
// the move persisted. Before treating that error as a refusal, the durable
// outcome is settled under the same writeMu with an independent bounded context.
// The chosen resolution is RESTORE: when the bounded read-back finds the
// connected row already on targetID, one conditional UPDATE moves it back to
// sourceID, nothing is published, and the original error is returned as the
// ordinary clean refusal. When the row is still connected on sourceID the write
// did not land and the original error is returned unchanged. If the read-back or
// restoration fails or observes any other row state, ErrMigrationCommitUncertain
// is returned instead: the caller must not record a moved receipt or clean
// moved/stranded accounting. The forward UPDATE is never retried. A successful
// restoration additionally wraps the returned refusal with
// ErrMigrationCommitRestored, so a snapshot consumer can tell that durable
// placement changed even though the live lifecycle version did not.
func (d *DB) commitConnectedMigrationLocked(ctx context.Context, sessionID string, sourceID, targetID int64, publish func() error) error {
	if err := d.moveConnectedSessionBackend(ctx, sessionID, sourceID, targetID); err != nil {
		if !errors.Is(err, ErrSessionStale) {
			restored, settleErr := d.settleAmbiguousSessionMove(ctx, sessionID, sourceID, targetID)
			if settleErr != nil {
				return fmt.Errorf("%w: %w (settle: %w)", ErrMigrationCommitUncertain, err, settleErr)
			}
			if restored {
				return fmt.Errorf("%w: %w", err, ErrMigrationCommitRestored)
			}
		}
		return err
	}
	if err := publish(); err != nil {
		restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if restoreErr := d.restoreConnectedSessionBackend(restoreCtx, sessionID, targetID, sourceID); restoreErr != nil {
			// A refused publication whose compensation failed can leave the
			// same durable split: the row may still name the target while
			// nothing was published. Classify it with the unresolved outcome
			// so the caller records the placement instead of reporting a clean
			// refusal.
			return errors.Join(err, fmt.Errorf("%w: compensate session %s publication failure: %w", ErrMigrationCommitUncertain, sessionID, restoreErr))
		}
		return err
	}
	return nil
}

// settleAmbiguousSessionMove resolves the durable outcome of a connected
// migration UPDATE whose driver result is ambiguous. It runs under the caller's
// writeMu with an independent bounded context and never replays the forward
// UPDATE. A nil error means the operation settled as an ordinary clean refusal
// with the row connected on sourceID; restored reports whether the row had
// already landed on targetID and was conditionally moved back (durable
// placement changed without publication). Any non-nil error means the durable
// outcome could not be established.
func (d *DB) settleAmbiguousSessionMove(ctx context.Context, sessionID string, sourceID, targetID int64) (restored bool, err error) {
	settleCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), migrationCommitSettleTimeout)
	defer cancel()

	if err := migrationSettleFailure(false); err != nil {
		return false, fmt.Errorf("read back vpn session %s placement: %w", sessionID, err)
	}
	var backendID int64
	var status string
	err = d.sqlDB.QueryRowContext(settleCtx,
		`SELECT backend_tunnel_id, status FROM vpn_sessions WHERE id = ?`, sessionID).Scan(&backendID, &status)
	if err != nil {
		return false, fmt.Errorf("read back vpn session %s placement: %w", sessionID, err)
	}
	switch {
	case status != "connected":
		return false, fmt.Errorf("vpn session %s read back with status %q, expected connected", sessionID, status)
	case backendID == sourceID:
		return false, nil
	case backendID == targetID:
		if err := migrationSettleFailure(true); err != nil {
			return false, fmt.Errorf("restore vpn session %s to source %d: %w", sessionID, sourceID, err)
		}
		if err := d.restoreConnectedSessionBackend(settleCtx, sessionID, targetID, sourceID); err != nil {
			return false, fmt.Errorf("restore vpn session %s to source %d: %w", sessionID, sourceID, err)
		}
		return true, nil
	default:
		return false, fmt.Errorf("vpn session %s read back connected on unexpected backend %d", sessionID, backendID)
	}
}

func (d *DB) moveConnectedSessionBackend(ctx context.Context, sessionID string, sourceID, targetID int64) error {
	query := `UPDATE vpn_sessions SET backend_tunnel_id = ? WHERE id = ? AND backend_tunnel_id = ? AND status = 'connected'`
	res, err := d.sqlDB.ExecContext(ctx, query, targetID, sessionID, sourceID)
	if err != nil {
		return fmt.Errorf("failed to migrate vpn session %s backend tunnel: %w", sessionID, err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("check vpn session %s backend migration: %w", sessionID, err)
	}
	if rows != 1 {
		return fmt.Errorf("%w: vpn session %s is no longer connected on backend %d", ErrSessionStale, sessionID, sourceID)
	}
	return nil
}

func (d *DB) restoreConnectedSessionBackend(ctx context.Context, sessionID string, fromID, toID int64) error {
	query := `UPDATE vpn_sessions SET backend_tunnel_id = ? WHERE id = ? AND backend_tunnel_id = ? AND status = 'connected'`
	res, err := d.sqlDB.ExecContext(ctx, query, toID, sessionID, fromID)
	if err != nil {
		return fmt.Errorf("failed to restore vpn session %s backend tunnel: %w", sessionID, err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("check vpn session %s backend restore: %w", sessionID, err)
	}
	if rows != 1 {
		return fmt.Errorf("%w: vpn session %s was not restored to backend %d", ErrSessionStale, sessionID, toID)
	}
	return nil
}

// UnresolvedPlacementState classifies one bounded read-back of an unresolved
// connected session row.
type UnresolvedPlacementState int

const (
	// UnresolvedPlacementSource: the row is still connected on its live source.
	UnresolvedPlacementSource UnresolvedPlacementState = iota + 1
	// UnresolvedPlacementRestored: the row was connected on the target and the
	// conditional reversal moved it back to its source.
	UnresolvedPlacementRestored
	// UnresolvedPlacementUnexpected: the row is connected on a backend that is
	// neither source nor target; ObservedTunnelID names it.
	UnresolvedPlacementUnexpected
	// UnresolvedPlacementAbsent: no durable row exists for the session ID.
	UnresolvedPlacementAbsent
	// UnresolvedPlacementNotConnected: the row exists but is not connected.
	UnresolvedPlacementNotConnected
)

// UnresolvedPlacementObservation is the outcome of settling one unresolved
// placement. A non-nil error means the durable outcome could not be
// established (unreadable store or ambiguous reversal); the caller keeps its
// record.
type UnresolvedPlacementObservation struct {
	State            UnresolvedPlacementState
	ObservedTunnelID int64
}

// SettleUnresolvedSessionPlacement reads the durable placement of a session
// whose earlier migration outcome was uncertain and, when the connected row
// landed on its attempted target, conditionally reverses it to the still-live
// source under the same writer lock. It never replays the forward move, never
// inserts and applies no destination eligibility check to the reversal. The
// caller supplies the shared SQL budget through ctx.
func (d *DB) SettleUnresolvedSessionPlacement(ctx context.Context, sessionID string, sourceID, targetID int64) (UnresolvedPlacementObservation, error) {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	var backendID int64
	var status string
	err := d.sqlDB.QueryRowContext(ctx,
		`SELECT backend_tunnel_id, status FROM vpn_sessions WHERE id = ?`, sessionID).Scan(&backendID, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return UnresolvedPlacementObservation{State: UnresolvedPlacementAbsent}, nil
	}
	if err != nil {
		return UnresolvedPlacementObservation{}, fmt.Errorf("read back vpn session %s placement: %w", sessionID, err)
	}
	if status != "connected" {
		return UnresolvedPlacementObservation{State: UnresolvedPlacementNotConnected, ObservedTunnelID: backendID}, nil
	}
	switch backendID {
	case sourceID:
		return UnresolvedPlacementObservation{State: UnresolvedPlacementSource, ObservedTunnelID: backendID}, nil
	case targetID:
		if err := d.restoreConnectedSessionBackend(ctx, sessionID, targetID, sourceID); err != nil {
			return UnresolvedPlacementObservation{State: UnresolvedPlacementUnexpected, ObservedTunnelID: targetID},
				fmt.Errorf("reverse vpn session %s placement to source %d: %w", sessionID, sourceID, err)
		}
		return UnresolvedPlacementObservation{State: UnresolvedPlacementRestored, ObservedTunnelID: sourceID}, nil
	default:
		return UnresolvedPlacementObservation{State: UnresolvedPlacementUnexpected, ObservedTunnelID: backendID}, nil
	}
}
