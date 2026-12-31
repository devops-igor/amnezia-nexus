package database

import (
	"context"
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
// moved/stranded accounting. The forward UPDATE is never retried.
func (d *DB) commitConnectedMigrationLocked(ctx context.Context, sessionID string, sourceID, targetID int64, publish func() error) error {
	if err := d.moveConnectedSessionBackend(ctx, sessionID, sourceID, targetID); err != nil {
		if !errors.Is(err, ErrSessionStale) {
			if settleErr := d.settleAmbiguousSessionMove(ctx, sessionID, sourceID, targetID); settleErr != nil {
				return fmt.Errorf("%w: %w (settle: %w)", ErrMigrationCommitUncertain, err, settleErr)
			}
		}
		return err
	}
	if err := publish(); err != nil {
		restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return errors.Join(err, d.restoreConnectedSessionBackend(restoreCtx, sessionID, targetID, sourceID))
	}
	return nil
}

// settleAmbiguousSessionMove resolves the durable outcome of a connected
// migration UPDATE whose driver result is ambiguous. It runs under the caller's
// writeMu with an independent bounded context and never replays the forward
// UPDATE. A nil return means the operation settled as an ordinary clean refusal
// with the row connected on sourceID; any non-nil return means the durable
// outcome could not be established.
func (d *DB) settleAmbiguousSessionMove(ctx context.Context, sessionID string, sourceID, targetID int64) error {
	settleCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), migrationCommitSettleTimeout)
	defer cancel()

	if err := migrationSettleFailure(false); err != nil {
		return fmt.Errorf("read back vpn session %s placement: %w", sessionID, err)
	}
	var backendID int64
	var status string
	err := d.sqlDB.QueryRowContext(settleCtx,
		`SELECT backend_tunnel_id, status FROM vpn_sessions WHERE id = ?`, sessionID).Scan(&backendID, &status)
	if err != nil {
		return fmt.Errorf("read back vpn session %s placement: %w", sessionID, err)
	}
	switch {
	case status != "connected":
		return fmt.Errorf("vpn session %s read back with status %q, expected connected", sessionID, status)
	case backendID == sourceID:
		return nil
	case backendID == targetID:
		if err := migrationSettleFailure(true); err != nil {
			return fmt.Errorf("restore vpn session %s to source %d: %w", sessionID, sourceID, err)
		}
		if err := d.restoreConnectedSessionBackend(settleCtx, sessionID, targetID, sourceID); err != nil {
			return fmt.Errorf("restore vpn session %s to source %d: %w", sessionID, sourceID, err)
		}
		return nil
	default:
		return fmt.Errorf("vpn session %s read back connected on unexpected backend %d", sessionID, backendID)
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
