package database

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// ErrSessionStale reports that a connected-row move or its compensation did not
// match the expected session identity and source. It is a terminal refusal: the
// caller must not retry through an insert or an alternate lookup.
var ErrSessionStale = errors.New("vpn session no longer matches the migration source")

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
func (d *DB) commitConnectedMigrationLocked(ctx context.Context, sessionID string, sourceID, targetID int64, publish func() error) error {
	if err := d.moveConnectedSessionBackend(ctx, sessionID, sourceID, targetID); err != nil {
		return err
	}
	if err := publish(); err != nil {
		restoreCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return errors.Join(err, d.restoreConnectedSessionBackend(restoreCtx, sessionID, targetID, sourceID))
	}
	return nil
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
