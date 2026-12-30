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
// guard to compensation.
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
