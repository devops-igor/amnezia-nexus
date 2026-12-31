package database

import (
	"context"
	"fmt"
)

// ReassignConnectedSessionOffBackend reassigns one connected session row that
// still names expectedBackendID and marks it draining, under the database
// writer lock. The conditional predicate keeps a leftover sweep from
// overwriting a row that no longer names the orphan it decided about: zero
// affected rows reports false and is not an error.
func (d *DB) ReassignConnectedSessionOffBackend(ctx context.Context, sessionID string, expectedBackendID, targetBackendID int64) (bool, error) {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	query := `UPDATE vpn_sessions SET backend_tunnel_id = ?, status = 'draining'
		WHERE id = ? AND backend_tunnel_id = ? AND status = 'connected'`
	res, err := d.sqlDB.ExecContext(ctx, query, targetBackendID, sessionID, expectedBackendID)
	if err != nil {
		return false, fmt.Errorf("failed to reassign vpn session %s off backend %d: %w", sessionID, expectedBackendID, err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("check vpn session %s reassignment: %w", sessionID, err)
	}
	return rows == 1, nil
}

// DeleteBackendTunnelIfServer deletes a backend_tunnels row only when it still
// belongs to serverID, so a row re-created for a different server at the same
// ID is never removed by another server's orphan decision.
func (d *DB) DeleteBackendTunnelIfServer(ctx context.Context, id, serverID int64) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	_, err := d.sqlDB.ExecContext(ctx, "DELETE FROM backend_tunnels WHERE id = ? AND server_id = ?", id, serverID)
	if err != nil {
		return fmt.Errorf("failed to delete backend tunnel %d for server %d: %w", id, serverID, err)
	}
	return nil
}
