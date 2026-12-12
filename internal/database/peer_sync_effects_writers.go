package database

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

func equalPeerSyncProjections(a, b []peerSyncProjection) bool {
	return slices.Equal(a, b)
}

// Whole config maps are replacements. Explicit access inputs are relevant
// restatements; a metadata replacement is quiet only when access survived.
func connectionRequestsAccess(updates map[string]any) bool {
	if hasAnyField(updates, []string{"user_id", "server_id", "protocol", "client_id"}) {
		return true
	}
	var params map[string]any
	switch value := updates["client_params"].(type) {
	case map[string]any:
		params = value
	case map[string]string:
		params = make(map[string]any, len(value))
		for key, entry := range value {
			params[key] = entry
		}
	case string:
		if json.Unmarshal([]byte(value), &params) != nil {
			return true
		}
	}
	return hasAnyField(params, []string{"assigned_ip", "disabled", "config_regeneration_required", "quarantined_ip_collision"})
}

// runPeerSyncWrite keeps post-commit dispatch outside authority exclusion.
func (d *DB) runPeerSyncWrite(ctx context.Context, write func() (peerSyncWrite, error)) error {
	var change peerSyncWrite
	p, err := d.commitPeerRuntimeChange(ctx, func() (peerSyncWrite, error) {
		var err error
		change, err = write()
		return change, err
	})
	if err != nil {
		return err
	}
	return d.dispatchPeerSyncWrite(ctx, p, change)
}

// Capture legacy recorder events too: nonportal listeners must still receive
// their old notifications, even though no portal receipt obligation is bound.
func (d *DB) readPeerSyncConnectionRevokes(ctx context.Context, where string, args ...any) ([]PeerRevokeEvent, []PeerAuthorityKey, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// #nosec G202 -- fixed internal predicates, parameterized values.
	rows, err := d.sqlDB.QueryContext(ctx, `SELECT c.id, c.user_id, c.client_id, c.server_id, c.protocol
		FROM user_connections c WHERE `+where+` ORDER BY c.id`, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	var events []PeerRevokeEvent
	var keys []PeerAuthorityKey
	for rows.Next() {
		var c models.UserConnection
		var clientID sql.NullString
		if err := rows.Scan(&c.ID, &c.UserID, &clientID, &c.ServerID, &c.Protocol); err != nil {
			return nil, nil, err
		}
		events = append(events, PeerRevokeEvent{Kind: PeerRevokeConnection, UserID: c.UserID,
			ClientID: clientID.String, PortalScope: portalScopedConnection(&c)})
		keys = append(keys, PeerAuthorityKey{UserID: c.UserID, ConnectionID: c.ID})
	}
	return events, keys, rows.Err()
}

func (d *DB) deletePeerSyncUserConnections(ctx context.Context, userID string) (int, error) {
	var n int
	err := d.runPeerSyncWrite(ctx, func() (peerSyncWrite, error) {
		before, err := d.readPeerSyncProjections(ctx, "c.user_id = ?", userID)
		if err != nil {
			return peerSyncWrite{}, err
		}
		var portalKeys []string
		n, portalKeys, err = d.deleteConnectionsByUserID(ctx, userID)
		if err != nil || n == 0 {
			return peerSyncWrite{}, err
		}
		change := peerSyncWrite{before: before, keys: []PeerAuthorityKey{{UserID: userID}}, notify: true}
		if len(portalKeys) != 0 {
			change.revokes = []PeerRevokeEvent{{Kind: PeerRevokeUser, UserID: userID, PortalPeers: portalKeys}}
		}
		return change, nil
	})
	return n, err
}

func (d *DB) deletePeerSyncConnections(ctx context.Context, where string, args []any, deleteRows func() (int, error)) (int, error) {
	var n int
	err := d.runPeerSyncWrite(ctx, func() (peerSyncWrite, error) {
		before, err := d.readPeerSyncProjections(ctx, where, args...)
		if err != nil {
			return peerSyncWrite{}, err
		}
		revokes, keys, err := d.readPeerSyncConnectionRevokes(ctx, where, args...)
		if err != nil {
			return peerSyncWrite{}, err
		}
		n, err = deleteRows()
		if err != nil || n == 0 {
			return peerSyncWrite{}, err
		}
		return peerSyncWrite{before: before, keys: keys, notify: true, revokes: revokes}, nil
	})
	return n, err
}

// Bulk portal deletion is a background authority writer, not a receipt
// producer. Preserve its existing reconcile-only notification behavior.
func (d *DB) deletePeerSyncPortalRows(ctx context.Context, where string, args []any, deleteRows func() (int, error)) (int, error) {
	var n int
	err := d.commitPeerAuthorityChange(ctx, where, args, func() error {
		var err error
		n, err = deleteRows()
		return err
	}, func() ([]PeerAuthorityKey, bool) { return nil, n != 0 })
	if err != nil || n == 0 {
		return n, err
	}
	return n, d.notifyPeerChange(ctx)
}

func (d *DB) updatePeerSyncUser(ctx context.Context, id string, updates map[string]any, write func() (bool, error)) (bool, error) {
	var ok bool
	err := d.runPeerSyncWrite(ctx, func() (peerSyncWrite, error) {
		if !hasAnyField(updates, userAuthorityFields) {
			var err error
			ok, err = write()
			return peerSyncWrite{}, err
		}
		return d.capturePeerSyncWrite(ctx, "c.user_id = ?", []any{id}, func() (peerSyncWrite, error) {
			var err error
			ok, err = write()
			change := peerSyncWrite{}
			if ok && err == nil {
				change.keys = []PeerAuthorityKey{{UserID: id}}
				change.notify = true
				if enabled, boolean := updates["enabled"].(bool); boolean && !enabled {
					change.revokes = []PeerRevokeEvent{{Kind: PeerRevokeUser, UserID: id}}
				}
			}
			return change, err
		})
	})
	return ok, err
}

// togglePeerSyncConnection retains the atomic JSON SQL used by ToggleConnection;
// it does not nest a second admission through UpdateConnection.
func (d *DB) togglePeerSyncConnection(ctx context.Context, id string, enabled bool) (bool, error) {
	var n int64
	err := d.runPeerSyncWrite(ctx, func() (peerSyncWrite, error) {
		var revokes []PeerRevokeEvent
		if !enabled {
			var err error
			revokes, _, err = d.readPeerSyncConnectionRevokes(ctx, "c.id = ?", id)
			if err != nil {
				return peerSyncWrite{}, err
			}
		}
		change, err := d.capturePeerSyncWrite(ctx, "c.id = ?", []any{id}, func() (peerSyncWrite, error) {
			var err error
			n, err = d.writeConnectionDisabledFlag(ctx, id, enabled)
			change := peerSyncWrite{}
			if n != 0 && err == nil {
				change.keys = []PeerAuthorityKey{{ConnectionID: id}}
				change.notify = true
			}
			return change, err
		})
		if n != 0 && !enabled && err == nil {
			change.revokes = revokes
		}
		return change, err
	})
	return n != 0, err
}

func (d *DB) createPeerSyncConnection(ctx context.Context, c *models.UserConnection) (string, error) {
	var id string
	err := d.runPeerSyncWrite(ctx, func() (peerSyncWrite, error) {
		var err error
		id, err = d.createConnection(ctx, c)
		if err != nil || !portalScopedConnection(c) {
			return peerSyncWrite{}, err
		}
		change := peerSyncWrite{keys: []PeerAuthorityKey{{UserID: c.UserID, ConnectionID: id}}, notify: true}
		change.after, err = d.readPeerSyncProjections(context.WithoutCancel(ctx), "c.id = ?", id)
		if err != nil {
			change.unknown = []PeerSyncTarget{{UserID: c.UserID, ConnectionID: id}}
		}
		return change, nil
	})
	return id, err
}
