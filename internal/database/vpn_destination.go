package database

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/devops-igor/amnezia-nexus/internal/models"
)

// ErrDestinationRefused reports that an administrative destination is not
// eligible at commit: the durable row/server named by the copied pool
// observation is missing, administratively disabled or not active. It is a
// typed pre-publication refusal, distinct from an unknown read error, so a
// caller may exclude the refused server slot and decide again.
var ErrDestinationRefused = errors.New("destination backend is not eligible at commit")

// MigrationDestination identifies the durable backend row an administrative
// move or idle hint was proposed for: the tunnel row and the server it must
// belong to. The pool observation is copied before selection and this durable
// identity is never re-resolved by server slot.
type MigrationDestination struct {
	TunnelID int64
	ServerID int64
}

// destinationEligibleLocked performs the single joined destination read of the
// administrative destination policy. The expected durable row and its server
// must both exist, the row must be enabled and active, and the server must
// carry no provider absence mark. The caller holds writeMu, so the read
// observes the same inventory snapshot as the write it authorizes. A read error
// is unknown (not eligible) and is not reported as a refusal.
func (d *DB) destinationEligibleLocked(ctx context.Context, dest MigrationDestination) error {
	var (
		enabled int
		status  string
		absent  sql.NullString
	)
	err := d.sqlDB.QueryRowContext(ctx,
		`SELECT bt.enabled, bt.status, s.provider_absent_at
		   FROM backend_tunnels bt
		   JOIN servers s ON s.id = bt.server_id
		  WHERE bt.id = ? AND bt.server_id = ?`,
		dest.TunnelID, dest.ServerID).Scan(&enabled, &status, &absent)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("%w: durable backend tunnel %d on server %d is missing", ErrDestinationRefused, dest.TunnelID, dest.ServerID)
	}
	if err != nil {
		return fmt.Errorf("read destination backend %d: %w", dest.TunnelID, err)
	}
	if absent.Valid && strings.TrimSpace(absent.String) != "" {
		return fmt.Errorf("%w: backend tunnel %d", ErrDestinationProviderAbsent, dest.TunnelID)
	}
	if enabled == 0 || !strings.EqualFold(strings.TrimSpace(status), models.TunnelStatusActive) {
		return fmt.Errorf("%w: durable backend tunnel %d is not eligible (enabled=%t status=%q)",
			ErrDestinationRefused, dest.TunnelID, enabled != 0, status)
	}
	return nil
}

// CommitPeerAffinityDestination serializes an idle peer-affinity placement with
// inventory writes. It applies the administrative destination policy under the
// writer lock and then runs publish; it never creates or updates a durable
// session row. A refusal or read error never calls publish.
//
// publish must only recheck and change in-memory hint state: no database calls,
// network I/O or re-entry into this method. The caller owns topology
// serialization. This is an ordering guarantee, not a transaction across SQLite
// and process memory; restart invalidates all routing sessions before serving
// traffic.
func (d *DB) CommitPeerAffinityDestination(ctx context.Context, dest MigrationDestination, publish func()) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	if err := d.destinationEligibleLocked(ctx, dest); err != nil {
		return err
	}
	publish()
	return nil
}
