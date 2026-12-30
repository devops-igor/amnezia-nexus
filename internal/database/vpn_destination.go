package database

import (
	"context"
	"fmt"
)

// CommitPeerAffinityDestination serializes an idle peer-affinity placement with
// inventory writes. It checks provider absence under the writer lock and then
// runs publish; it never creates or updates a durable session row. A refusal or
// read error never calls publish.
//
// publish must only recheck and change in-memory hint state: no database calls,
// network I/O or re-entry into this method. The caller owns topology
// serialization. This is an ordering guarantee, not a transaction across SQLite
// and process memory; restart invalidates all routing sessions before serving
// traffic.
func (d *DB) CommitPeerAffinityDestination(ctx context.Context, targetID int64, publish func()) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	absent, err := d.backendTunnelServerAbsent(ctx, targetID)
	if err != nil {
		return fmt.Errorf("read destination backend %d: %w", targetID, err)
	}
	if absent {
		return fmt.Errorf("%w: backend tunnel %d", ErrDestinationProviderAbsent, targetID)
	}
	publish()
	return nil
}
