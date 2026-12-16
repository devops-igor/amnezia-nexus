package database

import (
	"context"
	"fmt"
)

// ReadScanInfrastructure selects managed hosts/addresses without reading any
// credentials. Include disabled tunnels and provider addresses not yet bound
// to a server, since they are not available for use as camouflage targets.
func (d *DB) ReadScanInfrastructure(ctx context.Context, limit int) ([]string, error) {
	rows, err := d.sqlDB.QueryContext(ctx, `SELECT host FROM servers
		UNION SELECT endpoint FROM backend_tunnels
		UNION SELECT assigned_ip FROM gigahost_orders WHERE assigned_ip <> ''
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("read scan infrastructure: %w", err)
	}
	defer rows.Close()
	var hosts []string
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return nil, fmt.Errorf("read scan infrastructure host: %w", err)
		}
		hosts = append(hosts, host)
	}
	return hosts, rows.Err()
}
