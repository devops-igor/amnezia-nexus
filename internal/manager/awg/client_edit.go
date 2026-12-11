package awg

import (
	"context"
	"fmt"

	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// findClientByID returns a mutable handle to the client record with clientID, or
// nil when the table holds no such entry. Peer entry points must resolve the
// target the same way, so the lookup exists once.
func findClientByID(clients []AWGClient, clientID string) *AWGClient {
	for i := range clients {
		if clients[i].ClientID == clientID {
			return &clients[i]
		}
	}
	return nil
}

// applyClientEdits applies the fields EditClient accepts to a client record and
// reports whether the record actually changed, so a genuinely settled request
// writes nothing.
//
// An explicit `enabled` value is a membership request: it always reaches the
// shared peer setter, which establishes membership on the running interface
// even when the stored flag already matches, because that flag is metadata and
// saved state can agree with it while the interface does not. An omitted
// `enabled` leaves membership alone.
func (m *AWGManager) applyClientEdits(ctx context.Context, client ssh.SSHClient, target *AWGClient, params map[string]any) (bool, error) {
	changed := false

	if name, ok := parseParamString(params, "name", "clientName", "client_name"); ok {
		if target.UserData.ClientName != name {
			target.UserData.ClientName = name
			changed = true
		}
	}
	if mimicry, ok := parseParamString(params, "awg_mimicry", "mimicry"); ok {
		if target.UserData.AWGMimicry != mimicry {
			target.UserData.AWGMimicry = mimicry
			changed = true
		}
	}

	if newEnabled, ok := parseBoolParam(params["enabled"]); ok {
		if err := m.updateServerConfigPeer(ctx, client, target.ClientID, target.UserData.ClientIP, target.UserData.PSK, newEnabled); err != nil {
			return false, fmt.Errorf("failed to update server peer config: %w", err)
		}
		if target.UserData.Enabled != newEnabled {
			target.UserData.Enabled = newEnabled
			changed = true
		}
	}

	return changed, nil
}
