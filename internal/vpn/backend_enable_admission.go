package vpn

import (
	"context"
	"errors"
	"fmt"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/tunnel"
)

// admitEnableFinalizeLocked is the final admission gate of an enable: the
// self-healing admin check, the destructive-cleanup claim (a registration must
// not adopt a row a leftover sweep claimed), the administrative-epoch check
// and the tunnel identity guard. The caller holds Service.mu.
func (s *Service) admitEnableFinalizeLocked(ctx context.Context, serverID int64, startEpoch uint64, currTun, expected *models.BackendTunnel) error {
	if tunnel.IsSelfHealingContext(ctx) && !currTun.Enabled {
		return errors.New("backend was administratively disabled; aborting enable")
	}
	if s.sweepClaimHeldLocked(serverID) {
		return fmt.Errorf("%w: server %d", ErrBackendCleanupClaimed, serverID)
	}
	if s.adminDisableEpoch[serverID] != startEpoch {
		return errors.New("backend was administratively disabled; aborting enable")
	}
	// Guard on the tunnel's identity, not StateVersion: the health prober bumps
	// StateVersion on every status write, and registering portal peers over SSH
	// routinely outlasts the probe interval, so a version check aborts valid
	// enables (issue #607). Runtime status/latency changes do not invalidate it.
	if !models.SameTunnelIdentity(currTun, expected) {
		return errors.New("backend identity modified concurrently; aborting enable")
	}
	return nil
}
