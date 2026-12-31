package vpn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/database"
	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/loadbalancer"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/tunnel"
)

// ErrStaleCandidate is returned when a prepared candidate device's credentials
// no longer match the live tunnel parameters under Service.mu.
var ErrStaleCandidate = errors.New("vpn: candidate credentials mismatch current tunnel")

// DisableBackend disables a backend server and initiates connection draining.
func (s *Service) DisableBackend(ctx context.Context, serverID int64) error {
	// A setup attempt's disable is an order-scoped backend mutation: the store decides at
	// the row write below whether this attempt still owns the order, and the same decision
	// is asked here first so a refused attempt does not move the administrative-epoch
	// counter that guards an enable the owner may have in flight.
	if err := s.setupAttemptAdmitsMutation(ctx); err != nil {
		return err
	}
	// The draining sessions are migrated, so this path chooses destinations: the
	// provider-absence marks are read before the lock (no I/O inside it) and a backend
	// the provider has deleted is never a target.
	providerAbsent := s.providerAbsentServerIDs(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.disableBackendLocked(ctx, serverID, providerAbsent)
}

// withdrawObservedBackendLocked withdraws the backend generation an observation
// was made against, and refuses to act when that generation no longer owns the
// server slot. The caller must hold s.mu (write).
//
// A qualification failure is only authoritative for the backend it observed. The
// operator's delete/re-create re-enrolls the SAME server slot with a fresh tunnel
// row (and, for a deployment re-enrolment, a fresh identity on the same row), so
// acting on the slot by ID alone disables and quarantines credentials this
// observation never proved. models.SameTunnelIdentity is the identity fence here
// for the same reason it guards finishEnableBackend: the slot is a routing
// address, the tunnel row's identity is the backend.
//
// A retired generation is inert — ErrTunnelGenerationRetired and no mutation.
// An already-removed slot is also inert: there is nothing left to withdraw.
func (s *Service) withdrawObservedBackendLocked(ctx context.Context, observed *models.BackendTunnel, providerAbsent models.AbsentServerSet) error {
	if s.pool == nil {
		return errors.New("tunnel pool not initialized")
	}
	live, err := s.pool.GetTunnel(observed.ServerID)
	if err != nil {
		if errors.Is(err, tunnel.ErrTunnelNotFound) {
			return nil
		}
		return err
	}
	// One predicate for both halves: identity alone cannot see a re-enrollment of
	// the same row with unchanged credentials, so only the attempt that actually
	// failed may be withdrawn.
	if !tunnel.ObservedOwnsLive(live, observed) {
		return tunnel.ErrTunnelGenerationRetired
	}
	// The runtime caller mark is bound to this generation so a retired release
	// cannot clear a replacement's gate; the durable marker is bound to the row
	// by the pool, so both owners stay consistent.
	if s.prober != nil {
		if observed.EnrollmentAttempt != 0 {
			s.prober.MarkEnrollmentForAttempt(observed.ServerID, observed.ID, observed.EnrollmentAttempt)
		} else {
			s.prober.MarkEnrollmentForGeneration(observed.ServerID, observed.ID)
		}
	}
	return s.disableBackendLocked(ctx, observed.ServerID, providerAbsent)
}

// disableBackendLocked applies DisableBackend semantics; the caller must hold
// s.mu (write). It disables the tunnel, detaches and closes the backend's
// forwarder device, and fails over active sessions (sticky affinities, DB
// rows, live forwarder routes, pool counters) onto healthy backends so
// traffic keeps flowing before any further mutation by the caller.
func (s *Service) disableBackendLocked(ctx context.Context, serverID int64, providerAbsent models.AbsentServerSet) error {
	if s.pool == nil {
		return errors.New("tunnel pool not initialized")
	}

	tunnel, err := s.pool.GetTunnel(serverID)
	if err != nil {
		return err
	}

	// The administrative-epoch counter is a runtime effect of a disable that COMMITS:
	// it invalidates an enable already in flight, so moving it for an attempt the store
	// refuses would abort the enablement of the attempt that owns the order while
	// nothing was disabled. The store's own decision therefore comes first, taken inside
	// the pool call by the same write that persists the disable, and only an admitted
	// disable - including one whose durable state already matched, which the pool answers
	// only for an entitled caller - moves the counter afterwards. Both stay inside this
	// s.mu critical section, so an enable's commit check cannot see the durable write
	// without the bump.
	if err := s.pool.SetTunnelEnabled(ctx, serverID, false, models.DisableReasonAdmin); err != nil {
		return fmt.Errorf("failed to persist administrative backend disable: %w", err)
	}
	if s.adminDisableEpoch == nil {
		s.adminDisableEpoch = make(map[int64]uint64)
	}
	s.adminDisableEpoch[serverID]++

	if s.prober != nil {
		s.prober.MarkAdminDisabled(serverID)
	}

	// Detach and stop the backend UDP device created by EnableBackend so the
	// forwarder stops routing client packets to a disabled backend.
	if s.forwarder != nil {
		s.forwarder.DetachBackendDevice(tunnel.ID)
	}
	if dev, ok := s.backendDevices[tunnel.ID]; ok {
		if dev != nil {
			_ = dev.Close()
		}
		if dev != nil {
			// The retirement TRANSFER: the device's direction x reason
			// breakdown moves into the lifetime buckets, so nothing is
			// double counted while it was live and nothing is reclassified
			// now that it is gone.
			s.retiredBackendDeviceDrops.addInto(snapshotBackendDeviceDrops(dev))
		}
		delete(s.backendDevices, tunnel.ID)
	}
	if s.backendDeviceEndpoints != nil {
		delete(s.backendDeviceEndpoints, tunnel.ID)
	}

	// Trigger failover for active sessions on this backend. A backend the
	// provider has deleted is not a failover destination: its "active" status
	// is only the last health sample, and moving sessions there would strand
	// them again.
	//
	// The committed source disable and device detach above stand either way;
	// the drain outcome is returned so every caller learns that a connected
	// session's durable placement could not be settled.
	return s.failoverDisabledBackendLocked(ctx, tunnel, serverID, withoutProviderAbsent(s.pool.GetActiveTunnels(), providerAbsent))
}

// failoverDisabledBackendLocked runs destination planning and the guarded
// connected-session commit for a disabled backend. The caller holds Service.mu.
//
// A connected transfer whose durable outcome is uncertain (settlement could not
// establish where the row is) is returned as a typed non-success: the source is
// already disabled and detached, nothing was published, and neither a moved
// receipt nor clean moved/stranded accounting may be recorded for that attempt.
func (s *Service) failoverDisabledBackendLocked(ctx context.Context, tunnel *models.BackendTunnel, serverID int64, activeTunnels []*models.BackendTunnel) error {
	if s.stickyMgr == nil {
		return nil
	}
	// Connected sessions move only through the guarded migration commit owned
	// by this service; the sticky planner keeps destination selection, bounded
	// refusal reselection and provider-refusal fallback. Peers with a live
	// session are never treated as idle affinity hints. The source cohort is
	// captured beside that live read so the terminal outcome can only count
	// sessions that actually remained connected on the source.
	livePeers, sourceCohort := s.liveFailoverStateLocked(tunnel.ID)
	// The planner keeps only a boolean for an uncertain transfer; keep the
	// typed error it came from so callers see the actual settlement failure.
	// HandleFailover invokes the transfer hook synchronously on this goroutine.
	uncertainErr := error(fmt.Errorf("%w: backend %d drain left connected placement unresolved", database.ErrMigrationCommitUncertain, serverID))
	hooks := loadbalancer.FailoverHooks{
		CommitTransfer: func(ctx context.Context, transfer loadbalancer.FailoverTransfer) error {
			err := s.commitAdminFailoverTransfer(ctx, transfer)
			if errors.Is(err, database.ErrMigrationCommitUncertain) {
				uncertainErr = err
			}
			return err
		},
		LivePeers: livePeers,
	}
	if s.pool != nil {
		hooks.RefreshCandidates = s.pool.GetActiveTunnels
		hooks.CommitAffinity = func(_ context.Context, observation *models.BackendTunnel, sourceFamily string, commit func() error) error {
			return s.pool.CommitAffinityDestination(tunnel.ID, observation, sourceFamily, commit)
		}
	}
	failover, err := s.stickyMgr.HandleFailover(ctx, tunnel.ID, activeTunnels, hooks, tunnel.Protocol)
	if err != nil {
		log.Printf("[vpn] failover for backend %d found no healthy target: %v", serverID, err)
	}
	moved := 0
	if failover != nil {
		// Issue #85: HandleFailover reports refused peers as per-peer
		// diagnostics. They are never active-outcome counts.
		for _, sk := range failover.Skipped {
			log.Printf("[vpn] failover for backend %d: peer %s (user %s) NOT migrated: %s", serverID, sk.PeerPublicKey, sk.UserID, sk.Reason)
		}
		if failover.Uncertain {
			// Neither a moved receipt nor a clean stranded refusal is truthful
			// when a connected migration's durable outcome is unknown.
			log.Printf("[vpn] failover for backend %d: durable migration outcome uncertain; moved/stranded outcome not recorded", serverID)
			return uncertainErr
		}
		moved = len(failover.Migrations)
	}
	s.notifyFailoverIfAny(tunnel, moved, s.strandedSourceSessionsLocked(tunnel.ID, sourceCohort))
	return nil
}

// notifyFailoverIfAny reports only outcomes that moved a committed connected
// session or left a still-current connected session on the source. Idle hint
// changes, per-peer diagnostics and unknown lookups are not active outcomes; a
// drain with zero moved and zero actually stranded stays quiet.
func (s *Service) notifyFailoverIfAny(tunnel *models.BackendTunnel, moved, stranded int) {
	if moved == 0 && stranded == 0 {
		return
	}
	decision := "success"
	if stranded > 0 {
		decision = "partial"
	}
	s.notifyFailoverOutcome(models.FailoverOutcome{
		SourceTunnelID: tunnel.ID,
		SourceServerID: tunnel.ServerID,
		Protocol:       tunnel.Protocol,
		Decision:       decision,
		Migrated:       moved,
		Stranded:       stranded,
		StateVersion:   tunnel.StateVersion,
		Manual:         true,
	})
}

func (s *Service) resolveNewBackendEndpoint(ctx context.Context, serverID int64, currentEndpoint, newHost string) (string, error) {
	cleanHost := strings.Trim(strings.TrimSpace(newHost), "[]")
	if _, port, splitErr := net.SplitHostPort(currentEndpoint); splitErr == nil && port != "" {
		return net.JoinHostPort(cleanHost, port), nil
	}
	if s.db == nil {
		return "", fmt.Errorf("database not available to resolve server %d credentials", serverID)
	}
	srv, loadErr := s.db.GetServerByID(ctx, serverID)
	if loadErr != nil || srv == nil {
		return "", fmt.Errorf("failed to load server %d: %w", serverID, loadErr)
	}
	_, p, _, credErr := s.resolveBackendCredentials(ctx, serverID, srv)
	if credErr != nil {
		return "", fmt.Errorf("failed to resolve backend credentials for server %d: %w", serverID, credErr)
	}
	return net.JoinHostPort(cleanHost, strconv.Itoa(p)), nil
}

func (s *Service) prepareNaiveCandidateForTunnel(ctx context.Context, tun *models.BackendTunnel) (map[string]any, io.Closer, error) {
	if tun != nil && models.NormalizeTunnelProtocol(tun.Protocol) == models.ProtocolNaive {
		candDev, closer, err := s.prepareNaiveCandidateDevice(ctx, tun)
		if err != nil {
			return nil, nil, err
		}
		tunClone := *tun
		tunClone.ProtocolParams = append([]byte(nil), tun.ProtocolParams...)
		return map[string]any{
			"candidate_device": candDev,
			"expected_tunnel":  &tunClone,
			"protocol_params":  tunClone.ProtocolParams,
			"endpoint":         tunClone.Endpoint,
		}, closer, nil
	}
	return nil, nil, nil
}

//nolint:gocyclo // forwarder synchronization and credential identity revalidation.
func (s *Service) syncBackendForwarderOnHostUpdateLocked(
	ctx context.Context, serverID, expectedTunnelID int64, awgParams map[string]any,
	prepared ...map[string]any,
) error {
	if s.syncBackendForwarderHook != nil {
		if err := s.syncBackendForwarderHook(); err != nil {
			return err
		}
	}

	currentTun, err := s.pool.GetTunnel(serverID)
	if err != nil {
		if errors.Is(err, tunnel.ErrTunnelNotFound) {
			return nil
		}
		return err
	}
	if currentTun == nil || currentTun.ID != expectedTunnelID {
		if len(prepared) > 0 && prepared[0] != nil {
			if candDev, ok := prepared[0]["candidate_device"].(BackendDevice); ok && candDev != nil {
				_ = candDev.Close()
			}
		}
		return nil
	}

	if !currentTun.Enabled {
		if len(prepared) > 0 && prepared[0] != nil {
			if candDev, ok := prepared[0]["candidate_device"].(BackendDevice); ok && candDev != nil {
				_ = candDev.Close()
			}
		}
		return nil
	}

	if len(prepared) > 0 && prepared[0] != nil {
		if expTun, ok := prepared[0]["expected_tunnel"].(*models.BackendTunnel); ok && expTun != nil {
			if !models.SameTunnelIdentity(currentTun, expTun) {
				if candDev, ok := prepared[0]["candidate_device"].(BackendDevice); ok && candDev != nil {
					_ = candDev.Close()
				}
				return fmt.Errorf("%w: candidate credentials mismatch current tunnel", ErrStaleCandidate)
			}
		} else {
			if expParams, ok := prepared[0]["protocol_params"].([]byte); ok && len(expParams) > 0 {
				if !models.EqualJSON(currentTun.ProtocolParams, expParams) {
					if candDev, ok := prepared[0]["candidate_device"].(BackendDevice); ok && candDev != nil {
						_ = candDev.Close()
					}
					return fmt.Errorf("%w: candidate credentials mismatch current tunnel", ErrStaleCandidate)
				}
			}
			if expEndpoint, ok := prepared[0]["endpoint"].(string); ok && expEndpoint != "" {
				if currentTun.Endpoint != expEndpoint {
					if candDev, ok := prepared[0]["candidate_device"].(BackendDevice); ok && candDev != nil {
						_ = candDev.Close()
					}
					return fmt.Errorf("%w: candidate endpoint mismatch current tunnel", ErrStaleCandidate)
				}
			}
		}
	}

	if currentTun.Status == TunnelStatusActive || currentTun.Status == TunnelStatusDegraded ||
		currentTun.Status == models.TunnelStatusActive || currentTun.Status == models.TunnelStatusDegraded {
		attachErr := s.attachBackendForwarder(currentTun, awgParams, prepared...)
		if attachErr != nil {
			log.Printf("[vpn] warning: failed to attach backend forwarder for server %d after host update: %v", serverID, attachErr)
			_ = s.pool.SetTunnelStatus(ctx, serverID, TunnelStatusDegraded, 0)
			return fmt.Errorf("failed to attach backend forwarder: %w", attachErr)
		}
	} else {
		if len(prepared) > 0 && prepared[0] != nil {
			if candDev, ok := prepared[0]["candidate_device"].(BackendDevice); ok && candDev != nil {
				_ = candDev.Close()
			}
		}
	}

	if s.prober != nil {
		s.prober.ResetFailCount(serverID)
	}

	return nil
}

// UpdateBackendServerHost updates the endpoint of a server in the VPN backend pool.
//
//nolint:gocyclo // transactional host update with rollback and forwarder synchronization.
func (s *Service) UpdateBackendServerHost(ctx context.Context, serverID int64, newHost string) error {
	if s == nil || s.pool == nil {
		return nil
	}

	s.mu.RLock()
	injectedErr := s.updateBackendServerHostErr
	s.mu.RUnlock()
	if injectedErr != nil {
		return injectedErr
	}

	tun, err := s.pool.GetTunnel(serverID)
	if err != nil {
		if errors.Is(err, tunnel.ErrTunnelNotFound) {
			return nil
		}
		return err
	}
	if tun == nil {
		return nil
	}

	newEndpoint, err := s.resolveNewBackendEndpoint(ctx, serverID, tun.Endpoint, newHost)
	if err != nil {
		return err
	}

	if tun.Endpoint == newEndpoint {
		s.mu.RLock()
		dev := s.backendDevices[tun.ID]
		var attachedEndpoint string
		if s.backendDeviceEndpoints != nil {
			attachedEndpoint = s.backendDeviceEndpoints[tun.ID]
		}
		s.mu.RUnlock()

		// Genuinely synchronized idempotent no-op: device exists, is open,
		// and its configured endpoint matches the requested endpoint.
		if dev != nil && !dev.IsClosed() && attachedEndpoint == newEndpoint {
			return nil
		}

		// Runtime device is missing, closed, or attached to a stale endpoint -> reconcile.
		awgParams, _ := s.resolveServerAWGParams(ctx, serverID)

		for attempt := 0; attempt < 3; attempt++ {
			if attempt > 0 {
				latestTun, err := s.pool.GetTunnel(serverID)
				if err != nil || latestTun == nil || !latestTun.Enabled {
					return err
				}
				tun = latestTun
			}

			prepMap, candCloser, err := s.prepareNaiveCandidateForTunnel(ctx, tun)
			if err != nil {
				return err
			}

			s.mu.RLock()
			hook := s.updateBackendServerHostPreLockHook
			s.mu.RUnlock()
			if hook != nil {
				hook()
			}

			if err := ctx.Err(); err != nil {
				if candCloser != nil {
					_ = candCloser.Close()
				}
				return err
			}

			s.mu.Lock()
			syncErr := s.syncBackendForwarderOnHostUpdateLocked(ctx, serverID, tun.ID, awgParams, prepMap)
			s.mu.Unlock()

			if syncErr == nil {
				return nil
			}
			if candCloser != nil {
				_ = candCloser.Close()
			}
			if errors.Is(syncErr, ErrStaleCandidate) {
				continue
			}
			return syncErr
		}
		return fmt.Errorf("host synchronization aborted: credentials changed concurrently: %w", ErrStaleCandidate)
	}

	oldEndpoint := tun.Endpoint
	if err := s.pool.SetTunnelEndpoint(ctx, tun.ID, newEndpoint); err != nil {
		return fmt.Errorf("failed to update backend tunnel endpoint in pool: %w", err)
	}
	tun.Endpoint = newEndpoint

	rollbackEndpoint := func(originalErr error) error {
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if rbErr := s.pool.SetTunnelEndpoint(rbCtx, tun.ID, oldEndpoint); rbErr != nil {
			log.Printf("[vpn] warning: failed to rollback backend tunnel endpoint for server %d: %v", serverID, rbErr)
			return errors.Join(originalErr, fmt.Errorf("%w: failed to restore endpoint to %s: %v", ErrVPNRollbackFailed, oldEndpoint, rbErr))
		}
		return originalErr
	}

	awgParams, _ := s.resolveServerAWGParams(ctx, serverID)

	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			latestTun, err := s.pool.GetTunnel(serverID)
			if err != nil || latestTun == nil || !latestTun.Enabled {
				return rollbackEndpoint(err)
			}
			tun = latestTun
		}

		prepMap, candCloser, err := s.prepareNaiveCandidateForTunnel(ctx, tun)
		if err != nil {
			return rollbackEndpoint(err)
		}

		s.mu.RLock()
		hook := s.updateBackendServerHostPreLockHook
		s.mu.RUnlock()
		if hook != nil {
			hook()
		}

		if err := ctx.Err(); err != nil {
			if candCloser != nil {
				_ = candCloser.Close()
			}
			return rollbackEndpoint(err)
		}

		s.mu.Lock()
		syncErr := s.syncBackendForwarderOnHostUpdateLocked(ctx, serverID, tun.ID, awgParams, prepMap)
		s.mu.Unlock()

		if syncErr == nil {
			return nil
		}
		if candCloser != nil {
			_ = candCloser.Close()
		}
		if errors.Is(syncErr, ErrStaleCandidate) {
			continue
		}
		return rollbackEndpoint(syncErr)
	}

	return rollbackEndpoint(fmt.Errorf("host synchronization aborted: credentials changed concurrently: %w", ErrStaleCandidate))
}

// publicKeyUpdateSeams holds the test seams of UpdateBackendServerPublicKey.
type publicKeyUpdateSeams struct {
	preLockHook func()
	err         error
}

// UpdateBackendServerPublicKey updates the public key of a server in the VPN backend pool.
//
//nolint:gocyclo // transactional public key update with rollback and forwarder synchronization.
func (s *Service) UpdateBackendServerPublicKey(ctx context.Context, serverID int64, newPublicKey string) error {
	if s == nil || s.pool == nil {
		return nil
	}

	s.mu.RLock()
	injectedErr := s.publicKeyUpdateSeams.err
	s.mu.RUnlock()
	if injectedErr != nil {
		return injectedErr
	}

	tun, err := s.pool.GetTunnel(serverID)
	if err != nil {
		if errors.Is(err, tunnel.ErrTunnelNotFound) {
			return nil
		}
		return err
	}
	if tun == nil {
		return nil
	}

	if tun.PublicKey == newPublicKey {
		s.mu.RLock()
		dev := s.backendDevices[tun.ID]
		s.mu.RUnlock()

		// Genuinely synchronized idempotent no-op: device exists and is open.
		if dev != nil && !dev.IsClosed() {
			return nil
		}

		if !tun.Enabled {
			return nil
		}

		awgParams, _ := s.resolveServerAWGParams(ctx, serverID)

		for attempt := 0; attempt < 3; attempt++ {
			if attempt > 0 {
				latestTun, err := s.pool.GetTunnel(serverID)
				if err != nil || latestTun == nil || !latestTun.Enabled {
					return err
				}
				tun = latestTun
			}

			prepMap, candCloser, err := s.prepareNaiveCandidateForTunnel(ctx, tun)
			if err != nil {
				return err
			}

			s.mu.RLock()
			hook := s.publicKeyUpdateSeams.preLockHook
			s.mu.RUnlock()
			if hook != nil {
				hook()
			}

			if err := ctx.Err(); err != nil {
				if candCloser != nil {
					_ = candCloser.Close()
				}
				return err
			}

			s.mu.Lock()
			syncErr := s.syncBackendForwarderOnHostUpdateLocked(ctx, serverID, tun.ID, awgParams, prepMap)
			s.mu.Unlock()

			if syncErr == nil {
				return nil
			}
			if candCloser != nil {
				_ = candCloser.Close()
			}
			if errors.Is(syncErr, ErrStaleCandidate) {
				continue
			}
			return syncErr
		}
		return fmt.Errorf("public key synchronization aborted: credentials changed concurrently: %w", ErrStaleCandidate)
	}

	oldPublicKey := tun.PublicKey
	if err := s.pool.SetTunnelPublicKey(ctx, tun.ID, newPublicKey); err != nil {
		return fmt.Errorf("failed to update backend tunnel public key in pool: %w", err)
	}
	tun.PublicKey = newPublicKey

	rollbackPublicKey := func(originalErr error) error {
		rbCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if rbErr := s.pool.SetTunnelPublicKey(rbCtx, tun.ID, oldPublicKey); rbErr != nil {
			log.Printf("[vpn] warning: failed to rollback backend tunnel public key for server %d: %v", serverID, rbErr)
			return errors.Join(originalErr, fmt.Errorf("%w: failed to restore backend public key: %w", ErrVPNRollbackFailed, rbErr))
		}
		return originalErr
	}

	awgParams, _ := s.resolveServerAWGParams(ctx, serverID)

	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			latestTun, err := s.pool.GetTunnel(serverID)
			if err != nil || latestTun == nil || !latestTun.Enabled {
				return rollbackPublicKey(err)
			}
			tun = latestTun
		}

		prepMap, candCloser, err := s.prepareNaiveCandidateForTunnel(ctx, tun)
		if err != nil {
			return rollbackPublicKey(err)
		}

		s.mu.RLock()
		hook := s.publicKeyUpdateSeams.preLockHook
		s.mu.RUnlock()
		if hook != nil {
			hook()
		}

		if err := ctx.Err(); err != nil {
			if candCloser != nil {
				_ = candCloser.Close()
			}
			return rollbackPublicKey(err)
		}

		s.mu.Lock()
		syncErr := s.syncBackendForwarderOnHostUpdateLocked(ctx, serverID, tun.ID, awgParams, prepMap)
		s.mu.Unlock()

		if syncErr == nil {
			return nil
		}
		if candCloser != nil {
			_ = candCloser.Close()
		}
		if errors.Is(syncErr, ErrStaleCandidate) {
			continue
		}
		return rollbackPublicKey(syncErr)
	}

	return rollbackPublicKey(fmt.Errorf("public key synchronization aborted: credentials changed concurrently: %w", ErrStaleCandidate))
}

type deleteServerContextKey struct{}

func withDeleteServer(ctx context.Context) context.Context {
	return context.WithValue(ctx, deleteServerContextKey{}, true)
}

func isDeleteServerContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	val, ok := ctx.Value(deleteServerContextKey{}).(bool)
	return ok && val
}

func (s *Service) isServerDeletedLocked(serverID int64) bool {
	if s.deletedServers == nil {
		return false
	}
	_, ok := s.deletedServers[serverID]
	return ok
}

// DeleteServer tombstones the server to prevent concurrent resurrection by EnableBackend
// or automated self-healing, tears down any associated VPN backend tunnel and drains sessions.
func (s *Service) DeleteServer(ctx context.Context, serverID int64) error {
	s.mu.Lock()
	if s.deletedServers == nil {
		s.deletedServers = make(models.AbsentServerSet)
	}
	s.deletedServers[serverID] = struct{}{}
	if s.deleteBackendErr != nil {
		err := s.deleteBackendErr
		delete(s.deletedServers, serverID)
		s.mu.Unlock()
		return err
	}
	s.mu.Unlock()

	err := s.DeleteBackend(withDeleteServer(ctx), serverID)
	if err != nil {
		if errors.Is(err, ErrBackendTunnelNotFound) {
			return nil
		}
		s.mu.Lock()
		delete(s.deletedServers, serverID)
		s.mu.Unlock()
		return err
	}
	return nil
}

// ClearServerDeletedTombstone removes the deletion tombstone for a server ID,
// allowing subsequent additions or restores of that server ID to succeed.
func (s *Service) ClearServerDeletedTombstone(serverID int64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.deletedServers != nil {
		delete(s.deletedServers, serverID)
	}
}

// DeleteBackend permanently removes a backend tunnel from the load-balancing
// pool (issue #29): the server itself and its AWG protocol configuration are
// untouched — only the backend_tunnels registration and the in-memory pool
// entry are dropped.
//
// Ordering matters: DisableBackend semantics run FIRST (status change,
// forwarder device detach, sticky failover of connected sessions) while the
// tunnel is still resolvable, so active sessions migrate to healthy backends
// and no vpn_sessions row is left referencing the deleted backend_tunnels
// row. Only then is the tunnel removed from the pool (which also deletes the
// persisted row) and a defensive DB sweep catches any leftover row the pool
// could not see (missing row is not an error: log and continue).
func (s *Service) DeleteBackend(ctx context.Context, serverID int64) error {
	// Deleting a backend migrates its sessions, so the same destination rule applies.
	providerAbsent := s.providerAbsentServerIDs(ctx)
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.deleteBackendErr != nil {
		return s.deleteBackendErr
	}

	if s.isServerDeletedLocked(serverID) && !isDeleteServerContext(ctx) {
		return ErrBackendTunnelNotFound
	}

	if s.pool == nil {
		return errors.New("tunnel pool not initialized")
	}

	// Guard: unknown backend -> not-found, before any state mutation.
	// If the tunnel is absent from the pool (e.g. removed by a prior attempt that
	// failed during defensive sweep peer preservation), check if leftover rows exist
	// in backend_tunnels and allow retrying the defensive cleanup sweep.
	tunnel, err := s.pool.GetTunnel(serverID)
	if err != nil {
		if errors.Is(err, ErrBackendTunnelNotFound) && s.db != nil {
			tunnels, dbErr := s.db.GetBackendTunnelsByServerID(ctx, serverID)
			if dbErr != nil {
				return fmt.Errorf("failed to query backend tunnels for server %d: %w", serverID, dbErr)
			}
			if len(tunnels) > 0 {
				return s.sweepLeftoverBackendLocked(ctx, serverID, 0, providerAbsent)
			}
		}
		return err
	}

	// Ensure operator-supplied proxy credentials retain durable peer_lifecycle
	// preservation before deleting the backend tunnel row. If preservation fails,
	// fail closed so the credential is never exposed to zombie cleanup.
	if s.db != nil {
		tunnels, dbErr := s.db.GetBackendTunnelsByServerID(ctx, serverID)
		if dbErr != nil {
			return fmt.Errorf("failed to query backend tunnels for server %d: %w", serverID, dbErr)
		}
		if len(tunnels) > 0 {
			for i := range tunnels {
				if err := EnsureBackendProxyPeerPreservation(ctx, s.db, serverID, tunnels[i].Protocol, tunnels[i].ProtocolParams); err != nil {
					return fmt.Errorf("failed to ensure peer lifecycle preservation for backend %d: %w", serverID, err)
				}
			}
		} else {
			if err := EnsureBackendProxyPeerPreservation(ctx, s.db, serverID, tunnel.Protocol, tunnel.ProtocolParams); err != nil {
				return fmt.Errorf("failed to ensure peer lifecycle preservation for backend %d: %w", serverID, err)
			}
		}
	}

	// Phase 1 — drain: disable + failover while the tunnel is still in the
	// pool, so HandleFailover's session migration has healthy targets and
	// the caller's sessions never orphan onto a removed tunnel ID.
	if err := s.disableBackendLocked(ctx, serverID, providerAbsent); err != nil {
		return err
	}

	// Phase 1.5 — destructive cleanup is gated on the live authority. A clean
	// drain moved every session off the source; a still-live session or route
	// on it means placement was not settled (uncertain outcome or a session
	// that could not move), so removing the registration would strand a live
	// route. Repeating this delete must not infer safety from SQLite alone.
	if err := s.ensureSourceUnreferenced(tunnel.ID, serverID); err != nil {
		return err
	}

	// Phase 2 — removal: drops the pool entries and the persisted
	// backend_tunnels row.
	if err := s.pool.RemoveTunnel(ctx, serverID); err != nil {
		return fmt.Errorf("failed to remove tunnel for server %d: %w", serverID, err)
	}

	// Phase 3 — defensive sweep: RemoveTunnel only deletes the row matching
	// the in-memory tunnel ID. If the DB drifted (row recreated under a new
	// ID, pool re-synced from a stale snapshot), a leftover backend_tunnels
	// row for this server would keep serving stale lookups. The sweep
	// reassigns any connected sessions still on it to a surviving active
	// backend, deletes the leftover row, and never fails the delete: a
	// missing row is the expected path.
	return s.sweepLeftoverBackendLocked(ctx, serverID, tunnel.ID, providerAbsent)
}

var (
	sweepPreLookupHookMu sync.RWMutex
	sweepPreLookupHook   func()
)

// SetSweepPreLookupHookForTest sets a test hook invoked during sweepLeftoverBackendLocked
// after s.mu is released and before querying leftover rows.
func (s *Service) SetSweepPreLookupHookForTest(fn func()) {
	sweepPreLookupHookMu.Lock()
	defer sweepPreLookupHookMu.Unlock()
	sweepPreLookupHook = fn
}

func getSweepPreLookupHook() func() {
	sweepPreLookupHookMu.RLock()
	defer sweepPreLookupHookMu.RUnlock()
	return sweepPreLookupHook
}

func (s *Service) isLivePoolTunnel(serverID int64, tunnelID int64) bool {
	if s == nil || s.pool == nil {
		return false
	}
	if liveTun, err := s.pool.GetTunnel(serverID); err == nil && liveTun != nil && liveTun.ID == tunnelID {
		return true
	}
	if tunByID, err := s.pool.GetTunnelByID(tunnelID); err == nil && tunByID != nil && tunByID.ServerID == serverID {
		return true
	}
	return false
}

func (s *Service) sweepLeftoverBackendLocked(ctx context.Context, serverID int64, excludedTunnelID int64, providerAbsent models.AbsentServerSet) error {
	if s.db == nil {
		return nil
	}

	// failoverTarget is a surviving ACTIVE pool tunnel (never the deleted
	// one): reassigning sessions onto the just-deleted row would only move
	// the orphan. Zero means no healthy target exists — HandleFailover
	// already hit the same terminal state and logged it.
	failoverTarget := int64(0)
	for _, tun := range withoutProviderAbsent(s.pool.GetActiveTunnels(), providerAbsent) {
		if tun.ID != excludedTunnelID {
			failoverTarget = tun.ID
			break
		}
	}

	// DB calls run without s.mu held (db methods take their own locks) — the
	// disabled tunnel cannot re-enter the pool in between: pool mutations
	// all happen under s.mu, which we re-acquire immediately on return.
	s.mu.Unlock()
	defer s.mu.Lock()

	hook := getSweepPreLookupHook()
	if hook != nil {
		hook()
	}

	leftovers, dbErr := s.db.GetBackendTunnelsByServerID(ctx, serverID)
	if dbErr != nil {
		log.Printf("[vpn] warning: delete backend %d: DB sweep lookup failed: %v", serverID, dbErr)
		return fmt.Errorf("failed to query leftover backend tunnels for server %d: %w", serverID, dbErr)
	}
	for i := range leftovers {
		leftover := &leftovers[i]
		if s.isLivePoolTunnel(serverID, leftover.ID) {
			log.Printf("[vpn] defensive sweep: skipping leftover row %d matching live pool tunnel for server %d", leftover.ID, serverID)
			continue
		}

		if err := EnsureBackendProxyPeerPreservation(ctx, s.db, serverID, leftover.Protocol, leftover.ProtocolParams); err != nil {
			log.Printf("[vpn] warning: delete backend %d: failed to ensure peer preservation for leftover row %d: %v", serverID, leftover.ID, err)
			return fmt.Errorf("failed to ensure peer preservation for leftover row %d: %w", leftover.ID, err)
		}
		// Reassign connected sessions that lost the failover race onto the
		// leftover row, marking them draining (issue #29: no orphaned
		// vpn_sessions row may reference a deleted backend_tunnels row).
		//
		// GetActiveVPNSessions returns ONLY status='connected' rows, so the
		// sweep covers exactly those. Sessions already marked 'draining' are
		// intentionally NOT swept: draining is a terminal state per issue
		// #44 — such sessions are winding down and must never be migrated
		// again, even if their stale backend_tunnels row is deleted here.
		sessions, sessErr := s.db.GetActiveVPNSessions(ctx)
		if sessErr != nil {
			log.Printf("[vpn] warning: delete backend %d: orphan-session sweep lookup failed: %v", serverID, sessErr)
			return fmt.Errorf("failed to query active vpn sessions during sweep for server %d: %w", serverID, sessErr)
		}
		for j := range sessions {
			if sessions[j].BackendTunnelID != leftover.ID {
				continue
			}
			target := failoverTarget
			if target == 0 {
				log.Printf("[vpn] warning: delete backend %d: no healthy backend left to reassign session %s (leftover row %d deleted, session left draining)", serverID, sessions[j].ID, leftover.ID)
				continue
			}
			if err := s.db.UpdateVPNSessionBackendTunnel(ctx, sessions[j].ID, target); err != nil {
				log.Printf("[vpn] warning: delete backend %d: could not reassign session %s off leftover row %d: %v", serverID, sessions[j].ID, leftover.ID, err)
				return fmt.Errorf("failed to reassign session %s off leftover row %d: %w", sessions[j].ID, leftover.ID, err)
			}
			log.Printf("[vpn] delete backend %d: reassigned session %s off leftover backend_tunnels row %d onto backend %d (draining)", serverID, sessions[j].ID, leftover.ID, target)
		}

		// Re-verify that leftover.ID has not been adopted or re-enabled by a concurrent
		// operation before physically deleting the row.
		if s.isLivePoolTunnel(serverID, leftover.ID) {
			log.Printf("[vpn] defensive sweep: skipping deletion of row %d matching live pool tunnel for server %d", leftover.ID, serverID)
			continue
		}
		// Same live-authority gate as the primary removal: a leftover row that
		// a live session or route still references is not dead yet.
		if err := s.ensureSourceUnreferenced(leftover.ID, serverID); err != nil {
			return err
		}

		if err := s.db.DeleteBackendTunnel(ctx, leftover.ID); err != nil {
			log.Printf("[vpn] warning: delete backend %d: failed to delete leftover backend_tunnels row %d: %v", serverID, leftover.ID, err)
			return fmt.Errorf("failed to delete leftover backend tunnel row %d: %w", leftover.ID, err)
		}
	}

	return nil
}
