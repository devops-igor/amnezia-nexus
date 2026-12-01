package handlers

// Qualification and withdrawal of the backend an immediate deployment just enabled.
//
// These are the functions that decide, after enablement, whether the backend this attempt
// created is admitted, and - when its own qualification fails - whether the generation it
// observed is withdrawn. They are moved here verbatim from gigahost_deploy.go to keep that
// file under the repository's size ceiling; no code changed with the move.
//
// The ownership question for these effects is asked by the caller (installAndEnableDeploy):
// a step here runs only while this attempt still owns the order's setup.

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/models"
	"github.com/devops-igor/amnezia-nexus/internal/vpn/tunnel"
)

// qualifyEnabledDeployBackend captures the backend generation this enablement just
// created and hands it to the protocol's finalizer.
//
// The capture is the point of the function: the finalizer decides admission and
// withdrawal for the generation that was OBSERVED, and reading the tunnel here —
// immediately after the enable that produced it, before any network work — is the
// only place that owner is unambiguous. A later lookup would describe whatever owns
// the server slot by then, which is exactly the owner confusion this guards.
func (h *Handlers) captureEnabledDeployBackend(
	server *models.Server,
	finalize func(observed *models.BackendTunnel) error,
) error {
	observed, err := h.vpnSvc.GetTunnel(server.ID)
	if err != nil || observed == nil {
		return fmt.Errorf("backend tunnel not found for server %d", server.ID)
	}
	return finalize(observed)
}

func (h *Handlers) qualifyBackendTraffic(ctx context.Context, server *models.Server) error {
	if h.vpnSvc == nil {
		return nil
	}
	tun, err := h.vpnSvc.GetTunnel(server.ID)
	if err != nil || tun == nil {
		h.vpnSvc.SetPendingEnrollment(server.ID, false)
		return fmt.Errorf("backend tunnel not found for server %d", server.ID)
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	latencyMS, err := h.vpnSvc.ProbeTunnel(probeCtx, tun)
	if err != nil {
		return h.failBackendAdmission(ctx, tun, "backend traffic qualification probe failed", err)
	}

	// Finding F8: Outer handshake is necessary but not sufficient.
	// Verify real data-plane payload forwarding before declaring the backend ready.
	current, err := h.reReadQualifiedTunnel(ctx, tun)
	if err != nil {
		return h.failBackendAdmission(ctx, tun, "backend tunnel disappeared after qualification probe", err)
	}
	if err := h.vpnSvc.ProbeCanary(probeCtx, current); err != nil {
		return h.failCanaryAdmission(ctx, current, err)
	}

	return h.admitQualifiedBackend(ctx, probeCtx, current, latencyMS)
}

// failCanaryAdmission handles an inner-canary error for the observed backend.
//
// The prober already decides whether a verdict still describes the backend that owns
// the slot. A verdict it REFUSED (deleted/re-created row, endpoint or credential
// change, moved state version, administrative disable, canceled exchange) is inert:
// writing disabled/health here would record a FALSE current health state for an
// identity no qualification measured, and the guarded withdrawal would then correctly
// refuse to touch that identity, so nothing could undo the false record.
//
// A genuine payload failure of the backend that still owns its slot keeps the
// established semantics: the health-disable is recorded on that tunnel and the
// withdrawal withdraws the same generation. The version it actually observed is passed
// rather than 0, so even this write is fenced against a concurrent state move.
func (h *Handlers) failCanaryAdmission(
	ctx context.Context,
	observed *models.BackendTunnel,
	canaryErr error,
) error {
	if tunnel.ObsoleteCanary(canaryErr) {
		return h.failBackendAdmission(ctx, observed, "backend traffic qualification became obsolete", canaryErr)
	}
	_ = h.vpnSvc.SetTunnelStatusWithVersion(ctx, observed.ServerID, observed.ID, observed.StateVersion, models.TunnelStatusDisabled, 0)
	return h.failBackendAdmission(ctx, observed, "data-plane payload verification failed", canaryErr)
}

// admitQualifiedBackend commits admission for a backend whose outer handshake AND
// inner canary payload verification both succeeded, and owns the refusal handling.
//
// F14: promotion decides admission authority inside its own transaction, so a setup
// approval revoked during the network work cannot be admitted here. A refusal
// quarantines the enrollment instead of leaving it enabled.
//
// Automatic jobs add one more authority question at this exact point. The policy
// that permitted unattended setup can be turned off while qualification is running,
// and the journal refusal in finishInstall happens AFTER this promotion - so without
// a gate here a backend whose owner lost permission is admitted and left selectable
// behind a job that never claims success. The check is deliberately placed after
// qualification succeeded and immediately before the commit: that is the last moment
// authority can still be withheld without undoing work, and it costs one policy read
// per admitted backend rather than one per probe.
func (h *Handlers) admitQualifiedBackend(
	ctx, probeCtx context.Context,
	observed *models.BackendTunnel,
	latencyMS int64,
) error {
	if pause := h.refuseAutomaticAdmission(ctx); pause != nil {
		return h.failBackendAdmission(ctx, observed, pause.step, errors.New(pause.detail))
	}
	if err := h.vpnSvc.PromoteQualifiedTunnel(probeCtx, observed, latencyMS); err != nil {
		if errors.Is(err, tunnel.ErrTunnelGenerationRetired) {
			return h.failBackendAdmission(ctx, observed, "qualified backend was replaced during qualification", err)
		}
		// The approval, or the order it installs for, lost its authority while this
		// backend was being qualified. Either way the backend must not stay selectable
		// behind a job that will never claim it, so the same withdrawal runs. It is
		// reported as a refusal rather than a probe failure: nothing about the traffic
		// was wrong.
		if errors.Is(err, tunnel.ErrOrderEndedBeforeAdmission) {
			return h.failBackendAdmission(ctx, observed, "backend admission refused: the order ended", err)
		}
		return h.failBackendAdmission(ctx, observed, "failed to commit active status after canary probe", err)
	}
	return nil
}

// refuseAutomaticAdmission asks the current automation policy whether this backend may be
// promoted, for an automatic job only.
//
// It returns the pause diagnosis when the backend must stay out of the pool, and nil when it
// may be admitted. A job without automation provenance is answered nil without consulting
// any policy, so the manual deploy path is untouched.
func (h *Handlers) refuseAutomaticAdmission(ctx context.Context) *installPause {
	intent, ok := automaticAdmissionIntent(ctx)
	if !ok {
		// No automatic job is being admitted on this path: the manual deploy and the
		// direct request path carry no intent, and an unattended-setup setting has no
		// authority over them.
		return nil
	}
	return h.refuseAutomaticEffect(ctx, intent, boundaryHealthyAdmission)
}

// failBackendAdmission withdraws a backend whose admission did not happen and
// returns the reason, so every failure branch of the qualification path leaves the
// same safe state instead of each repeating the cleanup.
//
// The withdrawal keeps the durable enrollment quarantine: the backend is enrolled
// but not qualified, which is exactly what prevents it from being selectable. It
// applies only to the generation the qualification OBSERVED, so a backend that was
// replaced while this ran is left to its own qualification.
func (h *Handlers) failBackendAdmission(ctx context.Context, observed *models.BackendTunnel, reason string, cause error) error {
	h.quarantineEnrollment(ctx, observed)
	return fmt.Errorf("%s: %w", reason, cause)
}

// reReadQualifiedTunnel re-reads the tunnel after the outer probe committed.
//
// ProbeTunnel commits through a version-fenced write, so the snapshot taken before
// it is stale, and Service.ProbeCanary rejects a stale StateVersion. Re-reading is
// therefore part of qualifying the inner canary, not an optional refresh.
//
// The re-read is fenced on the OBSERVED generation: if the row was deleted or its
// identity re-enrolled during the outer probe, this observation no longer describes
// the backend, and the canary must not be run against the replacement's
// credentials.
func (h *Handlers) reReadQualifiedTunnel(ctx context.Context, observed *models.BackendTunnel) (*models.BackendTunnel, error) {
	current, err := h.vpnSvc.GetTunnel(observed.ServerID)
	if err != nil {
		return nil, err
	}
	if current == nil {
		return nil, fmt.Errorf("backend tunnel not found for server %d", observed.ServerID)
	}
	if !models.SameTunnelIdentity(current, observed) {
		return nil, fmt.Errorf("%w: tunnel %d was replaced during qualification", tunnel.ErrTunnelGenerationRetired, observed.ID)
	}
	return current, nil
}
