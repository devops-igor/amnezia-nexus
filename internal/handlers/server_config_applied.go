package handlers

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/devops-igor/amnezia-nexus/internal/manager/mtproxyl"
	"github.com/devops-igor/amnezia-nexus/internal/manager/ssh"
)

// telemtSaveVerificationTimeout bounds the whole post-save verification, so a
// save never waits indefinitely for the socket and service reads. It is a
// variable so tests can prove the bound without waiting the production period.
var telemtSaveVerificationTimeout = 5 * time.Second

// telemtSaveOutcomeTimeout bounds writing the outcome record after the file is
// already saved, independent of the caller's request context.
const telemtSaveOutcomeTimeout = 5 * time.Second

// telemtLastSaveKey is the protocol-metadata entry that holds the last completed
// post-save verification for MTProxyL.
const telemtLastSaveKey = "last_config_save"

// writeTelemtConfigSaveOutcome runs the bounded post-save verification and
// answers the save with its outcome. The file was already written before this
// point; a not-applied or unknown outcome never changes the uploaded bytes.
func (h *Handlers) writeTelemtConfigSaveOutcome(
	w http.ResponseWriter,
	r *http.Request,
	client ssh.SSHClient,
	serverID int64,
	config string,
) {
	verifyCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), telemtSaveVerificationTimeout)
	state := telemtSaveStateWithGuidance(mtproxyl.VerifyApplied(verifyCtx, client, config))
	cancel()

	checkedAt := time.Now().UTC().Format(time.RFC3339)
	persistErr := h.storeTelemtConfigSaveOutcome(r.Context(), serverID, state, checkedAt)
	if persistErr != nil {
		slog.Warn("failed to persist telemt save outcome", "server_id", serverID, "error", persistErr)
	}

	h.audit(r, "server.config_save", map[string]any{
		"server_id": serverID,
		"protocol":  "telemt",
		"outcome":   state.Outcome,
		"reason":    state.Reason,
		"persisted": persistErr == nil,
	})
	if persistErr != nil {
		// The upload succeeded and the verification produced a real outcome,
		// but the durable record kept the previous value. Report both instead
		// of answering the normal completed-save envelope.
		h.JSON(w, http.StatusInternalServerError, map[string]any{
			"status":     "error",
			"error":      "config_save_outcome_not_recorded",
			"detail":     fmt.Sprintf("The settings file was written, but the panel could not record the verification result (%s: %s). The previously stored outcome is unchanged; check the MTProxyL service on the server and save again to confirm.", state.Outcome, state.Reason),
			"outcome":    state.Outcome,
			"reason":     state.Reason,
			"checked_at": checkedAt,
			"persisted":  false,
		})
		return
	}
	h.JSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"outcome":    state.Outcome,
		"reason":     state.Reason,
		"checked_at": checkedAt,
	})
}

// telemtSaveStateWithGuidance makes the detail text state what the operator
// should do next, because the editor shows the reason under the existing
// severity label and adds no save-specific locale keys.
func telemtSaveStateWithGuidance(state mtproxyl.AppliedState) mtproxyl.AppliedState {
	switch state.Outcome {
	case mtproxyl.OutcomeApplied:
		return state
	case mtproxyl.OutcomeNotApplied:
		state.Reason += "; the settings file was written, but the running service does not match the saved settings: restart MTProxyL on the server or check its service state, then save again to confirm"
	default:
		if strings.Contains(state.Reason, "which the listening sockets cannot certify") {
			state.Reason += "; the settings file was written, restart MTProxyL on the server so it loads the saved settings, then check the service"
		} else {
			state.Reason += "; the settings file was written, but the running service could not be verified: check the MTProxyL service on the server and restart it if needed, then save again to confirm"
		}
	}
	return state
}

// storeTelemtConfigSaveOutcome persists the outcome in the server's telemt
// protocol metadata so a later reader sees the same outcome the save returned.
func (h *Handlers) storeTelemtConfigSaveOutcome(
	ctx context.Context,
	serverID int64,
	state mtproxyl.AppliedState,
	checkedAt string,
) error {
	persistCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), telemtSaveOutcomeTimeout)
	defer cancel()

	server, err := h.db.GetServer(persistCtx, serverID)
	if err != nil {
		return fmt.Errorf("load server: %w", err)
	}
	if server == nil {
		return fmt.Errorf("server %d is no longer present", serverID)
	}
	if server.Protocols == nil {
		server.Protocols = make(map[string]any)
	}
	protoMeta, _ := server.Protocols["telemt"].(map[string]any)
	if protoMeta == nil {
		protoMeta = make(map[string]any)
	}
	protoMeta[telemtLastSaveKey] = map[string]any{
		"outcome":    state.Outcome,
		"reason":     state.Reason,
		"checked_at": checkedAt,
	}
	server.Protocols["telemt"] = protoMeta
	return h.updateServerProtocols(persistCtx, serverID, server.Protocols)
}
