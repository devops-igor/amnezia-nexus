package handlers

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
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
	state := mtproxyl.VerifyApplied(verifyCtx, client, config)
	cancel()

	checkedAt := time.Now().UTC().Format(time.RFC3339)
	if err := h.storeTelemtConfigSaveOutcome(r.Context(), serverID, state, checkedAt); err != nil {
		slog.Warn("failed to persist telemt save outcome", "server_id", serverID, "error", err)
	}

	h.audit(r, "server.config_save", map[string]any{
		"server_id": serverID,
		"protocol":  "telemt",
		"outcome":   state.Outcome,
		"reason":    state.Reason,
	})
	h.JSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"outcome":    state.Outcome,
		"reason":     state.Reason,
		"checked_at": checkedAt,
	})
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
